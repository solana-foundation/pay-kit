//! `batch-settlement` as a [`StreamPayer`]: chunk 1 opens (or reuses) a
//! channel, every refill signs the next cumulative voucher, and a top-up
//! rides along when the next voucher would pass the escrowed deposit.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use solana_hash::Hash;
use solana_keychain::TransactionSigner;
use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;

use super::StreamPayer;
use crate::x402::batch_settlement::{
    BatchPayload, BatchRequirements, BatchSettlementResponse, BatchVoucher, BATCH_SETTLEMENT_SCHEME,
};
use crate::x402::client::batch_settlement::{
    build_deposit, build_top_up, encode_payment_header, resolve_terms,
    resolve_terms_with_token_program, BatchChannel, BatchTerms,
};
use crate::x402::exact::{default_token_program_for_currency, stablecoin_symbol};
use crate::x402::protocol::stream::{
    OfferedRequirements, PaymentRequiredFrame, PaymentResponseFrame, MAX_REFILL_ATTEMPTS_PER_CHUNK,
};
use crate::x402::Error;

/// Payments in flight without a receipt: the current chunk and a prefetched
/// next one, each possibly re-offered once.
const UNRECEIPTED_MAX: usize = 2 * MAX_REFILL_ATTEMPTS_PER_CHUNK as usize;

/// A chunk payment awaiting its receipt.
struct Unreceipted {
    requirements: BatchRequirements,
    voucher: BatchVoucher,
}

/// Pays a metered stream with client-signed `batch-settlement` vouchers.
pub struct BatchStreamPayer {
    signer: Arc<dyn TransactionSigner>,
    /// Chain access for terms, blockhashes and slots; `None` restricts the
    /// payer to a known channel that already covers the stream.
    rpc: Option<Arc<RpcClient>>,
    /// Escrow to lock on open and on each top-up, in atomic units.
    deposit_amount: u64,
    channel: Option<BatchChannel>,
    terms: Option<BatchTerms>,
    unreceipted: BTreeMap<u64, Unreceipted>,
}

impl BatchStreamPayer {
    /// Open a fresh channel on the first chunk, escrowing `deposit_amount`
    /// (and the same again on every top-up).
    pub fn new(
        signer: Arc<dyn TransactionSigner>,
        rpc: Arc<RpcClient>,
        deposit_amount: u64,
    ) -> Self {
        Self {
            signer,
            rpc: Some(rpc),
            deposit_amount,
            channel: None,
            terms: None,
            unreceipted: BTreeMap::new(),
        }
    }

    /// Pay from an existing channel whose terms were already resolved.
    /// Without `rpc` the channel must cover the whole stream: a top-up needs
    /// a blockhash.
    pub fn with_channel(
        signer: Arc<dyn TransactionSigner>,
        rpc: Option<Arc<RpcClient>>,
        channel: BatchChannel,
        terms: BatchTerms,
        deposit_amount: u64,
    ) -> Self {
        Self {
            signer,
            rpc,
            deposit_amount,
            channel: Some(channel),
            terms: Some(terms),
            unreceipted: BTreeMap::new(),
        }
    }

    /// Pay on from a channel an earlier stream opened; its terms are resolved
    /// from the first offer.
    pub fn resume(
        signer: Arc<dyn TransactionSigner>,
        rpc: Arc<RpcClient>,
        channel: BatchChannel,
        deposit_amount: u64,
    ) -> Self {
        Self {
            channel: Some(channel),
            ..Self::new(signer, rpc, deposit_amount)
        }
    }

    /// The channel, once chunk 1 was paid.
    pub fn channel(&self) -> Option<&BatchChannel> {
        self.channel.as_ref()
    }

    fn rpc(&self) -> Result<Arc<RpcClient>, Error> {
        self.rpc
            .clone()
            .ok_or_else(|| Error::Other("this payer has no RPC for chain reads".into()))
    }

    async fn terms_for(&mut self, requirements: &BatchRequirements) -> Result<BatchTerms, Error> {
        if let Some(terms) = &self.terms {
            return Ok(terms.clone());
        }
        let terms = match known_token_program(&requirements.asset)? {
            Some(token_program) => {
                resolve_terms_with_token_program(requirements, token_program, None)?
            }
            None => self.terms_from_chain(requirements).await?,
        };
        self.terms = Some(terms.clone());
        Ok(terms)
    }

    /// Terms whose token program is confirmed against the mint's onchain owner.
    async fn terms_from_chain(
        &self,
        requirements: &BatchRequirements,
    ) -> Result<BatchTerms, Error> {
        let rpc = self.rpc()?;
        let owned = requirements.clone();
        tokio::task::spawn_blocking(move || resolve_terms(&rpc, &owned, None))
            .await
            .map_err(|e| Error::Other(format!("terms task failed: {e}")))?
    }

    async fn latest_blockhash(&self, hint: Option<&str>) -> Result<Hash, Error> {
        if let Some(hint) = hint {
            return Hash::from_str(hint).map_err(|e| Error::Other(format!("blockhash hint: {e}")));
        }
        let rpc = self.rpc()?;
        tokio::task::spawn_blocking(move || rpc.get_latest_blockhash())
            .await
            .map_err(|e| Error::Other(format!("blockhash task failed: {e}")))?
            .map_err(|e| Error::Rpc(e.to_string()))
    }

    async fn open_slot(&self, hint: Option<u64>) -> Result<u64, Error> {
        if let Some(slot) = hint {
            return Ok(slot);
        }
        let rpc = self.rpc()?;
        tokio::task::spawn_blocking(move || rpc.get_slot())
            .await
            .map_err(|e| Error::Other(format!("slot task failed: {e}")))?
            .map_err(|e| Error::Rpc(e.to_string()))
    }

    /// Build the payload for the next chunk: an open, a top-up, or a plain
    /// voucher, signed from the watermark the server last confirmed.
    async fn next_payload(
        &mut self,
        requirements: &BatchRequirements,
    ) -> Result<BatchPayload, Error> {
        let terms = self.terms_for(requirements).await?;
        let Some(channel) = self.channel.clone() else {
            let blockhash = self
                .latest_blockhash(requirements.extra.recent_blockhash.as_deref())
                .await?;
            let open_slot = self.open_slot(requirements.extra.recent_slot).await?;
            let (channel, payload) = build_deposit(
                self.signer.as_ref(),
                requirements,
                &terms,
                self.deposit_amount,
                blockhash,
                open_slot,
            )
            .await?;
            self.channel = Some(channel);
            return Ok(payload);
        };
        if channel.can_cover(terms.amount) {
            return channel
                .voucher_payload(self.signer.as_ref(), terms.amount)
                .await;
        }
        let blockhash = self.latest_blockhash(None).await?;
        build_top_up(
            self.signer.as_ref(),
            &channel,
            &terms,
            self.deposit_amount,
            blockhash,
        )
        .await
    }

    async fn pay(&mut self, chunk: u64, requirements: BatchRequirements) -> Result<String, Error> {
        if self.unreceipted.len() >= UNRECEIPTED_MAX {
            return Err(Error::Other(
                "too many chunk payments without a receipt".into(),
            ));
        }
        let payload = self.next_payload(&requirements).await?;
        let voucher = match &payload {
            BatchPayload::Voucher { voucher, .. } => voucher.clone(),
            BatchPayload::Deposit {
                voucher: Some(voucher),
                ..
            } => voucher.clone(),
            _ => {
                return Err(Error::Other(
                    "client-signed payload without a voucher".into(),
                ))
            }
        };
        let header = encode_payment_header(&requirements, payload)?;
        let pending = Unreceipted {
            requirements,
            voucher,
        };
        self.unreceipted.insert(chunk, pending);
        Ok(header)
    }
}

/// The token program of a stablecoin this kit knows: a mint never changes
/// owner, so the chain need not be asked. `None` for any other mint. The
/// server's own claim is still checked against the answer.
fn known_token_program(asset: &str) -> Result<Option<Pubkey>, Error> {
    if stablecoin_symbol(asset).is_none() {
        return Ok(None);
    }
    let program = default_token_program_for_currency(asset, None);
    Pubkey::from_str(program)
        .map(Some)
        .map_err(|e| Error::Other(format!("token program: {e}")))
}

/// The client-signed `batch-settlement` entry of an offer, typed.
fn batch_requirements(offer: &PaymentRequiredFrame) -> Result<BatchRequirements, Error> {
    let entry = offer
        .accepts
        .iter()
        .find(|requirements| requirements.scheme == BATCH_SETTLEMENT_SCHEME)
        .ok_or_else(|| Error::Other("the offer has no batch-settlement entry".into()))?;
    let value = serde_json::to_value(entry).map_err(|e| Error::Other(e.to_string()))?;
    let requirements: BatchRequirements =
        serde_json::from_value(value).map_err(|e| Error::Other(format!("batch offer: {e}")))?;
    if requirements
        .extra
        .voucher_signer
        .as_deref()
        .is_some_and(|signer| signer != "client")
    {
        return Err(Error::Other(
            "only client-signed channels are supported".into(),
        ));
    }
    Ok(requirements)
}

fn offered(requirements: &BatchRequirements) -> Result<OfferedRequirements, Error> {
    let value = serde_json::to_value(requirements).map_err(|e| Error::Other(e.to_string()))?;
    serde_json::from_value(value).map_err(|e| Error::Other(e.to_string()))
}

#[async_trait]
impl StreamPayer for BatchStreamPayer {
    async fn pay_open(
        &mut self,
        offer: &PaymentRequiredFrame,
    ) -> Result<(String, OfferedRequirements), Error> {
        let requirements = batch_requirements(offer)?;
        let accepted = offered(&requirements)?;
        let header = self.pay(1, requirements).await?;
        Ok((header, accepted))
    }

    async fn pay_refill(
        &mut self,
        chunk: u64,
        offer: &PaymentRequiredFrame,
    ) -> Result<String, Error> {
        let requirements = batch_requirements(offer)?;
        // A corrective re-offer carries the server's watermark with the
        // payer's own signature at it; adopt it before signing again.
        if requirements.extra.channel_state.is_some() {
            let channel = self
                .channel
                .as_mut()
                .ok_or_else(|| Error::Other("corrective offer before any channel".into()))?;
            channel.adopt_corrective_state(&requirements)?;
        }
        self.pay(chunk, requirements).await
    }

    fn apply_receipt(&mut self, receipt: &PaymentResponseFrame) -> Result<(), Error> {
        let pending = self
            .unreceipted
            .remove(&receipt.chunk)
            .ok_or_else(|| Error::Other(format!("receipt for unpaid chunk {}", receipt.chunk)))?;
        let response: BatchSettlementResponse =
            serde_json::from_value(receipt.settlement_response.clone())
                .map_err(|e| Error::Other(format!("batch receipt: {e}")))?;
        let channel = self
            .channel
            .as_mut()
            .ok_or_else(|| Error::Other("receipt before any channel".into()))?;
        channel.apply_payment_response(&response, &pending.requirements, &pending.voucher)
    }

    fn abandon(&mut self, chunk: u64) {
        self.unreceipted.remove(&chunk);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x402::protocol::schemes::exact::{mints, programs};

    #[test]
    fn only_known_stablecoins_skip_the_mint_read() {
        for (mint, program) in [
            (mints::USDC_MAINNET, programs::TOKEN_PROGRAM),
            (mints::USDC_DEVNET, programs::TOKEN_PROGRAM),
            (mints::PYUSD_MAINNET, programs::TOKEN_2022_PROGRAM),
        ] {
            let known = known_token_program(mint).unwrap().map(|p| p.to_string());
            assert_eq!(known.as_deref(), Some(program), "{mint}");
        }
        let unknown = Pubkey::new_unique().to_string();
        assert_eq!(known_token_program(&unknown).unwrap(), None);
    }
}

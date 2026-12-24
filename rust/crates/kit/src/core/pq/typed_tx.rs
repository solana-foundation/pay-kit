//! SIMD-0759 version-2 transactions: a version-1 (SIMD-0385) message whose
//! version byte is 130, followed by one typed signature per required signer.
//!
//! ```text
//! transaction     = message (v1 layout, first byte 0x82) || typed_signature*
//! typed_signature = scheme (1) || bump || public_key || signature
//! ```
//!
//! Ed25519 (scheme 0) carries no bump or key: `0x00 || signature (64)`.
//! Every other scheme's lengths come from [`SignatureScheme`]. Every signer
//! signs the message bytes (version byte included). An unsigned slot is an
//! all-zero Ed25519 signature, so a partially signed transaction can travel
//! to a co-signer and be filled in.

use solana_message::v1;
use solana_pubkey::Pubkey;

use super::{SignatureScheme, TypedSigner};
use crate::core::{Error, Result};

/// Version byte of a SIMD-0759 transaction.
pub const V2_VERSION_BYTE: u8 = 0x82;
/// Version byte of a SIMD-0385 transaction, which `v1::Message::serialize`
/// writes and a v2 message replaces.
pub const V1_VERSION_BYTE: u8 = 0x81;
/// SIMD-0759 scheme byte of Ed25519.
pub const ED25519_SCHEME: u8 = 0;
/// Largest transaction edgenet accepts (SIMD-0742).
pub const MAX_TRANSACTION_LEN: usize = 8192;

/// One typed signature slot.
#[derive(Clone, PartialEq, Eq)]
pub enum TypedSignature {
    Ed25519([u8; 64]),
    Typed {
        scheme: SignatureScheme,
        bump: u8,
        public_key: Vec<u8>,
        signature: Vec<u8>,
    },
}

impl std::fmt::Debug for TypedSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ed25519(_) => f.write_str("Ed25519(..)"),
            Self::Typed { scheme, bump, .. } => write!(f, "{scheme:?} {{ bump: {bump}, .. }}"),
        }
    }
}

impl TypedSignature {
    /// The scheme of this slot (`None` for Ed25519).
    pub fn scheme(&self) -> Option<SignatureScheme> {
        match self {
            Self::Ed25519(_) => None,
            Self::Typed { scheme, .. } => Some(*scheme),
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Ed25519(signature) => {
                out.push(ED25519_SCHEME);
                out.extend_from_slice(signature);
            }
            Self::Typed {
                scheme,
                bump,
                public_key,
                signature,
            } => {
                out.push(scheme.byte());
                out.push(*bump);
                out.extend_from_slice(public_key);
                out.extend_from_slice(signature);
            }
        }
    }

    /// Parse one slot from the front of `bytes`; returns it and the rest.
    fn decode(bytes: &[u8]) -> Result<(Self, &[u8])> {
        let (scheme, rest) = bytes
            .split_first()
            .ok_or_else(|| Error::Other("typed signature: missing scheme".into()))?;
        if *scheme == ED25519_SCHEME {
            let (signature, rest) = split(rest, 64)?;
            return Ok((
                Self::Ed25519(signature.try_into().expect("split at 64")),
                rest,
            ));
        }
        let scheme = SignatureScheme::try_from(*scheme)?;
        let (bump, rest) = split(rest, 1)?;
        let (public_key, rest) = split(rest, scheme.public_key_len())?;
        let (signature, rest) = split(rest, scheme.signature_len())?;
        Ok((
            Self::Typed {
                scheme,
                bump: bump[0],
                public_key: public_key.to_vec(),
                signature: signature.to_vec(),
            },
            rest,
        ))
    }
}

fn split(bytes: &[u8], len: usize) -> Result<(&[u8], &[u8])> {
    if bytes.len() < len {
        return Err(Error::Other("typed signature: truncated".into()));
    }
    Ok(bytes.split_at(len))
}

/// A version-2 transaction: the message plus one slot per required signer.
#[derive(Debug, Clone)]
pub struct TypedTransaction {
    pub message: v1::Message,
    pub signatures: Vec<TypedSignature>,
}

impl TypedTransaction {
    /// An unsigned transaction: every slot an all-zero Ed25519 placeholder,
    /// to be replaced by [`Self::sign_typed`] / [`Self::set_ed25519`].
    pub fn new_unsigned(message: v1::Message) -> Self {
        let required = usize::from(message.header.num_required_signatures);
        Self {
            message,
            signatures: vec![TypedSignature::Ed25519([0; 64]); required],
        }
    }

    /// The bytes every signer signs.
    pub fn message_bytes(&self) -> Vec<u8> {
        let mut bytes = self.message.serialize();
        assert_eq!(
            bytes[0], V1_VERSION_BYTE,
            "v1 messages serialize with 0x81 first"
        );
        bytes[0] = V2_VERSION_BYTE;
        bytes
    }

    fn signer_index(&self, signer: &Pubkey) -> Result<usize> {
        let required = usize::from(self.message.header.num_required_signatures);
        self.message.account_keys[..required]
            .iter()
            .position(|key| key == signer)
            .ok_or_else(|| Error::Other(format!("{signer} is not a required signer")))
    }

    pub fn sign_typed(&mut self, signer: &dyn TypedSigner) -> Result<()> {
        self.check_signature_slots()?;
        let index = self.signer_index(&signer.address())?;
        let signature = signer.sign_transaction_message(&self.message_bytes())?;
        self.signatures[index] = TypedSignature::Typed {
            scheme: signer.scheme(),
            bump: signer.bump(),
            public_key: signer.public_key().to_vec(),
            signature,
        };
        Ok(())
    }

    /// Place an Ed25519 signature made over [`Self::message_bytes`].
    pub fn set_ed25519(&mut self, signer: &Pubkey, signature: [u8; 64]) -> Result<()> {
        self.check_signature_slots()?;
        let index = self.signer_index(signer)?;
        self.signatures[index] = TypedSignature::Ed25519(signature);
        Ok(())
    }

    pub fn serialize(&self) -> Result<Vec<u8>> {
        self.check_signature_slots()?;
        let mut out = self.message_bytes();
        for signature in &self.signatures {
            signature.encode_into(&mut out);
        }
        if out.len() > MAX_TRANSACTION_LEN {
            return Err(Error::Other(format!(
                "version-2 transaction is {} bytes, over the {MAX_TRANSACTION_LEN}-byte limit",
                out.len()
            )));
        }
        Ok(out)
    }

    /// Parse a version-2 transaction.
    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_TRANSACTION_LEN {
            return Err(Error::Other(
                "version-2 transaction over the size limit".into(),
            ));
        }
        if bytes.first() != Some(&V2_VERSION_BYTE) {
            return Err(Error::Other("not a version-2 transaction".into()));
        }
        let message: v1::Message = wincode::deserialize(&bytes[1..])
            .map_err(|e| Error::Other(format!("version-2 message: {e}")))?;
        let mut rest = &bytes[1 + message.size()..];
        let required = usize::from(message.header.num_required_signatures);
        let mut signatures = Vec::with_capacity(required);
        for _ in 0..required {
            let (signature, tail) = TypedSignature::decode(rest)?;
            signatures.push(signature);
            rest = tail;
        }
        if !rest.is_empty() {
            return Err(Error::Other(
                "typed signatures do not end the transaction".into(),
            ));
        }
        // wincode decodes the v1 message without running Message::validate.
        // SIMD-0759 keeps the v1 sanitization rules, so reject a header the
        // runtime would reject before any caller indexes the signer region.
        message
            .validate()
            .map_err(|e| Error::Other(format!("version-2 message failed sanitization: {e}")))?;
        Ok(Self {
            message,
            signatures,
        })
    }

    /// signatures is public, so a caller can build a slot vector that does
    /// not match the header. Require one slot per required signer, and require
    /// that signer region to fit in account_keys, before indexing either.
    fn check_signature_slots(&self) -> Result<()> {
        let required = usize::from(self.message.header.num_required_signatures);
        if required > self.message.account_keys.len() {
            return Err(Error::Other(format!(
                "version-2 transaction requires {required} signatures but has only {} account keys",
                self.message.account_keys.len()
            )));
        }
        if self.signatures.len() != required {
            return Err(Error::Other(format!(
                "version-2 transaction has {} signature slots, expected {required}",
                self.signatures.len()
            )));
        }
        Ok(())
    }

    /// Verify every slot: Ed25519 against the slot's address; a typed slot
    /// by deriving the address from scheme, key and bump, then verifying
    /// with the address as context. `allow_unsigned` lets all-zero Ed25519
    /// slots for the listed signers through (a co-signer has yet to fill
    /// them).
    pub fn verify(&self, allow_unsigned: &[Pubkey]) -> Result<()> {
        self.check_signature_slots()?;
        let message = self.message_bytes();
        for (index, signature) in self.signatures.iter().enumerate() {
            let address = self.message.account_keys[index];
            match signature {
                TypedSignature::Ed25519(bytes) => {
                    if *bytes == [0; 64] && allow_unsigned.contains(&address) {
                        continue;
                    }
                    let key = ed25519_dalek::VerifyingKey::from_bytes(&address.to_bytes())
                        .map_err(|_| Error::Other(format!("{address} is not an Ed25519 key")))?;
                    key.verify_strict(&message, &ed25519_dalek::Signature::from_bytes(bytes))
                        .map_err(|_| {
                            Error::Other(format!("Ed25519 signature of {address} is invalid"))
                        })?;
                }
                TypedSignature::Typed {
                    scheme,
                    bump,
                    public_key,
                    signature,
                } => {
                    if scheme.address(public_key, *bump) != Some(address) {
                        return Err(Error::Other(format!(
                            "{scheme:?} key in slot {index} does not derive {address}"
                        )));
                    }
                    scheme.verify(public_key, &message, address.as_ref(), signature)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::pq::MlDsa44Keypair;
    use solana_hash::Hash;
    use solana_instruction::{AccountMeta, Instruction};

    #[test]
    fn round_trips_and_verifies_mixed_signers() {
        let payer = MlDsa44Keypair::from_seed(&[3; 32]);
        let fee_payer = ed25519_dalek::SigningKey::from_bytes(&[4; 32]);
        let fee_payer_address = Pubkey::new_from_array(fee_payer.verifying_key().to_bytes());
        let program = Pubkey::new_from_array([5; 32]);
        let ix = Instruction::new_with_bytes(
            program,
            &[1, 2, 3],
            vec![AccountMeta::new(payer.address(), true)],
        );
        let message =
            v1::Message::try_compile(&fee_payer_address, &[ix], Hash::new_from_array([6; 32]))
                .unwrap();
        let mut tx = TypedTransaction::new_unsigned(message);
        tx.sign_typed(&payer).unwrap();
        tx.verify(&[fee_payer_address]).unwrap();
        assert!(tx.verify(&[]).is_err(), "the fee payer slot is still empty");

        use ed25519_dalek::Signer as _;
        let signature = fee_payer.sign(&tx.message_bytes()).to_bytes();
        tx.set_ed25519(&fee_payer_address, signature).unwrap();
        tx.verify(&[]).unwrap();

        let bytes = tx.serialize().unwrap();
        assert_eq!(bytes[0], V2_VERSION_BYTE);
        let parsed = TypedTransaction::deserialize(&bytes).unwrap();
        assert_eq!(parsed.signatures, tx.signatures);
        parsed.verify(&[]).unwrap();

        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(TypedTransaction::deserialize(&tampered)
            .unwrap()
            .verify(&[])
            .is_err());
        assert!(TypedTransaction::deserialize(&bytes[..bytes.len() - 1]).is_err());
    }

    fn signed_mixed_transaction() -> (TypedTransaction, MlDsa44Keypair, Pubkey) {
        let payer = MlDsa44Keypair::from_seed(&[3; 32]);
        let fee_payer = ed25519_dalek::SigningKey::from_bytes(&[4; 32]);
        let fee_payer_address = Pubkey::new_from_array(fee_payer.verifying_key().to_bytes());
        let program = Pubkey::new_from_array([5; 32]);
        let ix = Instruction::new_with_bytes(
            program,
            &[1, 2, 3],
            vec![AccountMeta::new(payer.address(), true)],
        );
        let message =
            v1::Message::try_compile(&fee_payer_address, &[ix], Hash::new_from_array([6; 32]))
                .unwrap();
        let mut tx = TypedTransaction::new_unsigned(message);
        tx.sign_typed(&payer).unwrap();
        use ed25519_dalek::Signer as _;
        let signature = fee_payer.sign(&tx.message_bytes()).to_bytes();
        tx.set_ed25519(&fee_payer_address, signature).unwrap();
        tx.verify(&[]).unwrap();
        (tx, payer, fee_payer_address)
    }

    fn assert_slot_error(result: Result<()>) {
        let err = result.expect_err("mismatched signature slots must be rejected");
        let message = err.to_string();
        assert!(
            message.contains("signature slots") || message.contains("account keys"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn rejects_empty_signature_slots() {
        let (tx, _, _) = signed_mixed_transaction();
        let mut empty = tx.clone();
        empty.signatures.clear();
        assert_slot_error(empty.verify(&[]));
        assert_slot_error(empty.serialize().map(|_| ()));
    }

    #[test]
    fn rejects_missing_signature_slot() {
        let (tx, _, _) = signed_mixed_transaction();
        let mut short = tx.clone();
        short.signatures.pop();
        assert_slot_error(short.verify(&[]));
        assert_slot_error(short.serialize().map(|_| ()));
    }

    #[test]
    fn rejects_extra_signature_slots() {
        let (tx, _, _) = signed_mixed_transaction();
        let mut extra = tx.clone();
        extra.signatures.push(TypedSignature::Ed25519([0; 64]));
        assert_slot_error(extra.verify(&[]));
        assert_slot_error(extra.serialize().map(|_| ()));
    }

    #[test]
    fn signing_short_slot_vector_returns_error_without_panicking() {
        let (tx, payer, fee_payer) = signed_mixed_transaction();
        let mut short = tx.clone();
        short.signatures.clear();
        let typed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| short.sign_typed(&payer)));
        assert_slot_error(typed.expect("sign_typed must not panic on a short slot vector"));

        let mut short = tx.clone();
        short.signatures.clear();
        let ed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            short.set_ed25519(&fee_payer, [1; 64])
        }));
        assert_slot_error(ed.expect("set_ed25519 must not panic on a short slot vector"));
    }

    fn append_ed25519_slots(bytes: &mut Vec<u8>, count: usize) {
        for _ in 0..count {
            bytes.push(ED25519_SCHEME);
            bytes.extend_from_slice(&[0; 64]);
        }
    }

    fn assert_deserialize_sanitization_error(bytes: &[u8]) {
        let err = TypedTransaction::deserialize(bytes)
            .expect_err("unsanitized v2 message must be rejected");
        let message = err.to_string();
        assert!(
            message.contains("failed sanitization"),
            "unexpected error: {message}"
        );
    }

    fn assert_no_panic_on_unsanitized_header(mut tx: TypedTransaction, payer: &MlDsa44Keypair) {
        let allow = tx.message.account_keys.clone();
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tx.verify(&allow)));
        assert_slot_error(verified.expect("verify must not panic"));
        let signed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tx.sign_typed(payer)));
        assert_slot_error(signed.expect("sign_typed must not panic"));
    }

    #[test]
    fn deserialize_rejects_zero_required_signatures() {
        let (tx, _, _) = signed_mixed_transaction();
        let mut bytes = tx.message_bytes();
        bytes[1] = 0;
        assert_deserialize_sanitization_error(&bytes);
    }

    #[test]
    fn deserialize_rejects_more_than_twelve_required_signatures() {
        let (tx, _, _) = signed_mixed_transaction();
        let required = usize::from(tx.message.header.num_required_signatures);
        let mut bytes = tx.serialize().unwrap();
        bytes[1] = 13;
        append_ed25519_slots(&mut bytes, 13 - required);
        assert_deserialize_sanitization_error(&bytes);
    }

    #[test]
    fn deserialize_rejects_required_signatures_exceeding_account_keys() {
        let (tx, payer, _) = signed_mixed_transaction();
        let required = usize::from(tx.message.header.num_required_signatures);
        let keys = tx.message.account_keys.len();
        assert!(keys + 1 > required);
        let mut bytes = tx.serialize().unwrap();
        bytes[1] = (keys + 1) as u8;
        append_ed25519_slots(&mut bytes, keys + 1 - required);
        assert_deserialize_sanitization_error(&bytes);

        // Public fields can still hold the unsanitized header. verify and
        // sign_typed must return an error instead of indexing past the keys.
        let mut crafted = tx.clone();
        crafted.message.header.num_required_signatures = (keys + 1) as u8;
        while crafted.signatures.len() < keys + 1 {
            crafted.signatures.push(TypedSignature::Ed25519([0; 64]));
        }
        assert_no_panic_on_unsanitized_header(crafted, &payer);
    }

    #[test]
    fn deserialize_rejects_all_signed_accounts_readonly() {
        let (tx, _, _) = signed_mixed_transaction();
        let mut bytes = tx.serialize().unwrap();
        bytes[2] = bytes[1];
        assert_deserialize_sanitization_error(&bytes);
    }

    #[test]
    fn deserialize_rejects_duplicate_account_keys() {
        let (tx, _, _) = signed_mixed_transaction();
        let mut bytes = tx.serialize().unwrap();
        // version byte, 3-byte header, 4-byte config mask, 32-byte lifetime,
        // instruction count, address count, then 32-byte account keys.
        let keys_offset = 1 + 3 + 4 + 32 + 1 + 1;
        let first = bytes[keys_offset..keys_offset + 32].to_vec();
        bytes[keys_offset + 32..keys_offset + 64].copy_from_slice(&first);
        assert_deserialize_sanitization_error(&bytes);
    }

    #[test]
    fn valid_mixed_transaction_still_round_trips_after_sanitization() {
        let (tx, _, _) = signed_mixed_transaction();
        let bytes = tx.serialize().unwrap();
        let parsed = TypedTransaction::deserialize(&bytes).unwrap();
        parsed.verify(&[]).unwrap();
        assert_eq!(parsed.serialize().unwrap(), bytes);
    }
}

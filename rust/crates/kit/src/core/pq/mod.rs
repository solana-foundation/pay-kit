//! Post-quantum signers (feature `pq`): SIMD-0759 typed signers and the
//! payment-channel vouchers they sign.
//!
//! A typed signer's address is the System Program PDA
//! `["typed-signer", [scheme], sha256(public_key), [bump]]`, so it is 32
//! bytes like any address but is not the public key. Anything that needs the
//! key (a voucher verifier, the program's signer key account) is given the
//! scheme, public key and bump and re-derives the address to bind them.
//!
//! Signatures always carry a context string, which keeps the uses of one key
//! apart:
//! - transaction signatures use the signer address (SIMD-0759);
//! - payment-channel vouchers use [`VOUCHER_CONTEXT_PREFIX`] followed by the
//!   program id, matching the program's typed `settle`.
//!
//! The scheme layer is [`SignatureScheme`] (lengths, verification) and
//! [`TypedSigner`] (signing). ML-DSA-44 is the one scheme today; adding one
//! (Falcon/FN-DSA-512 once a SIMD assigns its byte) is a variant, its
//! lengths and a `verify` arm here, plus a `TypedSigner` implementation. The
//! wire formats and instruction builders do not change.
//!
//! ML-DSA signing is deterministic (FIPS 204 `rnd = 0`), so test vectors are
//! stable and no randomness source is needed on the signing path.

pub mod instructions;
pub mod typed_tx;

use ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature as MlDsaSignature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use solana_pubkey::Pubkey;

use crate::core::{Error, Result};

/// Secret seed length (SIMD-0759 key derivation).
pub const SEED_LEN: usize = 32;
/// SIMD-0759 seed prefix of a typed-signer address.
pub const TYPED_SIGNER_SEED: &[u8] = b"typed-signer";
/// SIMD-0759 domain of the ML-DSA-44 key-generation seed.
pub const ML_DSA_44_KEY_DERIVATION_DOMAIN: &[u8] = b"solana-ml-dsa-44-key-derive-v1";
/// First part of a payment-channel voucher's signing context; the program
/// id follows. Must match the program's `VOUCHER_CONTEXT_PREFIX`.
pub const VOUCHER_CONTEXT_PREFIX: &[u8] = b"solana-payment-channels:voucher:v1";
/// The System Program id, whose PDAs typed-signer addresses are.
pub const SYSTEM_PROGRAM_ID: Pubkey = Pubkey::new_from_array([0; 32]);

/// A typed signature scheme, by its SIMD-0759 byte. Byte 0 is Ed25519,
/// which SIMD-0759 encodes without a key and which vouchers do not use, so
/// it is not a variant here (see [`typed_tx::TypedSignature::Ed25519`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SignatureScheme {
    /// FIPS 204 ML-DSA-44, pure mode.
    MlDsa44 = 1,
}

impl TryFrom<u8> for SignatureScheme {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::MlDsa44),
            other => Err(Error::Other(format!(
                "unsupported signature scheme {other}"
            ))),
        }
    }
}

impl SignatureScheme {
    pub const fn byte(self) -> u8 {
        self as u8
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
        }
    }

    /// Bytes of the program's signer key account: a 40-byte header plus the
    /// key as stored for verification (ML-DSA-44: 20,544 bytes prepared).
    pub const fn signer_key_account_len(self) -> usize {
        40 + match self {
            Self::MlDsa44 => 20_544,
        }
    }

    /// The typed-signer address of `public_key` under `bump`, or `None` when
    /// it is on-curve (not a valid signer) or the key has the wrong length.
    pub fn address(self, public_key: &[u8], bump: u8) -> Option<Pubkey> {
        if public_key.len() != self.public_key_len() {
            return None;
        }
        let hash = Sha256::digest(public_key);
        Pubkey::create_program_address(
            &[TYPED_SIGNER_SEED, &[self.byte()], hash.as_slice(), &[bump]],
            &SYSTEM_PROGRAM_ID,
        )
        .ok()
    }

    /// The canonical typed-signer address and bump of `public_key`.
    pub fn find_address(self, public_key: &[u8]) -> (Pubkey, u8) {
        assert_eq!(public_key.len(), self.public_key_len());
        let hash = Sha256::digest(public_key);
        Pubkey::find_program_address(
            &[TYPED_SIGNER_SEED, &[self.byte()], hash.as_slice()],
            &SYSTEM_PROGRAM_ID,
        )
    }

    /// Verify `signature` over `message` under `context`.
    pub fn verify(
        self,
        public_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        if public_key.len() != self.public_key_len() || signature.len() != self.signature_len() {
            return Err(Error::Other(format!(
                "{self:?} key or signature has the wrong length"
            )));
        }
        let valid = match self {
            Self::MlDsa44 => {
                let signature: [u8; 2420] = signature.try_into().expect("length checked");
                let signature = MlDsaSignature::<MlDsa44>::decode(&signature.into())
                    .ok_or_else(|| Error::Other("malformed ML-DSA-44 signature".into()))?;
                let public_key: [u8; 1312] = public_key.try_into().expect("length checked");
                let encoded: EncodedVerifyingKey<MlDsa44> = public_key.into();
                VerifyingKey::<MlDsa44>::decode(&encoded)
                    .verify_with_context(message, context, &signature)
            }
        };
        if valid {
            Ok(())
        } else {
            Err(Error::Other(format!(
                "{self:?} signature verification failed"
            )))
        }
    }
}

/// A key that signs as a SIMD-0759 typed signer.
pub trait TypedSigner: Send + Sync {
    fn scheme(&self) -> SignatureScheme;
    fn address(&self) -> Pubkey;
    fn bump(&self) -> u8;
    fn public_key(&self) -> &[u8];
    /// Sign `message` under `context`; the result is
    /// [`SignatureScheme::signature_len`] bytes.
    fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>>;

    /// A SIMD-0759 transaction signature: the address is the context.
    fn sign_transaction_message(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.sign(message, self.address().as_ref())
    }
}

/// The signing context of `program_id`'s payment-channel vouchers.
pub fn voucher_context(program_id: &Pubkey) -> Vec<u8> {
    let mut context = Vec::with_capacity(VOUCHER_CONTEXT_PREFIX.len() + 32);
    context.extend_from_slice(VOUCHER_CONTEXT_PREFIX);
    context.extend_from_slice(program_id.as_ref());
    assert!(
        context.len() <= 255,
        "FIPS 204 caps the context at 255 bytes"
    );
    context
}

/// A voucher signature as the program's typed `settle` takes it:
/// `scheme (1) || signature`.
pub fn sign_voucher(
    signer: &dyn TypedSigner,
    program_id: &Pubkey,
    voucher: &[u8],
) -> Result<Vec<u8>> {
    let signature = signer.sign(voucher, &voucher_context(program_id))?;
    let mut typed = Vec::with_capacity(1 + signature.len());
    typed.push(signer.scheme().byte());
    typed.extend_from_slice(&signature);
    Ok(typed)
}

/// Verify a typed voucher signature (`scheme || signature`, as
/// [`sign_voucher`] makes it): `public_key` and `bump` must derive `signer`
/// under the scheme, and the signature must verify under `program_id`'s
/// voucher context.
pub fn verify_voucher(
    program_id: &Pubkey,
    signer: &Pubkey,
    public_key: &[u8],
    bump: u8,
    voucher: &[u8],
    typed_signature: &[u8],
) -> Result<()> {
    let (scheme, signature) = typed_signature
        .split_first()
        .ok_or_else(|| Error::Other("empty voucher signature".into()))?;
    let scheme = SignatureScheme::try_from(*scheme)?;
    if scheme.address(public_key, bump).as_ref() != Some(signer) {
        return Err(Error::Other(
            "public key does not derive the voucher signer address".into(),
        ));
    }
    scheme.verify(public_key, voucher, &voucher_context(program_id), signature)
}

/// An ML-DSA-44 typed signer derived from a 32-byte secret seed, as
/// SIMD-0759 recommends: `xi = sha256(domain ‖ seed)`, then
/// `ML-DSA.KeyGen_internal(xi)`. The same seed gives the same address in any
/// wallet that follows the SIMD.
pub struct MlDsa44Keypair {
    signing_key: SigningKey<MlDsa44>,
    public_key: [u8; 1312],
    address: Pubkey,
    bump: u8,
}

impl MlDsa44Keypair {
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(ML_DSA_44_KEY_DERIVATION_DOMAIN);
        hasher.update(seed);
        let xi: [u8; 32] = hasher.finalize().into();
        let signing_key = SigningKey::<MlDsa44>::from_seed(&xi.into());
        let encoded = signing_key.expanded_key().verifying_key().encode();
        let public_key: [u8; 1312] = encoded
            .as_slice()
            .try_into()
            .expect("ML-DSA-44 encoded public keys are 1312 bytes");
        let (address, bump) = SignatureScheme::MlDsa44.find_address(&public_key);
        Self {
            signing_key,
            public_key,
            address,
            bump,
        }
    }
}

impl TypedSigner for MlDsa44Keypair {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::MlDsa44
    }

    fn address(&self) -> Pubkey {
        self.address
    }

    fn bump(&self) -> u8 {
        self.bump
    }

    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let signature = self
            .signing_key
            .expanded_key()
            .sign_deterministic(message, context)
            .map_err(|_| Error::Other("ML-DSA context longer than 255 bytes".into()))?;
        Ok(signature.encode().as_slice().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; SEED_LEN] = [7; SEED_LEN];

    #[test]
    fn same_seed_same_address_and_off_curve() {
        let a = MlDsa44Keypair::from_seed(&SEED);
        let b = MlDsa44Keypair::from_seed(&SEED);
        assert_eq!(a.address(), b.address());
        assert_eq!(a.public_key(), b.public_key());
        assert!(!a.address().is_on_curve());
        assert_eq!(
            SignatureScheme::MlDsa44.address(a.public_key(), a.bump()),
            Some(a.address())
        );
        assert_eq!(
            SignatureScheme::MlDsa44.address(&a.public_key()[1..], a.bump()),
            None
        );
        assert_ne!(
            MlDsa44Keypair::from_seed(&[8; SEED_LEN]).address(),
            a.address()
        );
    }

    #[test]
    fn voucher_signature_binds_scheme_program_and_address() {
        let keypair = MlDsa44Keypair::from_seed(&SEED);
        let program = Pubkey::new_from_array([9; 32]);
        let voucher = [0x56u8; 50];
        let typed = sign_voucher(&keypair, &program, &voucher).unwrap();
        assert_eq!(typed[0], SignatureScheme::MlDsa44.byte());
        assert_eq!(typed.len(), 1 + 2420);
        let signer = keypair.address();
        let (pk, bump) = (keypair.public_key(), keypair.bump());
        verify_voucher(&program, &signer, pk, bump, &voucher, &typed).unwrap();

        let other_program = Pubkey::new_from_array([10; 32]);
        assert!(verify_voucher(&other_program, &signer, pk, bump, &voucher, &typed).is_err());
        let wrong_signer = Pubkey::new_from_array([11; 32]);
        assert!(verify_voucher(&program, &wrong_signer, pk, bump, &voucher, &typed).is_err());
        let mut unknown_scheme = typed.clone();
        unknown_scheme[0] = 2;
        assert!(verify_voucher(&program, &signer, pk, bump, &voucher, &unknown_scheme).is_err());
        // A transaction signature (address context) never passes as a voucher.
        let mut tx_signature = vec![1u8];
        tx_signature.extend(keypair.sign_transaction_message(&voucher).unwrap());
        assert!(verify_voucher(&program, &signer, pk, bump, &voucher, &tx_signature).is_err());
        let mut tampered = voucher;
        tampered[10] ^= 1;
        assert!(verify_voucher(&program, &signer, pk, bump, &tampered, &typed).is_err());
    }
}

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
        let index = self.signer_index(signer)?;
        self.signatures[index] = TypedSignature::Ed25519(signature);
        Ok(())
    }

    pub fn serialize(&self) -> Result<Vec<u8>> {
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
        Ok(Self {
            message,
            signatures,
        })
    }

    /// Verify every slot: Ed25519 against the slot's address; a typed slot
    /// by deriving the address from scheme, key and bump, then verifying
    /// with the address as context. `allow_unsigned` lets all-zero Ed25519
    /// slots for the listed signers through (a co-signer has yet to fill
    /// them).
    pub fn verify(&self, allow_unsigned: &[Pubkey]) -> Result<()> {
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

    #[test]
    fn cosigns_v2_with_ml_dsa_fee_payer_before_ed25519_sender() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use sha2::{Digest, Sha256};

        // One-lamport transfer encoded by @solana/kit 8.7.0-experimental-20261221105106.
        // The sender signed first. Growing the payer slot from 65 to 3,734 bytes
        // must preserve the Ed25519 signature that follows it.
        let wire = STANDARD
            .decode(concat!(
                "ggIAAQwAAAABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEEi1MAojrslqDfalPYnbbq+tGd",
                "By/qP6xk/IqHKBofT8egmqX0emdZgC/5VfjcLSoUpcmdI76X+GQSf/k4NFWk8FtbW1tbW1tbW1tbW1tb",
                "W1tbW1tbW1tbW1tbW1tbW1tbAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgTgAAAAABAAMC",
                "DAABAgIAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAGRdI8ekD6A7H1t9i0LJhtDO/Pzc+zoX1AW5N1GMTMX44pMsoPaS",
                "KlNDsaSWj7mgoxbRx5fba4JpdwPtRhIyHgQ="
            ))
            .unwrap();
        let payer = MlDsa44Keypair::from_seed(&std::array::from_fn(|i| i as u8));
        let mut tx = TypedTransaction::deserialize(&wire).unwrap();
        assert_eq!(tx.message.account_keys[0], payer.address());
        assert_eq!(tx.serialize().unwrap(), wire);
        tx.verify(&[payer.address()]).unwrap();
        assert!(tx.verify(&[]).is_err());

        let sender_signature = tx.signatures[1].clone();
        tx.sign_typed(&payer).unwrap();
        let signed = tx.serialize().unwrap();
        let parsed = TypedTransaction::deserialize(&signed).unwrap();
        assert_eq!(parsed.signatures[1], sender_signature);
        parsed.verify(&[]).unwrap();

        // Same Kit encoder, @noble/post-quantum 0.7.1 with extraEntropy: false
        // and the payer address bytes as the ML-DSA context.
        assert_eq!(
            format!("{:x}", Sha256::digest(&signed)),
            "27c8565950871dee79429d172b1e73cbc3a291d27bc8c3076656b18995e8c5fd"
        );
    }
}

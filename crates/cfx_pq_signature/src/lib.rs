// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! Post-quantum signature schemes accepted by Conflux.
//!
//! A [`PqSignature`] bundles the scheme, the public key and the signature.
//! Its constructor enforces the exact encoding sizes of the scheme, so every
//! instance has a well-defined verification cost (see
//! [`PqSignature::verification_work`]) before the signature is verified.
//! All schemes sign a 32-byte message digest with an empty context string.

mod lms;
#[cfg(feature = "signer")]
mod signer;

use cfx_types::{H160, H256};
use keccak_hash::keccak;
use rlp::{Decodable, DecoderError, Encodable, Rlp, RlpStream};
use serde::{Deserialize, Serialize};

pub use lms::{LmsParams, LMS_PUBLIC_KEY_LEN};
#[cfg(feature = "signer")]
pub use signer::PqSigningKey;

pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
pub const FN_DSA_512_PUBLIC_KEY_LEN: usize = 897;
pub const FN_DSA_512_SIGNATURE_LEN: usize = 666;
pub const SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN: usize = 32;
pub const SLH_DSA_SHA2_128S_SIGNATURE_LEN: usize = 7856;

/// Signature schemes, identified on the wire by a one-byte id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PqScheme {
    /// ML-DSA-44 (FIPS 204).
    MlDsa44,
    /// FN-DSA-512 (draft FIPS 206, Falcon-512).
    FnDsa512,
    /// SLH-DSA-SHA2-128s (FIPS 205).
    SlhDsaSha2_128s,
    /// LMS (RFC 8554), single tree, SHA-256 with n = m = 32.
    Lms,
}

impl PqScheme {
    pub const ALL: [PqScheme; 4] = [
        PqScheme::MlDsa44,
        PqScheme::FnDsa512,
        PqScheme::SlhDsaSha2_128s,
        PqScheme::Lms,
    ];

    pub const fn id(self) -> u8 {
        match self {
            PqScheme::MlDsa44 => 1,
            PqScheme::FnDsa512 => 2,
            PqScheme::SlhDsaSha2_128s => 3,
            PqScheme::Lms => 4,
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.id() == id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PqError {
    #[error("unknown post-quantum signature scheme {0}")]
    UnknownScheme(u8),
    #[error("{scheme:?} public key must be {expected} bytes, got {got}")]
    PublicKeyLength {
        scheme: PqScheme,
        expected: usize,
        got: usize,
    },
    #[error("{scheme:?} signature must be {expected} bytes, got {got}")]
    SignatureLength {
        scheme: PqScheme,
        expected: usize,
        got: usize,
    },
    #[error("unsupported LMS typecodes in public key")]
    LmsTypecode,
    #[error("invalid post-quantum signature")]
    InvalidSignature,
}

/// The computation a verification performs, used to price it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationWork {
    MlDsa44,
    FnDsa512,
    SlhDsaSha2_128s,
    /// Worst-case number of SHA-256 compression-function calls.
    Lms {
        sha256_compressions: u64,
    },
}

/// A post-quantum signature together with the signer's public key.
///
/// Invariant: `public_key` and `signature` have the exact sizes required by
/// `scheme` (for LMS, the sizes implied by the typecodes in the public key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawPqSignature", into = "RawPqSignature")]
pub struct PqSignature {
    scheme: PqScheme,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

impl PqSignature {
    pub fn new(
        scheme: PqScheme, public_key: Vec<u8>, signature: Vec<u8>,
    ) -> Result<Self, PqError> {
        let (pk_len, sig_len) = match scheme {
            PqScheme::MlDsa44 => {
                (ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN)
            }
            PqScheme::FnDsa512 => {
                (FN_DSA_512_PUBLIC_KEY_LEN, FN_DSA_512_SIGNATURE_LEN)
            }
            PqScheme::SlhDsaSha2_128s => (
                SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN,
                SLH_DSA_SHA2_128S_SIGNATURE_LEN,
            ),
            PqScheme::Lms => {
                let params = LmsParams::from_public_key(&public_key)?;
                (LMS_PUBLIC_KEY_LEN, params.signature_len())
            }
        };
        if public_key.len() != pk_len {
            return Err(PqError::PublicKeyLength {
                scheme,
                expected: pk_len,
                got: public_key.len(),
            });
        }
        if signature.len() != sig_len {
            return Err(PqError::SignatureLength {
                scheme,
                expected: sig_len,
                got: signature.len(),
            });
        }
        Ok(PqSignature {
            scheme,
            public_key,
            signature,
        })
    }

    pub fn scheme(&self) -> PqScheme { self.scheme }

    pub fn public_key(&self) -> &[u8] { &self.public_key }

    pub fn signature(&self) -> &[u8] { &self.signature }

    /// Number of public key and signature bytes the signature adds to a
    /// transaction.
    pub fn auth_len(&self) -> usize {
        self.public_key.len() + self.signature.len()
    }

    /// `keccak(scheme_id || public_key)[12..]`. Space-specific address bits
    /// are applied by the caller.
    pub fn signer_address(&self) -> H160 {
        let mut preimage = Vec::with_capacity(1 + self.public_key.len());
        preimage.push(self.scheme.id());
        preimage.extend_from_slice(&self.public_key);
        H160::from_slice(&keccak(&preimage)[12..])
    }

    pub fn verification_work(&self) -> VerificationWork {
        match self.scheme {
            PqScheme::MlDsa44 => VerificationWork::MlDsa44,
            PqScheme::FnDsa512 => VerificationWork::FnDsa512,
            PqScheme::SlhDsaSha2_128s => VerificationWork::SlhDsaSha2_128s,
            PqScheme::Lms => VerificationWork::Lms {
                sha256_compressions: LmsParams::from_public_key(
                    &self.public_key,
                )
                .expect("checked in PqSignature::new")
                .worst_case_sha256_compressions(),
            },
        }
    }

    /// Verifies the signature over `digest`.
    pub fn verify(&self, digest: &H256) -> Result<(), PqError> {
        let msg = digest.as_bytes();
        let valid = match self.scheme {
            PqScheme::MlDsa44 => {
                verify_ml_dsa_44(&self.public_key, &self.signature, msg)
            }
            PqScheme::FnDsa512 => {
                verify_fn_dsa_512(&self.public_key, &self.signature, msg)
            }
            PqScheme::SlhDsaSha2_128s => {
                verify_slh_dsa_sha2_128s(&self.public_key, &self.signature, msg)
            }
            PqScheme::Lms => {
                lms::verify(&self.public_key, &self.signature, msg)
            }
        };
        if valid {
            Ok(())
        } else {
            Err(PqError::InvalidSignature)
        }
    }
}

fn verify_ml_dsa_44(public_key: &[u8], signature: &[u8], msg: &[u8]) -> bool {
    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey,
    };
    let (Ok(vk), Ok(sig)) = (
        EncodedVerifyingKey::<MlDsa44>::try_from(public_key),
        EncodedSignature::<MlDsa44>::try_from(signature),
    ) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa44>::decode(&sig) else {
        return false;
    };
    VerifyingKey::<MlDsa44>::decode(&vk).verify_with_context(msg, &[], &sig)
}

fn verify_fn_dsa_512(public_key: &[u8], signature: &[u8], msg: &[u8]) -> bool {
    use fn_dsa_vrfy::{
        VerifyingKey, VerifyingKey512, DOMAIN_NONE, HASH_ID_RAW,
    };
    match VerifyingKey512::decode(public_key) {
        Some(vk) => vk.verify(signature, &DOMAIN_NONE, &HASH_ID_RAW, msg),
        None => false,
    }
}

fn verify_slh_dsa_sha2_128s(
    public_key: &[u8], signature: &[u8], msg: &[u8],
) -> bool {
    use slh_dsa::{Sha2_128s, Signature, VerifyingKey};
    let (Ok(vk), Ok(sig)) = (
        VerifyingKey::<Sha2_128s>::try_from(public_key),
        Signature::<Sha2_128s>::try_from(signature),
    ) else {
        return false;
    };
    vk.try_verify_with_context(msg, &[], &sig).is_ok()
}

impl Encodable for PqSignature {
    fn rlp_append(&self, s: &mut RlpStream) {
        s.begin_list(3);
        s.append(&self.scheme.id());
        s.append(&self.public_key);
        s.append(&self.signature);
    }
}

impl Decodable for PqSignature {
    fn decode(rlp: &Rlp) -> Result<Self, DecoderError> {
        if rlp.item_count()? != 3 {
            return Err(DecoderError::RlpIncorrectListLen);
        }
        let id: u8 = rlp.val_at(0)?;
        let scheme = PqScheme::from_id(id).ok_or(DecoderError::Custom(
            "unknown post-quantum signature scheme",
        ))?;
        PqSignature::new(scheme, rlp.val_at(1)?, rlp.val_at(2)?).map_err(|_| {
            DecoderError::Custom("malformed post-quantum signature")
        })
    }
}

/// Serde mirror of [`PqSignature`]; deserialization re-checks the invariant.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPqSignature {
    scheme: u8,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

impl TryFrom<RawPqSignature> for PqSignature {
    type Error = PqError;

    fn try_from(raw: RawPqSignature) -> Result<Self, PqError> {
        let scheme = PqScheme::from_id(raw.scheme)
            .ok_or(PqError::UnknownScheme(raw.scheme))?;
        PqSignature::new(scheme, raw.public_key, raw.signature)
    }
}

impl From<PqSignature> for RawPqSignature {
    fn from(sig: PqSignature) -> Self {
        RawPqSignature {
            scheme: sig.scheme.id(),
            public_key: sig.public_key,
            signature: sig.signature,
        }
    }
}

#[cfg(test)]
mod tests;

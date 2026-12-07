// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! LMS verification (RFC 8554, Algorithm 4b and 6a) for SHA-256 with
//! n = m = 32 and a single tree (no HSS).
//!
//! Public key: `u32 lms_type || u32 ots_type || I (16) || T[1] (32)`.
//! Signature:  `u32 q || u32 ots_type || C (32) || y[0..p] (32 each)
//!              || u32 lms_type || path[0..h] (32 each)`.

use crate::{PqError, PqScheme};
use sha2::{Digest, Sha256};

pub const LMS_PUBLIC_KEY_LEN: usize = 4 + 4 + ID_LEN + N;

pub(crate) const N: usize = 32;
pub(crate) const ID_LEN: usize = 16;
pub(crate) const D_PBLC: [u8; 2] = [0x80, 0x80];
pub(crate) const D_MESG: [u8; 2] = [0x81, 0x81];
pub(crate) const D_LEAF: [u8; 2] = [0x82, 0x82];
pub(crate) const D_INTR: [u8; 2] = [0x83, 0x83];

/// Tree height and Winternitz parameter of an LMS key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LmsParams {
    h: u32,
    w: u32,
}

impl LmsParams {
    /// Supported parameters: h in {5, 10, 15, 20, 25}, w in {1, 2, 4, 8}
    /// (RFC 8554 Section 5.1 and 4.1, SHA-256 variants).
    pub fn new(h: u32, w: u32) -> Result<Self, PqError> {
        if [5, 10, 15, 20, 25].contains(&h) && [1, 2, 4, 8].contains(&w) {
            Ok(LmsParams { h, w })
        } else {
            Err(PqError::LmsTypecode)
        }
    }

    pub fn h(&self) -> u32 { self.h }

    pub fn w(&self) -> u32 { self.w }

    pub fn from_public_key(public_key: &[u8]) -> Result<Self, PqError> {
        if public_key.len() != LMS_PUBLIC_KEY_LEN {
            return Err(PqError::PublicKeyLength {
                scheme: PqScheme::Lms,
                expected: LMS_PUBLIC_KEY_LEN,
                got: public_key.len(),
            });
        }
        Self::from_typecodes(read_u32(public_key, 0), read_u32(public_key, 4))
    }

    fn from_typecodes(lms_type: u32, ots_type: u32) -> Result<Self, PqError> {
        let h = match lms_type {
            5 => 5,
            6 => 10,
            7 => 15,
            8 => 20,
            9 => 25,
            _ => return Err(PqError::LmsTypecode),
        };
        let w = match ots_type {
            1 => 1,
            2 => 2,
            3 => 4,
            4 => 8,
            _ => return Err(PqError::LmsTypecode),
        };
        LmsParams::new(h, w)
    }

    /// The (LMS, LM-OTS) typecodes of these parameters.
    pub fn typecodes(&self) -> (u32, u32) {
        let lms_type = match self.h {
            5 => 5,
            10 => 6,
            15 => 7,
            20 => 8,
            _ => 9,
        };
        let ots_type = match self.w {
            1 => 1,
            2 => 2,
            4 => 3,
            _ => 4,
        };
        (lms_type, ots_type)
    }

    /// Number of n-byte hash chains of LM-OTS (RFC 8554 Table 1).
    pub(crate) fn p(&self) -> usize {
        match self.w {
            1 => 265,
            2 => 133,
            4 => 67,
            _ => 34,
        }
    }

    /// Left shift of the checksum (RFC 8554 Table 1).
    fn ls(&self) -> u32 {
        match self.w {
            1 => 7,
            2 => 6,
            4 => 4,
            _ => 0,
        }
    }

    pub(crate) fn max_digit(&self) -> u32 { (1 << self.w) - 1 }

    pub(crate) fn ots_signature_len(&self) -> usize { 4 + N + self.p() * N }

    pub fn signature_len(&self) -> usize {
        4 + self.ots_signature_len() + 4 + self.h as usize * N
    }

    /// Upper bound of SHA-256 compression-function calls of a verification
    /// over a 32-byte message. Hashing `len` bytes costs
    /// `ceil((len + 9) / 64)` compressions.
    pub fn worst_case_sha256_compressions(&self) -> u64 {
        let blocks = |len: usize| (len as u64 + 9).div_ceil(64);
        let p = self.p();
        // Q = H(I || u32 q || u16 D_MESG || C || message)
        let message_hash = blocks(ID_LEN + 4 + 2 + N + 32);
        // every chain step hashes I || u32 q || u16 i || u8 j || tmp
        let chains = (p as u64)
            * self.max_digit() as u64
            * blocks(ID_LEN + 4 + 2 + 1 + N);
        // Kc = H(I || u32 q || u16 D_PBLC || z[0] || ... || z[p-1])
        let ots_public_key = blocks(ID_LEN + 4 + 2 + p * N);
        // leaf H(I || u32 node || u16 D_LEAF || Kc)
        let leaf = blocks(ID_LEN + 4 + 2 + N);
        // interior H(I || u32 node || u16 D_INTR || left || right)
        let path = self.h as u64 * blocks(ID_LEN + 4 + 2 + 2 * N);
        message_hash + chains + ots_public_key + leaf + path
    }

    /// Q || Cksm(Q): the base-2^w digits signed by LM-OTS (RFC 8554 4.4).
    pub(crate) fn digits(&self, q_hash: &[u8; N]) -> Vec<u32> {
        let w = self.w;
        let digits_in_hash = (N * 8) / w as usize;
        let coef = |bytes: &[u8], i: usize| -> u32 {
            let per_byte = 8 / w as usize;
            let byte = bytes[i / per_byte] as u32;
            let shift = 8 - (w * (i % per_byte) as u32 + w);
            (byte >> shift) & self.max_digit()
        };
        let mut digits: Vec<u32> =
            (0..digits_in_hash).map(|i| coef(q_hash, i)).collect();
        let checksum: u32 =
            digits.iter().map(|a| self.max_digit() - a).sum::<u32>()
                << self.ls();
        let checksum = (checksum as u16).to_be_bytes();
        let checksum_digits = self.p() - digits_in_hash;
        digits.extend((0..checksum_digits).map(|i| coef(&checksum, i)));
        digits
    }
}

pub(crate) fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}

pub(crate) fn hash(parts: &[&[u8]]) -> [u8; N] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// `H(I || u32 q || u16 i || u8 j || tmp)`, one Winternitz chain step.
pub(crate) fn chain_step(
    id: &[u8], q: u32, i: usize, j: u32, tmp: &[u8; N],
) -> [u8; N] {
    hash(&[
        id,
        &q.to_be_bytes(),
        &(i as u16).to_be_bytes(),
        &[j as u8],
        tmp,
    ])
}

pub(crate) fn message_hash(id: &[u8], q: u32, c: &[u8], msg: &[u8]) -> [u8; N] {
    hash(&[id, &q.to_be_bytes(), &D_MESG, c, msg])
}

pub(crate) fn leaf_hash(id: &[u8], node: u32, k: &[u8; N]) -> [u8; N] {
    hash(&[id, &node.to_be_bytes(), &D_LEAF, k])
}

pub(crate) fn interior_hash(
    id: &[u8], node: u32, left: &[u8], right: &[u8],
) -> [u8; N] {
    hash(&[id, &node.to_be_bytes(), &D_INTR, left, right])
}

/// Algorithm 4b: the LM-OTS public key candidate `Kc`. `ots_sig` must be
/// `ots_signature_len()` bytes with a matching typecode.
pub(crate) fn ots_public_key_candidate(
    params: &LmsParams, id: &[u8], q: u32, ots_sig: &[u8], msg: &[u8],
) -> [u8; N] {
    let c = &ots_sig[4..4 + N];
    let q_hash = message_hash(id, q, c, msg);
    let mut z = Vec::with_capacity(params.p() * N);
    for (i, a) in params.digits(&q_hash).into_iter().enumerate() {
        let start = 4 + N + i * N;
        let mut tmp: [u8; N] = ots_sig[start..start + N].try_into().unwrap();
        for j in a..params.max_digit() {
            tmp = chain_step(id, q, i, j, &tmp);
        }
        z.extend_from_slice(&tmp);
    }
    hash(&[id, &q.to_be_bytes(), &D_PBLC, &z])
}

/// Algorithm 6a: computes the root implied by a signature, or `None` if
/// its fields are inconsistent with the public key parameters. `signature`
/// must be `params.signature_len()` bytes.
pub(crate) fn root_candidate(
    params: &LmsParams, id: &[u8], signature: &[u8], msg: &[u8],
) -> Option<[u8; N]> {
    let (lms_type, ots_type) = params.typecodes();
    let q = read_u32(signature, 0);
    if q >= 1 << params.h {
        return None;
    }
    let ots_sig = &signature[4..4 + params.ots_signature_len()];
    if read_u32(ots_sig, 0) != ots_type {
        return None;
    }
    let rest = &signature[4 + ots_sig.len()..];
    if read_u32(rest, 0) != lms_type {
        return None;
    }
    let path = &rest[4..];

    let kc = ots_public_key_candidate(params, id, q, ots_sig, msg);
    let mut node = (1u32 << params.h) + q;
    let mut tmp = leaf_hash(id, node, &kc);
    for sibling in path.chunks_exact(N) {
        tmp = if node % 2 == 1 {
            interior_hash(id, node / 2, sibling, &tmp)
        } else {
            interior_hash(id, node / 2, &tmp, sibling)
        };
        node /= 2;
    }
    Some(tmp)
}

/// Verifies an LMS signature. Lengths must already match the parameters
/// encoded in `public_key` (guaranteed by `PqSignature::new`).
pub(crate) fn verify(public_key: &[u8], signature: &[u8], msg: &[u8]) -> bool {
    let Ok(params) = LmsParams::from_public_key(public_key) else {
        return false;
    };
    if signature.len() != params.signature_len() {
        return false;
    }
    let id = &public_key[8..8 + ID_LEN];
    root_candidate(&params, id, signature, msg)
        .is_some_and(|root| root[..] == public_key[8 + ID_LEN..])
}

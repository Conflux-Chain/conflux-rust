// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! Key generation and signing for tests and tooling. Nodes never sign.

use crate::{
    lms::{self, LmsParams, ID_LEN, N},
    PqScheme, PqSignature,
};
use cfx_types::H256;
use keccak_hash::keccak;
use ml_dsa::signature::Keypair;

/// A signing key derived deterministically from a 32-byte seed.
pub enum PqSigningKey {
    MlDsa44(Box<ml_dsa::SigningKey<ml_dsa::MlDsa44>>),
    FnDsa512 {
        signing_key: Vec<u8>,
        public_key: Vec<u8>,
        seed: [u8; 32],
    },
    SlhDsaSha2_128s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_128s>>),
    Lms(Box<LmsSigner>),
}

/// RFC 8554 LMS private key with the whole Merkle tree in memory; only
/// suitable for the small trees used in tests. Signing advances `q`.
pub struct LmsSigner {
    params: LmsParams,
    id: [u8; ID_LEN],
    seed: [u8; N],
    q: u32,
    /// `tree[r]` is node `r` of RFC 8554 Section 5.3 (index 0 unused).
    tree: Vec<[u8; N]>,
}

impl LmsSigner {
    fn new(params: LmsParams, id: [u8; ID_LEN], seed: [u8; N]) -> Self {
        let leaves = 1usize << params.h();
        let mut tree = vec![[0u8; N]; 2 * leaves];
        let mut signer = LmsSigner {
            params,
            id,
            seed,
            q: 0,
            tree: Vec::new(),
        };
        for q in 0..leaves as u32 {
            let node = leaves as u32 + q;
            let k = signer.ots_public_key(q);
            tree[node as usize] = lms::leaf_hash(&id, node, &k);
        }
        for node in (1..leaves).rev() {
            tree[node] = lms::interior_hash(
                &id,
                node as u32,
                &tree[2 * node],
                &tree[2 * node + 1],
            );
        }
        signer.tree = tree;
        signer
    }

    /// RFC 8554 Appendix A: `x_q[i] = H(I || u32 q || u16 i || u8 0xff ||
    /// SEED)`.
    fn ots_private_element(&self, q: u32, i: usize) -> [u8; N] {
        lms::hash(&[
            &self.id,
            &q.to_be_bytes(),
            &(i as u16).to_be_bytes(),
            &[0xff],
            &self.seed,
        ])
    }

    fn ots_public_key(&self, q: u32) -> [u8; N] {
        let mut ends = Vec::with_capacity(self.params.p() * N);
        for i in 0..self.params.p() {
            let mut tmp = self.ots_private_element(q, i);
            for j in 0..self.params.max_digit() {
                tmp = lms::chain_step(&self.id, q, i, j, &tmp);
            }
            ends.extend_from_slice(&tmp);
        }
        lms::hash(&[&self.id, &q.to_be_bytes(), &lms::D_PBLC, &ends])
    }

    fn public_key(&self) -> Vec<u8> {
        let (lms_type, ots_type) = self.params.typecodes();
        let mut pk = Vec::with_capacity(crate::LMS_PUBLIC_KEY_LEN);
        pk.extend_from_slice(&lms_type.to_be_bytes());
        pk.extend_from_slice(&ots_type.to_be_bytes());
        pk.extend_from_slice(&self.id);
        pk.extend_from_slice(&self.tree[1]);
        pk
    }

    fn sign(&mut self, msg: &[u8]) -> Vec<u8> {
        let q = self.q;
        assert!(q < 1 << self.params.h(), "LMS key exhausted");
        self.q += 1;
        let (lms_type, ots_type) = self.params.typecodes();
        let c = lms::hash(&[&self.seed, &q.to_be_bytes(), b"C"]);
        let q_hash = lms::message_hash(&self.id, q, &c, msg);

        let mut sig = Vec::with_capacity(self.params.signature_len());
        sig.extend_from_slice(&q.to_be_bytes());
        sig.extend_from_slice(&ots_type.to_be_bytes());
        sig.extend_from_slice(&c);
        for (i, a) in self.params.digits(&q_hash).into_iter().enumerate() {
            let mut tmp = self.ots_private_element(q, i);
            for j in 0..a {
                tmp = lms::chain_step(&self.id, q, i, j, &tmp);
            }
            sig.extend_from_slice(&tmp);
        }
        sig.extend_from_slice(&lms_type.to_be_bytes());
        let mut node = (1usize << self.params.h()) + q as usize;
        while node > 1 {
            sig.extend_from_slice(&self.tree[node ^ 1]);
            node /= 2;
        }
        sig
    }
}

/// Deterministic byte stream `keccak(seed || label || counter)` for key
/// generation and signing randomness in tests.
struct SeedRng {
    seed: [u8; 32],
    counter: u64,
}

impl SeedRng {
    fn new(seed: &[u8; 32], label: &[u8]) -> Self {
        let mut preimage = seed.to_vec();
        preimage.extend_from_slice(label);
        SeedRng {
            seed: keccak(&preimage).0,
            counter: 0,
        }
    }

    fn fill(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(32) {
            let mut preimage = self.seed.to_vec();
            preimage.extend_from_slice(&self.counter.to_be_bytes());
            self.counter += 1;
            chunk.copy_from_slice(&keccak(&preimage)[..chunk.len()]);
        }
    }

    fn bytes<const L: usize>(&mut self) -> [u8; L] {
        let mut out = [0u8; L];
        self.fill(&mut out);
        out
    }
}

impl fn_dsa_comm::RngCore for SeedRng {
    fn next_u32(&mut self) -> u32 { u32::from_le_bytes(self.bytes()) }

    fn next_u64(&mut self) -> u64 { u64::from_le_bytes(self.bytes()) }

    fn fill_bytes(&mut self, dest: &mut [u8]) { self.fill(dest) }

    fn try_fill_bytes(
        &mut self, dest: &mut [u8],
    ) -> Result<(), fn_dsa_comm::RngError> {
        self.fill(dest);
        Ok(())
    }
}

impl fn_dsa_comm::CryptoRng for SeedRng {}

impl PqSigningKey {
    /// Derives a key of `scheme`. LMS keys use h = 5, w = 4; use
    /// [`PqSigningKey::lms_from_seed`] for other parameters.
    pub fn from_seed(scheme: PqScheme, seed: &[u8; 32]) -> Self {
        let mut rng = SeedRng::new(seed, b"keygen");
        match scheme {
            PqScheme::MlDsa44 => {
                let xi = ml_dsa::Seed::from(rng.bytes::<32>());
                PqSigningKey::MlDsa44(Box::new(ml_dsa::SigningKey::<
                    ml_dsa::MlDsa44,
                >::from_seed(
                    &xi
                )))
            }
            PqScheme::FnDsa512 => {
                use fn_dsa::{
                    sign_key_size, vrfy_key_size, KeyPairGenerator,
                    KeyPairGeneratorStandard, FN_DSA_LOGN_512,
                };
                let mut signing_key = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
                let mut public_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
                KeyPairGeneratorStandard::default().keygen(
                    FN_DSA_LOGN_512,
                    &mut rng,
                    &mut signing_key,
                    &mut public_key,
                );
                PqSigningKey::FnDsa512 {
                    signing_key,
                    public_key,
                    seed: *seed,
                }
            }
            PqScheme::SlhDsaSha2_128s => {
                let (sk_seed, sk_prf, pk_seed) =
                    (rng.bytes::<16>(), rng.bytes::<16>(), rng.bytes::<16>());
                PqSigningKey::SlhDsaSha2_128s(Box::new(slh_dsa::SigningKey::<
                    slh_dsa::Sha2_128s,
                >::slh_keygen_internal(
                    &sk_seed, &sk_prf, &pk_seed,
                )))
            }
            PqScheme::Lms => Self::lms_from_seed(
                LmsParams::new(5, 4).expect("supported parameters"),
                seed,
            ),
        }
    }

    pub fn lms_from_seed(params: LmsParams, seed: &[u8; 32]) -> Self {
        let mut rng = SeedRng::new(seed, b"lms");
        let id = rng.bytes::<ID_LEN>();
        let lms_seed = rng.bytes::<N>();
        PqSigningKey::Lms(Box::new(LmsSigner::new(params, id, lms_seed)))
    }

    pub fn scheme(&self) -> PqScheme {
        match self {
            PqSigningKey::MlDsa44(_) => PqScheme::MlDsa44,
            PqSigningKey::FnDsa512 { .. } => PqScheme::FnDsa512,
            PqSigningKey::SlhDsaSha2_128s(_) => PqScheme::SlhDsaSha2_128s,
            PqSigningKey::Lms(_) => PqScheme::Lms,
        }
    }

    pub fn public_key(&self) -> Vec<u8> {
        match self {
            PqSigningKey::MlDsa44(sk) => sk.verifying_key().encode().to_vec(),
            PqSigningKey::FnDsa512 { public_key, .. } => public_key.clone(),
            PqSigningKey::SlhDsaSha2_128s(sk) => {
                sk.verifying_key().to_bytes().to_vec()
            }
            PqSigningKey::Lms(signer) => signer.public_key(),
        }
    }

    /// Signs `digest`. LMS keys are stateful: each call consumes a leaf.
    pub fn sign(&mut self, digest: &H256) -> PqSignature {
        let msg = digest.as_bytes();
        let scheme = self.scheme();
        let public_key = self.public_key();
        let signature = match self {
            PqSigningKey::MlDsa44(sk) => sk
                .expanded_key()
                .sign_deterministic(msg, &[])
                .expect("empty context")
                .encode()
                .to_vec(),
            PqSigningKey::FnDsa512 {
                signing_key, seed, ..
            } => {
                use fn_dsa::{
                    signature_size, SigningKey, SigningKeyStandard,
                    DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW,
                };
                let mut rng = SeedRng::new(seed, msg);
                let mut sk = SigningKeyStandard::decode(signing_key)
                    .expect("generated key");
                let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_512)];
                sk.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, msg, &mut sig);
                sig
            }
            PqSigningKey::SlhDsaSha2_128s(sk) => sk
                .try_sign_with_context(msg, &[], None)
                .expect("empty context")
                .to_bytes()
                .to_vec(),
            PqSigningKey::Lms(signer) => signer.sign(msg),
        };
        PqSignature::new(scheme, public_key, signature)
            .expect("signer produces well-formed signatures")
    }
}

use super::*;

fn digest(tag: u8) -> H256 { keccak([tag]) }

fn sign_with(scheme: PqScheme, seed: u8, tag: u8) -> PqSignature {
    PqSigningKey::from_seed(scheme, &[seed; 32]).sign(&digest(tag))
}

#[test]
fn sign_and_verify_all_schemes() {
    for scheme in PqScheme::ALL {
        let sig = sign_with(scheme, 1, 1);
        assert_eq!(sig.scheme(), scheme);
        sig.verify(&digest(1))
            .unwrap_or_else(|e| panic!("{scheme:?}: {e}"));
    }
}

#[test]
fn rejects_wrong_message() {
    for scheme in PqScheme::ALL {
        let sig = sign_with(scheme, 1, 1);
        assert_eq!(
            sig.verify(&digest(2)),
            Err(PqError::InvalidSignature),
            "{scheme:?}"
        );
    }
}

#[test]
fn rejects_other_public_key() {
    for scheme in PqScheme::ALL {
        let sig = sign_with(scheme, 1, 1);
        let other = PqSigningKey::from_seed(scheme, &[2; 32]).public_key();
        let forged =
            PqSignature::new(scheme, other, sig.signature().to_vec()).unwrap();
        assert_eq!(
            forged.verify(&digest(1)),
            Err(PqError::InvalidSignature),
            "{scheme:?}"
        );
    }
}

#[test]
fn rejects_tampered_signature() {
    for scheme in PqScheme::ALL {
        let sig = sign_with(scheme, 1, 1);
        // Flip a byte in the middle of the signature body.
        let mut bytes = sig.signature().to_vec();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        let tampered =
            PqSignature::new(scheme, sig.public_key().to_vec(), bytes).unwrap();
        assert_eq!(
            tampered.verify(&digest(1)),
            Err(PqError::InvalidSignature),
            "{scheme:?}"
        );
    }
}

#[test]
fn rejects_wrong_lengths() {
    for scheme in PqScheme::ALL {
        let sig = sign_with(scheme, 1, 1);
        let pk = sig.public_key().to_vec();
        let s = sig.signature().to_vec();

        let mut long_sig = s.clone();
        long_sig.push(0);
        assert!(matches!(
            PqSignature::new(scheme, pk.clone(), long_sig),
            Err(PqError::SignatureLength { .. })
        ));
        assert!(matches!(
            PqSignature::new(scheme, pk.clone(), s[..s.len() - 1].to_vec()),
            Err(PqError::SignatureLength { .. })
        ));
        let mut long_pk = pk.clone();
        long_pk.push(0);
        assert!(PqSignature::new(scheme, long_pk, s.clone()).is_err());
    }
}

#[test]
fn rejects_unsupported_lms_typecodes() {
    let sig = sign_with(PqScheme::Lms, 1, 1);
    let mut pk = sig.public_key().to_vec();
    pk[0..4].copy_from_slice(&10u32.to_be_bytes());
    assert_eq!(
        PqSignature::new(PqScheme::Lms, pk, sig.signature().to_vec()),
        Err(PqError::LmsTypecode)
    );
}

#[test]
fn lms_all_parameter_sets_verify() {
    // h = 5 keeps key generation fast; every w exercises a different mode.
    for w in [1, 2, 4, 8] {
        let params = LmsParams::new(5, w).unwrap();
        let mut key = PqSigningKey::lms_from_seed(params, &[3; 32]);
        for tag in 0..3 {
            let sig = key.sign(&digest(tag));
            assert_eq!(sig.signature().len(), params.signature_len());
            sig.verify(&digest(tag)).unwrap();
        }
    }
}

#[test]
fn lms_signature_lengths_match_rfc8554() {
    // RFC 8554 Table 1 and 2: |sig| = 4 + (4 + n + p*n) + 4 + h*m.
    assert_eq!(LmsParams::new(5, 1).unwrap().signature_len(), 8684);
    assert_eq!(LmsParams::new(10, 4).unwrap().signature_len(), 2508);
    assert_eq!(LmsParams::new(20, 8).unwrap().signature_len(), 1772);
    assert_eq!(LmsParams::new(25, 8).unwrap().signature_len(), 1932);
}

#[test]
fn lms_worst_case_compressions() {
    // w = 8: p = 34 chains of 255 steps, Kc over 22 + 34 * 32 bytes.
    let params = LmsParams::new(10, 8).unwrap();
    let expected =
        2 + 34 * 255 + (22 + 34 * 32 + 9u64).div_ceil(64) + 1 + 10 * 2;
    assert_eq!(params.worst_case_sha256_compressions(), expected);
    // Cost grows with h and with w.
    let w4 = LmsParams::new(10, 4)
        .unwrap()
        .worst_case_sha256_compressions();
    let h20 = LmsParams::new(20, 8)
        .unwrap()
        .worst_case_sha256_compressions();
    assert!(w4 < expected && expected < h20);
}

#[test]
fn signer_address_binds_scheme_and_key() {
    let a = sign_with(PqScheme::MlDsa44, 1, 1);
    let b = sign_with(PqScheme::MlDsa44, 1, 2);
    let c = sign_with(PqScheme::MlDsa44, 2, 1);
    assert_eq!(a.signer_address(), b.signer_address());
    assert_ne!(a.signer_address(), c.signer_address());

    let mut preimage = vec![PqScheme::MlDsa44.id()];
    preimage.extend_from_slice(a.public_key());
    assert_eq!(a.signer_address().as_bytes(), &keccak(&preimage)[12..]);
}

#[test]
fn rlp_round_trip_and_rejection() {
    for scheme in PqScheme::ALL {
        let sig = sign_with(scheme, 1, 1);
        let encoded = rlp::encode(&sig);
        let decoded: PqSignature = rlp::decode(&encoded).unwrap();
        assert_eq!(decoded, sig);
    }

    let sig = sign_with(PqScheme::FnDsa512, 1, 1);
    let mut s = RlpStream::new_list(3);
    s.append(&99u8);
    s.append(&sig.public_key());
    s.append(&sig.signature());
    assert!(rlp::decode::<PqSignature>(&s.out()).is_err());

    let mut s = RlpStream::new_list(3);
    s.append(&PqScheme::FnDsa512.id());
    s.append(&sig.public_key());
    s.append(&&sig.signature()[1..]);
    assert!(rlp::decode::<PqSignature>(&s.out()).is_err());
}

#[test]
fn serde_round_trip_rechecks_invariant() {
    let sig = sign_with(PqScheme::SlhDsaSha2_128s, 1, 1);
    let json = serde_json::to_string(&sig).unwrap();
    assert_eq!(serde_json::from_str::<PqSignature>(&json).unwrap(), sig);
    let broken = json.replacen("\"scheme\":3", "\"scheme\":1", 1);
    assert!(serde_json::from_str::<PqSignature>(&broken).is_err());
}

/// Builds an LMS public key and a valid signature for parameters whose
/// trees are too large to generate: the authentication path is arbitrary
/// and the public key is the root it implies.
fn synthetic_lms(params: LmsParams, msg: &H256) -> PqSignature {
    let (lms_type, ots_type) = params.typecodes();
    let id = [7u8; lms::ID_LEN];
    let q = (1u32 << params.h()) - 1;
    let mut sig = Vec::new();
    sig.extend_from_slice(&q.to_be_bytes());
    sig.extend_from_slice(&ots_type.to_be_bytes());
    sig.extend_from_slice(&[9u8; lms::N]);
    for i in 0..params.p() {
        sig.extend_from_slice(&[i as u8; lms::N]);
    }
    sig.extend_from_slice(&lms_type.to_be_bytes());
    for i in 0..params.h() {
        sig.extend_from_slice(&[0xa0 ^ i as u8; lms::N]);
    }
    let root = lms::root_candidate(&params, &id, &sig, msg.as_bytes()).unwrap();
    let mut pk = Vec::new();
    pk.extend_from_slice(&lms_type.to_be_bytes());
    pk.extend_from_slice(&ots_type.to_be_bytes());
    pk.extend_from_slice(&id);
    pk.extend_from_slice(&root);
    PqSignature::new(PqScheme::Lms, pk, sig).unwrap()
}

#[test]
fn lms_large_trees_verify() {
    for h in [15, 20, 25] {
        for w in [1, 8] {
            let params = LmsParams::new(h, w).unwrap();
            let sig = synthetic_lms(params, &digest(1));
            sig.verify(&digest(1)).unwrap();
            assert!(sig.verify(&digest(2)).is_err());
            // Highest leaf index is accepted; mismatched typecodes are not.
            let mut bad_type = sig.signature().to_vec();
            let at = 4 + params.ots_signature_len();
            bad_type[at..at + 4].copy_from_slice(&5u32.to_be_bytes());
            let bad = PqSignature::new(
                PqScheme::Lms,
                sig.public_key().to_vec(),
                bad_type,
            )
            .unwrap();
            assert!(bad.verify(&digest(1)).is_err(), "h={h} w={w}");
        }
    }
}

#[test]
fn lms_rejects_out_of_range_leaf_index() {
    let params = LmsParams::new(5, 4).unwrap();
    let sig = synthetic_lms(params, &digest(1));
    let mut bytes = sig.signature().to_vec();
    bytes[0..4].copy_from_slice(&(1u32 << 5).to_be_bytes());
    let bad = PqSignature::new(PqScheme::Lms, sig.public_key().to_vec(), bytes)
        .unwrap();
    assert_eq!(bad.verify(&digest(1)), Err(PqError::InvalidSignature));
}

/// Cross-checks against the independent `lms-signature` implementation in
/// both directions (it only supports h = 5 and h = 10).
mod lms_cross_check {
    use super::*;
    use getrandom::{rand_core::UnwrapErr, SysRng};
    use lms_signature::{
        lms::{LmsMode, LmsSha256M32H10, LmsSha256M32H5, SigningKey},
        ots::{
            LmsOtsSha256N32W1, LmsOtsSha256N32W2, LmsOtsSha256N32W4,
            LmsOtsSha256N32W8,
        },
    };
    use ml_dsa::signature::{RandomizedSignerMut, Verifier};

    fn check<Mode: LmsMode>(h: u32, w: u32)
    where Vec<u8>: From<lms_signature::lms::Signature<Mode>> {
        let params = LmsParams::new(h, w).unwrap();
        let (lms_type, ots_type) = params.typecodes();
        let mut rng = UnwrapErr(SysRng);
        let mut sk = SigningKey::<Mode>::new(&mut rng);
        let vk = sk.public();
        let mut pk = Vec::new();
        pk.extend_from_slice(&lms_type.to_be_bytes());
        pk.extend_from_slice(&ots_type.to_be_bytes());
        pk.extend_from_slice(vk.id());
        pk.extend_from_slice(vk.k());

        // Theirs -> ours.
        for tag in 0..3 {
            let sig = sk
                .try_sign_with_rng(&mut rng, digest(tag).as_bytes())
                .unwrap();
            let ours =
                PqSignature::new(PqScheme::Lms, pk.clone(), Vec::from(sig))
                    .unwrap();
            ours.verify(&digest(tag)).unwrap();
            assert!(ours.verify(&digest(tag + 1)).is_err());
        }

        // Ours -> theirs.
        let mut key = PqSigningKey::lms_from_seed(params, &[5; 32]);
        let ours = key.sign(&digest(9));
        let their_vk = lms_signature::lms::VerifyingKey::<Mode>::try_from(
            ours.public_key(),
        )
        .unwrap();
        let their_sig =
            lms_signature::lms::Signature::<Mode>::try_from(ours.signature())
                .unwrap();
        their_vk.verify(digest(9).as_bytes(), &their_sig).unwrap();
    }

    #[test]
    fn h5_all_w() {
        check::<LmsSha256M32H5<LmsOtsSha256N32W1>>(5, 1);
        check::<LmsSha256M32H5<LmsOtsSha256N32W2>>(5, 2);
        check::<LmsSha256M32H5<LmsOtsSha256N32W4>>(5, 4);
        check::<LmsSha256M32H5<LmsOtsSha256N32W8>>(5, 8);
    }

    #[test]
    fn h10_w4() { check::<LmsSha256M32H10<LmsOtsSha256N32W4>>(10, 4); }
}

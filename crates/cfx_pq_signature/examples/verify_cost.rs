//! Measures verification time to calibrate post-quantum signature gas
//! prices against
//! ecrecover (3000 gas). Run with
//! `cargo run --release -p cfx-pq-signature --features signer --example
//! verify_cost`.

use cfx_pq_signature::{LmsParams, PqScheme, PqSignature, PqSigningKey};
use cfx_types::H256;
use std::{hint::black_box, time::Instant};

const ECRECOVER_GAS: f64 = 3000.0;

/// Median nanoseconds of `f` over `n` runs.
fn median_ns(n: usize, mut f: impl FnMut()) -> f64 {
    for _ in 0..n / 10 + 1 {
        f();
    }
    let mut samples: Vec<u128> = (0..n)
        .map(|_| {
            let start = Instant::now();
            f();
            start.elapsed().as_nanos()
        })
        .collect();
    samples.sort_unstable();
    samples[n / 2] as f64
}

fn digest(tag: u8) -> H256 { H256::repeat_byte(tag) }

fn main() {
    let secret = cfxkey::Secret::from(H256::repeat_byte(7));
    let msg = digest(1);
    let ecdsa = cfxkey::sign(&secret, &msg).unwrap();
    let ecrecover_ns = median_ns(20_000, || {
        black_box(cfxkey::recover(black_box(&ecdsa), black_box(&msg)).unwrap());
    });
    let gas_per_ns = ECRECOVER_GAS / ecrecover_ns;
    println!(
        "ecrecover            {:>10.1} us  -> {:>8.0} gas",
        ecrecover_ns / 1e3,
        ECRECOVER_GAS
    );

    let report = |name: &str, sig: &PqSignature, n: usize| {
        let ns =
            median_ns(n, || black_box(sig).verify(black_box(&msg)).unwrap());
        println!(
            "{name:<20} {:>10.1} us  -> {:>8.0} gas ({} pk+sig bytes)",
            ns / 1e3,
            ns * gas_per_ns,
            sig.auth_len()
        );
        ns
    };
    for scheme in [
        PqScheme::MlDsa44,
        PqScheme::FnDsa512,
        PqScheme::SlhDsaSha2_128s,
    ] {
        let sig = PqSigningKey::from_seed(scheme, &[3; 32]).sign(&msg);
        report(&format!("{scheme:?}"), &sig, 5_000);
    }

    // LMS: time per worst-case SHA-256 compression, from the most hash-heavy
    // signable parameters and from the per-step hash itself.
    for w in [1, 2, 4, 8] {
        let params = LmsParams::new(5, w).unwrap();
        let mut key = PqSigningKey::lms_from_seed(params, &[4; 32]);
        let sig = key.sign(&msg);
        let ns = report(&format!("Lms h=5 w={w}"), &sig, 2_000);
        let worst = params.worst_case_sha256_compressions() as f64;
        println!(
            "    worst-case compressions {worst:>6.0}, ns/compression (avg sig) {:.1}",
            ns / worst
        );
    }
    let step_ns = median_ns(200_000, || {
        black_box(sha2_step(black_box(&[5u8; 55])));
    });
    println!(
        "one SHA-256 compression {:>6.1} ns -> {:.3} gas",
        step_ns,
        step_ns * gas_per_ns
    );
}

fn sha2_step(input: &[u8; 55]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(input).into()
}

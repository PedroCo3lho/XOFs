//! `multi_digest` against the published SHAKE vectors.

use digest::dev::{TestVector, blobby::parse_into_structs};
use shake::Shake;

/// Checks `multi_digest` two messages at a time against the first `RATE` bytes of each vector.
fn check<const RATE: usize>(vectors: &[TestVector]) -> usize {
    let usable: Vec<&TestVector> = vectors
        .iter()
        .filter(|tv| tv.input.len() < RATE && tv.output.len() >= RATE)
        .collect();

    for pair in usable.chunks_exact(2) {
        let (a, b) = (pair[0], pair[1]);
        let (mut ga, mut gb) = ([0u8; RATE], [0u8; RATE]);
        Shake::<RATE>::multi_digest(&[&[a.input], &[b.input]], &mut [&mut ga, &mut gb]);
        assert_eq!(ga, a.output[..RATE]);
        assert_eq!(gb, b.output[..RATE]);
    }
    usable.len()
}

#[test]
fn shake128_multi_digest_kat() {
    parse_into_structs!(
        include_bytes!("data/shake128_kat.blb");
        static TEST_VECTORS: &[TestVector { input, output }];
    );
    assert!(check::<168>(TEST_VECTORS) > 100);
}

#[test]
fn shake256_multi_digest_kat() {
    parse_into_structs!(
        include_bytes!("data/shake256_kat.blb");
        static TEST_VECTORS: &[TestVector { input, output }];
    );
    assert!(check::<136>(TEST_VECTORS) > 100);
}

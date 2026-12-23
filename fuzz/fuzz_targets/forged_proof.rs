//! A proven activity, changed, verifies only when what the proof is said to
//! cover is what was signed.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ojak_fuzz::{Bytes, NOW, activity, edit};
use ojak_sig::integrity::{
    PublicKey, ed25519_public_key, integrity_proofs, sign_object_integrity_proof,
    verified_by_embedded_integrity_proof, verified_by_integrity_proof,
};
use serde_json::Value;
use std::sync::LazyLock;

static SIGNED: LazyLock<Value> = LazyLock::new(|| {
    sign_object_integrity_proof(
        &activity(),
        "https://remote.example/users/bob#ed25519-key",
        &[7; 32],
        NOW,
    )
    .unwrap()
});

fn covered(document: &Value) -> Vec<Value> {
    let key = PublicKey::Ed25519(Box::new(ed25519_public_key(&[7; 32])));
    integrity_proofs(document, NOW)
        .iter()
        .flat_map(|(proof, _, _)| {
            [
                verified_by_integrity_proof(document, proof, &key),
                verified_by_embedded_integrity_proof(document, proof, &key),
            ]
        })
        .flatten()
        .collect()
}

static COVERED: LazyLock<Value> = LazyLock::new(|| covered(&SIGNED).remove(0));

fuzz_target!(|data: &[u8]| {
    let mut document = SIGNED.clone();
    edit(&mut document, &mut Bytes(data));
    for covered in covered(&document) {
        assert_eq!(covered, *COVERED, "from {document}");
    }
});

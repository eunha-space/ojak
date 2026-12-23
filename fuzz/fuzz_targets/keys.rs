//! Published keys are read without a panic, and as one key only.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ojak_sig::integrity::{PublicKey, decode_multikey, encode_ed25519_multikey};
use ojak_sig::rfc9421::{self, VerifyingKey};
use ojak_sig::{date_time, did};
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let _ = PublicKey::from_spki_der(data);
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let _ = PublicKey::from_spki_pem(text);
    let _ = did::resolve_did_key(text);
    let _ = date_time::parse_date_time(text);
    if let Ok(PublicKey::Ed25519(key)) = decode_multikey(text) {
        assert_eq!(encode_ed25519_multikey(&key), text);
    }
    let _ = rfc9421::verify_request(
        "POST",
        "https://here.example/inbox",
        "sig1=();keyid=\"x\"",
        "sig1=:AAAA:",
        None,
        b"",
        &[],
        &VerifyingKey::RsaPem(text),
    );
    if let Ok(actor) = serde_json::from_str::<Value>(text) {
        let _ = ojak_sig::verification::published_key_at(&actor, "https://a.example/#k", 0);
    }
});

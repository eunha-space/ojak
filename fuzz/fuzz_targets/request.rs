//! Signature headers are read without a panic, whatever is in them. The
//! input is a header to a line, `name: value`, and after an empty line the
//! body.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ojak_fuzz::{NOW, RSA_PUBLIC_KEY};
use ojak_sig::integrity::ed25519_public_key;
use ojak_sig::verification::{Key, Policy, Request, candidates, check, parse, verify_at};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let (head, body) = text.split_once("\n\n").unwrap_or((text, ""));
    let headers: Vec<(&str, &str)> = head
        .lines()
        .filter_map(|line| line.split_once(": "))
        .collect();
    let request = Request {
        method: "POST",
        path_and_query: "/inbox",
        headers: &headers,
        body: body.as_bytes(),
    };
    let _ = parse(&request);
    let ed25519 = ed25519_public_key(&[7; 32]);
    for signature in candidates(&request) {
        let _ = check(&signature, &request, &Policy::new(&["here.example"]), NOW);
        let _ = verify_at(&signature, &request, Key::RsaPem(RSA_PUBLIC_KEY), "https");
        let _ = verify_at(&signature, &request, Key::Ed25519(&ed25519), "https");
    }
});

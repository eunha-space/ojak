//! A signed request, changed, verifies only when it still asks for the same
//! thing of the same server.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ojak_fuzz::{Bytes, NOW, RSA_KEY, RSA_PUBLIC_KEY};
use ojak_sig::integrity::ed25519_public_key;
use ojak_sig::rfc9421;
use ojak_sig::signature::{PrivateKey, sign_request_with_key};
use ojak_sig::verification::{Key, Policy, Request, candidates, check, verify_at};
use std::sync::LazyLock;

const BODY: &[u8] = br#"{"id":"https://remote.example/1"}"#;
const KEY_ID: &str = "https://remote.example/users/bob#main-key";
type Headers = Vec<(String, String)>;

static CAVAGE: LazyLock<Headers> = LazyLock::new(|| {
    let key = PrivateKey::from_pem(RSA_KEY).unwrap();
    let signed = sign_request_with_key(
        "post",
        "https://here.example/inbox",
        BODY,
        KEY_ID,
        &key,
        &[],
        NOW,
    )
    .unwrap();
    [
        ("host", "here.example".to_owned()),
        ("date", signed.date),
        ("digest", signed.digest),
        ("signature", signed.signature),
    ]
    .map(|(name, value)| (name.to_owned(), value))
    .into()
});

static RFC9421: LazyLock<Headers> = LazyLock::new(|| {
    let signed = rfc9421::sign_request(
        "POST",
        "https://here.example/inbox",
        Some(BODY),
        KEY_ID,
        &rfc9421::SigningKey::Ed25519(&[7; 32]),
        NOW,
    )
    .unwrap();
    [
        ("host", "here.example".to_owned()),
        ("content-digest", signed.content_digest.unwrap()),
        ("signature-input", signed.signature_input),
        ("signature", signed.signature),
    ]
    .map(|(name, value)| (name.to_owned(), value))
    .into()
});

const PIECES: &[&str] = &[
    ",",
    ";",
    "\"",
    "=",
    ":",
    " ",
    "(",
    ")",
    "sig1=",
    "sig2=",
    "headers=\"date\"",
    "headers=\"(request-target) host date digest\"",
    "keyId=\"https://eve.example/#k\"",
    "created=1796083200",
    ";created=1796083200",
    "(created)",
    "\"@method\"",
    "\"@target-uri\"",
    "\"content-digest\"",
    ";req",
    ";sf",
    ";bs",
    "sha-256=",
    "sha-512=",
    "SHA-256=",
    "algorithm=\"hs2019\"",
    "eve.example",
    "\n",
    "digest: ",
    "\\\"",
    "sig1=();created=1796083200;keyid=\"x\"",
];
const NAMES: &[&str] = &[
    "host",
    "date",
    "digest",
    "content-digest",
    "signature",
    "signature-input",
    "Signature",
    "(request-target)",
    "(created)",
    "@method",
];

fuzz_target!(|data: &[u8]| {
    let mut bytes = Bytes(data);
    let rfc = bytes.next() % 2 == 1;
    let mut headers = if rfc { RFC9421.clone() } else { CAVAGE.clone() };
    let mut body = BODY.to_vec();
    let mut path = "/inbox".to_owned();
    let mut method = "POST";
    for _ in 0..6 {
        if bytes.is_empty() {
            break;
        }
        let at = bytes.next() % headers.len().max(1);
        match bytes.next() % 9 {
            0 => method = bytes.pick(&["POST", "GET", "PUT", "post"]),
            1 => {
                path = bytes
                    .pick(&["/inbox", "/inbox?", "/users/1/inbox", "/inbox\nhost: x"])
                    .to_owned()
            }
            2 => body.push(bytes.next() as u8),
            3 => body = b"{}".to_vec(),
            4 => {
                let value = bytes.pick(PIECES).to_owned();
                headers.insert(at.min(headers.len()), (bytes.pick(NAMES).to_owned(), value));
            }
            5 if !headers.is_empty() => {
                headers.remove(at);
            }
            6 if !headers.is_empty() => {
                let copy = headers[at].clone();
                headers.push(copy);
            }
            7 if !headers.is_empty() => {
                let value = &mut headers[at].1;
                let mut split = (bytes.next() * 4).min(value.len());
                while !value.is_char_boundary(split) {
                    split -= 1;
                }
                value.insert_str(split, bytes.pick(PIECES));
            }
            _ if !headers.is_empty() => {
                let value = &mut headers[at].1;
                if !value.is_empty() && value.is_ascii() {
                    let from = (bytes.next() * 4) % value.len();
                    let to = (from + bytes.next() % 16).min(value.len());
                    value.replace_range(from..to, "");
                }
            }
            _ => {}
        }
    }
    let borrowed: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let request = Request {
        method,
        path_and_query: &path,
        headers: &borrowed,
        body: &body,
    };
    let ed25519 = ed25519_public_key(&[7; 32]);
    let key = if rfc {
        Key::Ed25519(&ed25519)
    } else {
        Key::RsaPem(RSA_PUBLIC_KEY)
    };
    for signature in candidates(&request) {
        if check(&signature, &request, &Policy::new(&["here.example"]), NOW).is_ok()
            && verify_at(&signature, &request, key, "https").is_ok()
        {
            assert!(method.eq_ignore_ascii_case("post"), "{method}: {headers:?}");
            assert_eq!(path, "/inbox", "{headers:?}");
            assert_eq!(body, BODY, "{headers:?}");
            // draft-cavage does not sign its `keyId`, which cannot matter: the
            // key is whatever is published under it.
            if rfc {
                assert_eq!(signature.key_id, KEY_ID, "{headers:?}");
            }
        }
    }
});

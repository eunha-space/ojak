//! What the targets share: edits to a JSON document, read from the fuzzer's
//! bytes.
//!
//! A signature is over a hash, so the fuzzer learns nothing from how close a
//! change to a signed document came to verifying. These targets therefore
//! start from a document that verifies and make the edits a forger would,
//! keeping it JSON, rather than change its bytes and mostly break it.

use serde_json::{Value, json};

/// Bytes from the fuzzer, zero when they run out.
pub struct Bytes<'a>(pub &'a [u8]);

impl Bytes<'_> {
    pub fn next(&mut self) -> usize {
        let Some((first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        usize::from(*first)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn pick<'t, T: ?Sized>(&mut self, from: &[&'t T]) -> &'t T {
        from[self.next() % from.len()]
    }
}

const KEYS: &[&str] = &[
    "@context",
    "@id",
    "@type",
    "@value",
    "@language",
    "@list",
    "@set",
    "@graph",
    "@included",
    "@reverse",
    "@index",
    "@base",
    "@vocab",
    "@container",
    "@direction",
    "id",
    "type",
    "actor",
    "object",
    "to",
    "cc",
    "content",
    "contentMap",
    "name",
    "proof",
    "signature",
    "attributedTo",
    "as:actor",
    "as:content",
    "https://www.w3.org/ns/activitystreams#actor",
    "https://www.w3.org/ns/activitystreams#content",
    "sensitive",
    "tag",
    "published",
    "https://w3id.org/security#proof",
    "sec:signature",
    "undefined",
    "",
];

const STRINGS: &[&str] = &[
    "https://eve.example/users/eve",
    "https://remote.example/users/bob",
    "Create",
    "Delete",
    "as:Create",
    "as:content",
    "as:actor",
    "as:object",
    "https://www.w3.org/ns/activitystreams#",
    "https://www.w3.org/ns/activitystreams",
    "https://w3id.org/security/v1",
    "https://w3id.org/security/data-integrity/v1",
    "@id",
    "@type",
    "@vocab",
    "@json",
    "@list",
    "@set",
    "@none",
    "_:b0",
    "_:a",
    "as:Public",
    "hello",
    "relative",
    "../up",
    "#",
    "",
    "en",
];

/// A small value of any kind.
fn value(bytes: &mut Bytes<'_>, depth: usize) -> Value {
    match bytes.next() % 8 {
        0 => Value::Null,
        1 => json!(bytes.next() % 2 == 0),
        2 => json!(bytes.next()),
        3 => json!(bytes.next() as f64 / 3.0),
        4 | 5 => json!(bytes.pick(STRINGS)),
        6 if depth > 0 => {
            let len = bytes.next() % 3;
            (0..len).map(|_| value(bytes, depth - 1)).collect()
        }
        7 if depth > 0 => {
            let len = bytes.next() % 3;
            Value::Object(
                (0..len)
                    .map(|_| (bytes.pick(KEYS).to_owned(), value(bytes, depth - 1)))
                    .collect(),
            )
        }
        _ => json!({}),
    }
}

/// One place in `document`, reached by the bytes.
fn place<'v>(document: &'v mut Value, bytes: &mut Bytes<'_>) -> &'v mut Value {
    let mut here = document;
    for _ in 0..bytes.next() % 5 {
        let inside = match &*here {
            Value::Object(members) => members.len(),
            Value::Array(items) => items.len(),
            _ => 0,
        };
        if inside == 0 {
            break;
        }
        let at = bytes.next() % inside;
        here = match here {
            Value::Object(members) => members.values_mut().nth(at).unwrap(),
            Value::Array(items) => &mut items[at],
            _ => unreachable!(),
        };
    }
    here
}

/// Change `document` as the bytes say to, up to eight times.
pub fn edit(document: &mut Value, bytes: &mut Bytes<'_>) {
    let mut taken = Value::Null;
    for _ in 0..8 {
        if bytes.is_empty() {
            return;
        }
        let kind = bytes.next() % 9;
        let here = place(document, bytes);
        match kind {
            0 => *here = value(bytes, 2),
            1 | 2 => {
                if let Value::Object(members) = here {
                    members.insert(bytes.pick(KEYS).to_owned(), value(bytes, 2));
                }
            }
            3 => *here = json!([here.take()]),
            4 => {
                let key = bytes.pick(KEYS);
                *here = json!({ key: here.take() });
            }
            5 => taken = here.clone(),
            6 => *here = taken.clone(),
            7 => {
                if let Value::Array(items) = here {
                    items.push(value(bytes, 2));
                    let len = items.len();
                    items.rotate_right(bytes.next() % len);
                }
            }
            _ => {
                // Another name for the same member.
                if let Value::Object(members) = here
                    && !members.is_empty()
                {
                    let at = bytes.next() % members.len();
                    let key = members.keys().nth(at).unwrap().clone();
                    let held = members.remove(&key).unwrap();
                    members.insert(bytes.pick(KEYS).to_owned(), held);
                }
            }
        }
    }
}

/// The activity the forgeries start from.
pub fn activity() -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/activitystreams", {"sensitive": "as:sensitive"}],
        "id": "https://remote.example/activities/1",
        "type": "Create",
        "actor": "https://remote.example/users/bob",
        "to": ["https://www.w3.org/ns/activitystreams#Public"],
        "cc": ["https://remote.example/users/bob/followers", "https://here.example/users/1"],
        "object": {
            "id": "https://remote.example/notes/1",
            "type": "Note",
            "attributedTo": "https://remote.example/users/bob",
            "content": "hello",
            "sensitive": false,
            "tag": [{"type": "Mention", "href": "https://here.example/users/1", "name": "@one"}],
            "published": "2026-12-01T00:00:00Z"
        }
    })
}

/// 1 December 2026, when everything here is signed.
pub const NOW: i64 = 1_796_083_200;

pub const RSA_KEY: &str =
    include_str!("../../crates/ojak-sig/tests/fixtures/rfc9421_test_key_rsa.pem");
pub const RSA_PUBLIC_KEY: &str =
    include_str!("../../crates/ojak-sig/tests/fixtures/rfc9421_test_key_rsa_public.pem");

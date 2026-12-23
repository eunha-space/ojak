//! An activity with a Linked Data Signature, changed, verifies only when it
//! still reads as what was signed. The signature is over a graph, which can
//! be written as many documents, so what is compared is how ojak reads them.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ojak_fuzz::{Bytes, NOW, RSA_KEY, RSA_PUBLIC_KEY, activity, edit};
use ojak_jsonld::{Registry, normalize};
use ojak_sig::linked_data::{Signed, sign};
use ojak_sig::signature::PrivateKey;
use serde_json::Value;
use std::sync::LazyLock;

static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::bundled);
static SIGNED: LazyLock<Value> = LazyLock::new(|| {
    let key = PrivateKey::from_pem(RSA_KEY).unwrap();
    sign(
        &REGISTRY,
        &activity(),
        "https://remote.example/users/bob#main-key",
        &key,
        NOW,
        NOW + 3600,
    )
    .unwrap()
});

/// `document` as ojak reads it, its sets in one order, and those with nothing
/// in them, which say nothing, left out. So are the keywords that JSON-LD
/// allows on a node and that say nothing there.
fn read(document: &Value) -> Option<Value> {
    fn sorted(value: Value) -> Value {
        match value {
            Value::Object(members) => Value::Object(
                members
                    .into_iter()
                    .map(|(key, value)| (key, sorted(value)))
                    .filter(|(key, _)| {
                        !matches!(key.as_str(), "@language" | "@direction" | "@index")
                    })
                    .filter(|(_, value)| value.as_array().is_none_or(|items| !items.is_empty()))
                    .collect(),
            ),
            Value::Array(items) => {
                let mut items: Vec<Value> = items.into_iter().map(sorted).collect();
                items.sort_by_key(Value::to_string);
                items.dedup();
                match items.len() {
                    1 => items.remove(0),
                    _ => Value::Array(items),
                }
            }
            other => other,
        }
    }
    let mut document = document.clone();
    document.as_object_mut()?.remove("signature");
    let mut read = normalize(&REGISTRY, &document).ok()?.into_document();
    read.as_object_mut()?.remove("@context");
    Some(sorted(read))
}

static READ: LazyLock<Value> = LazyLock::new(|| read(&SIGNED).unwrap());

fuzz_target!(|data: &[u8]| {
    let mut document = SIGNED.clone();
    edit(&mut document, &mut Bytes(data));
    if let Ok(signed) = Signed::read(&REGISTRY, &document, NOW)
        && signed.verify(RSA_PUBLIC_KEY).is_ok()
        && let Some(read) = read(&document)
    {
        assert!(read == *READ, "{read}\nis not\n{}\nfrom\n{document}", *READ);
    }
});

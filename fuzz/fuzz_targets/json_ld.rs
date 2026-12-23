//! JSON-LD processing ends, whatever the document, and says the same thing
//! of a document however often it is asked.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ojak_jsonld::{Registry, expand, normalize, rdf};
use serde_json::Value;
use std::sync::LazyLock;

static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::bundled);

/// Whether everything named in an expanded document is an IRI.
fn all_defined(expanded: &Value) -> bool {
    let iri = |name: &str| name.contains(':') && !name.starts_with("_:");
    let named = |name: &str| name.starts_with('@') || iri(name);
    match expanded {
        Value::Array(items) => items.iter().all(all_defined),
        Value::Object(members) => members.iter().all(|(key, value)| {
            named(key)
                && match key.as_str() {
                    "@type" => match value {
                        Value::Array(types) => types.iter().filter_map(Value::as_str).all(iri),
                        value => value.as_str().is_none_or(iri),
                    },
                    _ => all_defined(value),
                }
        }),
        _ => true,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(document) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    if let Ok(expanded) = expand(&REGISTRY, &document)
        && let Ok(quads) = rdf::to_rdf(expanded.document())
    {
        // The order statements are met in is not part of what they say.
        let reversed: Vec<_> = quads.iter().rev().cloned().collect();
        if let (Ok(one), Ok(other)) = (rdf::canonicalize(&quads), rdf::canonicalize(&reversed)) {
            assert_eq!(one, other);
        }
    }
    let _ = rdf::canonize(&REGISTRY, &document);
    // What has been normalized is normalized again by whoever reads it as
    // JSON-LD, and has to read then as it did when it was checked. A name no
    // context gave a meaning is kept as it is, for ojak's context to give it
    // one, so that is not asked of those.
    if expand(&REGISTRY, &document).is_ok_and(|expanded| all_defined(expanded.document()))
        && let Ok(once) = normalize(&REGISTRY, &document)
        && once.document().is_object()
        && let Ok(twice) = normalize(&REGISTRY, once.document())
    {
        let read = |mut document: Value| {
            if let Some(members) = document.as_object_mut() {
                members.remove("@context");
            }
            document
        };
        let (once, twice) = (read(once.into_document()), read(twice.into_document()));
        assert!(once == twice, "{once}\nthen\n{twice}\nfrom\n{document}");
    }
});

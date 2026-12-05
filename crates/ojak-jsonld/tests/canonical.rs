//! Canonical N-Quads, held to Ruby's: each `tests/canonical/*.json` beside
//! the `*.nq` that the `json-ld` and `rdf-normalize` gems Mastodon 4.7.1
//! locks give it, with Mastodon's preloaded contexts and no fetching.
//!
//! Most are blank-node puzzles (`symmetric*`, `ring`, `shared_label`) that
//! take URDNA2015 past its first-degree hashes, literal escapes, lists and
//! doubles; the rest are real documents from the vocabulary corpus that each
//! once disagreed. `mitra_*` and `fedify_*` carry a data-integrity `proof`,
//! whose context Mastodon does not preload and whose `@graph` container
//! Mastodon's `RDF::Graph` folds into the default graph: theirs are what the
//! same gems give with ojak's bundled contexts loadable and the dataset kept
//! as a dataset, which is what the JSON-LD specification means.

use ojak_jsonld::{Registry, rdf};
use std::path::Path;

#[test]
fn canonical_forms_match_ruby() {
    let registry = Registry::bundled();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/canonical");
    let mut checked = 0;
    for entry in std::fs::read_dir(&directory).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let document: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let expected = std::fs::read_to_string(path.with_extension("nq")).unwrap();
        // The gems' output, which drops a statement RDF cannot hold:
        // `canonize` refuses those (see below), so the comparison goes
        // through the lenient `to_rdf`.
        let canonical = rdf::expand_for_rdf(&registry, &document, ojak_jsonld::Limits::default())
            .and_then(|expanded| rdf::to_rdf(&expanded))
            .and_then(|quads| rdf::canonicalize(&quads))
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(canonical, expected, "{}", path.display());
        let strict = rdf::canonize(&registry, &document);
        // `wordpress_person`'s avatar URL, `…?s=120&#038;d=mm`, has two
        // `#`s, and `escapes` has a `bad_tag` language: the gems drop both
        // statements, and Mastodon 5.0's `safe: true` refuses them.
        if matches!(
            path.file_stem().and_then(|stem| stem.to_str()),
            Some("wordpress_person" | "escapes")
        ) {
            assert!(
                matches!(strict, Err(ojak_jsonld::Error::InvalidStatement(_))),
                "{}: {strict:?}",
                path.display()
            );
        } else {
            assert_eq!(
                strict.as_deref(),
                Ok(expected.as_str()),
                "{}",
                path.display()
            );
        }
        checked += 1;
    }
    assert!(checked >= 10, "only {checked} documents");
}

/// What Mastodon 5.0's `canonicalize` refuses (`safe: true`), rather than
/// leaving out of what a signature covers: GHSA-5j82-r5fw-73xp.
#[test]
fn statements_rdf_cannot_hold_are_refused() {
    let registry = Registry::bundled();
    let context = "https://www.w3.org/ns/activitystreams";
    let refused = [
        // A relative IRI as an object.
        serde_json::json!({"@context": context, "id": "https://a.example/1", "inReplyTo": "notes/2"}),
        // A blank node as a predicate.
        serde_json::json!({"@context": [context, {"secret": "_:secret"}], "id": "https://a.example/1", "secret": "hi"}),
        // A malformed language tag.
        serde_json::json!({"@context": context, "id": "https://a.example/1", "content": {"@value": "hi", "@language": "en_GB"}}),
        // A datatype that is not an IRI.
        serde_json::json!({"@context": context, "id": "https://a.example/1", "content": {"@value": "hi", "@type": "html"}}),
    ];
    for document in refused {
        let expanded =
            rdf::expand_for_rdf(&registry, &document, ojak_jsonld::Limits::default()).unwrap();
        rdf::to_rdf(&expanded).unwrap();
        assert!(
            matches!(
                rdf::canonize(&registry, &document),
                Err(ojak_jsonld::Error::InvalidStatement(_))
            ),
            "{document}"
        );
    }
    // A node with a relative `@id` and nothing said of it makes no
    // statement, and is no error, as the gem yields nothing to refuse.
    let quiet = serde_json::json!({"@context": context, "id": "notes/1"});
    assert_eq!(rdf::canonize(&registry, &quiet).as_deref(), Ok(""));
}

#[test]
fn an_unbundled_context_is_an_error() {
    let document = serde_json::json!({
        "@context": ["https://www.w3.org/ns/activitystreams", "https://unknown.example/ns"],
        "id": "https://a.example/1",
        "type": "Note"
    });
    assert_eq!(
        rdf::canonize(&Registry::bundled(), &document),
        Err(ojak_jsonld::Error::UnresolvedContext(
            "https://unknown.example/ns".into()
        ))
    );
}

#[test]
fn blank_node_puzzles_are_bounded() {
    // Twelve indistinguishable blank nodes all pointing at each other: the
    // labelling's worst case, refused rather than worked through.
    let nodes: Vec<serde_json::Value> = (0..12)
        .map(|i| {
            let others: Vec<serde_json::Value> = (0..12)
                .filter(|&j| j != i)
                .map(|j| serde_json::json!({"id": format!("_:n{j}")}))
                .collect();
            serde_json::json!({"id": format!("_:n{i}"), "tag": others})
        })
        .collect();
    let document = serde_json::json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "type": "Collection",
        "items": nodes
    });
    assert_eq!(
        rdf::canonize(&Registry::bundled(), &document),
        Err(ojak_jsonld::Error::CanonicalizationBudgetExceeded)
    );
}

/// What a document names that the registry does not hold is what has to be
/// added before it can be canonicalised, and once it is, it can be.
#[test]
fn missing_contexts_are_named_and_can_be_added() {
    let document = serde_json::json!({
        "@context": [
            "https://www.w3.org/ns/activitystreams",
            "https://a.example/ns",
            {"@vocab": "https://b.example/ns#"}
        ],
        "id": "https://a.example/notes/1",
        "type": "Note",
        "mood": "sunny",
    });
    let bundled = Registry::bundled();
    assert_eq!(
        rdf::unresolved_contexts(&bundled, &document, ojak_jsonld::Limits::default()),
        Ok(vec!["https://a.example/ns".to_owned()])
    );
    assert_eq!(
        rdf::canonize(&bundled, &document),
        Err(ojak_jsonld::Error::UnresolvedContext(
            "https://a.example/ns".into()
        ))
    );

    let extended = bundled.clone().with(
        "https://a.example/ns",
        serde_json::json!({"@context": {"mood": "https://a.example/ns#mood"}}),
    );
    assert!(extended.knows("https://a.example/ns"));
    assert!(
        !bundled.knows("https://a.example/ns"),
        "the original is unchanged"
    );
    assert_eq!(
        rdf::unresolved_contexts(&extended, &document, ojak_jsonld::Limits::default()),
        Ok(Vec::new())
    );
    let canonical = rdf::canonize(&extended, &document).unwrap();
    assert!(
        canonical.contains("<https://a.example/ns#mood> \"sunny\""),
        "{canonical}"
    );
}

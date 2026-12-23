//! Portable objects (FEP-ef61): verifying them, and signing them.
//!
//! A portable object is authentic when an FEP-8b32 integrity proof on it was
//! made with a key under the DID of its `id`, and by nothing else: not where
//! it was fetched from, and not the HTTP signature it arrived under.
//! *docs/guide/portable.md* explains it.
//!
//! `did:key` is resolved here, since the DID is the key. Any other method
//! needs a [`DidResolver`] from the application.

mod hashlink;
mod uri;

pub use hashlink::{Hashlink, Media};
pub use uri::*;

use crate::sig::did::{did_key, did_key_method, resolve_did_key};
use crate::sig::integrity::{self, PublicKey};
use serde_json::Value;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// The most gateways asked for one object, or tried for one delivery. The
/// hints in an `ap` URI are its writer's to choose, and so are an actor's
/// gateways: unbounded, one reference could send a server to any number of
/// hosts of someone else's choosing.
pub const MAX_GATEWAYS: usize = 5;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Resolves the DID URLs of methods other than `did:key` to keys.
pub trait DidResolver: Send + Sync + 'static {
    /// The key `did_url` names, or `None` when this resolver does not know
    /// it.
    fn resolve<'a>(
        &'a self,
        did_url: &'a str,
    ) -> BoxFuture<'a, Result<Option<PublicKey>, crate::Error>>;
}

/// Why a portable document is not authentic.
#[derive(Debug)]
#[non_exhaustive]
pub enum PortableError {
    /// Its `id` is not an `ap` URI, or it has none.
    NotPortable,
    /// It has no usable integrity proof.
    NoProof,
    /// The proof's verification method is not under the DID it has to be.
    ForeignMethod {
        /// The verification method the proof names.
        method: String,
        /// The DID it has to be under.
        did: String,
    },
    /// The verification method is a `did:key` that is not a key.
    InvalidMethod {
        /// The verification method.
        method: String,
        /// Why it is not one.
        error: crate::sig::Error,
    },
    /// The verification method is not a `did:key`, and there is no resolver
    /// for other kinds.
    NoResolver {
        /// The verification method.
        method: String,
    },
    /// The resolver knows no key by the verification method.
    UnknownMethod {
        /// The verification method.
        method: String,
    },
    /// The resolver failed.
    Resolver {
        /// The verification method.
        method: String,
        /// What it failed with.
        error: crate::Error,
    },
    /// The proof does not verify.
    Invalid(crate::sig::Error),
    /// It is an actor and lists no gateway.
    NoGateways,
    /// It is an actor and lists something that is not a gateway: every
    /// gateway has to be an `http` or `https` origin.
    InvalidGateway(String),
}

impl fmt::Display for PortableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPortable => f.write_str("not a portable object"),
            Self::NoProof => f.write_str("no usable integrity proof"),
            Self::ForeignMethod { method, did } => {
                write!(f, "proof key {method} is not under {did}")
            }
            Self::InvalidMethod { method, error } => {
                write!(f, "{method} did not resolve: {error}")
            }
            Self::NoResolver { method } => {
                write!(f, "{method} did not resolve: no resolver for its method")
            }
            Self::UnknownMethod { method } => {
                write!(f, "{method} did not resolve: unknown to the resolver")
            }
            Self::Resolver { method, error } => write!(f, "{method} did not resolve: {error}"),
            Self::Invalid(why) => write!(f, "proof does not verify: {why}"),
            Self::NoGateways => f.write_str("portable actor lists no gateways"),
            Self::InvalidGateway(gateway) => {
                write!(f, "portable actor lists {gateway}, which is not an origin")
            }
        }
    }
}

impl PortableError {
    /// Whether trying again later cannot help: always, but for a resolver
    /// that failed, unless with a [permanent](crate::Error::is_permanent)
    /// error.
    #[must_use]
    pub fn is_permanent(&self) -> bool {
        match self {
            Self::Resolver { error, .. } => error.is_permanent(),
            _ => true,
        }
    }
}

impl std::error::Error for PortableError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidMethod { error, .. } | Self::Invalid(error) => Some(error),
            Self::Resolver { error, .. } => error.chain().next(),
            _ => None,
        }
    }
}

/// The key `did_url` names: a `did:key`'s own, or what `resolver` says.
///
/// # Errors
///
/// When it does not resolve.
pub async fn resolve(
    did_url: &str,
    resolver: Option<&dyn DidResolver>,
) -> Result<PublicKey, PortableError> {
    let method = did_url.to_owned();
    if did_url.starts_with("did:key:") {
        return resolve_did_key(did_url)
            .map_err(|error| PortableError::InvalidMethod { method, error });
    }
    let Some(resolver) = resolver else {
        return Err(PortableError::NoResolver { method });
    };
    match resolver.resolve(did_url).await {
        Ok(Some(key)) => Ok(key),
        Ok(None) => Err(PortableError::UnknownMethod { method }),
        Err(error) => Err(PortableError::Resolver { method, error }),
    }
}

/// Verify that `document` carries a proof made with a key under `did`: any
/// of its proofs, tried in order.
///
/// # Errors
///
/// When none is, with why the last one tried was not.
pub async fn verify_by(
    document: &Value,
    did: &str,
    resolver: Option<&dyn DidResolver>,
) -> Result<(), PortableError> {
    verified_by(document, did, resolver).await.map(drop)
}

/// [`verify_by`], returning what the proof that holds covers, which is
/// what is to be read of `document`: without its proofs, without a legacy
/// Linked Data `signature` the proof did not cover, and with the proof's own
/// `@context` when the proof restates one
/// ([`integrity::verified_by_integrity_proof`]). An `eddsa-jcs-2022`
/// proof's `@context` need only begin the document's, so what the document
/// adds after it is not signed, and could give the signed terms another
/// meaning to a JSON-LD reader.
///
/// # Errors
///
/// As [`verify_by`].
pub async fn verified_by(
    document: &Value,
    did: &str,
    resolver: Option<&dyn DidResolver>,
) -> Result<Value, PortableError> {
    verify_document(document, did, resolver, false).await
}

/// The most proofs on one document that are tried: each costs a
/// canonicalization and a hash of the whole document, and the document
/// comes from anyone who can reach an inbox.
pub(crate) const MAX_PROOFS: usize = 8;

/// What the proof by `did` covers, for a top-level document or, `embedded`,
/// for one verified as it stands inside its container, which keeps a legacy
/// Linked Data `signature` as part of what was signed.
async fn verify_document(
    document: &Value,
    did: &str,
    resolver: Option<&dyn DidResolver>,
    embedded: bool,
) -> Result<Value, PortableError> {
    let mut last = PortableError::NoProof;
    for (proof, _, method) in integrity::integrity_proofs(document, chrono::Utc::now().timestamp())
        .into_iter()
        .take(MAX_PROOFS)
    {
        if did_of(&method) != Some(did) {
            last = PortableError::ForeignMethod {
                method,
                did: did.to_owned(),
            };
            continue;
        }
        if embedded {
            tokio::task::yield_now().await;
        }
        let key = match resolve(&method, resolver).await {
            Ok(key) => key,
            Err(error) => {
                last = error;
                continue;
            }
        };
        let result = if embedded {
            integrity::verified_by_embedded_integrity_proof(document, &proof, &key)
        } else {
            integrity::verified_by_integrity_proof(document, &proof, &key)
        };
        match result {
            Ok(covered) => return Ok(covered),
            Err(error) => last = PortableError::Invalid(error),
        }
    }
    Err(last)
}

/// A portable document embedded in another, verified: where it is, as a
/// JSON Pointer, and what to read there instead.
#[derive(Debug)]
pub(crate) struct Covered {
    pointer: String,
    covered: Value,
}

/// Verify the proof of every embedded portable document independently, and
/// return each as its proof covers it, with its proofs as they came
/// ([`Verified::with_proofs_of`]), for [`read_as_covered`] to put in place
/// of what came.
pub(crate) async fn verify_embedded(
    document: &Value,
    root_did: Option<&str>,
    resolver: Option<&dyn DidResolver>,
) -> Result<Vec<Covered>, String> {
    let mut pending = vec![(document, String::new(), false, None)];
    let mut verified = 0;
    let mut covered = Vec::new();
    while let Some((value, pointer, embedded, key_owner)) = pending.pop() {
        match value {
            Value::Array(values) => pending.extend(
                values
                    .iter()
                    .enumerate()
                    .map(|(index, value)| (value, format!("{pointer}/{index}"), true, key_owner)),
            ),
            Value::Object(members) => {
                let mut owner = None;
                for name in ["id", "@id"] {
                    let Some(id) = members.get(name).and_then(Value::as_str) else {
                        continue;
                    };
                    if let Some((base, fragment)) = id.split_once('#')
                        && key_owner == Some(base)
                        && !fragment.is_empty()
                    {
                        continue;
                    }
                    let Some(uri) = ApUri::parse(id) else {
                        continue;
                    };
                    if embedded {
                        verified += 1;
                        if verified > 32 {
                            return Err("too many embedded portable proofs".into());
                        }
                        let read = verify_document(value, uri.did(), resolver, true)
                            .await
                            .map_err(|error| format!("embedded proof: {error}"))?;
                        covered.push(Covered {
                            pointer: pointer.clone(),
                            covered: Verified {
                                id: uri.clone(),
                                covered: read,
                            }
                            .with_proofs_of(value),
                        });
                    }
                    if embedded || root_did == Some(uri.did()) {
                        owner = Some(id);
                    }
                }
                for (name, child) in members {
                    if name == "@context" {
                        continue;
                    }
                    let key_owner = matches!(name.as_str(), "publicKey" | "assertionMethod")
                        .then_some(owner)
                        .flatten();
                    let escaped = name.replace('~', "~0").replace('/', "~1");
                    pending.push((child, format!("{pointer}/{escaped}"), true, key_owner));
                }
            }
            _ => {}
        }
    }
    Ok(covered)
}

/// Put each embedded portable document [`verify_embedded`] found in
/// `document` in place as its proof covers it, outermost first, so that one
/// embedded in another is put in place within it. One whose place
/// `document` does not have, such as a member of the proof a top-level
/// document is read without, is passed over.
pub(crate) fn read_as_covered(document: &mut Value, mut embedded: Vec<Covered>) {
    embedded.sort_by_key(|covered| covered.pointer.matches('/').count());
    for Covered { pointer, covered } in embedded {
        if let Some(place) = document.pointer_mut(&pointer) {
            *place = covered;
        }
    }
}

/// Verify a portable document: its `id` is an `ap` URI, a proof by the
/// `id`'s DID verifies, and an actor lists at least one gateway and nothing
/// else. Returns the `id`.
///
/// # Errors
///
/// When any of that does not hold.
pub async fn verify(
    document: &Value,
    resolver: Option<&dyn DidResolver>,
) -> Result<ApUri, PortableError> {
    verified(document, resolver)
        .await
        .map(|verified| verified.id)
}

/// A portable document [`verified`]: its `id`, and what its proof covers.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Verified {
    /// The document's `id`.
    pub id: ApUri,
    /// The document as the proof that holds covers it, which is what is to
    /// be read of it: without its proofs, and with the proof's own
    /// `@context` when the proof restates one ([`verified_by`]).
    pub covered: Value,
}

impl Verified {
    /// What the proof covers, with `document`'s proofs as they came: what
    /// to keep of a portable object and serve again, since it still
    /// verifies, without what the document added that no proof signs.
    #[must_use]
    pub fn with_proofs_of(&self, document: &Value) -> Value {
        let mut kept = self.covered.clone();
        if let (Some(members), Some(proof)) = (kept.as_object_mut(), document.get("proof")) {
            members.insert("proof".to_owned(), proof.clone());
        }
        kept
    }
}

/// [`verify`], returning with the `id` what the proof covers.
///
/// # Errors
///
/// As [`verify`].
pub async fn verified(
    document: &Value,
    resolver: Option<&dyn DidResolver>,
) -> Result<Verified, PortableError> {
    let id = document
        .get("id")
        .and_then(Value::as_str)
        .and_then(ApUri::parse)
        .ok_or(PortableError::NotPortable)?;
    if is_actor(document) {
        // Checked before the proof, which costs more: an actor with a list
        // that is not all gateways is refused whole, since leaving out what
        // is not one would change which gateway is its first.
        let listed = listed_gateways(document);
        if let Some(invalid) = listed
            .iter()
            .find(|gateway| gateway.as_str().is_none_or(|gateway| !is_gateway(gateway)))
        {
            return Err(PortableError::InvalidGateway(match invalid {
                Value::String(gateway) => gateway.clone(),
                other => other.to_string(),
            }));
        }
        if listed.is_empty() {
            return Err(PortableError::NoGateways);
        }
    }
    let covered = verified_by(document, id.did(), resolver).await?;
    Ok(Verified { id, covered })
}

/// The gateways an actor document lists, in order, as origins: without the
/// `/` of an empty path, which some gateways refuse. What is not a gateway
/// is left out; [`verify`] refuses an actor that lists one.
///
/// `gateways` is read as it is written, whether or not the document's
/// contexts map it: tootik's actors use it without the FEP-ef61 context, and
/// the proof covers the document as written.
#[must_use]
pub fn gateways(actor: &Value) -> Vec<String> {
    let mut gateways: Vec<String> = Vec::new();
    for gateway in listed_gateways(actor).into_iter().filter_map(Value::as_str) {
        let gateway = gateway.strip_suffix('/').unwrap_or(gateway);
        if is_gateway(gateway) && !gateways.iter().any(|seen| seen == gateway) {
            gateways.push(gateway.to_owned());
        }
    }
    gateways
}

fn listed_gateways(actor: &Value) -> Vec<&Value> {
    match actor.get("gateways") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(Value::Object(list)) => match list.get("@list") {
            Some(Value::Array(items)) => items.iter().collect(),
            _ => Vec::new(),
        },
        Some(item) => vec![item],
        None => Vec::new(),
    }
}

fn is_actor(document: &Value) -> bool {
    const ACTORS: [&str; 5] = ["Application", "Group", "Organization", "Person", "Service"];
    has_type(document, &ACTORS)
}

/// Whether `document`'s `type` is, or includes, one of `types`.
pub(crate) fn has_type(document: &Value, types: &[&str]) -> bool {
    match document.get("type") {
        Some(Value::String(kind)) => types.contains(&kind.as_str()),
        Some(Value::Array(kinds)) => kinds
            .iter()
            .filter_map(Value::as_str)
            .any(|kind| types.contains(&kind)),
        _ => false,
    }
}

/// Where a proof comes from: a key the server holds, or one it reaches
/// through a signing service or the user's device. What is signed is a whole
/// document, and what comes back is that document with its proof.
pub trait ProofSigner: Send + Sync + 'static {
    /// The DID URL of the key, which a proof names as its
    /// `verificationMethod`.
    fn verification_method(&self) -> &str;

    /// `document` with an integrity proof attached.
    fn prove<'a>(&'a self, document: &'a Value) -> BoxFuture<'a, Result<Value, crate::Error>>;
}

impl<S: ProofSigner + ?Sized> ProofSigner for Arc<S> {
    fn verification_method(&self) -> &str {
        (**self).verification_method()
    }

    fn prove<'a>(&'a self, document: &'a Value) -> BoxFuture<'a, Result<Value, crate::Error>> {
        (**self).prove(document)
    }
}

/// An Ed25519 key held in memory, signing as its `did:key`.
#[derive(Clone)]
pub struct Ed25519Signer {
    seed: [u8; 32],
    did: String,
    method: String,
}

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("did", &self.did)
            .finish_non_exhaustive()
    }
}

impl Ed25519Signer {
    /// A signer for the raw 32-byte seed `seed`.
    #[must_use]
    pub fn new(seed: [u8; 32]) -> Self {
        let did = did_key(&integrity::ed25519_public_key(&seed));
        let method = did_key_method(&did);
        Self { seed, did, method }
    }

    /// A signer with a fresh key.
    #[must_use]
    pub fn generate() -> Self {
        Self::new(integrity::generate_ed25519_seed(&mut rand_core::UnwrapErr(
            getrandom::SysRng,
        )))
    }

    /// A signer for a PKCS#8 PEM Ed25519 private key.
    ///
    /// # Errors
    ///
    /// When `pem` is not one.
    pub fn from_pem(pem: &str) -> Result<Self, crate::sig::Error> {
        let (seed, _) = integrity::parse_ed25519_key(pem)?;
        Ok(Self::new(seed))
    }

    /// The `did:key` the key is: the authority of the `ap` URIs it controls.
    #[must_use]
    pub fn did(&self) -> &str {
        &self.did
    }
}

impl ProofSigner for Ed25519Signer {
    fn verification_method(&self) -> &str {
        &self.method
    }

    fn prove<'a>(&'a self, document: &'a Value) -> BoxFuture<'a, Result<Value, crate::Error>> {
        Box::pin(async move {
            integrity::sign_object_integrity_proof(
                document,
                &self.method,
                &self.seed,
                chrono::Utc::now().timestamp(),
            )
            .map_err(crate::Error::from)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn actor(signer: &Ed25519Signer) -> Value {
        json!({
            "@context": [
                "https://www.w3.org/ns/activitystreams",
                "https://w3id.org/security/data-integrity/v1",
                "https://w3id.org/fep/ef61"
            ],
            "type": "Person",
            "id": format!("ap://{}/actor", signer.did()),
            "inbox": format!("ap://{}/actor/inbox", signer.did()),
            "gateways": ["https://server1.example"]
        })
    }

    #[tokio::test]
    async fn what_its_key_signed_is_authentic() {
        let signer = Ed25519Signer::generate();
        let signed = signer.prove(&actor(&signer)).await.unwrap();
        let id = verify(&signed, None).await.unwrap();
        assert_eq!(id.did(), signer.did());
        assert_eq!(gateways(&signed), ["https://server1.example"]);
    }

    #[tokio::test]
    async fn a_proof_that_verifies_is_found_among_ones_that_do_not() {
        let owner = Ed25519Signer::generate();
        let other = Ed25519Signer::generate();
        let unsigned = actor(&owner);
        let by_owner = owner.prove(&unsigned).await.unwrap();
        let by_other = other.prove(&unsigned).await.unwrap();
        let mut tampered = by_owner["proof"].clone();
        tampered["created"] = json!("2000-01-01T00:00:00Z");
        let mut signed = unsigned;
        signed["proof"] = json!([by_other["proof"], tampered, by_owner["proof"]]);
        assert_eq!(
            integrity::integrity_proofs(&signed, chrono::Utc::now().timestamp()).len(),
            3
        );

        let id = verify(&signed, None).await.unwrap();
        assert_eq!(id.did(), owner.did());

        signed["proof"] = json!([by_other["proof"], tampered]);
        assert!(matches!(
            verify(&signed, None).await,
            Err(PortableError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn another_key_does_not_vouch_for_it() {
        let owner = Ed25519Signer::generate();
        let other = Ed25519Signer::generate();
        let signed = other.prove(&actor(&owner)).await.unwrap();
        assert!(matches!(
            verify(&signed, None).await,
            Err(PortableError::ForeignMethod { .. })
        ));
    }

    #[tokio::test]
    async fn an_actor_lists_only_gateways() {
        let signer = Ed25519Signer::generate();
        let mut unsigned = actor(&signer);
        unsigned["gateways"] = json!(["https://server1.example/", "https://server2.example"]);
        let signed = signer.prove(&unsigned).await.unwrap();
        verify(&signed, None).await.unwrap();
        assert_eq!(
            gateways(&signed),
            ["https://server1.example", "https://server2.example"]
        );

        for listed in [
            json!(["https://server1.example", "https://server2.example/path"]),
            json!(["https://server1.example", 1]),
            json!("ap://did:key:z6Mk/actor"),
        ] {
            unsigned["gateways"] = listed;
            let signed = signer.prove(&unsigned).await.unwrap();
            assert!(matches!(
                verify(&signed, None).await,
                Err(PortableError::InvalidGateway(_))
            ));
        }
        unsigned["gateways"] = json!([]);
        let signed = signer.prove(&unsigned).await.unwrap();
        assert!(matches!(
            verify(&signed, None).await,
            Err(PortableError::NoGateways)
        ));
    }

    #[tokio::test]
    async fn a_changed_document_does_not_verify() {
        let signer = Ed25519Signer::generate();
        let mut signed = signer.prove(&actor(&signer)).await.unwrap();
        signed["gateways"] = json!(["https://attacker.example"]);
        assert!(matches!(
            verify(&signed, None).await,
            Err(PortableError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn an_actor_needs_a_gateway_and_a_proof() {
        let signer = Ed25519Signer::generate();
        let mut unsigned = actor(&signer);
        assert!(matches!(
            verify(&unsigned, None).await,
            Err(PortableError::NoProof)
        ));
        unsigned.as_object_mut().unwrap().remove("gateways");
        let signed = signer.prove(&unsigned).await.unwrap();
        assert!(matches!(
            verify(&signed, None).await,
            Err(PortableError::NoGateways)
        ));
        let https = json!({"id": "https://a.example/users/alice", "type": "Person"});
        assert!(matches!(
            verify(&https, None).await,
            Err(PortableError::NotPortable)
        ));
    }

    #[tokio::test]
    async fn other_methods_need_a_resolver() {
        struct Web(PublicKeyBytes);
        struct PublicKeyBytes([u8; 32]);
        impl DidResolver for Web {
            fn resolve<'a>(
                &'a self,
                did_url: &'a str,
            ) -> BoxFuture<'a, Result<Option<PublicKey>, crate::Error>> {
                let key = (did_url == "did:web:a.example#key")
                    .then(|| PublicKey::Ed25519(Box::new(self.0.0)));
                Box::pin(async move { Ok(key) })
            }
        }

        let seed = [9u8; 32];
        let public = integrity::ed25519_public_key(&seed);
        let document = json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": "ap://did:web:a.example/objects/1",
            "type": "Note"
        });
        let signed = integrity::sign_object_integrity_proof(
            &document,
            "did:web:a.example#key",
            &seed,
            chrono::Utc::now().timestamp(),
        )
        .unwrap();
        assert!(matches!(
            verify(&signed, None).await,
            Err(PortableError::NoResolver { .. }
                | PortableError::UnknownMethod { .. }
                | PortableError::Resolver { .. })
        ));
        let resolver = Web(PublicKeyBytes(public));
        verify(&signed, Some(&resolver)).await.unwrap();
    }
}

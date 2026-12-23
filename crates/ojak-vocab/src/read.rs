//! Reading documents written by other servers, and writing Ojak's own.

use alloc::{string::String, vec::Vec};
use core::fmt;
use serde::de::DeserializeOwned;

use crate::json::{FromJson, JsonError, ToJson};
use crate::loss::{self, Loss};
use serde_json::Value;

pub use ojak_jsonld::Registry;

/// A document read into a vocabulary type.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Read<T> {
    value: T,
    unresolved_contexts: Vec<String>,
    lost: Vec<Loss>,
}

impl<T> Read<T> {
    /// The value that was read.
    #[must_use]
    pub fn value(&self) -> &T {
        &self.value
    }

    /// The value that was read, by value.
    pub fn into_value(self) -> T {
        self.value
    }

    /// Context IRIs the document named that Ojak does not ship.
    ///
    /// Not an error, but what they define was not resolved: a key relying on
    /// them keeps the sender's spelling, so no field of Ojak's types reads
    /// it. Worth logging when a peer's documents read emptier than expected.
    #[must_use]
    pub fn unresolved_contexts(&self) -> &[String] {
        &self.unresolved_contexts
    }

    /// What the document said that the value does not: properties the
    /// vocabulary does not define, and values that were not the shape their
    /// property allows. Only [`read_reporting`] fills it.
    ///
    /// Not an error: reading is tolerant so that one odd property does not
    /// cost the whole object. Worth logging, and worth a look when a peer's
    /// documents read emptier than expected.
    #[must_use]
    pub fn lost(&self) -> &[Loss] {
        &self.lost
    }
}

/// Why a document could not be read.
#[derive(Debug)]
#[non_exhaustive]
pub enum ReadError {
    /// The document is not JSON-LD Ojak will process.
    JsonLd(ojak_jsonld::Error),
    /// The document was processed but is not the shape of the type asked for.
    Shape(serde_json::Error),
    /// The document was processed but is not a value of the type asked for.
    Value(JsonError),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JsonLd(error) => write!(f, "cannot process the document: {error}"),
            Self::Shape(error) => write!(f, "the document is not the expected shape: {error}"),
            Self::Value(error) => write!(f, "the document is not the expected type: {error}"),
        }
    }
}

impl core::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::JsonLd(error) => Some(error),
            Self::Shape(error) => Some(error),
            Self::Value(error) => Some(error),
        }
    }
}

/// Read a document from another server into a vocabulary type.
///
/// The document is normalised first, so it is read by what its keys mean
/// rather than how the sender spelled them: `"as:sensitive"`, a term aliased
/// to it, and `"sensitive"` all arrive in the same field, and a type written
/// with a prefix, such as `"fep:QuoteRequest"`, arrives as the type it names.
/// Only the contexts `registry` holds are resolved; nothing is fetched.
///
/// Verify signatures and proofs on `document` before reading it, not on the
/// value this returns. Normalising rewrites the document, and a signature
/// covers the bytes that were signed.
///
/// # Errors
///
/// [`ReadError::JsonLd`] when the document cannot be processed — it uses
/// `@graph`, `@included` or `@reverse`, or exceeds a processing limit — and
/// [`ReadError::Shape`] when it is not the shape of `T`.
pub fn read<T: DeserializeOwned>(
    registry: &Registry,
    document: &Value,
) -> Result<Read<T>, ReadError> {
    let processed = ojak_jsonld::normalize(registry, document).map_err(ReadError::JsonLd)?;
    let unresolved_contexts = processed.unresolved_contexts().to_vec();
    let mut normalized = processed.into_document();
    // The context is now Ojak's own, whatever the sender wrote. The types
    // carry their own and must not be handed this one.
    if let Value::Object(members) = &mut normalized {
        members.remove("@context");
    }
    let value = serde_json::from_value(normalized).map_err(ReadError::Shape)?;
    Ok(Read {
        value,
        unresolved_contexts,
        lost: Vec::new(),
    })
}

/// [`read`], and say what the value did not keep: see [`Read::lost`].
///
/// # Errors
///
/// As [`read`].
pub fn read_reporting<T: FromJson + ToJson>(
    registry: &Registry,
    document: &Value,
) -> Result<Read<T>, ReadError> {
    let processed = ojak_jsonld::normalize(registry, document).map_err(ReadError::JsonLd)?;
    let unresolved_contexts = processed.unresolved_contexts().to_vec();
    let mut normalized = processed.into_document();
    if let Value::Object(members) = &mut normalized {
        members.remove("@context");
    }
    let value = T::from_json(&normalized).map_err(ReadError::Value)?;
    let lost = loss::losses(&normalized, &value.to_json());
    Ok(Read {
        value,
        unresolved_contexts,
        lost,
    })
}

/// Write a vocabulary value as a document: in Ojak's spelling, under Ojak's
/// context.
///
/// This is the counterpart of [`read`], and only for the top of a document.
/// A value's own [`ToJson`] writes no `@context`, because an object embedded
/// in another takes its context from the document around it.
#[must_use]
pub fn write<T: ToJson>(value: &T) -> Value {
    let mut document = value.to_json();
    if let Value::Object(members) = &mut document {
        members.insert("@context".into(), ojak_jsonld::ojak_context());
    }
    document
}

/// Write a vocabulary value as a document under `context` rather than
/// Ojak's: the plain ActivityStreams context, say, which is what Mastodon
/// writes its activities under. `@context` comes first, wherever a map that
/// keeps its keys in order writes them.
#[must_use]
pub fn write_with_context<T: ToJson>(value: &T, context: Value) -> Value {
    let mut document = serde_json::Map::new();
    document.insert("@context".into(), context);
    if let Value::Object(members) = value.to_json() {
        document.extend(members);
    }
    Value::Object(document)
}

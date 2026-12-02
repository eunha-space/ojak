//! The Activity Vocabulary, for Ojak.
#![no_std]
#![warn(missing_docs)]
//!
//! Every ActivityStreams type and the extensions the fediverse uses, from
//! Fedify's vocabulary schemas and Ojak's own additions to them (see
//! `schemas/` and `extensions/`), generated and exported here: [`Note`],
//! [`Follow`], [`AnyObject`].
//!
//! Where a property may take several types, its value is an enum of them,
//! such as [`AnyObject`] or [`LinkOrObject`], with an `Iri` variant for a
//! reference and an `Other` variant for anything no schema describes. These
//! enums are `#[non_exhaustive]`: the vocabulary grows, and a type it gains
//! is a new variant.
//!
//! A document is read by what it means: [`read`] normalises it over the
//! contexts Ojak ships and reads it into a type, and [`read_reporting`] says
//! what the type did not keep. [`write()`] writes a value in Ojak's spelling,
//! under Ojak's context.
//!
//! This crate models protocol data only. It does not fetch, store, deliver,
//! or decide anything.

extern crate alloc;

use alloc::boxed::Box;
use iri_string::types::IriString;
use serde::{Deserialize, Serialize};

#[doc(hidden)]
pub mod generated;
pub mod json;
pub mod loss;
pub mod meaning;
mod read;

pub use generated::*;
pub use loss::Loss;
pub use read::{Read, ReadError, Registry, read, read_reporting, write, write_with_context};

/// The canonical Activity Streams JSON-LD context URL.
pub const ACTIVITYSTREAMS_CONTEXT: &str = "https://www.w3.org/ns/activitystreams";

/// The special collection addressing every actor (public posts).
pub const ACTIVITYSTREAMS_PUBLIC: &str = "https://www.w3.org/ns/activitystreams#Public";

/// Whether `iri` names the public collection, in any of the spellings
/// compaction leaves it in: in full, as `as:Public`, or as `Public`.
/// Mastodon's `ActivityPub::TagManager#public_collection?`.
#[must_use]
pub fn is_public_collection(iri: &str) -> bool {
    matches!(iri, ACTIVITYSTREAMS_PUBLIC | "as:Public" | "Public")
}

/// An absolute ActivityPub/ActivityStreams identifier.
pub type Iri = IriString;

/// A value that is either an object's IRI or the object itself.
///
/// ActivityStreams properties can hold either, and Ojak keeps the two
/// apart rather than dereferencing.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Reference<T> {
    /// The object's IRI, which names it without saying what it is.
    Id(Iri),
    /// The object itself.
    Object(Box<T>),
}

impl<T> Reference<T> {
    /// A reference by IRI.
    #[must_use]
    pub fn id(id: Iri) -> Self {
        Self::Id(id)
    }

    /// The object itself, boxed.
    #[must_use]
    pub fn object(object: T) -> Self {
        Self::Object(Box::new(object))
    }
}

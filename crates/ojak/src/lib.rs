//! Ojak: an ActivityPub application framework.
//!
//! The application owns its data, and Ojak does the protocol around it; see
//! *docs/guide/concepts.md*. It has the guarded HTTP client every
//! outgoing request goes through ([`client`]), signatures and proofs
//! ([`sig`]), delivery of activities through a queue the application
//! provides ([`deliverer`]), fetching documents from other servers
//! ([`fetch`]), the JSON-LD contexts a Linked Data Signature is checked
//! over when ojak does not ship them ([`contexts`]), the key-value store
//! Ojak keeps its caches in ([`kv`]), the bounds on what a sender can
//! inflate in an activity or object ([`limits`]),
//! serving actors, objects, collections, WebFinger and NodeInfo and
//! receiving activities ([`federation`]), portable objects (FEP-ef61) at
//! gateways ([`portable`]), and finding an actor by its handle
//! ([`webfinger`]).

#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_debug_implementations, missing_docs)]

extern crate alloc;

mod backend_error;
pub mod client;
pub mod contexts;
pub mod deliverer;
mod error;
pub use error::Error;
pub mod federation;
pub mod fetch;
pub mod kv;
pub mod limits;
pub mod origin;
pub mod portable;
pub mod queue;
pub mod synchronization;
/// `http`, whose requests and responses [`federation::Federation`] handles.
pub use http;
pub use ojak_jsonld as jsonld;
pub use ojak_sig as sig;
pub use ojak_vocab as vocab;
/// `serde_json`, whose [`Value`](serde_json::Value) documents are.
pub use serde_json;
/// `url`, whose [`Url`](url::Url) IRIs that are fetched or served are.
pub use url;
mod template;
#[cfg(feature = "testing")]
pub mod testing;
pub mod webfinger;

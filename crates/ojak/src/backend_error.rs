//! The error a store or queue backend fails with, shared by [`KvError`]
//! and [`QueueError`].
//!
//! [`KvError`]: crate::kv::KvError
//! [`QueueError`]: crate::queue::QueueError

macro_rules! backend_error {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        ///
        /// Made from a message ([`new`](Self::new)) or from the backend's own
        /// error ([`from_source`](Self::from_source)), which it then reads as
        /// and which [`downcast_ref`](Self::downcast_ref) gives back.
        #[derive(Clone, Debug)]
        pub struct $name(Repr);

        impl $name {
            /// A failure described by `message`.
            #[must_use]
            pub fn new(message: impl Into<String>) -> Self {
                Self(Repr::Message(message.into()))
            }

            /// A failure the backend's own `error` describes: it displays as
            /// `error` does, and its [`source`](std::error::Error::source) is
            /// `error`'s.
            #[must_use]
            pub fn from_source(error: impl std::error::Error + Send + Sync + 'static) -> Self {
                Self(Repr::Source(std::sync::Arc::new(error)))
            }

            /// The backend's own error, if it was made from one of type `T`.
            #[must_use]
            pub fn downcast_ref<T: std::error::Error + 'static>(&self) -> Option<&T> {
                match &self.0 {
                    Repr::Message(_) => None,
                    Repr::Source(error) => error.downcast_ref(),
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match &self.0 {
                    Repr::Message(message) => f.write_str(message),
                    Repr::Source(error) => std::fmt::Display::fmt(error, f),
                }
            }
        }

        impl std::error::Error for $name {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                match &self.0 {
                    Repr::Message(_) => None,
                    Repr::Source(error) => error.source(),
                }
            }
        }

        /// Equal when they display the same.
        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.to_string() == other.to_string()
            }
        }

        impl Eq for $name {}
    };
}

pub(crate) use backend_error;

#[derive(Clone, Debug)]
pub(crate) enum Repr {
    Message(String),
    Source(std::sync::Arc<dyn std::error::Error + Send + Sync>),
}

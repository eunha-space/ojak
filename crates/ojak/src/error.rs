//! [`Error`]: what an application's callback fails with, and whether doing
//! it again could help.

use std::error::Error as StdError;
use std::fmt;

type Boxed = Box<dyn StdError + Send + Sync + 'static>;

/// What a callback failed with: any error, kept with its sources so that it
/// can be looked into ([`Error::downcast_ref`], [`Error::chain`]), and
/// whether trying again could help ([`Error::is_permanent`]).
///
/// Any `std::error::Error` converts into one with `?`, and so does an
/// `anyhow::Error`, a `String` or a `&str`. One of ojak's own that says
/// whether trying again could help is taken at its word: a
/// [`FetchError`](crate::fetch::FetchError) for a 404 becomes a permanent
/// error, unless [`Error::retryable`] says otherwise. That is so of the error
/// itself, not of one that an error of the application's, or an
/// `anyhow::Error`, was caused by. An application whose error type is not a
/// `std::error::Error` gives it a `From` impl of its own:
///
/// ~~~~ rust
/// # use std::fmt;
/// #[derive(Debug)]
/// enum AppError { NotFound, Database(String) }
/// # impl fmt::Display for AppError {
/// #     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") }
/// # }
/// impl From<AppError> for ojak::Error {
///     fn from(error: AppError) -> Self {
///         match error {
///             AppError::NotFound => Self::msg(error).permanent(),
///             AppError::Database(_) => Self::msg(error),
///         }
///     }
/// }
/// ~~~~
///
/// Like `anyhow::Error`, it is not a `std::error::Error` itself, which is
/// what lets every one of those convert into it. [`Error::into_boxed`]
/// gives one back.
pub struct Error {
    inner: Boxed,
    permanent: bool,
}

/// Whether `error` is one of ojak's own that says trying again cannot help.
fn says_permanent(error: &(dyn StdError + Send + Sync + 'static)) -> bool {
    use crate::{deliverer::DeliveryError, fetch::FetchError, webfinger::ResolveError};

    if let Some(error) = error.downcast_ref::<FetchError>() {
        return error.is_permanent();
    }
    if let Some(error) = error.downcast_ref::<ResolveError>() {
        return error.is_permanent();
    }
    error
        .downcast_ref::<DeliveryError>()
        .is_some_and(DeliveryError::is_permanent)
}

/// An error made from a message alone.
struct Message(String);

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl StdError for Message {}

impl Error {
    /// `error`, to be tried again unless it is one of ojak's own that says
    /// it is permanent.
    pub fn new(error: impl StdError + Send + Sync + 'static) -> Self {
        Self::from_boxed(Box::new(error))
    }

    /// An error that says only `message`.
    pub fn msg(message: impl fmt::Display) -> Self {
        Self::from_boxed(Box::new(Message(message.to_string())))
    }

    /// `error`, already boxed.
    #[must_use]
    pub fn from_boxed(error: Boxed) -> Self {
        let permanent = says_permanent(&*error);
        Self {
            inner: error,
            permanent,
        }
    }

    /// The same error, marked as one that trying again will not mend: the
    /// same activity will fail the same way. An inbox worker fails its job
    /// at once instead of retrying it, and an inbox answering inside the
    /// request accepts the activity rather than asking its sender to send
    /// it again.
    #[must_use]
    pub fn permanent(mut self) -> Self {
        self.permanent = true;
        self
    }

    /// The same error, marked as one that may pass: undoes
    /// [`Error::permanent`], and what one of ojak's own errors says of
    /// itself.
    #[must_use]
    pub fn retryable(mut self) -> Self {
        self.permanent = false;
        self
    }

    /// Whether trying again will not mend it ([`Error::permanent`]).
    #[must_use]
    pub fn is_permanent(&self) -> bool {
        self.permanent
    }

    /// This error, then what caused it, and so on.
    pub fn chain(&self) -> impl Iterator<Item = &(dyn StdError + 'static)> {
        let mut next: Option<&(dyn StdError + 'static)> = Some(&*self.inner);
        std::iter::from_fn(move || {
            let current = next?;
            next = current.source();
            Some(current)
        })
    }

    /// The first error in [`Error::chain`] that is a `T`.
    #[must_use]
    pub fn downcast_ref<T: StdError + 'static>(&self) -> Option<&T> {
        self.chain().find_map(<dyn StdError>::downcast_ref)
    }

    /// The error itself, boxed.
    #[must_use]
    pub fn into_boxed(self) -> Boxed {
        self.inner
    }
}

/// Whatever a `Box<dyn std::error::Error>` is made from: any error, an
/// `anyhow::Error`, a `String` or a `&str`.
impl<E: Into<Boxed>> From<E> for Error {
    fn from(error: E) -> Self {
        Self::from_boxed(error.into())
    }
}

impl AsRef<dyn StdError + Send + Sync + 'static> for Error {
    fn as_ref(&self) -> &(dyn StdError + Send + Sync + 'static) {
        &*self.inner
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.permanent {
            write!(f, "permanent: ")?;
        }
        fmt::Debug::fmt(&self.inner, f)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.inner, f)?;
        if f.alternate() {
            // Many errors already end with what their cause says.
            let mut said = self.inner.to_string();
            for source in self.chain().skip(1) {
                let source = source.to_string();
                if !said.ends_with(&source) {
                    write!(f, ": {source}")?;
                    said = source;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Outer(std::io::Error);
    impl fmt::Display for Outer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("outer")
        }
    }
    impl StdError for Outer {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn its_causes_can_be_looked_into() {
        let error = Error::from(Outer(std::io::Error::other("inner")));
        assert!(!error.is_permanent());
        assert_eq!(format!("{error:#}"), "outer: inner");
        assert!(error.downcast_ref::<std::io::Error>().is_some());
        assert!(error.permanent().is_permanent());
    }

    #[test]
    fn ojaks_own_errors_say_whether_to_try_again() {
        use crate::fetch::FetchError;

        let gone = Error::from(FetchError::Status(410));
        assert!(gone.is_permanent());
        assert!(!gone.retryable().is_permanent());
        assert!(!Error::from(FetchError::Status(503)).is_permanent());
        assert!(!Error::from(Outer(std::io::Error::other("inner"))).is_permanent());
    }

    #[test]
    fn a_cause_already_told_is_not_told_twice() {
        let refused = crate::client::RequestError::Refused("10.0.0.1".into());
        let error = Error::from(crate::fetch::FetchError::Request(refused));
        assert_eq!(format!("{error:#}"), "refused: 10.0.0.1");
    }

    #[test]
    fn anyhow_errors_keep_their_causes() {
        let error =
            Error::from(anyhow::Error::new(std::io::Error::other("inner")).context("outer"));
        assert_eq!(error.to_string(), "outer");
        assert!(error.downcast_ref::<std::io::Error>().is_some());
    }
}

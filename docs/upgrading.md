Upgrading
=========

What an application has to change for a release that breaks it.


From 0.1 to 0.2
---------------

 -  *Callbacks return `Result<_, ojak::Error>`*, where they could return any
    error that converts into one.  `?` still converts it.  Drop the
    annotations closures needed, `Ok::<_, AppError>(…)`, and the last type
    argument of `.on::<Follow, _, _, _>`.  A function that returns another
    error type needs a closure around it:
    `|ctx, id| async move { Ok(load(ctx, id).await?) }`.
 -  *`.signed_fetch` takes a `SignedFetch`*, not four arguments:
    `SignedFetch::new(fetcher, kv).key_ttl(ttl).key(key)`.  `fetcher_for`,
    `kv_for`, `known_key` and `key_fetched` are its methods, no longer the
    builder's.
 -  *What there can be only one of cannot be given twice.*  A second `handle`,
    `nodeinfo`, `on_error` or the like, or a second guard for one kind, used to
    replace the first and now fails `build()`.
 -  *Some errors are permanent by themselves.*  A listener that fails with a
    `FetchError` for a 404 is not run again; see
    [Errors are the application's](./guide/concepts.md#errors-are-the-application-s).
    `ojak::Error::retryable` keeps the old way.
 -  *Errors carry their causes rather than their text.*
     -  `FetchError::Signing` and `DeliveryError::Signing` hold an
        `ojak::sig::Error`.  What they also stood for has variants of its own:
        `InvalidHeader`, `NoKey`, `NoTarget` and `BlindRecipients`.
     -  `FetchError::Redirect` holds a `RedirectError`, and
        `FetchError::Portable` a `GatewayError` for each gateway.  A body that
        is not JSON is `FetchError::Json`, no longer `Invalid`, and an owner
        that is not authentic is `Owner`.
     -  `PortableError::Unresolved` is `InvalidMethod`, `NoResolver`,
        `UnknownMethod` or `Resolver`.
     -  `lrdd_template` fails with a `HostMetaError`.
 -  *`SenderKeys::key`, `DidResolver` and `ProofSigner` fail with
    `ojak::Error`*, not a `QueueError` or a `ResolverError`.  A permanent one
    ends the delivery.
 -  *`Deliverer::send` and its like fail with a `SendError`*, and
    `redact_blind_recipients` with `BlindRecipientsSigned`.
 -  *`KnownKey` holds a `PublishedKey`*, RSA or Ed25519: make one with
    `KnownKey::rsa` or `KnownKey::ed25519`.

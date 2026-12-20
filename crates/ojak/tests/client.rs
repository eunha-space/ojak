//! The guarded client against real servers on the loopback interface: the
//! proxies it uses, and the redirects it follows.
//!
//! One test sets proxy environment variables, which every other test in a
//! binary would see, so these have a binary of their own, and every client
//! built here either names its proxy or names none, neither of which reads
//! the environment.

use ojak::client::{Client, ClientConfig, RequestError};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

/// A stand-in for a forward proxy on the loopback interface: it answers
/// every request `200 ok` and records each request's first line.
async fn proxy() -> (Url, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let recording = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let recording = recording.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0; 4096];
                let mut read = 0;
                while !buffer[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buffer[read..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => read += n,
                    }
                }
                let head = String::from_utf8_lossy(&buffer[..read]);
                let line = head.lines().next().unwrap_or_default().to_owned();
                recording.lock().unwrap().push(line);
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (Url::parse(&format!("http://{address}")).unwrap(), seen)
}

/// A proxy resolves names itself, so a proxy from the environment would take
/// a name that resolves only to a private address past the guard. The
/// client never reads one.
#[tokio::test]
async fn a_proxy_from_the_environment_is_not_used() {
    let (url, seen) = proxy().await;
    // SAFETY: no other test in this binary reads the environment.
    unsafe {
        for name in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "ALL_PROXY"] {
            std::env::set_var(name, url.as_str());
        }
        std::env::remove_var("NO_PROXY");
        std::env::remove_var("no_proxy");
    }
    let client = Client::new(ClientConfig::default()).unwrap();

    // `localhost` resolves to loopback, which the guard refuses; through the
    // proxy it would have been fetched.
    let error = client
        .get(
            &Url::parse("http://localhost:9/").unwrap(),
            http::HeaderMap::new(),
        )
        .await
        .unwrap_err();

    assert!(matches!(error, RequestError::Refused(_)), "{error}");
    assert!(seen.lock().unwrap().is_empty(), "the proxy was asked");
}

/// A proxy the application names is used, and what it is asked for is not
/// resolved by the client, as `ClientConfig::proxy` warns.
#[tokio::test]
async fn a_named_proxy_is_used() {
    let (url, seen) = proxy().await;
    let client = Client::new(ClientConfig {
        allow_private: vec!["127.0.0.0/8".parse().unwrap()],
        proxy: Some(url),
        ..ClientConfig::default()
    })
    .unwrap();

    let response = client
        .get(
            &Url::parse("http://proxied.invalid/actor").unwrap(),
            http::HeaderMap::new(),
        )
        .await
        .unwrap();

    assert_eq!(response.status, 200);
    assert_eq!(
        *seen.lock().unwrap(),
        ["GET http://proxied.invalid/actor HTTP/1.1"]
    );
}

/// A server that redirects to a URL with credentials in it is refused, as
/// such a URL is refused when it is asked for, and what the error says
/// leaves the credentials out.
#[tokio::test]
async fn a_redirect_to_a_url_carrying_credentials_is_refused() {
    use axum::Router;
    use axum::response::Redirect;
    use axum::routing::get;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let target = format!("http://user:secret@{address}/target");
    let app = Router::new()
        .route(
            "/hop",
            get(move || async move { Redirect::temporary(&target) }),
        )
        .route("/target", get(|| async { "reached" }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = Client::new(ClientConfig {
        allow_private: vec!["127.0.0.0/8".parse().unwrap()],
        ..ClientConfig::default()
    })
    .unwrap();

    let error = client
        .get(
            &Url::parse(&format!("http://{address}/hop")).unwrap(),
            http::HeaderMap::new(),
        )
        .await
        .unwrap_err();

    let RequestError::Refused(why) = &error else {
        panic!("{error}");
    };
    assert!(!why.contains("secret"), "{why}");
}

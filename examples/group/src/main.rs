//! Run the group.
//!
//! Configured by environment variables:
//!
//!  -  `GROUP_ORIGIN`: where the group is reachable, such as
//!     `https://group.example`.
//!  -  `GROUP_NAME`: its username; `group` by default.
//!  -  `GROUP_KEY` and `GROUP_PUBLIC_KEY`: the files its RSA key pair is in,
//!     as `openssl genpkey -algorithm RSA` and `openssl pkey -pubout` write
//!     them.
//!  -  `GROUP_LISTEN`: the address to listen on; `127.0.0.1:8080` by default.

use ojak_example_group::{Config, Group, router};
use std::env;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let need = |name: &str| env::var(name).map_err(|_| format!("set {name}"));
    let group = Group::new(Config {
        origin: need("GROUP_ORIGIN")?.parse()?,
        name: env::var("GROUP_NAME").unwrap_or_else(|_| "group".to_owned()),
        private_key_pem: std::fs::read_to_string(need("GROUP_KEY")?)?,
        public_key_pem: std::fs::read_to_string(need("GROUP_PUBLIC_KEY")?)?,
        client: ojak::client::ClientConfig::default(),
    })?;
    let stop = || async {
        let _ = tokio::signal::ctrl_c().await;
    };

    // Three loops, each finishing what it has in hand before it stops: the
    // server, what runs the listeners, and what sends deliveries.
    let listen = env::var("GROUP_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    let worker = group.worker();
    let (served, (), ()) = tokio::join!(
        async {
            axum::serve(listener, router(group.clone()))
                .with_graceful_shutdown(stop())
                .await
        },
        worker.run_until(stop()),
        group.deliverer.run_until(stop()),
    );
    served?;
    Ok(())
}

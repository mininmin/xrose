//! Xrose core: everything that is not UI.
//!
//! The crate is organised around a UI-agnostic [`model::AppModel`] (user intent),
//! a [`core::CoreManager`] (binaries + process lifecycle) and two
//! [`adapters::CoreAdapter`] implementations that compile the model into the
//! very different wire formats of Xray and sing-box.

pub mod adapters;
pub mod bundled;
pub mod config_import;
pub mod core;
pub mod diagnostics;
pub mod dns;
pub mod error;
pub mod failed_connections;
pub mod flow;
pub mod mcp;
pub mod mesh;
pub mod model;
pub mod paths;
pub mod privacy;
pub mod route;
pub mod runtime;
pub mod service;
pub mod settings;
pub mod storage;
pub mod subscription;
pub mod system;
pub mod tailremote;
pub mod tasks;
pub mod trace;
pub mod traffic_statistics;
pub mod updates;
pub mod util;

pub use error::{Error, Result};
pub use model::AppModel;
pub use service::AppService;
pub use settings::Settings;

/// Returns the `ring`-backed `rustls` crypto provider.
#[allow(deprecated)]
pub(crate) fn ring_crypto_provider() -> tokio_rustls::rustls::crypto::CryptoProvider {
    tokio_rustls::rustls::crypto::ring::default_provider()
}

/// Ensures the process-wide `rustls` crypto provider defaults to `ring`.
pub(crate) fn install_rustls_ring_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = ring_crypto_provider().install_default();
    });
}

/// Returns a `reqwest::ClientBuilder` after installing `ring` as the default `rustls` provider.
pub(crate) fn http_client_builder() -> reqwest::ClientBuilder {
    install_rustls_ring_provider();
    reqwest::Client::builder()
}

//! `netbox-rwhoisd` — RFC 2167 referral whois server backed by `NetBox` IPAM.
//!
//! See `CLAUDE.md` at the repo root for project goals and conventions.

mod cache;
mod config;
mod error;
mod handler;
mod netbox;

pub use error::{Error, Result};

use rwhois::Server;
use tracing_subscriber::EnvFilter;

use crate::cache::CachedSource;
use crate::handler::{NetboxQueryHandler, StaticSchemaProvider, StaticSoaProvider};
use crate::netbox::NetboxApiSource;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cfg = match config::from_env_or_exit() {
        Ok(cfg) => cfg,
        Err(code) => return code,
    };

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_new(&cfg.log_filter).unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(true)
        .init();

    if let Err(err) = run(cfg).await {
        tracing::error!(error = %err, "fatal");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

async fn run(cfg: config::Config) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let nb = netbox_client::NetboxClient::new(&cfg.netbox_url, &cfg.netbox_token)?;
    let source = CachedSource::new(NetboxApiSource::new(nb), cfg.cache_ttl);
    let handler = NetboxQueryHandler::new(source);

    let auth_area = "netbox".to_owned();
    let server = Server::builder()
        .hostname(cfg.hostname.clone())
        .idle_timeout(cfg.idle_timeout)
        .max_connections(cfg.max_connections)
        .query_handler(handler)
        .schema_provider(StaticSchemaProvider)
        .soa_provider(StaticSoaProvider {
            auth_area,
            hostname: cfg.hostname.clone(),
        })
        .bind(cfg.bind)
        .await?;

    tracing::info!(addr = %server.local_addr()?, "netbox-rwhoisd ready");

    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("shutdown requested");
    };
    server.serve_with_shutdown(shutdown).await?;
    Ok(())
}

use std::sync::Arc;

use clap::Parser;
use yuan_xmpp_server::{c2s, db, router::ServerState, ws};
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[command(
    name = "yuan-xmpp-server",
    version,
    about = "Pure-Rust Enterprise Zero-Trust XMPP Server backed by PostgreSQL 19.0 (hufu + daguanjiu + heichiyuan)"
)]
struct Args {
    /// PostgreSQL 19.0 connection URL
    #[arg(long, env = "YUAN_PG_URL", default_value = "postgres://yuan:yuan_local_dev@127.0.0.1:5432/yuan_xmpp_test")]
    pg_url: String,

    /// XMPP C2S TCP bind address
    #[arg(long, default_value = "127.0.0.1:5222")]
    c2s_bind: String,

    /// Optional RFC 7395 XMPP-over-WebSocket & /healthz HTTP bind address
    #[arg(long, default_value = "127.0.0.1:5280")]
    ws_bind: String,

    /// XMPP server domain
    #[arg(long, default_value = "island.tw")]
    domain: String,

    /// Initialize database schema (migrations/001_init.sql) and continue (or exit if --init-only)
    #[arg(long)]
    init_db: bool,

    /// Exit right after --init-db finishes
    #[arg(long)]
    init_only: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let client = db::connect_pg(&args.pg_url).await?;

    if args.init_db {
        db::init_db(&client).await?;
        tracing::info!("PostgreSQL 19.0 zero-trust schema initialized");
        if args.init_only {
            return Ok(());
        }
    }

    let state = Arc::new(ServerState::new(args.domain.clone(), Arc::new(client)));

    let c2s_listener = TcpListener::bind(&args.c2s_bind).await?;
    let ws_listener = TcpListener::bind(&args.ws_bind).await?;
    tracing::info!(
        "yuan-xmpp-server listening: C2S={} WS={} domain={}",
        args.c2s_bind,
        args.ws_bind,
        args.domain
    );

    let c2s_state = Arc::clone(&state);
    let ws_state = Arc::clone(&state);

    tokio::try_join!(
        c2s::run_c2s_listener(c2s_listener, c2s_state),
        ws::run_ws_listener(ws_listener, ws_state),
    )?;
    Ok(())
}

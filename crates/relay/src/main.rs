//! `dlm-relay`: run a Detectline Messenger relay.

use clap::Parser;
use dlm_relay::{Limits, Relay, Server};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

/// In-memory relay for Detectline Messenger. Stores nothing on disk and logs nothing about users.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Address to listen on. Put a TLS reverse proxy in front of it in production.
    #[arg(long, default_value = "127.0.0.1:7700")]
    listen: String,

    /// Also serve the relay as a Tor onion service, with its keys kept in this folder so the
    /// .onion address stays the same.
    #[arg(long)]
    onion_dir: Option<std::path::PathBuf>,

    /// Serve only the onion service; don't listen on TCP.
    #[arg(long, requires = "onion_dir")]
    onion_only: bool,

    /// Hours an undelivered message is kept before it's deleted.
    #[arg(long, default_value_t = 72)]
    mailbox_ttl_hours: u64,

    /// The most undelivered messages kept per account.
    #[arg(long, default_value_t = 1000)]
    mailbox_max: usize,

    /// Print aggregate counts (connections, accounts, queued messages) every N minutes. 0 is off.
    #[arg(long, default_value_t = 0)]
    stats_minutes: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let limits = Limits {
        mailbox_ttl: Duration::from_secs(args.mailbox_ttl_hours * 3600),
        mailbox_max: args.mailbox_max,
        ..Limits::default()
    };
    let relay = Arc::new(Relay::new(limits));
    let server = Server::new(relay.clone());
    if let Some(dir) = &args.onion_dir {
        println!("dlm-relay starting the onion service (this can take a minute)...");
        let address = dlm_relay::onion::serve_onion(server.clone(), dir).await?;
        println!("dlm-relay onion address: ws://{address} (memory only, no logs)");
    }
    let tcp = if args.onion_only {
        None
    } else {
        let listener = TcpListener::bind(&args.listen).await?;
        println!(
            "dlm-relay listening on {} (memory only, no logs)",
            listener.local_addr()?
        );
        Some(listener)
    };

    if args.stats_minutes > 0 {
        let stats = relay.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(args.stats_minutes * 60));
            tick.tick().await;
            loop {
                tick.tick().await;
                let (online, accounts, queued) = stats.counts();
                println!("online {online}, bundles {accounts}, queued {queued}");
            }
        });
    }

    let serving = async move {
        match tcp {
            Some(listener) => server.serve_tcp(listener).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        result = serving => result?,
        _ = tokio::signal::ctrl_c() => println!("dlm-relay stopped; everything in memory is gone"),
    }
    Ok(())
}

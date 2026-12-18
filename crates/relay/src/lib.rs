//! `dlm-relay`: the relay server for Detectline Messenger.
//!
//! The relay passes end-to-end encrypted envelopes between accounts. It keeps everything in memory,
//! never reads the peer address of a connection, and logs nothing about who talks to whom.

mod conn;
pub mod state;

pub use state::{Limits, Relay};

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// The most connections served at once; more wait in the listen backlog.
pub const MAX_CONNECTIONS: usize = 4096;

/// Accepts connections on `listener` until the task is dropped.
pub async fn serve(listener: TcpListener, relay: Arc<Relay>) -> std::io::Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let next_conn = Arc::new(AtomicU64::new(1));

    let sweeper = relay.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            sweeper.sweep();
        }
    });

    loop {
        let permit = slots
            .clone()
            .acquire_owned()
            .await
            .expect("semaphore is never closed");
        // The peer address is dropped on purpose: the relay never looks at it.
        let (stream, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => continue,
        };
        let _ = stream.set_nodelay(true);
        let relay = relay.clone();
        let conn_id = next_conn.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            conn::handle(stream, relay, conn_id).await;
            drop(permit);
        });
    }
}

//! `dlm-relay`: the relay server for Detectline Messenger.

pub mod blobs;
mod conn;
pub mod onion;
pub mod state;

pub use state::{Limits, Relay};

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

pub const MAX_CONNECTIONS: usize = 4096;

#[derive(Clone)]
pub struct Server {
    relay: Arc<Relay>,
    slots: Arc<Semaphore>,
    next_conn: Arc<AtomicU64>,
}

impl Server {
    pub fn new(relay: Arc<Relay>) -> Self {
        let sweeper = relay.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                sweeper.sweep();
                sweeper.blobs.sweep();
            }
        });
        Self {
            relay,
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            next_conn: Arc::new(AtomicU64::new(1)),
        }
    }

    pub async fn accept<S>(&self, stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let permit = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .expect("semaphore is never closed");
        let relay = self.relay.clone();
        let conn_id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            conn::handle(stream, relay, conn_id).await;
            drop(permit);
        });
    }

    pub async fn serve_tcp(&self, listener: TcpListener) -> std::io::Result<()> {
        loop {
            // The peer address is dropped on purpose: the relay never looks at it.
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            self.accept(stream).await;
        }
    }
}

pub async fn serve(listener: TcpListener, relay: Arc<Relay>) -> std::io::Result<()> {
    Server::new(relay).serve_tcp(listener).await
}

//! `dlm-nym`: a local SOCKS5 proxy whose connections leave through the Nym mixnet.

use clap::Parser;
use nym_smolmix::Tunnel;
use rand::Rng;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Local SOCKS5 bridge into the Nym mixnet. Point `dlm --nym` (or any SOCKS5 client) at it.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Where to listen. Keep it on localhost.
    #[arg(long, default_value = "127.0.0.1:1090")]
    listen: SocketAddr,

    /// DNS server queried through the mixnet for host names.
    #[arg(long, default_value = "9.9.9.9:53")]
    dns: SocketAddr,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    if !args.listen.ip().is_loopback() {
        anyhow::bail!(
            "listen on a loopback address only; anyone who can reach the bridge can use it"
        );
    }
    println!("dlm-nym joining the Nym mixnet (this can take a while)...");
    let tunnel = Arc::new(Tunnel::new().await?);
    let listener = TcpListener::bind(args.listen).await?;
    println!("dlm-nym ready: socks5h://{}", listener.local_addr()?);

    let serve = async {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                continue;
            };
            let tunnel = tunnel.clone();
            let dns = args.dns;
            tokio::spawn(async move {
                let _ = handle(client, &tunnel, dns).await;
            });
        }
    };
    tokio::select! {
        _ = serve => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    tunnel.shutdown().await;
    Ok(())
}

async fn handle(mut client: TcpStream, tunnel: &Tunnel, dns: SocketAddr) -> anyhow::Result<()> {
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    anyhow::ensure!(head[0] == 5, "not SOCKS5");
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        client.write_all(&[5, 0xff]).await?;
        anyhow::bail!("no supported auth method");
    }
    client.write_all(&[5, 0]).await?;

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 5 || req[1] != 1 {
        client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        anyhow::bail!("only CONNECT is supported");
    }
    let host: IpAddr = match req[3] {
        1 => {
            let mut b = [0u8; 4];
            client.read_exact(&mut b).await?;
            Ipv4Addr::from(b).into()
        }
        4 => {
            let mut b = [0u8; 16];
            client.read_exact(&mut b).await?;
            Ipv6Addr::from(b).into()
        }
        3 => {
            let len = client.read_u8().await? as usize;
            let mut name = vec![0u8; len];
            client.read_exact(&mut name).await?;
            let name = String::from_utf8(name)?;
            match resolve(tunnel, dns, &name).await {
                Ok(ip) => ip.into(),
                Err(e) => {
                    client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    return Err(e);
                }
            }
        }
        _ => anyhow::bail!("bad address type"),
    };
    let port = client.read_u16().await?;

    let mut upstream = match tunnel.tcp_connect(SocketAddr::new(host, port)).await {
        Ok(s) => s,
        Err(e) => {
            client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Err(e.into());
        }
    };
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// An A lookup sent through the mixnet, so DNS doesn't reveal where you're going.
async fn resolve(tunnel: &Tunnel, server: SocketAddr, name: &str) -> anyhow::Result<Ipv4Addr> {
    let id: u16 = rand::thread_rng().gen();
    let query = dns_query(id, name)?;
    let udp = tunnel.udp_socket().await?;
    for _ in 0..3 {
        udp.send_to(&query, server).await?;
        let mut buf = [0u8; 1500];
        if let Ok(Ok((len, _))) =
            tokio::time::timeout(Duration::from_secs(10), udp.recv_from(&mut buf)).await
        {
            if let Some(ip) = parse_a(id, &buf[..len]) {
                return Ok(ip);
            }
        }
    }
    anyhow::bail!("couldn't resolve {name} through the mixnet")
}

fn dns_query(id: u16, name: &str) -> anyhow::Result<Vec<u8>> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        anyhow::ensure!(!label.is_empty() && label.len() < 64, "bad host name");
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    Ok(q)
}

fn skip_name(msg: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *msg.get(i)? as usize;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(i + 2);
        }
        i += 1 + len;
    }
}

fn parse_a(id: u16, msg: &[u8]) -> Option<Ipv4Addr> {
    if msg.len() < 12 || u16::from_be_bytes([msg[0], msg[1]]) != id || msg[3] & 0x0f != 0 {
        return None;
    }
    let questions = u16::from_be_bytes([msg[4], msg[5]]);
    let answers = u16::from_be_bytes([msg[6], msg[7]]);
    let mut i = 12;
    for _ in 0..questions {
        i = skip_name(msg, i)? + 4;
    }
    for _ in 0..answers {
        i = skip_name(msg, i)?;
        let kind = u16::from_be_bytes([*msg.get(i)?, *msg.get(i + 1)?]);
        let len = u16::from_be_bytes([*msg.get(i + 8)?, *msg.get(i + 9)?]) as usize;
        let data = msg.get(i + 10..i + 10 + len)?;
        if kind == 1 && len == 4 {
            return Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
        }
        i += 10 + len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_dns() {
        let q = dns_query(0x1234, "relay.example.org").unwrap();
        assert_eq!(&q[12..19], b"\x05relay\x07");
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1;
        resp.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c]);
        resp[7] = 2;
        resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        assert_eq!(
            parse_a(0x1234, &resp),
            Some(Ipv4Addr::new(93, 184, 216, 34))
        );
        assert_eq!(parse_a(0x9999, &resp), None);
        assert!(dns_query(1, "bad..name").is_err());
    }
}

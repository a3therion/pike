//! Bounded ClientHello parsing shared by HTTPS, raw TLS and ingress-injected
//! endpoints. The returned prefix is every byte read, so the caller can forward
//! or resume the handshake without loss.
use anyhow::{ensure, Result};
use std::{io::Cursor, net::SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Read one PROXY protocol v1 line, leaving the stream at the `ClientHello`.
/// Only for listeners reachable solely by the frontend that writes the header.
pub async fn read_proxy_v1<S: AsyncRead + Unpin>(socket: &mut S) -> Result<SocketAddr> {
    let mut line = Vec::with_capacity(107);
    while !line.ends_with(b"\r\n") {
        // 107 bytes is the longest v1 line; one byte at a time never overreads.
        ensure!(line.len() < 107, "invalid PROXY header");
        line.push(socket.read_u8().await?);
    }
    let line = std::str::from_utf8(&line)?.trim_end();
    let fields: Vec<_> = line.split(' ').collect();
    ensure!(
        fields.len() == 6 && fields[0] == "PROXY" && matches!(fields[1], "TCP4" | "TCP6"),
        "invalid PROXY header"
    );
    Ok(SocketAddr::new(fields[2].parse()?, fields[4].parse()?))
}

pub async fn read_hello<S: AsyncRead + Unpin>(
    mut socket: S,
) -> Result<(S, rustls::server::Accepted, Vec<u8>)> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut prefix = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        let count = socket.read(&mut buffer).await?;
        ensure!(count > 0, "EOF before TLS ClientHello");
        ensure!(
            prefix.len() + count <= 64 * 1024,
            "TLS ClientHello exceeds 64 KiB"
        );
        prefix.extend_from_slice(&buffer[..count]);
        let mut input = Cursor::new(&buffer[..count]);
        while input.position() < count as u64 {
            ensure!(
                acceptor.read_tls(&mut input)? > 0,
                "TLS parser made no progress"
            );
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => return Ok((socket, accepted, prefix)),
            Ok(None) => {}
            Err((error, _alert)) => return Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn proxy_header_yields_the_visitor_and_leaves_the_payload() {
        let mut input: &[u8] = b"PROXY TCP4 203.0.113.9 10.0.0.1 51234 443\r\n\x16rest";
        let source = read_proxy_v1(&mut input).await.unwrap();
        assert_eq!(source, "203.0.113.9:51234".parse().unwrap());
        assert_eq!(input, b"\x16rest");
        for bad in [
            &b"\x16\x03\x01"[..],
            b"PROXY UNKNOWN\r\n",
            b"PROXY TCP4 nope 10.0.0.1 1 2\r\n",
            &[b'A'; 200],
        ] {
            assert!(read_proxy_v1(&mut &bad[..]).await.is_err());
        }
    }
}

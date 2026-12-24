//! Outbound HTTP proxy for the WebSocket transport. API calls need nothing here:
//! reqwest reads the same `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` variables.
//! QUIC runs over UDP and cannot cross an HTTP proxy.
use anyhow::{anyhow, ensure, Context, Result};
use hyper_util::client::{
    legacy::connect::{proxy::Tunnel, HttpConnector},
    proxy::matcher::Matcher,
};
use tokio::net::TcpStream;
use tower::{Service, ServiceExt};

/// A stream to `url`'s host through the matching proxy, or None to connect directly.
pub async fn connect(url: &str, proxies: &Matcher) -> Result<Option<TcpStream>> {
    let url = reqwest::Url::parse(url)?;
    let host = url.host_str().context("WebSocket URL has no host")?;
    let address = host.trim_matches(['[', ']']);
    if address == "localhost"
        || address
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    {
        return Ok(None);
    }
    // The matcher only knows the http and https schemes.
    let (scheme, port) = match url.scheme() {
        "wss" => ("https", url.port().unwrap_or(443)),
        _ => ("http", url.port().unwrap_or(80)),
    };
    let target: hyper::Uri = format!("{scheme}://{host}:{port}").parse()?;
    let Some(proxy) = proxies.intercept(&target) else {
        return Ok(None);
    };
    // Never print the proxy URL: it may carry a password.
    ensure!(
        proxy.uri().scheme_str() == Some("http"),
        "only http:// proxies are supported for the relay connection"
    );
    let mut tunnel = Tunnel::new(proxy.uri().clone(), HttpConnector::new());
    if let Some(auth) = proxy.basic_auth() {
        tunnel = tunnel.with_auth(auth.clone());
    }
    let stream = async { tunnel.ready().await?.call(target).await }
        .await
        .map_err(|error| anyhow!("HTTP proxy did not open the relay connection: {error}"))?;
    Ok(Some(stream.into_inner()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn connects_through_the_proxy_with_credentials() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let first = socket.read_u8().await.unwrap();
            socket.write_u8(first).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        let proxies = Matcher::builder()
            .all(format!("http://user:pass@{address}"))
            .no("direct.example")
            .build();
        let mut stream = connect("wss://relay.example/ws/tunnel", &proxies)
            .await
            .unwrap()
            .expect("proxied");
        stream.write_u8(7).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 7);
        let request = server.await.unwrap().to_lowercase();
        assert!(
            request.starts_with("connect relay.example:443 "),
            "{request}"
        );
        assert!(
            request.contains("proxy-authorization: basic dxnlcjpwyxnz"),
            "{request}"
        );

        for direct in [
            "wss://direct.example/ws",
            "ws://127.0.0.1:1/ws",
            "ws://localhost:1/ws",
        ] {
            assert!(
                connect(direct, &proxies).await.unwrap().is_none(),
                "{direct}"
            );
        }
        let socks = Matcher::builder().all("socks5://127.0.0.1:1").build();
        assert!(connect("wss://relay.example/ws", &socks).await.is_err());
    }
}

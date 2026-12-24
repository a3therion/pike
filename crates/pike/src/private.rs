//! `pike http --private`: TLS ends in this process, so the relay only carries
//! ciphertext. The certificate key is created here and never leaves this machine.
//!
//! The tunnel is an ordinary TLS passthrough tunnel to a loopback listener that
//! terminates TLS and copies the decrypted bytes to the local port. Certificates
//! come from an ACME CA through TLS-ALPN-01, answered by that same listener, so
//! neither the relay nor the control plane takes part in issuance.
use crate::config::Config;
use anyhow::{anyhow, bail, ensure, Context, Result};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use pike_core::types::{CloudTunnelConfig, TlsMode, TunnelId, TunnelType};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    sign::{CertifiedKey, SingleCertAndKey},
    ServerConfig,
};
use std::{
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, OnceLock, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpListener, net::TcpStream, time::timeout};
use tokio_rustls::LazyConfigAcceptor;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const ACME_ALPN: &[u8] = b"acme-tls/1";
/// Let's Encrypt allows five failed validations per hostname per hour.
const FIRST_RETRY: Duration = Duration::from_secs(120);
const MAX_RETRY: Duration = Duration::from_secs(3600);
/// Short sleeps, so a laptop that slept through its renewal date catches up.
const RENEWAL_CHECK: Duration = Duration::from_secs(12 * 3600);

/// What to expose, from the command line or a saved profile.
pub struct Origin {
    pub host: String,
    pub port: u16,
    pub subdomain: String,
    /// The origin speaks cleartext HTTP/2, so offer visitors `h2`.
    pub http2: bool,
    /// Saved profile identity: tunnel ID and its exact settings JSON.
    pub saved: Option<(TunnelId, String)>,
}

pub struct Private {
    pub port: u16,
    origin: String,
    http2: bool,
    directory: String,
    /// `<config dir>/private/<CA host>`, holding the account and certificates.
    store: PathBuf,
    serving: RwLock<Option<Arc<ServerConfig>>>,
    challenge: RwLock<Option<Arc<ServerConfig>>>,
    started: OnceLock<()>,
}

struct Certificate {
    config: Arc<ServerConfig>,
    renew_at: SystemTime,
}

pub async fn run(
    mut cfg: Config,
    config_path: &Path,
    origin: Origin,
    max_reconnects: Option<u32>,
) -> Result<()> {
    let subdomain = pike_core::types::SubdomainSpec::new(origin.subdomain.to_lowercase())?.0;
    crate::warn_if_local_service_unreachable(&origin.host, origin.port, "HTTP upstream").await;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let directory = cfg.private.acme_directory.clone();
    let ca = reqwest::Url::parse(&directory).context("invalid private.acme_directory")?;
    let ca_host = ca.host_str().context("invalid private.acme_directory")?;
    ensure!(
        ca.scheme() == "https",
        "private.acme_directory requires HTTPS"
    );
    let private = Arc::new(Private {
        port: origin.port,
        origin: if origin.host.contains(':') {
            format!("[{}]:{}", origin.host.trim_matches(['[', ']']), origin.port)
        } else {
            format!("{}:{}", origin.host, origin.port)
        },
        http2: origin.http2,
        store: config_path
            .parent()
            .unwrap_or(Path::new("."))
            .join("private")
            .join(ca_host),
        directory,
        serving: RwLock::default(),
        challenge: RwLock::default(),
        started: OnceLock::new(),
    });
    tokio::spawn(private.clone().accept(listener));

    cfg.tunnel.bind_addr = "127.0.0.1".into();
    let mut tunnel = cfg.as_tcp_tunnel_config(port, None)?;
    tunnel.tunnel_type = TunnelType::Tls {
        local_port: port,
        subdomain,
        mode: TlsMode::Passthrough,
    };
    // The control plane stores the real origin, not this run's loopback port.
    let settings = if let Some((id, settings)) = origin.saved {
        tunnel.id = id;
        settings
    } else {
        serde_json::json!({
            "local_host": origin.host, "local_port": origin.port, "tls_mode": "private",
        })
        .to_string()
    };
    tunnel.cloud = Some(CloudTunnelConfig {
        name: None,
        settings_json: Some(settings),
    });
    crate::run_port_command(cfg, tunnel, port, None, max_reconnects, Some(private)).await
}

impl Private {
    /// `https://` form of the relay's `tls://host:port` endpoint.
    pub fn url(endpoint: &str) -> Result<String> {
        let endpoint = reqwest::Url::parse(endpoint)?;
        let host = endpoint.host_str().context("endpoint has no hostname")?;
        Ok(match endpoint.port() {
            None | Some(443) => format!("https://{host}"),
            Some(port) => format!("https://{host}:{port}"),
        })
    }

    /// Start certificate management once the relay routes the hostname here;
    /// reconnects keep the running task.
    pub fn activate(self: &Arc<Self>, url: &str) {
        if self.started.set(()).is_ok() {
            tokio::spawn(self.clone().maintain(url.to_owned()));
        }
    }

    async fn accept(self: Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                // The tunnel admits at most 128 concurrent streams.
                Ok((socket, _)) => {
                    let this = self.clone();
                    tokio::spawn(async move {
                        if let Err(error) = this.serve(socket).await {
                            tracing::debug!(%error, "private connection ended");
                        }
                    });
                }
                Err(error) => {
                    tracing::warn!(%error, "private listener cannot accept");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    }

    async fn serve(&self, socket: TcpStream) -> Result<()> {
        let (mut visitor, validation) = timeout(HANDSHAKE_TIMEOUT, async {
            let start =
                LazyConfigAcceptor::new(rustls::server::Acceptor::default(), socket).await?;
            let validation = start
                .client_hello()
                .alpn()
                .is_some_and(|mut names| names.any(|name| name == ACME_ALPN));
            let config = if validation {
                &self.challenge
            } else {
                &self.serving
            };
            let config = config
                .read()
                .expect("certificate lock")
                .clone()
                .context("no certificate yet")?;
            Ok::<_, anyhow::Error>((start.into_stream(config).await?, validation))
        })
        .await??;
        if validation {
            return Ok(());
        }
        let mut origin = timeout(Duration::from_secs(5), TcpStream::connect(&self.origin))
            .await
            .context("local service timed out")??;
        tokio::io::copy_bidirectional(&mut visitor, &mut origin).await?;
        Ok(())
    }

    /// Serve the cached certificate, or obtain one, then renew it for as long as
    /// the tunnel runs. A failed renewal keeps the current certificate.
    async fn maintain(self: Arc<Self>, url: String) {
        let hostname = url
            .trim_start_matches("https://")
            .split(':')
            .next()
            .unwrap_or_default()
            .to_owned();
        let path = self.store.join(format!("{hostname}.pem"));
        let mut current = std::fs::read(&path)
            .ok()
            .and_then(|pem| certificate(&pem, self.http2).ok());
        let mut announced = false;
        let mut retry = FIRST_RETRY;
        loop {
            if let Some(certificate) = &current {
                *self.serving.write().expect("certificate lock") = Some(certificate.config.clone());
                if !announced {
                    announced = true;
                    println!("Private URL ready: {url}");
                    crate::event(&serde_json::json!({"event": "ready", "url": url}));
                }
                if let Ok(left) = certificate.renew_at.duration_since(SystemTime::now()) {
                    tokio::time::sleep(left.min(RENEWAL_CHECK)).await;
                    continue;
                }
            } else {
                println!("Requesting a certificate for {hostname}...");
            }
            match self.issue(&hostname, &path).await {
                Ok(issued) => {
                    current = Some(issued);
                    retry = FIRST_RETRY;
                }
                Err(error) => {
                    let message = format!("certificate for {hostname} failed: {error:#}");
                    eprintln!("{message}. Retrying in {} minutes.", retry.as_secs() / 60);
                    crate::event(&serde_json::json!({"event": "error", "message": message}));
                    tokio::time::sleep(retry).await;
                    retry = (retry * 2).min(MAX_RETRY);
                }
            }
        }
    }

    async fn issue(&self, hostname: &str, path: &Path) -> Result<Certificate> {
        let account = self.account().await?;
        let identifiers = [Identifier::Dns(hostname.to_owned())];
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization?;
            match authorization.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                status => bail!("the CA reports authorization {status:?}"),
            }
            let mut challenge = authorization
                .challenge(ChallengeType::TlsAlpn01)
                .context("this CA does not offer TLS-ALPN-01")?;
            let config = challenge_config(hostname, challenge.key_authorization().digest())?;
            *self.challenge.write().expect("certificate lock") = Some(config);
            challenge.set_ready().await?;
        }
        let policy = RetryPolicy::new().timeout(Duration::from_secs(90));
        let status = order.poll_ready(&policy).await;
        *self.challenge.write().expect("certificate lock") = None;
        ensure!(
            status? == OrderStatus::Ready,
            "the CA could not validate this hostname; it must reach the relay on port 443, and an IP allowlist on the tunnel blocks it"
        );
        let key = order.finalize().await?;
        let chain = order.poll_certificate(&policy).await?;
        let pem = format!("{key}\n{chain}");
        let issued = certificate(pem.as_bytes(), self.http2)?;
        write_private(path, &pem)?;
        Ok(issued)
    }

    async fn account(&self) -> Result<Account> {
        let http = Http(
            reqwest::Client::builder()
                .user_agent(concat!("pike/", env!("CARGO_PKG_VERSION")))
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(30))
                .build()?,
        );
        let builder = Account::builder_with_http(Box::new(http));
        let path = self.store.join("account.json");
        if let Ok(saved) = std::fs::read(&path) {
            let credentials: AccountCredentials =
                serde_json::from_slice(&saved).context("unreadable ACME account file")?;
            return Ok(builder.from_credentials(credentials).await?);
        }
        println!("Creating a certificate account; this accepts the CA's subscriber agreement.");
        let (account, credentials) = builder
            .create(
                &NewAccount {
                    contact: &[],
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                self.directory.clone(),
                None,
            )
            .await?;
        write_private(&path, &serde_json::to_string(&credentials)?)?;
        Ok(account)
    }
}

fn server_config(certificate: CertifiedKey, alpn: &[u8]) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certificate)));
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

/// Parse a saved key and chain. Expired certificates are an error.
fn certificate(pem: &[u8], http2: bool) -> Result<Certificate> {
    let key = PrivateKeyDer::from_pem_slice(pem)?;
    let chain = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()?;
    let leaf = chain.first().context("no certificate in the CA response")?;
    let (_, leaf) = x509_parser::parse_x509_certificate(leaf)?;
    let start = u64::try_from(leaf.validity().not_before.timestamp())?;
    let end = u64::try_from(leaf.validity().not_after.timestamp())?;
    ensure!(
        UNIX_EPOCH + Duration::from_secs(end) > SystemTime::now(),
        "certificate expired"
    );
    // A third of the lifetime left: 30 days for 90-day certificates, and still
    // sensible as CAs shorten them.
    let renew_at = UNIX_EPOCH + Duration::from_secs(end - end.saturating_sub(start) / 3);
    let certificate =
        CertifiedKey::from_der(chain, key, &rustls::crypto::ring::default_provider())?;
    Ok(Certificate {
        // The bytes are copied to the origin unchanged, so visitors may only
        // negotiate what the origin speaks.
        config: server_config(certificate, if http2 { b"h2" } else { b"http/1.1" })?,
        renew_at,
    })
}

/// The self-signed RFC 8737 answer: right name, critical digest extension.
fn challenge_config(hostname: &str, digest: impl AsRef<[u8]>) -> Result<Arc<ServerConfig>> {
    let mut params = rcgen::CertificateParams::new(vec![hostname.to_owned()])?;
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest.as_ref())];
    let key = rcgen::KeyPair::generate()?;
    let certificate = params.self_signed(&key)?;
    let key = PrivateKeyDer::try_from(key.serialize_der()).map_err(|error| anyhow!(error))?;
    // Not `from_der`: rustls rejects the critical ACME extension there.
    let certificate = CertifiedKey::new(
        vec![certificate.der().clone()],
        rustls::crypto::ring::sign::any_supported_type(&key)?,
    );
    server_config(certificate, ACME_ALPN)
}

/// Replace a 0600 file atomically inside a 0700 directory.
fn write_private(path: &Path, content: &str) -> Result<()> {
    use crate::network::keys::{create_private, private_dir};
    private_dir(path.parent().context("certificate path has no parent")?)?;
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let _ = std::fs::remove_file(&temporary);
    create_private(Path::new(&temporary), content)?;
    std::fs::rename(&temporary, path)
        .with_context(|| format!("failed to replace {}", path.display()))
}

/// ACME over reqwest, which already honours proxies and the system trust store.
#[derive(Clone)]
struct Http(reqwest::Client);
impl instant_acme::HttpClient for Http {
    fn request(
        &self,
        request: hyper::Request<instant_acme::BodyWrapper<Bytes>>,
    ) -> Pin<
        Box<dyn Future<Output = Result<instant_acme::BytesResponse, instant_acme::Error>> + Send>,
    > {
        let client = self.0.clone();
        Box::pin(async move {
            let result: Result<_> = async {
                let (parts, body) = request.into_parts();
                let response = client
                    .request(parts.method, parts.uri.to_string())
                    .headers(parts.headers)
                    .body(body.collect().await?.to_bytes())
                    .send()
                    .await?;
                let mut output = hyper::Response::builder().status(response.status());
                *output.headers_mut().expect("valid response builder") = response.headers().clone();
                let body = Full::new(response.bytes().await?);
                Ok(instant_acme::BytesResponse::from(output.body(body)?))
            }
            .await;
            result.map_err(|error| instant_acme::Error::Other(error.into()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issued(from: i64, to: i64) -> String {
        let mut params = rcgen::CertificateParams::new(vec!["app.example".to_owned()]).unwrap();
        let now = std::time::SystemTime::now();
        let at = |days: i64| {
            let offset = Duration::from_secs(days.unsigned_abs() * 86400);
            if days < 0 { now - offset } else { now + offset }.into()
        };
        params.not_before = at(from);
        params.not_after = at(to);
        let key = rcgen::KeyPair::generate().unwrap();
        format!(
            "{}{}",
            key.serialize_pem(),
            params.self_signed(&key).unwrap().pem()
        )
    }

    #[test]
    fn renews_with_a_third_of_the_lifetime_left_and_refuses_expired() {
        let renew = certificate(issued(0, 90).as_bytes(), false)
            .unwrap()
            .renew_at;
        let days = renew.duration_since(SystemTime::now()).unwrap().as_secs() / 86400;
        assert!((59..=60).contains(&days), "{days}");
        assert!(certificate(issued(-10, -1).as_bytes(), false).is_err());
    }

    #[test]
    fn challenge_certificate_loads_despite_its_critical_extension() {
        challenge_config("app.example", [7; 32]).unwrap();
    }

    #[test]
    fn endpoint_becomes_a_browser_url() {
        assert_eq!(
            Private::url("tls://app.private.pike.example:443").unwrap(),
            "https://app.private.pike.example"
        );
        assert_eq!(
            Private::url("tls://app.pike.example:8443").unwrap(),
            "https://app.pike.example:8443"
        );
    }

    #[cfg(unix)]
    #[test]
    fn keys_are_written_owner_only_and_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ca/app.example.pem");
        write_private(&path, "one").unwrap();
        write_private(&path, "two").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two");
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
    }
}

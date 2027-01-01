//! TCP listener abstraction, per-IP/global connection limits, and `rustls` TLS negotiation.
//!
//! Enforces platform networking invariants:
//! - Minimum TLS 1.2 transport security via `rustls`.
//! - Global and per-IP concurrency limits with RAII [`ConnectionPermit`] release.
//! - Clean socket closure on shutdown without leaking file descriptors.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;

/// Errors returned by TCP binding, connection limiting, and TLS configuration.
#[derive(Debug, thiserror::Error)]
pub enum NetworkingError {
    /// Underlying socket I/O error.
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// TLS configuration or handshake error.
    #[error("TLS configuration error: {0}")]
    Tls(#[from] rustls::Error),

    /// Global or per-IP connection concurrency limit reached.
    #[error("connection limit exceeded for {ip}")]
    ConnectionLimitExceeded {
        /// Remote client IP address.
        ip: IpAddr,
    },

    /// Listener has been shut down.
    #[error("network listener stopped")]
    Stopped,
}

/// TLS configuration enforcing TLS 1.2 as the minimum acceptable protocol version.
#[derive(Clone)]
pub struct TlsConfig {
    acceptor: TlsAcceptor,
}

impl std::fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsConfig")
            .field("min_version", &"TLS 1.2")
            .finish()
    }
}

impl TlsConfig {
    /// Builds a [`TlsConfig`] from PEM-encoded certificate chain and PKCS#8/PKCS#1/SEC1 private key files.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkingError::Io`] or [`NetworkingError::Tls`] if files cannot be read or parsed.
    pub fn from_pem_files(
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
    ) -> Result<Self, NetworkingError> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
            .map_err(|err| {
                NetworkingError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "failed to read certificate PEM {}: {err}",
                        cert_path.display()
                    ),
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                NetworkingError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "invalid certificate PEM block in {}: {err}",
                        cert_path.display()
                    ),
                ))
            })?;
        if certs.is_empty() {
            return Err(NetworkingError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "no CERTIFICATE blocks found in PEM file",
            )));
        }
        let key_der = PrivateKeyDer::from_pem_file(key_path).map_err(|err| {
            NetworkingError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "failed to parse private key PEM {}: {err}",
                    key_path.display()
                ),
            ))
        })?;
        Self::from_der(certs, key_der)
    }

    /// Builds a [`TlsConfig`] from DER-encoded certificate chain and private key,
    /// enforcing TLS 1.2 and TLS 1.3 only.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkingError::Tls`] if the certificate chain or key is invalid.
    pub fn from_der(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, NetworkingError> {
        let mut server_config = rustls::ServerConfig::builder_with_protocol_versions(&[
            &rustls::version::TLS13,
            &rustls::version::TLS12,
        ])
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
        server_config.alpn_protocols = Vec::new();
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server_config)),
        })
    }

    /// Returns a clone of the underlying [`TlsAcceptor`].
    #[must_use]
    pub fn acceptor(&self) -> TlsAcceptor {
        self.acceptor.clone()
    }
}

/// Enforces global and per-IP concurrent connection limits.
#[derive(Debug, Clone)]
pub struct ConnectionLimiter {
    global: Arc<Semaphore>,
    per_ip_counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_ip: usize,
}

impl ConnectionLimiter {
    /// Creates a new [`ConnectionLimiter`].
    #[must_use]
    pub fn new(max_global: usize, max_per_ip: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max_global.max(1))),
            per_ip_counts: Arc::new(Mutex::new(HashMap::new())),
            max_per_ip: max_per_ip.max(1),
        }
    }

    /// Attempts to acquire a [`ConnectionPermit`] for `ip` without blocking.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkingError::ConnectionLimitExceeded`] if either the global
    /// or per-IP limit is reached.
    pub fn try_acquire(&self, ip: IpAddr) -> Result<ConnectionPermit, NetworkingError> {
        let bucket = bucket_ip(ip);
        let global_permit = self
            .global
            .clone()
            .try_acquire_owned()
            .map_err(|_| NetworkingError::ConnectionLimitExceeded { ip })?;

        let mut guard = self
            .per_ip_counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = guard.entry(bucket).or_insert(0);
        if *count >= self.max_per_ip {
            return Err(NetworkingError::ConnectionLimitExceeded { ip });
        }
        *count += 1;
        drop(guard);

        Ok(ConnectionPermit {
            ip: bucket,
            _global: global_permit,
            per_ip_counts: Arc::clone(&self.per_ip_counts),
        })
    }

    /// Returns the current active connection count for `ip` (or its IPv6 `/64` prefix).
    #[must_use]
    pub fn active_for_ip(&self, ip: IpAddr) -> usize {
        let bucket = bucket_ip(ip);
        let guard = self
            .per_ip_counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(&bucket).copied().unwrap_or(0)
    }
}

/// RAII permit that releases both global and per-IP capacity on drop.
#[derive(Debug)]
pub struct ConnectionPermit {
    ip: IpAddr,
    _global: OwnedSemaphorePermit,
    per_ip_counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let mut guard = self
            .per_ip_counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = guard.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.ip);
            }
        }
    }
}

/// Asynchronous TCP listener with connection limiting and cooperative shutdown.
pub struct NetworkListener {
    listener: TcpListener,
    limiter: ConnectionLimiter,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

impl NetworkListener {
    /// Binds a TCP listener to `addr` with the given [`ConnectionLimiter`].
    ///
    /// # Errors
    ///
    /// Returns [`NetworkingError::Io`] if binding fails.
    pub async fn bind(
        addr: SocketAddr,
        limiter: ConnectionLimiter,
    ) -> Result<Self, NetworkingError> {
        let listener = TcpListener::bind(addr).await?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Ok(Self {
            listener,
            limiter,
            shutdown_tx,
            shutdown_rx,
        })
    }

    /// Returns the local [`SocketAddr`] this listener is bound to.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkingError::Io`] if querying the socket address fails.
    pub fn local_addr(&self) -> Result<SocketAddr, NetworkingError> {
        Ok(self.listener.local_addr()?)
    }

    /// Accepts the next incoming TCP connection and acquires a [`ConnectionPermit`].
    ///
    /// # Errors
    ///
    /// Returns [`NetworkingError::Stopped`] when shutdown is signaled, or
    /// [`NetworkingError::ConnectionLimitExceeded`] / [`NetworkingError::Io`].
    pub async fn accept(
        &mut self,
    ) -> Result<(TcpStream, SocketAddr, ConnectionPermit), NetworkingError> {
        loop {
            if *self.shutdown_rx.borrow() {
                return Err(NetworkingError::Stopped);
            }

            tokio::select! {
                changed = self.shutdown_rx.changed() => {
                    if changed.is_err() || *self.shutdown_rx.borrow() {
                        return Err(NetworkingError::Stopped);
                    }
                }
                accepted = self.listener.accept() => {
                    let (stream, peer) = accepted?;
                    match self.limiter.try_acquire(peer.ip()) {
                        Ok(permit) => return Ok((stream, peer, permit)),
                        Err(err) => {
                            drop(stream);
                            tracing::warn!(peer_ip = %peer.ip(), error = %err, "rejected connection at limit");
                        }
                    }
                }
            }
        }
    }

    /// Signals the listener to stop accepting new connections.
    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

fn bucket_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                IpAddr::V4(mapped)
            } else {
                let segs = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(
                    segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn connection_limiter_enforces_and_releases_permits() -> Result<(), NetworkingError> {
        let limiter = ConnectionLimiter::new(3, 2);
        let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let ip2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));

        let p1 = limiter.try_acquire(ip1)?;
        let p2 = limiter.try_acquire(ip1)?;
        assert_eq!(limiter.active_for_ip(ip1), 2);
        assert!(matches!(
            limiter.try_acquire(ip1),
            Err(NetworkingError::ConnectionLimitExceeded { .. })
        ));

        let _p3 = limiter.try_acquire(ip2)?;
        // Global limit (3) reached.
        assert!(matches!(
            limiter.try_acquire(ip2),
            Err(NetworkingError::ConnectionLimitExceeded { .. })
        ));

        drop(p1);
        drop(p2);
        assert_eq!(limiter.active_for_ip(ip1), 0);

        // IPv6 /64 prefix bucketing prevents rotation within a single /64.
        let v6a: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap_or(ip1);
        let v6b: IpAddr = "2001:db8:abcd:1234:feed:beef::9".parse().unwrap_or(ip1);
        let _pv1 = limiter.try_acquire(v6a)?;
        let _pv2 = limiter.try_acquire(v6b)?;
        assert_eq!(limiter.active_for_ip(v6a), 2);
        assert!(matches!(
            limiter.try_acquire(v6b),
            Err(NetworkingError::ConnectionLimitExceeded { .. })
        ));
        Ok(())
    }

    #[test]
    fn tls_config_rejects_invalid_pem_files() {
        let base = std::env::temp_dir().join(format!("meghaduta_badpem_{}", std::process::id()));
        let cert = base.with_extension("crt");
        let key = base.with_extension("key");
        let _ = std::fs::write(&cert, "not a pem certificate");
        let _ = std::fs::write(&key, "not a pem key");
        assert!(TlsConfig::from_pem_files(&cert, &key).is_err());
        let _ = std::fs::remove_file(&cert);
        let _ = std::fs::remove_file(&key);
    }

    #[tokio::test]
    async fn network_listener_binds_and_stops_cleanly() -> Result<(), NetworkingError> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let mut listener = NetworkListener::bind(addr, ConnectionLimiter::new(8, 4)).await?;
        let bound = listener.local_addr()?;
        assert_ne!(bound.port(), 0);

        listener.stop();
        assert!(matches!(
            listener.accept().await,
            Err(NetworkingError::Stopped)
        ));
        Ok(())
    }
}

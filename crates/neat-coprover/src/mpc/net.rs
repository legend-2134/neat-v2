//! Authenticated 3-party Mutual-TLS (`rustls` + `tokio-rustls`) mesh for Rep3 MPC traffic,
//! correlated PRF zero-share initialization, and exact byte/round metrics.

use rand_chacha::ChaCha20Rng;
use rand_core::{OsRng, RngCore, SeedableRng};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

/// Exact party ID (`0`, `1`, or `2`) in the 3-party Rep3 ring (`0 -> 1 -> 2 -> 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartyId {
    P0 = 0,
    P1 = 1,
    P2 = 2,
}

impl PartyId {
    pub fn from_u8(id: u8) -> Result<Self, String> {
        match id {
            0 => Ok(Self::P0),
            1 => Ok(Self::P1),
            2 => Ok(Self::P2),
            _ => Err(format!("invalid Rep3 party_id {id} (expected 0, 1, or 2)")),
        }
    }

    pub fn as_usize(self) -> usize {
        self as usize
    }

    pub fn next(self) -> Self {
        match self {
            Self::P0 => Self::P1,
            Self::P1 => Self::P2,
            Self::P2 => Self::P0,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::P0 => Self::P2,
            Self::P1 => Self::P0,
            Self::P2 => Self::P1,
        }
    }
}

/// Mutual-TLS certificate bundle for a 3-party cluster (CA + 3 signed leaf certs/keys).
#[derive(Clone)]
pub struct ClusterMtlsMaterial {
    pub ca_cert_der: Vec<u8>,
    pub party_certs_der: [Vec<u8>; 3],
    pub party_keys_der: [Vec<u8>; 3],
}

/// Generate a fresh ephemeral CA + 3 signed mTLS leaf certificates (`localhost` / `127.0.0.1`)
/// for `--dry-run-fork` and unit tests using `rcgen`.
pub fn generate_local_mtls_cluster() -> Result<ClusterMtlsMaterial, String> {
    let mut ca_params = rcgen::CertificateParams::new(vec!["neat-coprover-ca".to_string()])
        .map_err(|e| format!("ca params: {e}"))?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().map_err(|e| format!("ca keygen: {e}"))?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| format!("ca self_sign: {e}"))?;

    let mut certs = [Vec::new(), Vec::new(), Vec::new()];
    let mut keys = [Vec::new(), Vec::new(), Vec::new()];
    for pid in 0..3 {
        let params = rcgen::CertificateParams::new(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            format!("party{pid}.neat.local"),
        ])
        .map_err(|e| format!("party{pid} cert params: {e}"))?;
        let kp = rcgen::KeyPair::generate().map_err(|e| format!("party{pid} keygen: {e}"))?;
        let cert = params
            .signed_by(&kp, &ca_cert, &ca_key)
            .map_err(|e| format!("party{pid} sign cert: {e}"))?;
        certs[pid] = cert.der().to_vec();
        keys[pid] = kp.serialize_der();
    }

    Ok(ClusterMtlsMaterial {
        ca_cert_der: ca_cert.der().to_vec(),
        party_certs_der: certs,
        party_keys_der: keys,
    })
}

/// Load a party's DER cert, PKCS#8 private key, and CA cert from disk.
pub fn load_der_file(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NetMetrics {
    pub bytes_sent: usize,
    pub bytes_recv: usize,
    pub rounds: usize,
}

/// Authenticated 3-party mutual-TLS mesh with separate streams to `next` and `prev`,
/// plus pairwise correlated `ChaCha20Rng`s for zero-round Rep3 masking.
pub struct MtlsMesh {
    pub party_id: PartyId,
    next_stream: Mutex<TlsStream<TcpStream>>,
    prev_stream: Mutex<TlsStream<TcpStream>>,
    /// Correlated RNG shared between `self` and `self.next()`.
    rng_next: Mutex<ChaCha20Rng>,
    /// Correlated RNG shared between `self.prev()` and `self`.
    rng_prev: Mutex<ChaCha20Rng>,
    bytes_sent: AtomicUsize,
    bytes_recv: AtomicUsize,
    rounds: AtomicUsize,
}

impl MtlsMesh {
    /// Establish the 3-party mutual-TLS ring:
    /// Each party `i` binds `peers[i]`, accepts 1 incoming mTLS connection from `prev` (if `i > prev` or
    /// strictly: lower ID connects to higher ID, i.e., `0->1`, `0->2`, `1->2` to avoid deadlock!),
    /// exchanges 1-byte party-ID handshake + 32-byte correlated PRF seeds, and returns a ready `MtlsMesh`.
    pub async fn connect(
        party_id: PartyId,
        peers: &[String; 3],
        ca_cert_der: &[u8],
        my_cert_der: &[u8],
        my_key_der: &[u8],
    ) -> Result<Self, String> {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let mut root_store = RootCertStore::empty();
        root_store
            .add(CertificateDer::from(ca_cert_der.to_vec()))
            .map_err(|e| format!("add CA cert: {e}"))?;
        let root_arc = Arc::new(root_store);

        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            root_arc.clone(),
            provider.clone(),
        )
        .build()
        .map_err(|e| format!("build client verifier: {e}"))?;

        let server_cfg = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("server TLS versions: {e}"))?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(
                vec![CertificateDer::from(my_cert_der.to_vec())],
                PrivateKeyDer::Pkcs8(my_key_der.to_vec().into()),
            )
            .map_err(|e| format!("server TLS config: {e}"))?;

        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("client TLS versions: {e}"))?
            .with_root_certificates(root_arc)
            .with_client_auth_cert(
                vec![CertificateDer::from(my_cert_der.to_vec())],
                PrivateKeyDer::Pkcs8(my_key_der.to_vec().into()),
            )
            .map_err(|e| format!("client TLS config: {e}"))?;

        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let my_idx = party_id.as_usize();
        // Bind listener if we accept any incoming connections (any peer with id < my_idx).
        let expected_incoming = my_idx; // P0 accepts 0, P1 accepts 1 (from P0), P2 accepts 2 (from P0, P1)
        let listener = if expected_incoming > 0 {
            Some(
                TcpListener::bind(&peers[my_idx])
                    .await
                    .map_err(|e| format!("bind {}: {e}", peers[my_idx]))?,
            )
        } else {
            None
        };

        // Spawn accept loop for incoming lower-ID peers while connecting to higher-ID peers concurrently
        let accept_task = tokio::spawn(async move {
            let mut accepted: Vec<(usize, TlsStream<TcpStream>)> = Vec::new();
            if let Some(l) = listener {
                for _ in 0..expected_incoming {
                    let (tcp, _) = l.accept().await.map_err(|e| format!("tcp accept: {e}"))?;
                    let _ = tcp.set_nodelay(true);
                    let mut tls = acceptor
                        .accept(tcp)
                        .await
                        .map_err(|e| format!("tls accept: {e}"))?;
                    let mut peer_id_buf = [0u8; 1];
                    tls.read_exact(&mut peer_id_buf)
                        .await
                        .map_err(|e| format!("read peer id: {e}"))?;
                    accepted.push((peer_id_buf[0] as usize, TlsStream::Server(tls)));
                }
            }
            Ok::<_, String>(accepted)
        });

        // Connect to all peers with id > my_idx
        let mut outgoing: Vec<(usize, TlsStream<TcpStream>)> = Vec::new();
        for (target_id, addr) in peers.iter().enumerate().skip(my_idx + 1) {
            let tcp = connect_with_retry(addr).await?;
            let _ = tcp.set_nodelay(true);
            let server_name = ServerName::try_from("localhost")
                .map_err(|e| format!("server name: {e}"))?;
            let mut tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| format!("tls connect to party {target_id} ({addr}): {e}"))?;
            tls.write_all(&[my_idx as u8])
                .await
                .map_err(|e| format!("write peer id: {e}"))?;
            tls.flush().await.map_err(|e| format!("flush peer id: {e}"))?;
            outgoing.push((target_id, TlsStream::Client(tls)));
        }

        let incoming = accept_task
            .await
            .map_err(|e| format!("accept join: {e}"))??;

        let mut next_opt: Option<TlsStream<TcpStream>> = None;
        let mut prev_opt: Option<TlsStream<TcpStream>> = None;
        for (pid, stream) in incoming.into_iter().chain(outgoing) {
            if pid == party_id.next().as_usize() {
                next_opt = Some(stream);
            } else if pid == party_id.prev().as_usize() {
                prev_opt = Some(stream);
            }
        }

        let mut next_stream = next_opt.ok_or_else(|| "missing mTLS stream to next peer".to_string())?;
        let mut prev_stream = prev_opt.ok_or_else(|| "missing mTLS stream to prev peer".to_string())?;

        // Establish pairwise correlated PRF seeds: each party generates a 32-byte seed for `next`
        // and sends it to `next`, while simultaneously receiving `prev`'s seed from `prev`.
        let mut my_seed_for_next = [0u8; 32];
        OsRng.fill_bytes(&mut my_seed_for_next);
        let mut seed_from_prev = [0u8; 32];
        let (w_res, r_res) = tokio::join!(
            async {
                next_stream.write_all(&my_seed_for_next).await?;
                next_stream.flush().await
            },
            prev_stream.read_exact(&mut seed_from_prev)
        );
        w_res.map_err(|e| format!("send correlated seed: {e}"))?;
        r_res.map_err(|e| format!("recv correlated seed: {e}"))?;

        Ok(Self {
            party_id,
            next_stream: Mutex::new(next_stream),
            prev_stream: Mutex::new(prev_stream),
            rng_next: Mutex::new(ChaCha20Rng::from_seed(my_seed_for_next)),
            rng_prev: Mutex::new(ChaCha20Rng::from_seed(seed_from_prev)),
            bytes_sent: AtomicUsize::new(0),
            bytes_recv: AtomicUsize::new(0),
            rounds: AtomicUsize::new(0),
        })
    }

    /// Snapshot current network metrics.
    pub fn metrics(&self) -> NetMetrics {
        NetMetrics {
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_recv: self.bytes_recv.load(Ordering::Relaxed),
            rounds: self.rounds.load(Ordering::Relaxed),
        }
    }

    /// Generate a correlated pair of byte buffers `(from_next_rng, from_prev_rng)` with 0 communication.
    pub async fn correlated_random_pair(&self, len: usize) -> (Vec<u8>, Vec<u8>) {
        let mut a = vec![0u8; len];
        let mut b = vec![0u8; len];
        self.rng_next.lock().await.fill_bytes(&mut a);
        self.rng_prev.lock().await.fill_bytes(&mut b);
        (a, b)
    }

    /// Simultaneously send `to_next` to `party_id.next()` and receive a framed message from `party_id.prev()`.
    /// Counts as 1 MPC communication round.
    pub async fn send_next_recv_prev(&self, to_next: &[u8]) -> Result<Vec<u8>, String> {
        let mut next = self.next_stream.lock().await;
        let mut prev = self.prev_stream.lock().await;

        let len_prefix = (to_next.len() as u32).to_le_bytes();
        let (w_res, r_res) = tokio::join!(
            async {
                next.write_all(&len_prefix).await?;
                next.write_all(to_next).await?;
                next.flush().await
            },
            async {
                let mut hdr = [0u8; 4];
                prev.read_exact(&mut hdr).await?;
                let n = u32::from_le_bytes(hdr) as usize;
                let mut buf = vec![0u8; n];
                prev.read_exact(&mut buf).await?;
                Ok::<Vec<u8>, std::io::Error>(buf)
            }
        );

        w_res.map_err(|e| format!("send_next failed: {e}"))?;
        let received = r_res.map_err(|e| format!("recv_prev failed: {e}"))?;

        self.bytes_sent.fetch_add(4 + to_next.len(), Ordering::Relaxed);
        self.bytes_recv.fetch_add(4 + received.len(), Ordering::Relaxed);
        self.rounds.fetch_add(1, Ordering::Relaxed);
        Ok(received)
    }

    /// Simultaneously broadcast `payload` to BOTH `next` and `prev` and receive both peers' payloads
    /// in 1 symmetric round. Returns `(from_prev, from_next)`.
    pub async fn broadcast_round(&self, payload: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let mut next = self.next_stream.lock().await;
        let mut prev = self.prev_stream.lock().await;

        let len_prefix = (payload.len() as u32).to_le_bytes();
        // Write to both peers first, then read from both peers to avoid any deadlock.
        let (w1, w2) = tokio::join!(
            async {
                next.write_all(&len_prefix).await?;
                next.write_all(payload).await?;
                next.flush().await
            },
            async {
                prev.write_all(&len_prefix).await?;
                prev.write_all(payload).await?;
                prev.flush().await
            }
        );
        w1.map_err(|e| format!("broadcast write next: {e}"))?;
        w2.map_err(|e| format!("broadcast write prev: {e}"))?;

        let (r_prev, r_next) = tokio::join!(
            async {
                let mut hdr = [0u8; 4];
                prev.read_exact(&mut hdr).await?;
                let n = u32::from_le_bytes(hdr) as usize;
                let mut buf = vec![0u8; n];
                prev.read_exact(&mut buf).await?;
                Ok::<Vec<u8>, std::io::Error>(buf)
            },
            async {
                let mut hdr = [0u8; 4];
                next.read_exact(&mut hdr).await?;
                let n = u32::from_le_bytes(hdr) as usize;
                let mut buf = vec![0u8; n];
                next.read_exact(&mut buf).await?;
                Ok::<Vec<u8>, std::io::Error>(buf)
            }
        );
        let from_prev = r_prev.map_err(|e| format!("broadcast read prev: {e}"))?;
        let from_next = r_next.map_err(|e| format!("broadcast read next: {e}"))?;

        self.bytes_sent
            .fetch_add(2 * (4 + payload.len()), Ordering::Relaxed);
        self.bytes_recv
            .fetch_add(8 + from_prev.len() + from_next.len(), Ordering::Relaxed);
        self.rounds.fetch_add(1, Ordering::Relaxed);
        Ok((from_prev, from_next))
    }
}

async fn connect_with_retry(addr: &str) -> Result<TcpStream, String> {
    let mut last_err = String::new();
    for _ in 0..50 {
        match TcpStream::connect(addr).await {
            Ok(s) => return Ok(s),
            Err(e) => {
                last_err = e.to_string();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    Err(format!("failed to connect to peer {addr}: {last_err}"))
}

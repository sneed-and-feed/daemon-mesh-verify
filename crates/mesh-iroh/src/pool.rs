//! Bounded LRU QUIC connection pool keyed by `(EndpointId, alpn)`.
//!
//! Reuses live Iroh QUIC connections across sequential bidirectional streams
//! (`DAEMON_AUTH_ALPN`, `DAEMON_WITNESS_ALPN`, `DAEMON_ARTIFACT_ALPN`) while
//! never holding the internal `Mutex` across `.await` boundaries.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, EndpointId};

/// Default maximum number of live QUIC connections retained in a [`QuicConnectionPool`].
pub const MAX_POOLED_CONNECTIONS: usize = 64;

#[derive(Debug)]
struct PooledEntry {
    conn: Connection,
    last_access: u64,
}

/// Thread-safe, bounded LRU QUIC connection pool backed strictly by `BTreeMap`.
///
/// Keyed by `(EndpointId, alpn)` so connections to the same peer on distinct ALPNs
/// remain isolated. Never holds its internal `Mutex` across `.await` points.
#[derive(Debug)]
pub struct QuicConnectionPool {
    entries: Mutex<BTreeMap<(EndpointId, Vec<u8>), PooledEntry>>,
    max_entries: usize,
    access_clock: AtomicU64,
    connect_count: AtomicU64,
    reuse_count: AtomicU64,
}

impl Default for QuicConnectionPool {
    fn default() -> Self {
        Self::new()
    }
}

impl QuicConnectionPool {
    /// Construct a connection pool with the default capacity (`MAX_POOLED_CONNECTIONS = 64`).
    #[must_use]
    pub const fn new() -> Self {
        Self::with_capacity(MAX_POOLED_CONNECTIONS)
    }

    /// Construct a connection pool retaining at most `max_entries` live connections.
    #[must_use]
    pub const fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            max_entries,
            access_clock: AtomicU64::new(0),
            connect_count: AtomicU64::new(0),
            reuse_count: AtomicU64::new(0),
        }
    }

    fn next_access_tick(&self) -> u64 {
        self.access_clock
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }

    fn lookup_live(&self, peer_id: EndpointId, alpn: &[u8]) -> Option<Connection> {
        let key = (peer_id, alpn.to_vec());
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = map.get_mut(&key) {
            if entry.conn.close_reason().is_none() {
                entry.last_access = self.next_access_tick();
                self.reuse_count.fetch_add(1, Ordering::Relaxed);
                return Some(entry.conn.clone());
            }
            map.remove(&key);
        }
        None
    }

    fn insert_connection(&self, peer_id: EndpointId, alpn: &[u8], conn: Connection) {
        if self.max_entries == 0 {
            return;
        }
        let key = (peer_id, alpn.to_vec());
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);

        // Prune already-closed entries first so closed handles never displace live ones.
        map.retain(|_, entry| entry.conn.close_reason().is_none());

        if !map.contains_key(&key) {
            while map.len() >= self.max_entries {
                let oldest_key = map
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_access)
                    .map(|(k, _)| k.clone());
                if let Some(evict_key) = oldest_key {
                    map.remove(&evict_key);
                } else {
                    break;
                }
            }
        }

        let tick = self.next_access_tick();
        map.insert(
            key,
            PooledEntry {
                conn,
                last_access: tick,
            },
        );
    }

    async fn get_or_connect_inner(
        &self,
        endpoint: &Endpoint,
        addr: EndpointAddr,
        alpn: &[u8],
    ) -> Result<(Connection, bool), String> {
        let peer_id = addr.id;
        if let Some(conn) = self.lookup_live(peer_id, alpn) {
            return Ok((conn, true));
        }

        let conn = endpoint
            .connect(addr, alpn)
            .await
            .map_err(|e| format!("QUIC connect failed: {e:#}"))?;
        self.connect_count.fetch_add(1, Ordering::Relaxed);
        self.insert_connection(peer_id, alpn, conn.clone());
        Ok((conn, false))
    }

    /// Return an open pooled [`Connection`] for `(peer, alpn)` if available, or establish,
    /// cache (evicting the least-recently-used entry if full), and return a new connection.
    pub async fn get_or_connect(
        &self,
        endpoint: &Endpoint,
        peer: impl Into<EndpointAddr>,
        alpn: &[u8],
    ) -> Result<Connection, String> {
        let (conn, _was_cached) = self
            .get_or_connect_inner(endpoint, peer.into(), alpn)
            .await?;
        Ok(conn)
    }

    /// Acquire a pooled [`Connection`] and open a bidirectional QUIC stream on it.
    ///
    /// If opening a stream fails on a previously cached connection (for example, because the
    /// remote peer closed it concurrently), evicts that `(peer, alpn)` entry and retries
    /// `endpoint.connect` + `open_bi` once.
    pub async fn open_bi(
        &self,
        endpoint: &Endpoint,
        peer: impl Into<EndpointAddr>,
        alpn: &[u8],
    ) -> Result<(Connection, SendStream, RecvStream), String> {
        let addr: EndpointAddr = peer.into();
        let peer_id = addr.id;
        let (conn, was_cached) = self
            .get_or_connect_inner(endpoint, addr.clone(), alpn)
            .await?;

        match conn.open_bi().await {
            Ok((send, recv)) => Ok((conn, send, recv)),
            Err(first_err) => {
                self.evict(peer_id, alpn);
                if !was_cached {
                    return Err(format!("QUIC open_bi failed: {first_err:#}"));
                }

                let fresh_conn = endpoint
                    .connect(addr, alpn)
                    .await
                    .map_err(|e| format!("QUIC reconnect failed after stale open_bi: {e:#}"))?;
                self.connect_count.fetch_add(1, Ordering::Relaxed);

                let (send, recv) = fresh_conn
                    .open_bi()
                    .await
                    .map_err(|e| format!("QUIC open_bi failed after reconnect: {e:#}"))?;
                self.insert_connection(peer_id, alpn, fresh_conn.clone());
                Ok((fresh_conn, send, recv))
            }
        }
    }

    /// Remove any pooled connection entry for `(peer_id, alpn)`.
    pub fn evict(&self, peer_id: EndpointId, alpn: &[u8]) {
        let key = (peer_id, alpn.to_vec());
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        map.remove(&key);
    }

    /// Return the number of currently open connections retained in the pool.
    #[must_use]
    pub fn active_connection_count(&self) -> usize {
        let map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        map.values()
            .filter(|entry| entry.conn.close_reason().is_none())
            .count()
    }

    /// Return the cumulative number of fresh QUIC connections established by this pool.
    #[must_use]
    pub fn connect_count(&self) -> u64 {
        self.connect_count.load(Ordering::Relaxed)
    }

    /// Return the cumulative number of pooled connection reuses served by this pool.
    #[must_use]
    pub fn reuse_count(&self) -> u64 {
        self.reuse_count.load(Ordering::Relaxed)
    }

    /// Remove every entry from the pool and close each QUIC connection with `(code, reason)`.
    pub fn close_all(&self, code: u32, reason: &[u8]) {
        let drained: Vec<PooledEntry> = {
            let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *map).into_values().collect()
        };
        for entry in drained {
            entry.conn.close(code.into(), reason);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh::SecretKey;
    use iroh::address_lookup::MemoryLookup;
    use iroh::protocol::{AcceptError, ProtocolHandler, Router};
    use tokio::time::timeout;

    use super::*;
    use crate::transport::{TransportMode, bind_offline_endpoint};

    const TEST_ALPN_A: &[u8] = b"/sneed-daemon/pool-test-a/1";
    const TEST_ALPN_B: &[u8] = b"/sneed-daemon/pool-test-b/1";
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    #[derive(Debug, Clone)]
    struct MultiStreamEchoHandler;

    impl ProtocolHandler for MultiStreamEchoHandler {
        async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
            loop {
                let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                    break;
                };
                let mut buf = [0u8; 4];
                if recv.read_exact(&mut buf).await.is_err() {
                    break;
                }
                if send.write_all(&buf).await.is_err() {
                    break;
                }
                let _ = send.finish();
            }
            Ok(())
        }
    }

    #[derive(Debug, Clone)]
    struct OneShotCloseHandler;

    impl ProtocolHandler for OneShotCloseHandler {
        async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
            if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let mut buf = [0u8; 4];
                if recv.read_exact(&mut buf).await.is_ok() && send.write_all(&buf).await.is_ok() {
                    let _ = send.finish();
                    let _ = timeout(Duration::from_millis(50), send.stopped()).await;
                }
            }
            conn.close(0u32.into(), b"one-shot-done");
            Ok(())
        }
    }

    fn seed(tag: u8) -> [u8; 32] {
        *blake3::hash(&[b'p', b'o', b'o', b'l', tag]).as_bytes()
    }

    async fn spawn_echo_router(seed_tag: u8, lookup: &MemoryLookup) -> Router {
        let bound = bind_offline_endpoint(
            SecretKey::from_bytes(&seed(seed_tag)),
            TransportMode::loopback_with(lookup.clone()),
            None,
        )
        .await
        .expect("bind offline endpoint");
        lookup.add_endpoint_info(bound.endpoint.addr());
        Router::builder(bound.endpoint)
            .accept(TEST_ALPN_A, MultiStreamEchoHandler)
            .accept(TEST_ALPN_B, MultiStreamEchoHandler)
            .spawn()
    }

    async fn spawn_client_router(seed_tag: u8, lookup: &MemoryLookup) -> Router {
        let bound = bind_offline_endpoint(
            SecretKey::from_bytes(&seed(seed_tag)),
            TransportMode::loopback_with(lookup.clone()),
            None,
        )
        .await
        .expect("bind offline client endpoint");
        lookup.add_endpoint_info(bound.endpoint.addr());
        Router::builder(bound.endpoint).spawn()
    }

    async fn echo_roundtrip(
        pool: &QuicConnectionPool,
        endpoint: &Endpoint,
        target: EndpointAddr,
        alpn: &[u8],
        payload: [u8; 4],
    ) {
        let (_conn, mut send, mut recv) = pool
            .open_bi(endpoint, target, alpn)
            .await
            .expect("open_bi must succeed");
        send.write_all(&payload).await.expect("write payload");
        let _ = send.finish();
        let mut echoed = [0u8; 4];
        recv.read_exact(&mut echoed)
            .await
            .expect("read echoed payload");
        assert_eq!(echoed, payload);
    }

    #[test]
    fn pool_send_sync_and_default_state() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<QuicConnectionPool>();

        let pool = QuicConnectionPool::default();
        assert_eq!(pool.active_connection_count(), 0);
        assert_eq!(pool.connect_count(), 0);
        assert_eq!(pool.reuse_count(), 0);
        assert_eq!(pool.max_entries, MAX_POOLED_CONNECTIONS);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pool_loopback_reuse_evict_stats_and_close_all() {
        timeout(TEST_TIMEOUT, async {
            let lookup = MemoryLookup::new();
            let server = spawn_echo_router(1, &lookup).await;
            let client = spawn_client_router(2, &lookup).await;
            let pool = QuicConnectionPool::new();

            let server_addr = server.endpoint().addr();
            let server_id = server.endpoint().id();

            // 1. Cold connect populates pool.
            let conn1 = pool
                .get_or_connect(client.endpoint(), server_addr.clone(), TEST_ALPN_A)
                .await
                .expect("first connect");
            assert_eq!(pool.connect_count(), 1);
            assert_eq!(pool.reuse_count(), 0);
            assert_eq!(pool.active_connection_count(), 1);

            // 2. Subsequent get_or_connect reuses the live connection.
            let conn2 = pool
                .get_or_connect(client.endpoint(), server_addr.clone(), TEST_ALPN_A)
                .await
                .expect("reused connect");
            assert_eq!(conn1.remote_id(), conn2.remote_id());
            assert_eq!(pool.connect_count(), 1);
            assert_eq!(pool.reuse_count(), 1);
            assert_eq!(pool.active_connection_count(), 1);

            // 3. Multiple sequential open_bi exchanges share the same pooled QUIC connection.
            for seq in 0u8..4 {
                echo_roundtrip(
                    &pool,
                    client.endpoint(),
                    server_addr.clone(),
                    TEST_ALPN_A,
                    [0xA0, 0x01, 0x02, seq],
                )
                .await;
            }
            assert_eq!(pool.connect_count(), 1);
            assert_eq!(pool.reuse_count(), 5);
            assert_eq!(pool.active_connection_count(), 1);

            // 4. Explicit eviction forces a fresh connection on the next call.
            pool.evict(server_id, TEST_ALPN_A);
            assert_eq!(pool.active_connection_count(), 0);

            let conn3 = pool
                .get_or_connect(client.endpoint(), server_addr.clone(), TEST_ALPN_A)
                .await
                .expect("reconnect after evict");
            assert_eq!(pool.connect_count(), 2);
            assert_eq!(pool.reuse_count(), 5);
            assert_eq!(pool.active_connection_count(), 1);

            // 5. close_all drains the pool and closes all retained connections.
            pool.close_all(0, b"pool-shutdown");
            assert_eq!(pool.active_connection_count(), 0);
            assert!(conn3.close_reason().is_some());

            client.shutdown().await.expect("shutdown client");
            server.shutdown().await.expect("shutdown server");
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pool_open_bi_recovers_from_closed_cached_connection() {
        timeout(TEST_TIMEOUT, async {
            let lookup = MemoryLookup::new();
            let bound_server = bind_offline_endpoint(
                SecretKey::from_bytes(&seed(11)),
                TransportMode::loopback_with(lookup.clone()),
                None,
            )
            .await
            .expect("bind one-shot server");
            lookup.add_endpoint_info(bound_server.endpoint.addr());
            let server = Router::builder(bound_server.endpoint)
                .accept(TEST_ALPN_A, OneShotCloseHandler)
                .spawn();

            let client = spawn_client_router(12, &lookup).await;
            let pool = QuicConnectionPool::new();
            let server_addr = server.endpoint().addr();

            // First exchange succeeds; server closes the connection immediately afterward.
            let (first_conn, mut send, mut recv) = pool
                .open_bi(client.endpoint(), server_addr.clone(), TEST_ALPN_A)
                .await
                .expect("first open_bi");
            send.write_all(b"ping").await.expect("write ping");
            let _ = send.finish();
            let mut reply = [0u8; 4];
            recv.read_exact(&mut reply).await.expect("read ping");
            assert_eq!(&reply, b"ping");
            assert_eq!(pool.connect_count(), 1);

            // Wait until the server's close arrives so the cached connection is stale.
            let _ = timeout(Duration::from_secs(2), first_conn.closed()).await;
            assert!(first_conn.close_reason().is_some());

            // Second open_bi transparently evicts the closed handle and establishes a new one.
            echo_roundtrip(&pool, client.endpoint(), server_addr, TEST_ALPN_A, *b"pong").await;
            assert_eq!(pool.connect_count(), 2);

            pool.close_all(0, b"done");
            client.shutdown().await.expect("shutdown client");
            server.shutdown().await.expect("shutdown server");
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pool_lru_capacity_eviction() {
        timeout(TEST_TIMEOUT, async {
            let lookup = MemoryLookup::new();
            let s1 = spawn_echo_router(21, &lookup).await;
            let s2 = spawn_echo_router(22, &lookup).await;
            let s3 = spawn_echo_router(23, &lookup).await;
            let client = spawn_client_router(24, &lookup).await;

            let pool = QuicConnectionPool::with_capacity(2);
            let a1 = s1.endpoint().addr();
            let a2 = s2.endpoint().addr();
            let a3 = s3.endpoint().addr();

            // Fill capacity with s1 (tick 1) and s2 (tick 2).
            let _ = pool
                .get_or_connect(client.endpoint(), a1.clone(), TEST_ALPN_A)
                .await
                .expect("connect s1");
            let _ = pool
                .get_or_connect(client.endpoint(), a2.clone(), TEST_ALPN_A)
                .await
                .expect("connect s2");
            assert_eq!(pool.active_connection_count(), 2);
            assert_eq!(pool.connect_count(), 2);
            assert_eq!(pool.reuse_count(), 0);

            // Touch s1 so s2 becomes the least-recently-used entry.
            let _ = pool
                .get_or_connect(client.endpoint(), a1.clone(), TEST_ALPN_A)
                .await
                .expect("reuse s1");
            assert_eq!(pool.connect_count(), 2);
            assert_eq!(pool.reuse_count(), 1);

            // Connect s3 -> must evict s2, retaining {s1, s3}.
            let _ = pool
                .get_or_connect(client.endpoint(), a3.clone(), TEST_ALPN_A)
                .await
                .expect("connect s3");
            assert_eq!(pool.active_connection_count(), 2);
            assert_eq!(pool.connect_count(), 3);

            // Both s1 and s3 are cache hits.
            let _ = pool
                .get_or_connect(client.endpoint(), a1.clone(), TEST_ALPN_A)
                .await
                .expect("s1 still cached");
            let _ = pool
                .get_or_connect(client.endpoint(), a3.clone(), TEST_ALPN_A)
                .await
                .expect("s3 still cached");
            assert_eq!(pool.connect_count(), 3);
            assert_eq!(pool.reuse_count(), 3);

            // s2 was evicted, so requesting it establishes a new connection.
            let _ = pool
                .get_or_connect(client.endpoint(), a2, TEST_ALPN_A)
                .await
                .expect("reconnect s2");
            assert_eq!(pool.active_connection_count(), 2);
            assert_eq!(pool.connect_count(), 4);

            pool.close_all(0, b"done");
            client.shutdown().await.expect("shutdown client");
            s1.shutdown().await.expect("shutdown s1");
            s2.shutdown().await.expect("shutdown s2");
            s3.shutdown().await.expect("shutdown s3");
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pool_isolates_distinct_alpns_for_same_peer() {
        timeout(TEST_TIMEOUT, async {
            let lookup = MemoryLookup::new();
            let server = spawn_echo_router(31, &lookup).await;
            let client = spawn_client_router(32, &lookup).await;
            let pool = QuicConnectionPool::new();
            let server_addr = server.endpoint().addr();
            let server_id = server.endpoint().id();

            echo_roundtrip(
                &pool,
                client.endpoint(),
                server_addr.clone(),
                TEST_ALPN_A,
                *b"aaaa",
            )
            .await;
            echo_roundtrip(
                &pool,
                client.endpoint(),
                server_addr.clone(),
                TEST_ALPN_B,
                *b"bbbb",
            )
            .await;
            assert_eq!(pool.connect_count(), 2);
            assert_eq!(pool.active_connection_count(), 2);

            // Evicting ALPN A leaves ALPN B cached.
            pool.evict(server_id, TEST_ALPN_A);
            assert_eq!(pool.active_connection_count(), 1);

            echo_roundtrip(&pool, client.endpoint(), server_addr, TEST_ALPN_B, *b"bb22").await;
            assert_eq!(pool.connect_count(), 2);
            assert_eq!(pool.reuse_count(), 1);

            pool.close_all(0, b"done");
            client.shutdown().await.expect("shutdown client");
            server.shutdown().await.expect("shutdown server");
        })
        .await
        .expect("test timed out");
    }
}

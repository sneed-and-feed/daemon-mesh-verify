//! Strictly offline-first Iroh 1.7 transport builders (`presets::Minimal` + `RelayMode::Disabled`).
//!
//! Supports:
//! - Deterministic loopback mode (`127.0.0.1:0` + `MemoryLookup`) for zero-network E2E tests.
//! - Offline LAN mDNS mode (`MdnsAddressLookup` with `AddrFilter::ip_only()`), attached
//!   gracefully post-bind so environments with multicast disabled never abort `Endpoint::bind()`.
//! - A clean `TransportAdapterHook` extension point for future short-range link adapters
//!   (BLE 5.4 DLE / Wi-Fi Aware) without introducing copyleft dependencies.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use iroh::address_lookup::{AddrFilter, MemoryLookup};
use iroh::endpoint::{BindError, Builder, InvalidSocketAddr, presets};
use iroh::{Endpoint, RelayMode, SecretKey};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use thiserror::Error;
use tracing::warn;

/// Errors returned while constructing or binding an offline-first Iroh endpoint.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("invalid loopback socket address: {0}")]
    InvalidBindAddr(#[from] InvalidSocketAddr),
    #[error("failed to bind offline Iroh endpoint: {0}")]
    Bind(#[from] BindError),
    #[error("transport adapter hook rejected configuration: {0}")]
    AdapterHook(String),
}

/// Extension hook allowing future short-range transport adapters (such as BLE 5.4 DLE or
/// Wi-Fi Aware) to customize an offline Iroh endpoint builder before bind.
///
/// Implementations cannot re-enable cloud relays because `bind_offline_endpoint` always
/// re-enforces `RelayMode::Disabled` after the hook runs.
pub trait TransportAdapterHook: Send + Sync + fmt::Debug + 'static {
    /// Customize the offline `iroh::endpoint::Builder` prior to binding.
    fn configure_builder(&self, builder: Builder) -> Result<Builder, TransportError>;
}

/// Default no-op transport adapter hook.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopTransportHook;

impl TransportAdapterHook for NoopTransportHook {
    fn configure_builder(&self, builder: Builder) -> Result<Builder, TransportError> {
        Ok(builder)
    }
}

/// Offline-only transport mode for a `DaemonNode`.
#[derive(Debug, Clone)]
pub enum TransportMode {
    /// Strictly local `127.0.0.1:0` UDP loopback with explicit in-memory `MemoryLookup`.
    Loopback { lookup: MemoryLookup },
    /// Offline LAN UDP binding with post-bind `MdnsAddressLookup` (relay URLs filtered out).
    LanMdns {
        /// Optional custom mDNS service label (defaults to `irohv1` when `None`).
        service_name: Option<String>,
        /// Optional mDNS discovery query cadence (defaults to `iroh-mdns-address-lookup` default).
        discovery_cadence: Option<Duration>,
    },
}

impl TransportMode {
    /// Construct a fresh loopback transport mode backed by a new `MemoryLookup`.
    #[must_use]
    pub fn loopback() -> Self {
        Self::Loopback {
            lookup: MemoryLookup::new(),
        }
    }

    /// Construct a loopback transport mode sharing a caller-supplied `MemoryLookup`.
    #[must_use]
    pub const fn loopback_with(lookup: MemoryLookup) -> Self {
        Self::Loopback { lookup }
    }

    /// Construct a LAN mDNS transport mode with default service name and cadence.
    #[must_use]
    pub const fn lan_mdns() -> Self {
        Self::LanMdns {
            service_name: None,
            discovery_cadence: None,
        }
    }
}

/// Result of binding an offline-first Iroh endpoint.
#[derive(Debug)]
pub struct BoundTransport {
    pub endpoint: Endpoint,
    pub memory_lookup: Option<MemoryLookup>,
    pub mdns: Option<MdnsAddressLookup>,
    /// Populated if `MdnsAddressLookup` could not initialize (e.g., multicast blocked in CI),
    /// while leaving `endpoint` bound and operational.
    pub mdns_error: Option<String>,
}

/// Bind a strictly offline Iroh 1.7 `Endpoint` using `presets::Minimal` and `RelayMode::Disabled`.
///
/// Cloud DNS/Pkarr lookup services and cloud relays are never enabled.
pub async fn bind_offline_endpoint(
    secret_key: SecretKey,
    mode: TransportMode,
    adapter_hook: Option<Arc<dyn TransportAdapterHook>>,
) -> Result<BoundTransport, TransportError> {
    bind_offline_endpoint_with_crypto_provider(secret_key, mode, adapter_hook, None).await
}

/// Bind a strictly offline Iroh 1.7 `Endpoint` with an optional custom `rustls::crypto::CryptoProvider`
/// (e.g., `pq_only_crypto_provider()` for zero-downgrade `X25519MLKEM768` enforcement).
pub async fn bind_offline_endpoint_with_crypto_provider(
    secret_key: SecretKey,
    mode: TransportMode,
    adapter_hook: Option<Arc<dyn TransportAdapterHook>>,
    crypto_provider: Option<Arc<rustls::crypto::CryptoProvider>>,
) -> Result<BoundTransport, TransportError> {
    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(secret_key)
        .relay_mode(RelayMode::Disabled)
        .addr_filter(AddrFilter::ip_only());

    if let Some(provider) = crypto_provider {
        builder = builder.crypto_provider(provider);
    }

    if let Some(hook) = adapter_hook {
        builder = hook.configure_builder(builder)?;
        // Defense-in-depth: guarantee offline-only posture regardless of adapter hook behavior.
        builder = builder
            .relay_mode(RelayMode::Disabled)
            .addr_filter(AddrFilter::ip_only());
    }

    match mode {
        TransportMode::Loopback { lookup } => {
            let endpoint = builder
                .clear_ip_transports()
                .bind_addr("127.0.0.1:0")?
                .address_lookup(lookup.clone())
                .bind()
                .await?;
            Ok(BoundTransport {
                endpoint,
                memory_lookup: Some(lookup),
                mdns: None,
                mdns_error: None,
            })
        }
        TransportMode::LanMdns {
            service_name,
            discovery_cadence,
        } => {
            let endpoint = builder.bind().await?;
            let mut mdns_builder = MdnsAddressLookup::builder().addr_filter(AddrFilter::ip_only());
            if let Some(name) = service_name {
                mdns_builder = mdns_builder.service_name(name);
            }
            if let Some(cadence) = discovery_cadence {
                mdns_builder = mdns_builder.discovery_cadence(cadence);
            }

            // Attach mDNS gracefully post-bind so multicast restrictions never abort bind().
            match mdns_builder.build(endpoint.id()) {
                Ok(mdns) => {
                    if let Ok(lookup_services) = endpoint.address_lookup() {
                        lookup_services.add(mdns.clone());
                    }
                    Ok(BoundTransport {
                        endpoint,
                        memory_lookup: None,
                        mdns: Some(mdns),
                        mdns_error: None,
                    })
                }
                Err(err) => {
                    let msg = format!("{err:#}");
                    warn!(error = %msg, "mDNS address lookup unavailable; continuing with direct IP endpoint");
                    Ok(BoundTransport {
                        endpoint,
                        memory_lookup: None,
                        mdns: None,
                        mdns_error: Some(msg),
                    })
                }
            }
        }
    }
}

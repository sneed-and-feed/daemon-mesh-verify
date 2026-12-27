//! `mesh-oracle` — K-of-N Byzantine-tolerant peer-to-peer observation consensus
//! ("Chainlink for Agents") over live offline-first Iroh QUIC streams.

#![forbid(unsafe_code)]

pub mod consensus;
pub mod handler;

pub use crate::consensus::{
    AggregationOutcome, DOMAIN_ORACLE_OBSERVATION, ObservationValue, OracleEquivocationEvidence,
    OracleError, OracleObservationBody, OracleQuorumPolicy, OracleQuorumReport,
    SignedOracleObservation, aggregate_quorum_report,
};
pub use crate::handler::{
    DAEMON_ORACLE_ALPN, MAX_ORACLE_FRAME_BYTES, ObservationProvider, OracleHandler, OracleRequest,
    OracleResponse, StaticObservationProvider, TAG_ORACLE_REQUEST, TAG_ORACLE_RESPONSE,
    collect_oracle_quorum, collect_oracle_quorum_with_clock, request_oracle_observation,
};

#[cfg(kani)]
mod kani_proofs;

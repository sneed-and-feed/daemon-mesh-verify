//! Pure deterministic Mealy session automata for `DAEMON_AUTH_ALPN` and
//! `DAEMON_WITNESS_ALPN`, matching `vectors/v006_protocol_schema.json`,
//! `mesh-iroh::handler`, and `mesh-iroh::witness`.
//!
//! Enforces:
//! - Strict cache non-interference (zero cache insertion unless hydration
//!   verifies every missing CID digest AND policy admission permits).
//! - Absorbing terminal states on both automata.
//! - Linear single-receipt issuance (`receipt_count <= 1`) and strict
//!   channel-binding / nonce-echo / RTT distance-bound ordering on witness
//!   sessions.

/// State of a `DAEMON_AUTH_ALPN` capability-admission session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthSessionState<C> {
    /// Initial state awaiting `0x01` Warm or `0x02` Cold invocation frame.
    Idle,
    /// Warm invocation had cache misses; waiting for `0x05 HydrateBlobs` on the same stream.
    AwaitingHydration {
        required_cids: Vec<C>,
        missing_cids: Vec<C>,
        pending_admit_permits: bool,
    },
    /// Absorbing terminal state after emitting `0x04 PolicyReceipt`.
    Terminated { permit: bool },
}

/// Input events driving [`AuthSessionMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthSessionEvent<C> {
    /// Received `0x01` Warm invocation requiring `required_cids`, with Cedar admission outcome `admit_permits`.
    RecvWarm {
        required_cids: Vec<C>,
        admit_permits: bool,
    },
    /// Received `0x02` Cold self-contained invocation with optional warm-cache artifacts `required_cids`.
    RecvCold {
        required_cids: Vec<C>,
        admit_permits: bool,
    },
    /// Received `0x05 HydrateBlobs` carrying `(claimed_cid, actual_digest)` pairs.
    RecvHydrate { provided_blobs: Vec<(C, C)> },
    /// Received an unexpected, malformed, or out-of-order frame.
    RecvUnexpected,
}

/// Deterministic Mealy output produced by [`AuthSessionMachine::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthSessionOutput<C> {
    /// Emit `0x03 NeedCidResponse` requesting the missing CIDs on the same bidirectional stream.
    NeedCids(Vec<C>),
    /// Emit terminal `0x04 PolicyReceipt` with admission outcome `permit`.
    Receipt { permit: bool },
    /// Session was already terminated; event was ignored with zero state or cache effect.
    Ignored,
}

/// Pure deterministic Mealy machine for `DAEMON_AUTH_ALPN` 1-RTT hydration and cache admission.
///
/// Generic over content identifier type `C` (e.g., `[u8; 32]` in `mesh-iroh` live handlers
/// and `u64` in differential protocol vectors). Uses a deduplicated insertion-order `Vec<C>`
/// mirroring `DaemonSpec.SessionAutomata.AuthMachine.cache : List CidId` 1:1 with zero
/// B-tree rebalancing overhead under Kani bit-vector model checking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSessionMachine<C: Ord + Copy> {
    state: AuthSessionState<C>,
    cache: Vec<C>,
    cache_mutated: bool,
}

/// Concrete `AuthSessionMachine` parameterized by 32-byte BLAKE3 CIDs for `mesh-iroh`.
pub type ByteCidAuthSession = AuthSessionMachine<[u8; 32]>;

/// Concrete `AuthSessionMachine` parameterized by `u64` CIDs for Lean differential vectors.
pub type U64AuthSession = AuthSessionMachine<u64>;

impl<C: Ord + Copy> AuthSessionMachine<C> {
    /// Create a fresh `Idle` auth session seeded with `initial_cache`.
    #[must_use]
    pub fn new(initial_cache: impl IntoIterator<Item = C>) -> Self {
        let mut cache = Vec::with_capacity(4);
        for cid in initial_cache {
            if !cache.contains(&cid) {
                cache.push(cid);
            }
        }
        Self {
            state: AuthSessionState::Idle,
            cache,
            cache_mutated: false,
        }
    }

    /// Return the current session state.
    #[must_use]
    pub const fn state(&self) -> &AuthSessionState<C> {
        &self.state
    }

    /// Return the current verified CID cache slice (deduplicated, insertion-order).
    #[must_use]
    pub fn cache(&self) -> &[C] {
        &self.cache
    }

    /// Return `true` iff at least one new CID was inserted into `cache` during this session.
    #[must_use]
    pub const fn cache_mutated(&self) -> bool {
        self.cache_mutated
    }

    /// Return `true` iff the session has reached `Terminated`.
    #[must_use]
    pub const fn is_terminated(&self) -> bool {
        matches!(self.state, AuthSessionState::Terminated { .. })
    }

    /// Return `true` iff the session terminated with `permit == true`.
    #[must_use]
    pub const fn is_permitted(&self) -> bool {
        matches!(self.state, AuthSessionState::Terminated { permit: true })
    }

    fn insert_unique_cid(&mut self, cid: C) {
        if !self.cache.contains(&cid) {
            self.cache.push(cid);
            self.cache_mutated = true;
        }
    }

    /// Advance the session automaton by one input event and return its deterministic output.
    pub fn step(&mut self, event: AuthSessionEvent<C>) -> AuthSessionOutput<C> {
        match &self.state {
            AuthSessionState::Terminated { .. } => AuthSessionOutput::Ignored,

            AuthSessionState::Idle => match event {
                AuthSessionEvent::RecvWarm {
                    required_cids,
                    admit_permits,
                } => {
                    let mut missing_cids = Vec::with_capacity(required_cids.len());
                    for &cid in &required_cids {
                        if !self.cache.contains(&cid) && !missing_cids.contains(&cid) {
                            missing_cids.push(cid);
                        }
                    }
                    if missing_cids.is_empty() {
                        self.state = AuthSessionState::Terminated {
                            permit: admit_permits,
                        };
                        AuthSessionOutput::Receipt {
                            permit: admit_permits,
                        }
                    } else {
                        let out_missing = missing_cids.clone();
                        self.state = AuthSessionState::AwaitingHydration {
                            required_cids,
                            missing_cids,
                            pending_admit_permits: admit_permits,
                        };
                        AuthSessionOutput::NeedCids(out_missing)
                    }
                }
                AuthSessionEvent::RecvCold {
                    required_cids,
                    admit_permits,
                } => {
                    if admit_permits {
                        for cid in required_cids {
                            self.insert_unique_cid(cid);
                        }
                    }
                    self.state = AuthSessionState::Terminated {
                        permit: admit_permits,
                    };
                    AuthSessionOutput::Receipt {
                        permit: admit_permits,
                    }
                }
                AuthSessionEvent::RecvHydrate { .. } | AuthSessionEvent::RecvUnexpected => {
                    self.state = AuthSessionState::Terminated { permit: false };
                    AuthSessionOutput::Receipt { permit: false }
                }
            },

            AuthSessionState::AwaitingHydration {
                missing_cids,
                pending_admit_permits,
                ..
            } => {
                let missing_snapshot = missing_cids.clone();
                let admit_permits = *pending_admit_permits;
                match event {
                    AuthSessionEvent::RecvHydrate { provided_blobs } => {
                        let hydration_valid =
                            verify_hydration_blobs(&missing_snapshot, &provided_blobs);
                        if hydration_valid && admit_permits {
                            for cid in missing_snapshot {
                                self.insert_unique_cid(cid);
                            }
                            self.state = AuthSessionState::Terminated { permit: true };
                            AuthSessionOutput::Receipt { permit: true }
                        } else {
                            // Fail closed with zero cache mutations on digest mismatch,
                            // missing/extra blobs, or Cedar Deny.
                            self.state = AuthSessionState::Terminated { permit: false };
                            AuthSessionOutput::Receipt { permit: false }
                        }
                    }
                    AuthSessionEvent::RecvWarm { .. }
                    | AuthSessionEvent::RecvCold { .. }
                    | AuthSessionEvent::RecvUnexpected => {
                        self.state = AuthSessionState::Terminated { permit: false };
                        AuthSessionOutput::Receipt { permit: false }
                    }
                }
            }
        }
    }
}

/// Verify that `provided_blobs` supplies an exact digest-verified match (`actual_digest == claimed_cid`)
/// for every CID in `missing_cids` with exact count parity.
#[must_use]
pub fn verify_hydration_blobs<C: Ord + Copy>(
    missing_cids: &[C],
    provided_blobs: &[(C, C)],
) -> bool {
    if provided_blobs.len() != missing_cids.len() {
        return false;
    }
    for &(claimed_cid, actual_digest) in provided_blobs {
        if actual_digest != claimed_cid {
            return false;
        }
    }
    missing_cids.iter().all(|req| {
        provided_blobs
            .iter()
            .any(|&(_, actual_digest)| actual_digest == *req)
    })
}

/// Terminal or intermediate outcome of a `DAEMON_WITNESS_ALPN` session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessOutcome {
    /// Session has not yet terminated.
    None,
    /// Single Ed25519 proximity witness receipt issued after channel binding and RTT bound passed.
    Receipt,
    /// Rejected due to cryptographic channel-binding mismatch (`403`).
    RejectedChannelBinding,
    /// Rejected by witness policy (self-witnessing, revoked, equivocating, or bad epoch hash).
    RejectedPolicy,
    /// Rejected because timed nonce-echo RTT exceeded `max_bound_rtt_ns` (or clock regressed).
    BoundTimeout,
    /// Rejected due to unexpected frame tag, out-of-order message, or mismatched echo nonce.
    MalformedProtocol,
}

/// State of a `DAEMON_WITNESS_ALPN` distance-bounding witness session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessSessionState {
    /// Initial state awaiting `WitnessChallenge`.
    Idle,
    /// Challenge passed channel binding and subject policy checks; ready to issue echo nonce.
    ChallengeVerified,
    /// Echo challenge sent and monotonic timer started at `t0`; awaiting `WitnessEchoResponse`.
    EchoIssued {
        echo_counter: u64,
        echo_nonce: u64,
        t0: u64,
    },
    /// Absorbing terminal state carrying the final [`WitnessOutcome`].
    Terminated(WitnessOutcome),
}

/// Input events driving [`WitnessSessionMachine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessSessionEvent {
    /// Step 1: received `WitnessChallenge` with channel-binding and policy check results.
    RecvChallenge {
        channel_binding_ok: bool,
        subject_valid: bool,
    },
    /// Step 2a: witness issues fresh echo challenge with `(echo_counter, echo_nonce, t0)`.
    IssueEcho {
        echo_counter: u64,
        echo_nonce: u64,
        t0: u64,
    },
    /// Step 2b: received `WitnessEchoResponse` carrying `resp_nonce` at monotonic timestamp `t1`.
    RecvEchoResponse { resp_nonce: u64, t1: u64 },
    /// Received an unexpected or malformed frame.
    RecvUnexpected,
}

/// Pure deterministic Mealy machine for `DAEMON_WITNESS_ALPN` timed nonce-echo distance bounding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessSessionMachine {
    state: WitnessSessionState,
    receipt_count: u8,
    max_bound_rtt_ns: u64,
}

impl WitnessSessionMachine {
    /// Create a fresh `Idle` witness session enforcing `max_bound_rtt_ns`.
    #[must_use]
    pub const fn new(max_bound_rtt_ns: u64) -> Self {
        Self {
            state: WitnessSessionState::Idle,
            receipt_count: 0,
            max_bound_rtt_ns,
        }
    }

    /// Return the current witness session state.
    #[must_use]
    pub const fn state(&self) -> WitnessSessionState {
        self.state
    }

    /// Return the number of receipts emitted by this session (strictly `0` or `1`).
    #[must_use]
    pub const fn receipt_count(&self) -> u8 {
        self.receipt_count
    }

    /// Return the configured RTT upper bound in nanoseconds.
    #[must_use]
    pub const fn max_bound_rtt_ns(&self) -> u64 {
        self.max_bound_rtt_ns
    }

    /// Return the terminal [`WitnessOutcome`], or [`WitnessOutcome::None`] if not yet terminated.
    #[must_use]
    pub const fn outcome(&self) -> WitnessOutcome {
        match self.state {
            WitnessSessionState::Terminated(outcome) => outcome,
            WitnessSessionState::Idle
            | WitnessSessionState::ChallengeVerified
            | WitnessSessionState::EchoIssued { .. } => WitnessOutcome::None,
        }
    }

    /// Advance the witness session automaton by one event and return the resulting state.
    pub fn step(&mut self, event: WitnessSessionEvent) -> WitnessSessionState {
        match self.state {
            WitnessSessionState::Terminated(_) => self.state,

            WitnessSessionState::Idle => {
                self.state = match event {
                    WitnessSessionEvent::RecvChallenge {
                        channel_binding_ok,
                        subject_valid,
                    } => {
                        if !channel_binding_ok {
                            WitnessSessionState::Terminated(WitnessOutcome::RejectedChannelBinding)
                        } else if !subject_valid {
                            WitnessSessionState::Terminated(WitnessOutcome::RejectedPolicy)
                        } else {
                            WitnessSessionState::ChallengeVerified
                        }
                    }
                    WitnessSessionEvent::IssueEcho { .. }
                    | WitnessSessionEvent::RecvEchoResponse { .. }
                    | WitnessSessionEvent::RecvUnexpected => {
                        WitnessSessionState::Terminated(WitnessOutcome::MalformedProtocol)
                    }
                };
                self.state
            }

            WitnessSessionState::ChallengeVerified => {
                self.state = match event {
                    WitnessSessionEvent::IssueEcho {
                        echo_counter,
                        echo_nonce,
                        t0,
                    } => WitnessSessionState::EchoIssued {
                        echo_counter,
                        echo_nonce,
                        t0,
                    },
                    WitnessSessionEvent::RecvChallenge { .. }
                    | WitnessSessionEvent::RecvEchoResponse { .. }
                    | WitnessSessionEvent::RecvUnexpected => {
                        WitnessSessionState::Terminated(WitnessOutcome::MalformedProtocol)
                    }
                };
                self.state
            }

            WitnessSessionState::EchoIssued { echo_nonce, t0, .. } => {
                match event {
                    WitnessSessionEvent::RecvEchoResponse { resp_nonce, t1 } => {
                        if resp_nonce != echo_nonce {
                            self.state =
                                WitnessSessionState::Terminated(WitnessOutcome::MalformedProtocol);
                        } else if t1 < t0 || t1 - t0 > self.max_bound_rtt_ns {
                            self.state =
                                WitnessSessionState::Terminated(WitnessOutcome::BoundTimeout);
                        } else {
                            self.receipt_count += 1;
                            self.state = WitnessSessionState::Terminated(WitnessOutcome::Receipt);
                        }
                    }
                    WitnessSessionEvent::RecvChallenge { .. }
                    | WitnessSessionEvent::IssueEcho { .. }
                    | WitnessSessionEvent::RecvUnexpected => {
                        self.state =
                            WitnessSessionState::Terminated(WitnessOutcome::MalformedProtocol);
                    }
                }
                self.state
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_warm_hydration_permit_and_deny_non_interference() {
        // Happy path: miss -> hydrate -> permit -> cache populated -> terminated absorbing.
        let mut s = U64AuthSession::new([10]);
        let out1 = s.step(AuthSessionEvent::RecvWarm {
            required_cids: vec![10, 20, 30],
            admit_permits: true,
        });
        assert_eq!(out1, AuthSessionOutput::NeedCids(vec![20, 30]));
        assert!(!s.cache_mutated());

        let out2 = s.step(AuthSessionEvent::RecvHydrate {
            provided_blobs: vec![(30, 30), (20, 20)],
        });
        assert_eq!(out2, AuthSessionOutput::Receipt { permit: true });
        assert!(s.is_permitted());
        assert!(s.cache_mutated());
        assert_eq!(s.cache(), &[10, 20, 30]);

        // Absorbing termination: subsequent events must be ignored.
        let out3 = s.step(AuthSessionEvent::RecvCold {
            required_cids: vec![99],
            admit_permits: true,
        });
        assert_eq!(out3, AuthSessionOutput::Ignored);
        assert_eq!(s.cache(), &[10, 20, 30]);

        // Cedar Deny after valid hydration: ZERO cache writes!
        let mut s_deny = U64AuthSession::new([10]);
        let _ = s_deny.step(AuthSessionEvent::RecvWarm {
            required_cids: vec![10, 20],
            admit_permits: false,
        });
        let out_deny = s_deny.step(AuthSessionEvent::RecvHydrate {
            provided_blobs: vec![(20, 20)],
        });
        assert_eq!(out_deny, AuthSessionOutput::Receipt { permit: false });
        assert!(!s_deny.cache_mutated());
        assert_eq!(s_deny.cache(), &[10]);

        // Digest mismatch on hydration: ZERO cache writes!
        let mut s_bad = U64AuthSession::new([]);
        let _ = s_bad.step(AuthSessionEvent::RecvWarm {
            required_cids: vec![20],
            admit_permits: true,
        });
        let out_bad = s_bad.step(AuthSessionEvent::RecvHydrate {
            provided_blobs: vec![(20, 999)],
        });
        assert_eq!(out_bad, AuthSessionOutput::Receipt { permit: false });
        assert!(!s_bad.cache_mutated());
        assert!(s_bad.cache().is_empty());
    }

    #[test]
    fn auth_byte_cid_session_works_with_32_byte_cids() {
        let cid_a = [0xAA; 32];
        let cid_b = [0xBB; 32];
        let mut s = ByteCidAuthSession::new([cid_a]);
        assert_eq!(
            s.step(AuthSessionEvent::RecvWarm {
                required_cids: vec![cid_a, cid_b],
                admit_permits: true,
            }),
            AuthSessionOutput::NeedCids(vec![cid_b])
        );
        assert_eq!(
            s.step(AuthSessionEvent::RecvHydrate {
                provided_blobs: vec![(cid_b, cid_b)],
            }),
            AuthSessionOutput::Receipt { permit: true }
        );
        assert!(s.cache().contains(&cid_b));
    }

    #[test]
    fn witness_happy_path_timeout_mismatch_and_linearity() {
        let mut w = WitnessSessionMachine::new(500_000_000);
        assert_eq!(w.outcome(), WitnessOutcome::None);
        assert_eq!(
            w.step(WitnessSessionEvent::RecvChallenge {
                channel_binding_ok: true,
                subject_valid: true,
            }),
            WitnessSessionState::ChallengeVerified
        );
        assert_eq!(
            w.step(WitnessSessionEvent::IssueEcho {
                echo_counter: 1,
                echo_nonce: 0xDEAD,
                t0: 1_000,
            }),
            WitnessSessionState::EchoIssued {
                echo_counter: 1,
                echo_nonce: 0xDEAD,
                t0: 1_000,
            }
        );
        assert_eq!(
            w.step(WitnessSessionEvent::RecvEchoResponse {
                resp_nonce: 0xDEAD,
                t1: 500_001_000,
            }),
            WitnessSessionState::Terminated(WitnessOutcome::Receipt)
        );
        assert_eq!(w.receipt_count(), 1);

        // Replaying echo response cannot emit a second receipt.
        assert_eq!(
            w.step(WitnessSessionEvent::RecvEchoResponse {
                resp_nonce: 0xDEAD,
                t1: 500_001_000,
            }),
            WitnessSessionState::Terminated(WitnessOutcome::Receipt)
        );
        assert_eq!(w.receipt_count(), 1);

        // Bound timeout when RTT > max_bound_rtt_ns.
        let mut w_timeout = WitnessSessionMachine::new(100);
        w_timeout.step(WitnessSessionEvent::RecvChallenge {
            channel_binding_ok: true,
            subject_valid: true,
        });
        w_timeout.step(WitnessSessionEvent::IssueEcho {
            echo_counter: 1,
            echo_nonce: 7,
            t0: 50,
        });
        assert_eq!(
            w_timeout.step(WitnessSessionEvent::RecvEchoResponse {
                resp_nonce: 7,
                t1: 151,
            }),
            WitnessSessionState::Terminated(WitnessOutcome::BoundTimeout)
        );
        assert_eq!(w_timeout.receipt_count(), 0);

        // Channel binding failure terminates immediately.
        let mut w_cb = WitnessSessionMachine::new(100);
        assert_eq!(
            w_cb.step(WitnessSessionEvent::RecvChallenge {
                channel_binding_ok: false,
                subject_valid: true,
            }),
            WitnessSessionState::Terminated(WitnessOutcome::RejectedChannelBinding)
        );
        assert_eq!(w_cb.receipt_count(), 0);
    }
}

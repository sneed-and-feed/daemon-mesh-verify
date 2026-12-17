// Cedar 4.15 policy set for DaemonMesh PolicyKernel (v0.0.5 — Owner-Root Recovery & Rotation).
// Strictly validated against policies/daemon.cedarschema.
//
// All numeric inequalities (chain depth, chain temporal validity window,
// witness quorum, witness proximity distance, witness freshness, and signed
// user-presence freshness) are enforced directly inside Cedar `forbid` rules
// over raw numeric evidence, with short-circuit overflow guards for 64-bit
// signed Long arithmetic in Cedar SymCC / cvc5.

@id("permit-low")
permit (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeLow",
  resource is DaemonMesh::IntentTarget
)
when {
  context.chainSigsAndScopeValid
};

@id("permit-medium")
permit (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeMedium",
  resource is DaemonMesh::IntentTarget
)
when {
  context.chainSigsAndScopeValid &&
  context.causalAnchored
};

@id("permit-high")
permit (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  context.chainSigsAndScopeValid &&
  context.causalAnchored
};

@id("forbid-chain-depth")
forbid (
  principal is DaemonMesh::Daemon,
  action in [
    DaemonMesh::Action::"InvokeLow",
    DaemonMesh::Action::"InvokeMedium",
    DaemonMesh::Action::"InvokeHigh"
  ],
  resource is DaemonMesh::IntentTarget
)
when {
  context.chainDepth < 1 ||
  context.maxDepth < 1 ||
  context.chainDepth > context.maxDepth
};

@id("forbid-chain-validity-window")
forbid (
  principal is DaemonMesh::Daemon,
  action in [
    DaemonMesh::Action::"InvokeLow",
    DaemonMesh::Action::"InvokeMedium",
    DaemonMesh::Action::"InvokeHigh"
  ],
  resource is DaemonMesh::IntentTarget
)
when {
  context.nowSec < 0 ||
  context.maxChainNotBefore < 0 ||
  context.minChainExpiry < 0 ||
  context.nowSec < context.maxChainNotBefore ||
  context.nowSec > context.minChainExpiry
};

@id("forbid-revoked-actor-or-cid")
forbid (
  principal is DaemonMesh::Daemon,
  action in [
    DaemonMesh::Action::"InvokeLow",
    DaemonMesh::Action::"InvokeMedium",
    DaemonMesh::Action::"InvokeHigh"
  ],
  resource is DaemonMesh::IntentTarget
)
when {
  principal.revoked || context.hasRevokedActorOrCid
};

@id("forbid-equivocating-actor")
forbid (
  principal is DaemonMesh::Daemon,
  action in [
    DaemonMesh::Action::"InvokeLow",
    DaemonMesh::Action::"InvokeMedium",
    DaemonMesh::Action::"InvokeHigh"
  ],
  resource is DaemonMesh::IntentTarget
)
when {
  principal.equivocating || context.hasEquivocator
};

@id("forbid-policy-flag")
forbid (
  principal is DaemonMesh::Daemon,
  action in [
    DaemonMesh::Action::"InvokeLow",
    DaemonMesh::Action::"InvokeMedium",
    DaemonMesh::Action::"InvokeHigh"
  ],
  resource is DaemonMesh::IntentTarget
)
when {
  context.policyForbidFlag
};

@id("forbid-high-witness-quorum")
forbid (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  context.quorumK < 1 ||
  context.distinctVerifiedWitnesses < context.quorumK
};

@id("forbid-high-witness-out-of-range")
forbid (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  context.radiusCm < 0 ||
  context.maxWitnessDistanceCm < 0 ||
  context.maxWitnessDistanceCm > context.radiusCm
};

@id("forbid-high-witness-stale")
forbid (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  context.maxWitnessAgeSec < 0 ||
  context.oldestWitnessAgeSec < 0 ||
  context.oldestWitnessAgeSec > context.maxWitnessAgeSec
};

@id("forbid-high-missing-presence")
forbid (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  !context.presencePresent
};

@id("forbid-high-invalid-presence")
forbid (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  !context.presenceKeyEnrolled ||
  !context.presenceChallengeBound ||
  !context.presenceSigValid ||
  !context.presenceUserVerified
};

@id("forbid-high-stale-presence")
forbid (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  context.presenceAttestedAt < 0 ||
  context.localClockSec < 0 ||
  context.maxPresenceAgeSec < 0 ||
  context.presenceAttestedAt > context.localClockSec ||
  (context.localClockSec - context.presenceAttestedAt) > context.maxPresenceAgeSec
};

@id("forbid-root-epoch-rollback")
forbid (
  principal is DaemonMesh::Daemon,
  action in [
    DaemonMesh::Action::"InvokeLow",
    DaemonMesh::Action::"InvokeMedium",
    DaemonMesh::Action::"InvokeHigh"
  ],
  resource is DaemonMesh::IntentTarget
)
when {
  context.rootEpoch < 0 ||
  context.manifestEpoch < 0 ||
  context.manifestEpoch < context.rootEpoch
};

@id("forbid-stale-root-manifest")
forbid (
  principal is DaemonMesh::Daemon,
  action in [
    DaemonMesh::Action::"InvokeLow",
    DaemonMesh::Action::"InvokeMedium",
    DaemonMesh::Action::"InvokeHigh"
  ],
  resource is DaemonMesh::IntentTarget
)
when {
  context.manifestEpoch > context.rootEpoch ||
  context.intentRootEpoch < 0 ||
  context.intentRootEpoch > context.rootEpoch
};

@id("forbid-high-stale-intent-root-epoch")
forbid (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  context.intentRootEpoch < context.rootEpoch
};

@id("forbid-high-root-equivocation")
forbid (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  context.rootEquivocated
};

@id("forbid-high-recovery-pending")
forbid (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  context.recoveryPending &&
  (context.recoveryDelayEpochs < 0 ||
   context.epochsSinceRecoveryStart < 0 ||
   context.epochsSinceRecoveryStart < context.recoveryDelayEpochs)
};

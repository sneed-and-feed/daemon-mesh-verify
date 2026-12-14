// Cedar 4.15 policy set for DaemonMesh PolicyKernel.
// Strictly validated against policies/daemon.cedarschema.
//
// Separation of positive tier capability grants (permit) from safety-invariant
// deny guards (forbid) ensures:
// 1. 100% decision equivalence with Lean 4 DaemonSpec.PolicyKernel and Rust sim-core
// 2. Every forbid rule is non-dead, pairwise non-subsumed, and operationally active
// 3. Every forbid rule strictly dominates all permit rules (zero escalation paths)

@id("permit-low")
permit (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeLow",
  resource is DaemonMesh::IntentTarget
)
when {
  context.chainValid
};

@id("permit-medium")
permit (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeMedium",
  resource is DaemonMesh::IntentTarget
)
when {
  context.chainValid &&
  context.causalAnchored
};

@id("permit-high")
permit (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  context.chainValid &&
  context.causalAnchored &&
  context.quorumK >= 1 &&
  context.witnessCount >= context.quorumK
};

@id("forbid-revoked-actor")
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
  principal.revoked || context.revoked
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

@id("forbid-high-witness-out-of-range")
forbid (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  !context.witnessInRange
};

@id("forbid-high-witness-stale")
forbid (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  !context.witnessFresh
};

@id("forbid-high-missing-biometric")
forbid (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeHigh",
  resource is DaemonMesh::IntentTarget
)
when {
  !context.biometricRecent
};

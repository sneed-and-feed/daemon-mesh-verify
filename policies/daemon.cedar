// Phase 0 minimal valid Cedar 4.15 policy stub.
// Phase 1 (rust-core-policy) will expand explicit permit/forbid rules with
// spatial quorum, causal anchor, revocation, and equivocation guards and
// verify 100% parity via exhaustive truth-table + feature-gated symcc SMT checks.

@id("permit-low-valid")
permit (
  principal is DaemonMesh::Daemon,
  action == DaemonMesh::Action::"InvokeLow",
  resource is DaemonMesh::IntentTarget
)
when {
  context.chainValid &&
  !context.revoked &&
  !context.hasEquivocator &&
  !context.policyForbidFlag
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

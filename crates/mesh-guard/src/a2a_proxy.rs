//! A2A v1.0 JSON-RPC 2.0 guardrail proxy validating [`sim_core::JsonRpcIntentFrame`]
//! against [`sim_core::AgentCard`] and [`sim_core::ParamSchema`], decoding capability bundles,
//! and attaching canonical [`sim_core::PolicyReceipt`]s.

use std::sync::Arc;

use mesh_iroh::wire::InvokeMeta;
use mesh_iroh::{DaemonNode, SessionBinding};
use mesh_oracle::OracleQuorumReport;
use sim_core::{A2aError, AgentCard, CapabilityBundle, Cid, JsonRpcIntentFrame};

use crate::{GuardError, GuardrailOutcome, LocalToolGuardrail};

/// Combined result returned by [`A2aGuardProxy::handle_intent`].
#[derive(Debug, Clone)]
pub struct A2aProxyOutcome {
    /// Original `JsonRpcIntentFrame` with `policy_receipt` populated from evaluation.
    pub frame: JsonRpcIntentFrame,
    /// Full guardrail decision, deterministic `receipt_cid`, and optional tool JSON output.
    pub guardrail: GuardrailOutcome,
}

fn decode_bundle_from_a2a_frame(
    frame: &JsonRpcIntentFrame,
) -> Result<CapabilityBundle, GuardError> {
    if let Ok(bundle) = CapabilityBundle::decode_dag_cbor(&frame.capability_chain_cbor) {
        return Ok(bundle);
    }
    let chain = frame.decode_signed_chain().map_err(A2aError::from)?;
    let history_merkle_root = frame.history_merkle_root.map(|h| Cid(h.0));
    Ok(CapabilityBundle {
        chain,
        witnesses: Vec::new(),
        history_merkle_root,
        presence: None,
    })
}

/// Validates A2A v1.0 [`JsonRpcIntentFrame`]s against an [`AgentCard`] and delegates execution
/// through a [`LocalToolGuardrail`].
#[derive(Debug, Clone)]
pub struct A2aGuardProxy {
    agent_card: AgentCard,
    guardrail: Arc<LocalToolGuardrail>,
}

impl A2aGuardProxy {
    /// Validate `agent_card` and bind it to `guardrail`.
    pub fn new(
        agent_card: AgentCard,
        guardrail: Arc<LocalToolGuardrail>,
    ) -> Result<Self, GuardError> {
        agent_card.validate()?;
        Ok(Self {
            agent_card,
            guardrail,
        })
    }

    /// Return the validated A2A v1.0 [`AgentCard`].
    #[must_use]
    pub const fn agent_card(&self) -> &AgentCard {
        &self.agent_card
    }

    /// Return the underlying [`LocalToolGuardrail`].
    #[must_use]
    pub fn guardrail(&self) -> &LocalToolGuardrail {
        &self.guardrail
    }

    /// Validate `frame` against `AgentCard` + `ParamSchema`, decode its `CapabilityBundle`,
    /// authorize and conditionally execute via [`LocalToolGuardrail`], and return the frame
    /// with `policy_receipt` populated.
    pub fn handle_intent(
        &self,
        node: &DaemonNode,
        binding: &SessionBinding,
        frame: &JsonRpcIntentFrame,
        target_resource_id: u64,
        oracle_report: Option<&OracleQuorumReport>,
    ) -> Result<A2aProxyOutcome, GuardError> {
        let spec = self
            .guardrail
            .get_tool(&frame.method)
            .ok_or_else(|| GuardError::UnknownTool(frame.method.clone()))?;

        let cap = frame.validate_against_card(&self.agent_card, Some(&spec.param_schema))?;
        let bundle = decode_bundle_from_a2a_frame(frame)?;
        let meta = InvokeMeta::new(frame.id, target_resource_id, cap.required_tier);

        let (guardrail, receipt_frame) = self.guardrail.authorize_and_execute_with_receipt(
            node,
            binding,
            &meta,
            &bundle,
            &frame.method,
            &frame.params,
            oracle_report,
        )?;

        let mut out_frame = frame.clone();
        out_frame.policy_receipt = Some(receipt_frame.cedar_receipt.receipt);

        Ok(A2aProxyOutcome {
            frame: out_frame,
            guardrail,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::json;
    use sim_core::{
        A2aError, AgentCard, DecisionKind, DenyReason, Hash, JSONRPC_VERSION, JsonRpcIntentFrame,
        MethodCapability, Tier,
    };

    use super::*;
    use crate::test_support::GuardTestHarness;
    use crate::{LocalToolGuardrail, StaticToolRegistry};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a2a_guard_proxy_validates_card_populates_receipt_and_enforces_app_policy() {
        let fx = GuardTestHarness::new(4);
        let policy = r#"
@id("permit-a2a-payments")
permit (
  principal is DaemonApp::Agent,
  action == DaemonApp::Action::"Invoke",
  resource is DaemonApp::Tool
)
when {
  context.toolName == "payments.transfer" &&
  context.amountCents <= 50000
};
"#;
        let node = fx.spawn_guard_node(Some(policy)).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let reg = StaticToolRegistry::new().with_handler("payments.transfer", move |args| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "transferred": args["amountCents"] }))
        });
        let guardrail = Arc::new(
            LocalToolGuardrail::new(Arc::new(reg))
                .with_tool(GuardTestHarness::payment_tool_spec(None, None)),
        );
        let card = AgentCard::from_keypair(
            &fx.kp_guard,
            vec![MethodCapability {
                method: "payments.transfer".to_owned(),
                required_tier: Tier::Medium,
                param_schema_id: "payments.transfer.v1".to_owned(),
            }],
        )
        .expect("valid agent card");
        let proxy = A2aGuardProxy::new(card, guardrail).expect("valid a2a proxy");

        let bundle = fx.signed_bundle(7, 0xFF);
        let binding = fx.presenter_binding();

        // 1) Valid A2A frame built via `new_with_signed_chain` -> Permit + populated PolicyReceipt.
        let permit_frame = JsonRpcIntentFrame::new_with_signed_chain(
            41,
            "payments.transfer",
            json!({ "to": "did:peer:10", "amountCents": 20_000 }),
            &bundle.chain,
            vec![],
            Some(Hash::from(fx.epoch_cid)),
            None,
        )
        .expect("build a2a frame");

        let permit_out = proxy
            .handle_intent(&node, &binding, &permit_frame, 1, None)
            .expect("a2a permit");
        assert_eq!(permit_out.guardrail.decision, DecisionKind::Permit);
        assert_eq!(
            permit_out.guardrail.tool_output,
            Some(json!({ "transferred": 20_000 }))
        );
        let receipt = permit_out
            .frame
            .policy_receipt
            .expect("policy_receipt must be populated");
        assert_eq!(receipt.request_id, 41);
        assert_eq!(receipt.decision, DecisionKind::Permit);
        assert!(permit_out.frame.validate_envelope().is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2) Full CapabilityBundle DAG-CBOR frame exceeding AppCedar spend cap -> Deny receipt, zero execution.
        let deny_frame = JsonRpcIntentFrame {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: 42,
            method: "payments.transfer".to_owned(),
            params: json!({ "to": "did:peer:10", "amountCents": 80_000 }),
            capability_chain_cbor: bundle.encode_dag_cbor().expect("encode bundle"),
            witness_bundle: vec![],
            history_merkle_root: Some(Hash::from(fx.epoch_cid)),
            policy_receipt: None,
        };
        let deny_out = proxy
            .handle_intent(&node, &binding, &deny_frame, 1, None)
            .expect("a2a deny returns populated Deny receipt");
        assert_eq!(deny_out.guardrail.decision, DecisionKind::Deny);
        assert_eq!(
            deny_out.guardrail.deny_reason,
            Some(DenyReason::PolicyForbid)
        );
        assert!(deny_out.guardrail.tool_output.is_none());
        let deny_receipt = deny_out
            .frame
            .policy_receipt
            .expect("deny receipt populated");
        assert_eq!(deny_receipt.request_id, 42);
        assert_eq!(deny_receipt.decision, DecisionKind::Deny);
        assert_eq!(deny_receipt.deny_reason, Some(DenyReason::PolicyForbid));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 3) Out-of-bounds param rejected by ParamSchema prior to execution.
        let oob_frame = JsonRpcIntentFrame::new_with_signed_chain(
            43,
            "payments.transfer",
            json!({ "to": "did:peer:10", "amountCents": 5_000_000 }),
            &bundle.chain,
            vec![],
            Some(Hash::from(fx.epoch_cid)),
            None,
        )
        .expect("build oob frame");
        let oob_err = proxy
            .handle_intent(&node, &binding, &oob_frame, 1, None)
            .expect_err("oob must fail");
        assert!(matches!(
            oob_err,
            GuardError::A2a(A2aError::ParamOutOfBounds { .. })
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        Arc::try_unwrap(node)
            .expect("unique node")
            .shutdown()
            .await
            .expect("shutdown");
    }
}

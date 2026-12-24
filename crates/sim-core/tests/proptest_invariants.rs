//! Property-based invariant tests (`proptest`) for `sim-core`:
//! 1. Deterministic DAG-CBOR round-trip identity across chains, receipts, epochs, and bundles
//! 2. Single-bit tamper rejection on Ed25519 signatures and BLAKE3 CIDs
//! 3. CRDT `merge_state` join-semilattice laws (commutativity, associativity, idempotence)

use proptest::prelude::*;
use sim_core::{
    CapabilityBundle, Cid, CompactCborBundle, DEFAULT_RECOVERY_DELAY_EPOCHS,
    DEFAULT_VETO_COOLDOWN_EPOCHS, DOMAIN_DELEGATION, DOMAIN_EPOCH, DOMAIN_GUARDIAN_APPROVAL,
    DOMAIN_RECOVERY_VETO, DOMAIN_REVOCATION, DOMAIN_ROOT_MANIFEST, DOMAIN_USER_PRESENCE,
    DOMAIN_WITNESS, DaemonKeypair, Delegation, DelegationBody, EpochHeader, EpochHeaderBody,
    GuardianApprovalBody, GuardianClass, GuardianEntry, Hash, KeyRegistry, NodeState,
    RecoveryVetoBody, RevocationBody, RootManifestBody, ScopeEntry, Sig, SignedDelegation,
    SignedEpochHeader, SignedGuardianApproval, SignedRecoveryVeto, SignedRevocation,
    SignedRootManifest, SignedUserPresenceAttestation, SignedWitnessReceipt, UserPresenceBody,
    WitnessReceipt, WitnessReceiptBody, blake3_cid, compute_successor_commitment, from_dag_cbor,
    merge_state, security_sets_eq, to_dag_cbor, verify_cid, verify_successor_commitment,
};

fn arb_cid() -> impl Strategy<Value = Cid> {
    prop::array::uniform32(any::<u8>()).prop_map(Cid)
}

fn arb_hash() -> impl Strategy<Value = Hash> {
    prop::array::uniform32(any::<u8>()).prop_map(Hash)
}

fn arb_scope_entry() -> impl Strategy<Value = ScopeEntry> {
    (0u64..16, any::<u64>()).prop_map(|(action, resource_mask)| ScopeEntry {
        action,
        resource_mask,
    })
}

fn arb_scope() -> impl Strategy<Value = Vec<ScopeEntry>> {
    prop::collection::vec(arb_scope_entry(), 0..6)
}

fn arb_sig() -> impl Strategy<Value = Sig> {
    (any::<u64>(), arb_hash(), any::<u64>()).prop_map(|(signer, payload_hash, tag)| Sig {
        signer,
        payload_hash,
        tag,
    })
}

fn arb_delegation() -> impl Strategy<Value = Delegation> {
    (
        arb_hash(),
        any::<u64>(),
        any::<u64>(),
        arb_scope(),
        any::<u64>(),
        any::<u64>(),
        proptest::option::of(arb_hash()),
        arb_sig(),
    )
        .prop_map(
            |(cid, issuer, audience, scope, not_before, expiry, parent_cid, sig)| Delegation {
                cid,
                issuer,
                audience,
                scope,
                not_before,
                expiry,
                parent_cid,
                sig,
            },
        )
}

fn arb_witness_receipt() -> impl Strategy<Value = WitnessReceipt> {
    (
        any::<u64>(),
        any::<u64>(),
        arb_hash(),
        any::<u64>(),
        any::<u64>(),
        arb_sig(),
    )
        .prop_map(
            |(witness, subject, epoch_hash, distance_cm, timestamp, sig)| WitnessReceipt {
                witness,
                subject,
                epoch_hash,
                distance_cm,
                timestamp,
                sig,
            },
        )
}

fn arb_epoch_header() -> impl Strategy<Value = EpochHeader> {
    (
        any::<u64>(),
        any::<u64>(),
        prop::collection::vec(arb_hash(), 0..4),
        prop::collection::vec(arb_witness_receipt(), 0..4),
        any::<u64>(),
        arb_hash(),
        arb_sig(),
    )
        .prop_map(
            |(author, seq, parents, witness_countersigs, timestamp, root_hash, sig)| EpochHeader {
                author,
                seq,
                parents,
                witness_countersigs,
                timestamp,
                root_hash,
                sig,
            },
        )
}

fn arb_delegation_body() -> impl Strategy<Value = DelegationBody> {
    (
        1u64..1000,
        1u64..1000,
        arb_scope(),
        0u64..100_000,
        0u64..100_000,
        proptest::option::of(arb_cid()),
    )
        .prop_map(
            |(issuer, audience, scope, not_before, expiry, parent_cid)| DelegationBody {
                issuer,
                audience,
                scope,
                not_before,
                expiry,
                parent_cid,
            },
        )
}

fn arb_witness_body() -> impl Strategy<Value = WitnessReceiptBody> {
    (
        1u64..1000,
        1u64..1000,
        arb_cid(),
        0u64..50_000,
        0u64..100_000,
    )
        .prop_map(
            |(witness, subject, epoch_cid, distance_cm, timestamp)| WitnessReceiptBody {
                witness,
                subject,
                epoch_cid,
                distance_cm,
                timestamp,
            },
        )
}

fn arb_epoch_body() -> impl Strategy<Value = EpochHeaderBody> {
    (
        1u64..1000,
        0u64..10_000,
        prop::collection::vec(arb_cid(), 0..4),
        0u64..100_000,
        arb_cid(),
    )
        .prop_map(
            |(author, seq, parents, timestamp, root_cid)| EpochHeaderBody {
                author,
                seq,
                parents,
                timestamp,
                root_cid,
            },
        )
}

fn arb_revocation_body() -> impl Strategy<Value = RevocationBody> {
    (
        proptest::option::of(arb_cid()),
        proptest::option::of(1u64..1000),
        1u64..1000,
        0u64..100_000,
    )
        .prop_map(
            |(target_cid, target_did, issuer, timestamp)| RevocationBody {
                target_cid,
                target_did,
                issuer,
                timestamp,
            },
        )
}

fn arb_user_presence_body() -> impl Strategy<Value = UserPresenceBody> {
    (
        1u64..1000,
        1u64..1000,
        arb_cid(),
        0u64..100_000,
        any::<bool>(),
    )
        .prop_map(
            |(authenticator, subject, challenge_cid, attested_at, user_verified)| {
                UserPresenceBody {
                    authenticator,
                    subject,
                    challenge_cid,
                    attested_at,
                    user_verified,
                }
            },
        )
}

fn arb_node_state() -> impl Strategy<Value = NodeState> {
    (
        0u64..1_000_000,
        prop::collection::vec((0u64..32).prop_map(Hash::from_u64), 0..16),
        prop::collection::vec(0u64..32, 0..16),
        prop::collection::vec(0u64..32, 0..16),
    )
        .prop_map(
            |(local_clock, revoked_cids, revoked_dids, equivocators)| NodeState {
                local_clock,
                revoked_cids,
                revoked_dids,
                trusted_witnesses: vec![10, 11, 12],
                trusted_authenticators: vec![301, 302],
                known_epochs: Vec::new(),
                equivocators,
                quorum_k: 2,
                max_chain_depth: 10,
                radius_cm: 300,
                max_witness_age_sec: 30,
                max_presence_age_sec: 60,
                active_root_epoch: 0,
                active_manifest_hash: Hash::ZERO,
                active_successor_commitment: Hash::ONE,
                root_equivocated: false,
                recovery_pending: false,
                recovery_start_epoch: 0,
                recovery_delay_epochs: DEFAULT_RECOVERY_DELAY_EPOCHS,
                current_checkpoint_epoch: 0,
                last_veto_epoch: None,
                veto_cooldown_epochs: DEFAULT_VETO_COOLDOWN_EPOCHS,
                known_root_manifests: Vec::new(),
            },
        )
}

fn arb_guardian_entry() -> impl Strategy<Value = GuardianEntry> {
    (1u64..1000, any::<bool>()).prop_map(|(did, is_human)| GuardianEntry {
        did,
        gclass: if is_human {
            GuardianClass::Human
        } else {
            GuardianClass::Device
        },
    })
}

fn arb_root_manifest_body() -> impl Strategy<Value = RootManifestBody> {
    (
        0u64..1000,
        1u64..1000,
        proptest::option::of(arb_cid()),
        any::<u64>(),
        prop::collection::vec(arb_guardian_entry(), 1..6),
        1u64..4,
        prop::collection::vec(1u64..1000, 0..6),
        1u64..200,
        1u64..200,
    )
        .prop_map(
            |(
                epoch,
                root_did,
                prev_manifest_cid,
                succ_seed,
                guardians,
                guardian_threshold,
                carried_devices,
                recovery_delay_epochs,
                veto_cooldown_epochs,
            )| {
                let succ_kp = DaemonKeypair::from_u64_seed(root_did + 1, succ_seed);
                let successor_commitment =
                    compute_successor_commitment(&succ_kp.public_key_bytes());
                RootManifestBody {
                    epoch,
                    root_did,
                    prev_manifest_cid,
                    successor_commitment,
                    guardians,
                    guardian_threshold,
                    carried_devices,
                    recovery_delay_epochs,
                    veto_cooldown_epochs,
                }
            },
        )
}

proptest! {
    #[test]
    fn prop_dag_cbor_roundtrip_symbolic_types(
        del in arb_delegation(),
        wit in arb_witness_receipt(),
        epoch in arb_epoch_header(),
    ) {
        let del_bytes = to_dag_cbor(&del).expect("delegation encode");
        let del_bytes_2 = to_dag_cbor(&del).expect("delegation deterministic encode");
        prop_assert_eq!(&del_bytes, &del_bytes_2);
        let del_decoded: Delegation = from_dag_cbor(&del_bytes).expect("delegation decode");
        prop_assert_eq!(del_decoded, del);

        let wit_bytes = to_dag_cbor(&wit).expect("witness encode");
        let wit_decoded: WitnessReceipt = from_dag_cbor(&wit_bytes).expect("witness decode");
        prop_assert_eq!(wit_decoded, wit);

        let ep_bytes = to_dag_cbor(&epoch).expect("epoch encode");
        let ep_decoded: EpochHeader = from_dag_cbor(&ep_bytes).expect("epoch decode");
        prop_assert_eq!(ep_decoded, epoch);

        // Trailing bytes MUST be rejected.
        let mut with_trailing = del_bytes;
        with_trailing.push(0x00);
        prop_assert!(from_dag_cbor::<Delegation>(&with_trailing).is_err());
    }

    #[test]
    fn prop_dag_cbor_roundtrip_signed_capability_bundle(
        seed in any::<u64>(),
        del_bodies in prop::collection::vec(arb_delegation_body(), 1..4),
        wit_bodies in prop::collection::vec(arb_witness_body(), 0..4),
        ep_body in arb_epoch_body(),
        rev_body in arb_revocation_body(),
        merkle_root in proptest::option::of(arb_cid()),
    ) {
        let chain: Vec<SignedDelegation> = del_bodies
            .into_iter()
            .enumerate()
            .map(|(i, b)| {
                let kp = DaemonKeypair::from_u64_seed(b.issuer, seed.wrapping_add(i as u64));
                SignedDelegation::sign(&kp, b).expect("sign delegation")
            })
            .collect();
        let witnesses: Vec<SignedWitnessReceipt> = wit_bodies
            .into_iter()
            .enumerate()
            .map(|(i, b)| {
                let kp = DaemonKeypair::from_u64_seed(b.witness, seed.wrapping_add(100 + i as u64));
                SignedWitnessReceipt::sign(&kp, b).expect("sign witness")
            })
            .collect();

        let bundle = CapabilityBundle {
            chain,
            witnesses: witnesses.clone(),
            history_merkle_root: merkle_root,
            presence: None,
        };
        let bytes1 = bundle.encode_dag_cbor().expect("encode bundle");
        let bytes2 = bundle.encode_dag_cbor().expect("encode bundle deterministically");
        prop_assert_eq!(&bytes1, &bytes2);
        let decoded = CapabilityBundle::decode_dag_cbor(&bytes1).expect("decode bundle");
        prop_assert_eq!(decoded, bundle);

        let ep_kp = DaemonKeypair::from_u64_seed(ep_body.author, seed.wrapping_add(200));
        let signed_ep = SignedEpochHeader::sign(&ep_kp, ep_body, witnesses).expect("sign epoch");
        let ep_bytes = signed_ep.encode_dag_cbor().expect("encode signed epoch");
        let ep_decoded = SignedEpochHeader::decode_dag_cbor(&ep_bytes).expect("decode signed epoch");
        prop_assert_eq!(ep_decoded, signed_ep);

        let rev_kp = DaemonKeypair::from_u64_seed(rev_body.issuer, seed.wrapping_add(300));
        let signed_rev = SignedRevocation::sign(&rev_kp, rev_body).expect("sign revocation");
        let rev_bytes = signed_rev.encode_dag_cbor().expect("encode signed rev");
        let rev_decoded = SignedRevocation::decode_dag_cbor(&rev_bytes).expect("decode signed rev");
        prop_assert_eq!(rev_decoded, signed_rev);
    }

    #[test]
    fn prop_single_bit_tamper_rejected_delegation(
        seed in any::<u64>(),
        body in arb_delegation_body(),
        sig_byte_idx in 0usize..64,
        cid_byte_idx in 0usize..32,
        bit_idx in 0u8..8,
        cbor_pos_seed in any::<usize>(),
    ) {
        let kp = DaemonKeypair::from_u64_seed(body.issuer, seed);
        let vk = kp.verifying_key();
        let signed = SignedDelegation::sign(&kp, body).expect("sign delegation");
        prop_assert!(signed.verify(&vk).is_ok());

        let mask = 1u8 << bit_idx;

        // 1. Single-bit mutation in Ed25519 signature MUST fail verification.
        let mut tampered_sig = signed.clone();
        tampered_sig.signature[sig_byte_idx] ^= mask;
        prop_assert!(tampered_sig.verify(&vk).is_err());

        // 2. Single-bit mutation in BLAKE3 CID MUST fail verification.
        let mut tampered_cid = signed.clone();
        tampered_cid.cid.0[cid_byte_idx] ^= mask;
        prop_assert!(tampered_cid.verify(&vk).is_err());

        // 3. Single-bit mutation in body field MUST fail verification.
        let mut tampered_body = signed.clone();
        tampered_body.body.expiry ^= 1u64 << (bit_idx as u64);
        prop_assert!(tampered_body.verify(&vk).is_err());

        // 4. Single-bit mutation in raw DAG-CBOR bytes MUST fail BLAKE3 CID check.
        let mut body_cbor = to_dag_cbor(&signed.body).expect("encode body");
        let target_idx = cbor_pos_seed % body_cbor.len();
        body_cbor[target_idx] ^= mask;
        prop_assert!(!verify_cid(DOMAIN_DELEGATION, &body_cbor, &signed.cid));
    }

    #[test]
    fn prop_single_bit_tamper_rejected_witness_epoch_revocation(
        seed in any::<u64>(),
        wit_body in arb_witness_body(),
        ep_body in arb_epoch_body(),
        rev_body in arb_revocation_body(),
        sig_byte_idx in 0usize..64,
        cid_byte_idx in 0usize..32,
        bit_idx in 0u8..8,
        cbor_pos_seed in any::<usize>(),
    ) {
        let mask = 1u8 << bit_idx;

        // WitnessReceipt tamper checks
        let wit_kp = DaemonKeypair::from_u64_seed(wit_body.witness, seed);
        let signed_wit = SignedWitnessReceipt::sign(&wit_kp, wit_body).expect("sign witness");
        prop_assert!(signed_wit.verify(&wit_kp.verifying_key()).is_ok());
        let mut t_wit_sig = signed_wit.clone();
        t_wit_sig.signature[sig_byte_idx] ^= mask;
        prop_assert!(t_wit_sig.verify(&wit_kp.verifying_key()).is_err());
        let mut t_wit_cid = signed_wit.clone();
        t_wit_cid.cid.0[cid_byte_idx] ^= mask;
        prop_assert!(t_wit_cid.verify(&wit_kp.verifying_key()).is_err());
        let mut wit_cbor = to_dag_cbor(&signed_wit.body).expect("wit body cbor");
        let w_idx = cbor_pos_seed % wit_cbor.len();
        wit_cbor[w_idx] ^= mask;
        prop_assert!(!verify_cid(DOMAIN_WITNESS, &wit_cbor, &signed_wit.cid));

        // EpochHeader tamper checks
        let ep_kp = DaemonKeypair::from_u64_seed(ep_body.author, seed.wrapping_add(1));
        let signed_ep = SignedEpochHeader::sign(&ep_kp, ep_body, vec![signed_wit]).expect("sign epoch");
        prop_assert!(signed_ep.verify(&ep_kp.verifying_key()).is_ok());
        let mut t_ep_sig = signed_ep.clone();
        t_ep_sig.signature[sig_byte_idx] ^= mask;
        prop_assert!(t_ep_sig.verify(&ep_kp.verifying_key()).is_err());
        let mut t_ep_cid = signed_ep.clone();
        t_ep_cid.cid.0[cid_byte_idx] ^= mask;
        prop_assert!(t_ep_cid.verify(&ep_kp.verifying_key()).is_err());
        let mut ep_cbor = to_dag_cbor(&signed_ep.body).expect("ep body cbor");
        let e_idx = cbor_pos_seed % ep_cbor.len();
        ep_cbor[e_idx] ^= mask;
        prop_assert!(!verify_cid(DOMAIN_EPOCH, &ep_cbor, &signed_ep.cid));

        // Revocation tamper checks
        let rev_kp = DaemonKeypair::from_u64_seed(rev_body.issuer, seed.wrapping_add(2));
        let signed_rev = SignedRevocation::sign(&rev_kp, rev_body).expect("sign rev");
        prop_assert!(signed_rev.verify(&rev_kp.verifying_key()).is_ok());
        let mut t_rev_sig = signed_rev.clone();
        t_rev_sig.signature[sig_byte_idx] ^= mask;
        prop_assert!(t_rev_sig.verify(&rev_kp.verifying_key()).is_err());
        let mut rev_cbor = to_dag_cbor(&signed_rev.body).expect("rev body cbor");
        let r_idx = cbor_pos_seed % rev_cbor.len();
        rev_cbor[r_idx] ^= mask;
        prop_assert_ne!(blake3_cid(DOMAIN_REVOCATION, &rev_cbor), signed_rev.cid);
    }

    #[test]
    fn prop_crdt_merge_state_semilattice_laws(
        a in arb_node_state(),
        b in arb_node_state(),
        c in arb_node_state(),
    ) {
        // Commutativity: merge(a, b) ~= merge(b, a)
        let ab = merge_state(&a, &b);
        let ba = merge_state(&b, &a);
        prop_assert!(security_sets_eq(&ab, &ba));
        prop_assert_eq!(ab.local_clock, ba.local_clock);

        // Associativity: merge(merge(a, b), c) ~= merge(a, merge(b, c))
        let ab_c = merge_state(&ab, &c);
        let bc = merge_state(&b, &c);
        let a_bc = merge_state(&a, &bc);
        prop_assert!(security_sets_eq(&ab_c, &a_bc));
        prop_assert_eq!(ab_c.local_clock, a_bc.local_clock);

        // Idempotence: merge(a, a) ~= a
        let aa = merge_state(&a, &a);
        prop_assert!(security_sets_eq(&aa, &a));
        prop_assert_eq!(aa.local_clock, a.local_clock);

        // Monotonicity: all revocations and equivocators from a and b survive merge
        for cid in &a.revoked_cids {
            prop_assert!(ab.revoked_cids.contains(cid));
        }
        for cid in &b.revoked_cids {
            prop_assert!(ab.revoked_cids.contains(cid));
        }
        for did in &a.revoked_dids {
            prop_assert!(ab.revoked_dids.contains(did));
        }
        for did in &b.revoked_dids {
            prop_assert!(ab.revoked_dids.contains(did));
        }
        for eq in &a.equivocators {
            prop_assert!(ab.equivocators.contains(eq));
        }
        for eq in &b.equivocators {
            prop_assert!(ab.equivocators.contains(eq));
        }
    }

    #[test]
    fn prop_compact_cbor_bundle_roundtrip_and_single_bit_tamper_rejected(
        seed in any::<u64>(),
        scope_mask_root in 1u64..=0xFF,
        not_before in 100u64..50_000,
        ttl in 60u64..100_000,
        dist1 in 50u64..280,
        dist2 in 50u64..280,
        bit_idx in 0u8..8,
        sig_byte_idx in 0usize..64,
        cid_byte_idx in 0usize..32,
        wire_pos_seed in any::<usize>(),
    ) {
        let mut registry = KeyRegistry::new();
        let kp1 = DaemonKeypair::from_u64_seed(1, seed);
        let kp2 = DaemonKeypair::from_u64_seed(2, seed);
        let kp_w1 = DaemonKeypair::from_u64_seed(1001, seed);
        let kp_w2 = DaemonKeypair::from_u64_seed(1002, seed);
        registry.register_keypair(&kp1);
        registry.register_keypair(&kp2);
        registry.register_keypair(&kp_w1);
        registry.register_keypair(&kp_w2);

        let d1 = SignedDelegation::sign(
            &kp1,
            DelegationBody {
                issuer: 1,
                audience: 2,
                scope: vec![ScopeEntry {
                    action: 7,
                    resource_mask: scope_mask_root,
                }],
                not_before,
                expiry: not_before + ttl,
                parent_cid: None,
            },
        )
        .expect("sign d1");
        let d2 = SignedDelegation::sign(
            &kp2,
            DelegationBody {
                issuer: 2,
                audience: 3,
                scope: vec![ScopeEntry {
                    action: 7,
                    resource_mask: scope_mask_root & 0x0F,
                }],
                not_before: not_before + 1,
                expiry: not_before + ttl - 1,
                parent_cid: Some(d1.cid),
            },
        )
        .expect("sign d2");

        let epoch_cid = blake3_cid(DOMAIN_EPOCH, &seed.to_le_bytes());
        let w1 = SignedWitnessReceipt::sign(
            &kp_w1,
            WitnessReceiptBody {
                witness: 1001,
                subject: 3,
                epoch_cid,
                distance_cm: dist1,
                timestamp: not_before + 10,
            },
        )
        .expect("sign w1");
        let w2 = SignedWitnessReceipt::sign(
            &kp_w2,
            WitnessReceiptBody {
                witness: 1002,
                subject: 3,
                epoch_cid,
                distance_cm: dist2,
                timestamp: not_before + 11,
            },
        )
        .expect("sign w2");

        let full = CapabilityBundle {
            chain: vec![d1, d2],
            witnesses: vec![w1, w2],
            history_merkle_root: Some(epoch_cid),
            presence: None,
        };
        let compact = CompactCborBundle::from_bundle_with_registry(&full, &registry)
            .expect("build compact bundle");
        let bytes1 = compact.encode_compact_cbor().expect("encode compact");
        let bytes2 = compact.encode_compact_cbor().expect("deterministic encode");
        prop_assert_eq!(&bytes1, &bytes2);
        prop_assert!(
            bytes1.len() < 480,
            "CompactCborBundle depth-2 + 2 witnesses must stay < 480 B, got {} B",
            bytes1.len()
        );

        let decoded = CompactCborBundle::decode_compact_cbor(&bytes1).expect("decode compact");
        prop_assert_eq!(&decoded, &compact);
        let reconstructed = decoded
            .verify_with_registry(&registry)
            .expect("verify compact bundle");
        prop_assert_eq!(reconstructed, full);

        // Trailing bytes rejected.
        let mut with_trailing = bytes1.clone();
        with_trailing.push(0x00);
        prop_assert!(CompactCborBundle::decode_compact_cbor(&with_trailing).is_err());

        let mask = 1u8 << bit_idx;

        // 1. Single-bit tamper in delegation signature fails verification.
        let mut t_sig = compact.clone();
        t_sig.chain[0].signature[sig_byte_idx] ^= mask;
        prop_assert!(t_sig.verify_with_registry(&registry).is_err());

        // 2. Single-bit tamper in issuer_card_cid fails verification.
        let mut t_icid = compact.clone();
        t_icid.issuer_card_cid.as_mut().expect("issuer_card_cid").0[cid_byte_idx] ^= mask;
        prop_assert!(t_icid.verify_with_registry(&registry).is_err());

        // 3. Single-bit tamper in witness_set_cid fails verification.
        let mut t_wcid = compact.clone();
        t_wcid.witness_set_cid.as_mut().expect("witness_set_cid").0[cid_byte_idx] ^= mask;
        prop_assert!(t_wcid.verify_with_registry(&registry).is_err());

        // 4. Single-bit tamper in any raw wire byte fails either decode or cryptographic verify.
        let mut tampered_wire = bytes1;
        let idx = wire_pos_seed % tampered_wire.len();
        tampered_wire[idx] ^= mask;
        let wire_accepted = CompactCborBundle::decode_compact_cbor(&tampered_wire)
            .ok()
            .and_then(|b| b.verify_with_registry(&registry).ok())
            .is_some();
        prop_assert!(!wire_accepted);
    }

    #[test]
    fn prop_signed_user_presence_roundtrip_and_single_bit_tamper_rejected(
        seed in any::<u64>(),
        body in arb_user_presence_body(),
        sig_byte_idx in 0usize..64,
        cid_byte_idx in 0usize..32,
        bit_idx in 0u8..8,
        cbor_pos_seed in any::<usize>(),
    ) {
        let kp = DaemonKeypair::from_u64_seed(body.authenticator, seed);
        let vk = kp.verifying_key();
        let signed = SignedUserPresenceAttestation::sign(&kp, body).expect("sign presence");
        prop_assert!(signed.verify(&vk).is_ok());

        let bytes1 = signed.encode_dag_cbor().expect("encode presence");
        let bytes2 = signed.encode_dag_cbor().expect("deterministic encode presence");
        prop_assert_eq!(&bytes1, &bytes2);
        let decoded = SignedUserPresenceAttestation::decode_dag_cbor(&bytes1).expect("decode presence");
        prop_assert_eq!(&decoded, &signed);

        let mut with_trailing = bytes1;
        with_trailing.push(0x00);
        prop_assert!(SignedUserPresenceAttestation::decode_dag_cbor(&with_trailing).is_err());

        let mask = 1u8 << bit_idx;

        // 1. Single-bit mutation in Ed25519 signature MUST fail verification.
        let mut t_sig = signed.clone();
        t_sig.signature[sig_byte_idx] ^= mask;
        prop_assert!(t_sig.verify(&vk).is_err());

        // 2. Single-bit mutation in BLAKE3 CID MUST fail verification.
        let mut t_cid = signed.clone();
        t_cid.cid.0[cid_byte_idx] ^= mask;
        prop_assert!(t_cid.verify(&vk).is_err());

        // 3. Single-bit mutation in body MUST fail verification.
        let mut t_body = signed.clone();
        t_body.body.user_verified = !t_body.body.user_verified;
        prop_assert!(t_body.verify(&vk).is_err());

        // 4. Single-bit mutation in raw DAG-CBOR body bytes MUST fail BLAKE3 CID check.
        let mut body_cbor = to_dag_cbor(&signed.body).expect("encode body");
        let idx = cbor_pos_seed % body_cbor.len();
        body_cbor[idx] ^= mask;
        prop_assert!(!verify_cid(DOMAIN_USER_PRESENCE, &body_cbor, &signed.cid));
    }

    #[test]
    fn prop_root_manifest_approval_veto_roundtrip_and_tamper_rejected(
        seed in any::<u64>(),
        body in arb_root_manifest_body(),
        guardian_did in 1u64..1000,
        veto_ep in 0u64..100_000,
        sig_byte_idx in 0usize..64,
        cid_byte_idx in 0usize..32,
        bit_idx in 0u8..8,
        cbor_pos_seed in any::<usize>(),
    ) {
        let mask = 1u8 << bit_idx;
        let root_kp = DaemonKeypair::from_u64_seed(body.root_did, seed);
        let root_vk = root_kp.verifying_key();
        let signed = SignedRootManifest::sign(&root_kp, body).expect("sign root manifest");
        prop_assert!(signed.verify(&root_vk).is_ok());

        // Mandatory BLAKE3 successor commitment single-bit tamper check.
        let mut bad_pub = root_kp.public_key_bytes();
        let comm = compute_successor_commitment(&bad_pub);
        prop_assert!(verify_successor_commitment(&bad_pub, &comm));
        bad_pub[cid_byte_idx] ^= mask;
        prop_assert!(!verify_successor_commitment(&bad_pub, &comm));

        // DAG-CBOR round-trip & trailing-byte rejection.
        let bytes1 = signed.encode_dag_cbor().expect("encode root manifest");
        let bytes2 = signed.encode_dag_cbor().expect("deterministic encode");
        prop_assert_eq!(&bytes1, &bytes2);
        let decoded = SignedRootManifest::decode_dag_cbor(&bytes1).expect("decode root manifest");
        prop_assert_eq!(decoded, signed.clone());
        let mut trailing = bytes1;
        trailing.push(0x00);
        prop_assert!(SignedRootManifest::decode_dag_cbor(&trailing).is_err());

        // Single-bit tamper on signature, CID, and body bytes MUST fail.
        let mut t_sig = signed.clone();
        t_sig.signature[sig_byte_idx] ^= mask;
        prop_assert!(t_sig.verify(&root_vk).is_err());

        let mut t_cid = signed.clone();
        t_cid.cid.0[cid_byte_idx] ^= mask;
        prop_assert!(t_cid.verify(&root_vk).is_err());

        let mut body_cbor = to_dag_cbor(&signed.body).expect("encode body");
        let idx = cbor_pos_seed % body_cbor.len();
        body_cbor[idx] ^= mask;
        prop_assert!(!verify_cid(DOMAIN_ROOT_MANIFEST, &body_cbor, &signed.cid));

        // SignedGuardianApproval round-trip & single-bit tamper check.
        let g_kp = DaemonKeypair::from_u64_seed(guardian_did, seed.wrapping_add(11));
        let approval = SignedGuardianApproval::sign(
            &g_kp,
            GuardianApprovalBody {
                guardian: guardian_did,
                target_epoch: signed.body.epoch.saturating_add(1),
                target_manifest_cid: signed.cid,
            },
        )
        .expect("sign approval");
        prop_assert!(approval.verify(&g_kp.verifying_key()).is_ok());
        let app_bytes = approval.encode_dag_cbor().expect("encode approval");
        prop_assert_eq!(
            &SignedGuardianApproval::decode_dag_cbor(&app_bytes).expect("decode approval"),
            &approval
        );
        let mut t_app = approval.clone();
        t_app.signature[sig_byte_idx] ^= mask;
        prop_assert!(t_app.verify(&g_kp.verifying_key()).is_err());
        let mut app_cbor = to_dag_cbor(&approval.body).expect("app body");
        let a_idx = cbor_pos_seed % app_cbor.len();
        app_cbor[a_idx] ^= mask;
        prop_assert!(!verify_cid(DOMAIN_GUARDIAN_APPROVAL, &app_cbor, &approval.cid));

        // SignedRecoveryVeto round-trip & single-bit tamper check.
        let veto = SignedRecoveryVeto::sign(
            &root_kp,
            RecoveryVetoBody {
                root_did: signed.body.root_did,
                epoch: signed.body.epoch,
                target_manifest_cid: signed.cid,
                veto_checkpoint_epoch: veto_ep,
            },
        )
        .expect("sign veto");
        prop_assert!(veto.verify(&root_vk).is_ok());
        let veto_bytes = veto.encode_dag_cbor().expect("encode veto");
        prop_assert_eq!(
            &SignedRecoveryVeto::decode_dag_cbor(&veto_bytes).expect("decode veto"),
            &veto
        );
        let mut t_veto = veto.clone();
        t_veto.signature[sig_byte_idx] ^= mask;
        prop_assert!(t_veto.verify(&root_vk).is_err());
        let mut veto_cbor = to_dag_cbor(&veto.body).expect("veto body");
        let v_idx = cbor_pos_seed % veto_cbor.len();
        veto_cbor[v_idx] ^= mask;
        prop_assert!(!verify_cid(DOMAIN_RECOVERY_VETO, &veto_cbor, &veto.cid));
    }
}

use lunasense::{
    send_daemon_request, DaemonServer, EpochFilter, GateConfig, GateDecision, LunasenseEngine,
    SpanMeta, SwarmConfig, SwarmCoordinator, SwarmModuleSpec, VerificationTier,
};
use std::path::PathBuf;
use std::thread;

#[test]
fn bitemporal_and_quarantine_masks_block_stale_and_untrusted_candidates() {
    let docs = [
        (
            "pub fn open_audio_stream(dev: &str, rate_hz: u32) -> Result<Handle, Err>;",
            SpanMeta::new(1, 0, 2, VerificationTier::Verified),
        ),
        (
            "pub fn open_audio_stream(dev: &str, rate_hz: u32) -> Result<Handle, Err>;",
            SpanMeta::new(2, 0, 2, VerificationTier::Verified),
        ),
        (
            "pub fn open_audio_stream(dev: &str, rate_hz: u32) -> Result<Handle, Err>;",
            SpanMeta::new(3, 0, 2, VerificationTier::Verified),
        ),
        (
            "pub fn open_audio_stream(dev: &str, experimental: bool) -> Result<Handle, Err>;",
            SpanMeta::quarantined(4),
        ),
        (
            "pub fn open_audio_stream(dev: &str, experimental: bool) -> Result<Handle, Err>;",
            SpanMeta::quarantined(5),
        ),
        (
            "pub fn open_audio_stream(dev: &str, experimental: bool) -> Result<Handle, Err>;",
            SpanMeta::quarantined(6),
        ),
        (
            "pub fn open_audio_stream(dev: &str, experimental: bool) -> Result<Handle, Err>;",
            SpanMeta::quarantined(7),
        ),
        (
            "pub fn open_audio_stream(dev: &str, rate_hz: u32, block_frames: usize, dither_q15: bool) -> Result<Handle, Err>;",
            SpanMeta::new(8, 2, i64::MAX, VerificationTier::Verified),
        ),
    ];

    let engine = LunasenseEngine::from_texts(&docs, GateConfig::default());
    let filter = EpochFilter::new(2);

    let dec = engine.draft_for_prefix(
        "Implement stream initialization wrapper",
        "pub fn open_audio_stream(",
        &filter,
    );

    match dec {
        GateDecision::Fire { full_reference, .. } => {
            assert_eq!(
                full_reference,
                "pub fn open_audio_stream(dev: &str, rate_hz: u32, block_frames: usize, dither_q15: bool) -> Result<Handle, Err>;"
            );
        }
        other => panic!("expected Fire with active v2 signature, got {other:?}"),
    }
}

#[test]
fn block_skipping_finds_single_active_span_across_hundreds_of_superseded_entries() {
    let mut docs: Vec<(&str, SpanMeta)> = Vec::with_capacity(260);
    for id in 1..=180 {
        docs.push((
            "pub fn commit_ledger_batch(tx_id: u64, dry_run: bool) -> Result<u64, LedgerErr>;",
            SpanMeta::new(id, 0, 5, VerificationTier::Verified),
        ));
    }
    for id in 181..=260 {
        docs.push((
            "pub fn commit_ledger_batch(tx_id: u64, skip_audit: bool) -> Result<u64, LedgerErr>;",
            SpanMeta::quarantined(id),
        ));
    }
    docs.push((
        "pub fn commit_ledger_batch(tx_id: u64, epoch_ms: i64, quorum_ack: u8) -> Result<Receipt, LedgerErr>;",
        SpanMeta::new(999, 5, i64::MAX, VerificationTier::Verified),
    ));

    let engine = LunasenseEngine::from_texts(&docs, GateConfig::default());
    let dec = engine.draft_for_prefix(
        "Commit batch with active ledger API",
        "pub fn commit_ledger_batch(",
        &EpochFilter::new(5),
    );
    match dec {
        GateDecision::Fire { full_reference, .. } => {
            assert_eq!(
                full_reference,
                "pub fn commit_ledger_batch(tx_id: u64, epoch_ms: i64, quorum_ack: u8) -> Result<Receipt, LedgerErr>;"
            );
        }
        other => panic!("expected block-skipping Fire on active span 999, got {other:?}"),
    }
}

#[test]
fn bpe_boundary_healing_recovers_mid_token_and_dot_cuts() {
    let docs = [(
        "SELECT account_id, SUM(t.net_minor_units) FROM ledger_entries t INNER JOIN billing_epochs e ON e.epoch_id = t.epoch_id WHERE e.settled_at IS NOT NULL;",
        SpanMeta::active_verified(1),
    )];

    let engine = LunasenseEngine::from_texts(&docs, GateConfig::default());
    let filter = EpochFilter::new(0);

    let dec = engine.draft_for_prefix(
        "Query settled minor-unit revenue",
        "SELECT account_id, SUM(t.",
        &filter,
    );

    match dec {
        GateDecision::Fire {
            used_bpe_healing,
            full_reference,
            ..
        } => {
            assert!(used_bpe_healing, "expected BPE boundary healing to trigger");
            assert!(full_reference.contains("SUM(t.net_minor_units)"));
            assert!(full_reference.ends_with(';'));
        }
        other => panic!("expected healed Fire, got {other:?}"),
    }
}

#[test]
fn bayesian_lcb_suppresses_single_sample_short_prose_collision() {
    let docs = [(
        "In the general architectural overview we discuss several possible trade-offs across distributed nodes.",
        SpanMeta::active_verified(1),
    )];

    let cfg = GateConfig {
        min_matched_suffix_tokens: 2,
        ..Default::default()
    };
    let engine = LunasenseEngine::from_texts(&docs, cfg);
    let filter = EpochFilter::new(0);

    let dec = engine.draft_for_prefix("Write summary", "In the", &filter);
    assert_eq!(
        dec,
        GateDecision::Passthrough {
            reason: "below_bayesian_lcb"
        }
    );
}

#[test]
fn override_intent_detector_triggers_instant_passthrough_on_breaking_redesign() {
    let docs = [(
        "pub fn open_audio_stream_v2(device_id: &str, rate_hz: u32, block_frames: usize, dither_q15: bool) -> Result<StreamHandle, AudioErr>;",
        SpanMeta::active_verified(1),
    )];
    let engine = LunasenseEngine::from_texts(&docs, GateConfig::default());
    let filter = EpochFilter::new(0);

    let dec_ja = engine.draft_for_prefix(
        "dither_q15引数を廃止し、破壊的変更として戻り値型を変更してください",
        "pub fn open_audio_stream_v2(device_id: &str,",
        &filter,
    );
    assert_eq!(
        dec_ja,
        GateDecision::Passthrough {
            reason: "override_intent_detected"
        }
    );

    let dec_en = engine.draft_for_prefix(
        "Apply a breaking change to redesign open_audio_stream_v2 for streaming v3",
        "pub fn open_audio_stream_v2(device_id: &str,",
        &filter,
    );
    assert_eq!(
        dec_en,
        GateDecision::Passthrough {
            reason: "override_intent_detected"
        }
    );
}

#[test]
fn unclosed_dangling_parentheses_are_rejected_and_prefix_cache_stays_intact() {
    let mut huge_unclosed = String::from("pub fn mega_kernel(a0: u64");
    for k in 1..90 {
        huge_unclosed.push_str(&format!(", arg_long_identifier_{k}: u64"));
    }
    let docs = [(huge_unclosed.as_str(), SpanMeta::active_verified(1))];
    let engine = LunasenseEngine::from_texts(&docs, GateConfig::default());
    let filter = EpochFilter::new(0);

    let dec = engine.draft_for_prefix("Call mega_kernel", "pub fn mega_kernel(a0: u64,", &filter);
    assert_eq!(
        dec,
        GateDecision::Passthrough {
            reason: "unclosed_syntax_dangling"
        }
    );

    let ok_docs = [(
        "pub const MAX_AUDIO_CHANNELS: usize = 32;",
        SpanMeta::active_verified(2),
    )];
    let ok_engine = LunasenseEngine::from_texts(&ok_docs, GateConfig::default());
    let orig_prompt = "Implement channel validator against current SDK limits.";
    let (augmented, _) =
        ok_engine.augment_user_prompt(orig_prompt, &["pub const MAX_AUDIO_CHANNELS:"], &filter);
    assert!(
        augmented.starts_with(orig_prompt),
        "leading prompt bytes must remain 100% immutable for Prompt Caching"
    );
}

#[test]
fn lsidx_binary_roundtrip_and_crc_tamper_rejection() {
    let docs = [(
        "export async function fetchEventPage(cursor: string | null, limit: number): Promise<Page>;",
        SpanMeta::active_verified(42),
    )];
    let engine = LunasenseEngine::from_texts(&docs, GateConfig::default());
    let mut bytes = engine.to_lsidx_bytes();

    let restored =
        LunasenseEngine::from_lsidx_bytes(&bytes, GateConfig::default()).expect("valid lsidx");
    let dec = restored.draft_for_prefix(
        "Fetch all event pages",
        "export async function fetchEventPage(",
        &EpochFilter::new(0),
    );
    assert!(matches!(dec, GateDecision::Fire { .. }));

    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    assert!(LunasenseEngine::from_lsidx_bytes(&bytes, GateConfig::default()).is_err());
}

#[test]
fn resident_loopback_daemon_serves_health_draft_augment_invalidate_and_shutdown() {
    let docs = [(
        "pub fn open_verified_tunnel(host: &str, mtu_bytes: u16, strict_tls: bool) -> Result<Tunnel, NetErr>;",
        SpanMeta::new(77, 0, i64::MAX, VerificationTier::Verified),
    )];
    let engine = LunasenseEngine::from_texts(&docs, GateConfig::default());

    assert!(DaemonServer::bind(
        "0.0.0.0:0",
        LunasenseEngine::from_texts(&docs, GateConfig::default()),
        PathBuf::from("mem.lsidx"),
        false
    )
    .is_err());

    let server =
        DaemonServer::bind("127.0.0.1:0", engine, PathBuf::from("mem.lsidx"), false).expect("bind");
    let addr = server.local_addr().to_string();
    let handle = thread::spawn(move || server.run_blocking().expect("run"));

    let (code, health) = send_daemon_request(&addr, "GET", "/health", None).expect("health");
    assert_eq!(code, 200);
    assert!(health.contains("\"ok\":true"));

    let (code, draft) = send_daemon_request(
        &addr,
        "POST",
        "/draft",
        Some(
            "{\"prompt\":\"Open tunnel\",\"prefix\":\"pub fn open_verified_tunnel(\",\"epoch\":1}",
        ),
    )
    .expect("draft");
    assert_eq!(code, 200);
    assert!(draft.contains("\"status\":\"fire\""));
    assert!(draft.contains("mtu_bytes: u16, strict_tls: bool"));

    let (code, aug) = send_daemon_request(
        &addr,
        "POST",
        "/augment",
        Some("{\"prompt\":\"Connect client\",\"prefixes\":[\"pub fn open_verified_tunnel(\"],\"epoch\":1}"),
    )
    .expect("augment");
    assert_eq!(code, 200);
    assert!(aug.contains("\"fired_count\":1"));
    assert!(aug.contains("Lunasense Verified Active Baseline"));

    let (code, inv) = send_daemon_request(
        &addr,
        "POST",
        "/invalidate",
        Some("{\"span_id\":77,\"invalid_at\":1}"),
    )
    .expect("invalidate");
    assert_eq!(code, 200);
    assert!(inv.contains("\"updated_spans\":1"));

    let (_, post_inv) = send_daemon_request(
        &addr,
        "POST",
        "/draft",
        Some(
            "{\"prompt\":\"Open tunnel\",\"prefix\":\"pub fn open_verified_tunnel(\",\"epoch\":1}",
        ),
    )
    .expect("draft after invalidate");
    assert!(post_inv.contains("\"status\":\"passthrough\""));

    let (code, _) = send_daemon_request(&addr, "POST", "/shutdown", Some("{}")).expect("shutdown");
    assert_eq!(code, 200);
    handle.join().expect("server thread exited cleanly");
}

#[test]
fn stigmergic_swarm_crystallizes_cross_module_contracts_and_prunes_conflicts() {
    let docs = [
        // Superseded v1 FramePacket & codec
        (
            "pub struct FramePacket { pub seq: u16, pub raw: Vec<u8> }",
            SpanMeta::new(1, 0, 10, VerificationTier::Verified),
        ),
        (
            "pub fn encode_opus_packet(pcm: &[i16]) -> Vec<u8>;",
            SpanMeta::new(2, 0, 10, VerificationTier::Verified),
        ),
        // Quarantined L0 guess
        (
            "pub fn seal_quic_datagram(pkt: &FramePacket, unsafe_key: u64) -> Vec<u8>;",
            SpanMeta::quarantined(3),
        ),
        // Active epoch=10 contracts distributed across 3 shards
        (
            "pub struct FramePacket { pub seq_no: u64, pub pts_us: i64, pub payload: Vec<u8> }",
            SpanMeta::new(10, 10, i64::MAX, VerificationTier::Verified),
        ),
        (
            "pub fn encode_opus_packet(pcm_q15: &[i16], pts_us: i64, dtx: bool) -> FramePacket;",
            SpanMeta::new(11, 10, i64::MAX, VerificationTier::Verified),
        ),
        (
            "pub fn seal_quic_datagram(pkt: &FramePacket, key_epoch: u32, aad: &[u8]) -> Result<Vec<u8>, NetErr>;",
            SpanMeta::new(12, 10, i64::MAX, VerificationTier::Verified),
        ),
    ];

    let swarm = SwarmCoordinator::from_sharded_texts(&docs, 3, SwarmConfig::default());
    let specs = vec![
        SwarmModuleSpec {
            module_id: "types".to_string(),
            task_goal: "Implement FramePacket data model".to_string(),
            owned_prefixes: vec!["pub struct FramePacket".to_string()],
            explicit_imports: vec![],
        },
        SwarmModuleSpec {
            module_id: "codec".to_string(),
            task_goal: "Implement Opus encoder".to_string(),
            owned_prefixes: vec!["pub fn encode_opus_packet(".to_string()],
            explicit_imports: vec![],
        },
        SwarmModuleSpec {
            module_id: "transport".to_string(),
            task_goal: "Implement QUIC sealer".to_string(),
            owned_prefixes: vec!["pub fn seal_quic_datagram(".to_string()],
            explicit_imports: vec![],
        },
    ];

    let plan = swarm.plan_parallel_swarm(&specs, 10);
    assert_eq!(plan.suppressed_conflict_spans, 3);
    assert_eq!(plan.crystallized_count, 3);
    assert_eq!(plan.assignments.len(), 3);

    // Verify automatic 1-hop receptive-field linkage: `codec` and `transport` both reference
    // `FramePacket` in their active signatures, so `types::FramePacket` is injected automatically!
    let codec_assign = &plan.assignments[1];
    assert_eq!(codec_assign.neighbor_modules, vec!["types".to_string()]);
    assert!(codec_assign.rendered_prompt.contains("pts_us: i64"));
    assert!(!codec_assign.rendered_prompt.contains("unsafe_key"));

    let transport_assign = &plan.assignments[2];
    assert_eq!(transport_assign.neighbor_modules, vec!["types".to_string()]);
    assert!(transport_assign.rendered_prompt.contains("key_epoch: u32"));
}

#[test]
fn swarm_batch_forage_parallel_consistency_and_aco_pheromone_decay() {
    let docs = [
        (
            "pub fn verify_merkle_root(leaves: &[[u8; 32]], salt_epoch: u64) -> [u8; 32];",
            SpanMeta::new(100, 1, i64::MAX, VerificationTier::Verified),
        ),
        (
            "pub fn allocate_ring_slot(capacity: usize, align_pow2: u8) -> Result<SlotId, RingErr>;",
            SpanMeta::new(101, 1, i64::MAX, VerificationTier::Verified),
        ),
    ];
    let swarm = SwarmCoordinator::from_sharded_texts(&docs, 2, SwarmConfig::default());

    let queries = vec![
        ("Verify Merkle tree", "pub fn verify_merkle_root("),
        ("Allocate ring", "pub fn allocate_ring_slot("),
        (
            "Apply a breaking change to redesign verify_merkle_root for v3",
            "pub fn verify_merkle_root(",
        ),
    ];
    let out = swarm.batch_forage(&queries, 1);
    assert!(matches!(out[0], GateDecision::Fire { .. }));
    assert!(matches!(out[1], GateDecision::Fire { .. }));
    assert_eq!(
        out[2],
        GateDecision::Passthrough {
            reason: "override_intent_detected"
        }
    );

    // ACO positive reinforcement followed by conflict anti-pheromone
    swarm.record_feedback(100, true, false, None);
    let w_boosted = swarm.blackboard().read().unwrap().span_weight(100);
    assert!(w_boosted > 1.0);

    swarm.record_feedback(100, false, true, None);
    let w_repelled = swarm.blackboard().read().unwrap().span_weight(100);
    assert!(w_repelled < w_boosted);
}

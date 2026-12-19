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

#[test]
fn agentgit_shared_space_enforces_exclusive_leases_1hop_deltas_and_cleanroom_rustc_gate() {
    let tmp = std::env::temp_dir().join(format!("lunasense_space_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let space = std::sync::Arc::new(
        lunasense::AgentGitSpace::open_or_init(&tmp, "main").expect("init space"),
    );

    // Seed blackboard from SwarmCoordinator (pruning stale epoch < 5 spans)
    let docs = [
        (
            "pub struct SignalFrame { pub id: u16 }",
            SpanMeta::new(1, 0, 5, VerificationTier::Verified),
        ),
        (
            "pub struct SignalFrame { pub stream_id: u32, pub samples: Vec<i16> }",
            SpanMeta::new(2, 5, i64::MAX, VerificationTier::Verified),
        ),
        (
            "pub fn sum_signal_energy(frame: &SignalFrame) -> i64;",
            SpanMeta::new(3, 5, i64::MAX, VerificationTier::Verified),
        ),
        (
            "pub fn format_energy_tag(frame: &SignalFrame) -> String;",
            SpanMeta::new(4, 5, i64::MAX, VerificationTier::Verified),
        ),
    ];
    let swarm = std::sync::Arc::new(SwarmCoordinator::from_sharded_texts(
        &docs,
        2,
        SwarmConfig::default(),
    ));
    space.attach_swarm(std::sync::Arc::clone(&swarm));
    let seeded = space
        .seed_from_swarm(
            &swarm,
            &[
                SwarmModuleSpec {
                    module_id: "types".to_string(),
                    task_goal: "Types".to_string(),
                    owned_prefixes: vec!["pub struct SignalFrame".to_string()],
                    explicit_imports: vec![],
                },
                SwarmModuleSpec {
                    module_id: "dsp".to_string(),
                    task_goal: "DSP".to_string(),
                    owned_prefixes: vec!["pub fn sum_signal_energy(".to_string()],
                    explicit_imports: vec![],
                },
                SwarmModuleSpec {
                    module_id: "report".to_string(),
                    task_goal: "Report".to_string(),
                    owned_prefixes: vec!["pub fn format_energy_tag(".to_string()],
                    explicit_imports: vec!["sum_signal_energy".to_string()],
                },
            ],
            5,
        )
        .expect("seed from swarm");
    assert_eq!(seeded, 3);

    // 3 parallel agents acquire exclusive leases
    let f_types = space
        .claim_and_focus(
            "agent-types",
            "types",
            "Implement SignalFrame",
            vec!["types.rs".to_string()],
            vec!["SignalFrame".to_string()],
            vec![],
        )
        .expect("claim types");
    let f_dsp = space
        .claim_and_focus(
            "agent-dsp",
            "dsp",
            "Implement sum_signal_energy",
            vec!["dsp.rs".to_string()],
            vec!["sum_signal_energy".to_string()],
            vec![],
        )
        .expect("claim dsp");
    let f_rep = space
        .claim_and_focus(
            "agent-report",
            "report",
            "Implement format_energy_tag",
            vec!["lib.rs".to_string()],
            vec!["format_energy_tag".to_string()],
            vec!["sum_signal_energy".to_string()],
        )
        .expect("claim report");

    // Automatic 1-hop receptive field: `agent-report` sees both `types` and `dsp`!
    assert_eq!(
        f_rep.neighbor_modules,
        vec!["dsp".to_string(), "types".to_string()]
    );
    assert!(f_rep.rendered_prompt.contains("stream_id: u32"));

    // Duplicate claim on an already-leased file path is rejected in < 1 us!
    let conflict = space
        .claim_and_focus(
            "rogue-agent",
            "other_mod",
            "Rogue write",
            vec!["dsp.rs".to_string()],
            vec![],
            vec![],
        )
        .expect_err("must reject overlapping file lease");
    assert_eq!(conflict.dimension, "file_path");
    assert_eq!(conflict.holder_agent_id, "agent-dsp");

    // 1-hop Contract Delta: `agent-dsp` updates `sum_signal_energy` -> ONLY `agent-report` is notified (`agent-types` gets 0 noise!)
    let notified = space
        .propose_contract_delta(
            "agent-dsp",
            "sum_signal_energy",
            "pub fn sum_signal_energy(frame: &SignalFrame, scale: i64) -> i64;",
        )
        .expect("propose delta");
    assert_eq!(notified, vec!["agent-report".to_string()]);
    assert!(space.poll_agent_events("agent-types").is_empty());
    let rep_events = space.poll_agent_events("agent-report");
    assert_eq!(rep_events.len(), 1);
    assert!(rep_events[0].detail.contains("scale: i64"));

    // Out-of-lease file write is blocked fail-closed!
    let illegal = space.submit_worker_changes(
        "agent-dsp",
        f_dsp.fencing_token,
        &[lunasense::FileArtifact {
            path: "types.rs".to_string(),
            content: "// illegal".to_string(),
        }],
        "bad write",
    );
    assert!(illegal.is_err());

    // Stage all 3 workers concurrently straight into Git object store (`0` working-tree files created!)
    std::thread::scope(|s| {
        let sp1 = std::sync::Arc::clone(&space);
        let sp2 = std::sync::Arc::clone(&space);
        let sp3 = std::sync::Arc::clone(&space);
        let t1 = f_types.fencing_token;
        let t2 = f_dsp.fencing_token;
        let t3 = f_rep.fencing_token;

        s.spawn(move || {
            sp1.submit_worker_changes(
                "agent-types",
                t1,
                &[lunasense::FileArtifact {
                    path: "types.rs".to_string(),
                    content: "#[derive(Clone, Debug, PartialEq, Eq)]\npub struct SignalFrame { pub stream_id: u32, pub samples: Vec<i16> }\n".to_string(),
                }],
                "stage types",
            )
            .unwrap();
        });
        s.spawn(move || {
            sp2.submit_worker_changes(
                "agent-dsp",
                t2,
                &[lunasense::FileArtifact {
                    path: "dsp.rs".to_string(),
                    content: "use crate::types::SignalFrame;\npub fn sum_signal_energy(frame: &SignalFrame, scale: i64) -> i64 {\n    frame.samples.iter().map(|&x| (x as i64) * scale).sum()\n}\n".to_string(),
                }],
                "stage dsp",
            )
            .unwrap();
        });
        s.spawn(move || {
            sp3.submit_worker_changes(
                "agent-report",
                t3,
                &[lunasense::FileArtifact {
                    path: "lib.rs".to_string(),
                    content: "pub mod types;\npub mod dsp;\nuse types::SignalFrame;\nuse dsp::sum_signal_energy;\npub fn format_energy_tag(frame: &SignalFrame) -> String {\n    format!(\"s={}:e={}\", frame.stream_id, sum_signal_energy(frame, 2))\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn e2e_cross_agent_wave() {\n        let f = SignalFrame { stream_id: 7, samples: vec![3, 4] };\n        assert_eq!(format_energy_tag(&f), \"s=7:e=14\");\n    }\n}\n".to_string(),
                }],
                "stage lib",
            )
            .unwrap();
        });
    });

    // Working tree is STILL completely clean before wave promotion!
    assert!(!tmp.join("types.rs").exists());

    // First test fail-closed behavior with a deliberate broken submission from `agent-dsp`
    let sfx = std::env::consts::EXE_SUFFIX;
    let verify_cmd = if cfg!(windows) {
        format!("rustc --edition 2021 --test lib.rs -o verify_bin{sfx} && .\\verify_bin{sfx}")
    } else {
        "rustc --edition 2021 --test lib.rs -o verify_bin && ./verify_bin".to_string()
    };
    let before_head = space.head_commit().unwrap();
    space
        .submit_worker_changes(
            "agent-dsp",
            f_dsp.fencing_token,
            &[lunasense::FileArtifact {
                path: "dsp.rs".to_string(),
                content: "pub fn broken_compile( -> i64 { }\n".to_string(),
            }],
            "stage broken dsp",
        )
        .unwrap();
    let failed_wave = space
        .integrate_wave(Some(&verify_cmd), false)
        .expect("run fail-closed gate");
    assert!(!failed_wave.passed);
    assert_eq!(failed_wave.culprit_agents, vec!["agent-dsp".to_string()]);
    assert_eq!(space.head_commit().unwrap(), before_head);

    // Fix `agent-dsp` and run clean-room `rustc --test` wave promotion!
    space
        .submit_worker_changes(
            "agent-dsp",
            f_dsp.fencing_token,
            &[lunasense::FileArtifact {
                path: "dsp.rs".to_string(),
                content: "use crate::types::SignalFrame;\npub fn sum_signal_energy(frame: &SignalFrame, scale: i64) -> i64 {\n    frame.samples.iter().map(|&x| (x as i64) * scale).sum()\n}\n".to_string(),
            }],
            "stage fixed dsp",
        )
        .unwrap();

    let passed_wave = space
        .integrate_wave(Some(&verify_cmd), true)
        .expect("run passing gate");
    assert!(passed_wave.passed, "diag: {}", passed_wave.diagnostic);
    assert_ne!(space.head_commit().unwrap(), before_head);
    assert!(tmp.join("lib.rs").is_file());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn mcp_jsonrpc_stdio_and_http_space_endpoints_coordinate_multi_agent_wave() {
    let tmp = std::env::temp_dir().join(format!("lunasense_mcp_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let space = std::sync::Arc::new(
        lunasense::AgentGitSpace::open_or_init(&tmp, "main").expect("init space"),
    );

    // Verify `write_agent_mcp_configs` (`agh setup` integration)
    let cfg_files = lunasense::write_agent_mcp_configs(&tmp, "lunasense").expect("setup configs");
    assert_eq!(cfg_files.len(), 2);
    assert!(tmp.join(".mcp.json").is_file());
    assert!(tmp.join(".gemini/settings.json").is_file());

    let docs = [(
        "pub fn compute_checksum_v4(data: &[u8], seed: u32) -> u32;",
        SpanMeta::active_verified(1),
    )];
    let engine = LunasenseEngine::from_texts(&docs, GateConfig::default());
    let mcp = lunasense::McpServer::new(
        std::sync::Arc::clone(&space),
        Some(std::sync::Arc::new(std::sync::RwLock::new(engine))),
    );

    // 1. MCP `initialize` & `tools/list`
    let init_resp = mcp
        .handle_jsonrpc_str(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .expect("init response");
    assert!(init_resp.contains("lunasense-space-mcp"));

    let list_resp = mcp
        .handle_jsonrpc_str(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .expect("tools/list");
    assert!(list_resp.contains("space_claim"));
    assert!(list_resp.contains("space_integrate"));
    assert!(list_resp.contains("lunasense_draft"));

    // 2. MCP `lunasense_draft` + `space_crystallize` + `space_claim` + `space_submit` + `space_integrate`
    let draft_resp = mcp
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lunasense_draft","arguments":{"prefix":"pub fn compute_checksum_v4("}}}"#,
        )
        .unwrap();
    assert!(draft_resp.contains("seed: u32"));

    let _ = mcp
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"space_crystallize","arguments":{"module_id":"hash","signature":"pub fn compute_checksum_v4(data: &[u8], seed: u32) -> u32;"}}}"#,
        )
        .unwrap();

    let claim_resp = mcp
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"space_claim","arguments":{"agent_id":"claude-1","module_id":"hash","file_paths":["src/hash.rs"]}}}"#,
        )
        .unwrap();
    assert!(claim_resp.contains("fencing_token"));

    let submit_resp = mcp
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"space_submit","arguments":{"agent_id":"claude-1","fencing_token":1,"files":[{"path":"src/hash.rs","content":"pub fn compute_checksum_v4(data: &[u8], seed: u32) -> u32 { seed + data.len() as u32 }\n"}]}}}"#,
        )
        .unwrap();
    assert!(submit_resp.contains("commit_oid"));

    // 3. Also test HTTP `/space/status` & `/space/integrate` on DaemonServer!
    let srv_engine = LunasenseEngine::from_texts(&docs, GateConfig::default());
    let server = lunasense::DaemonServer::bind_with_space(
        "127.0.0.1:0",
        srv_engine,
        tmp.join("repo.lsidx"),
        std::sync::Arc::clone(&space),
        false,
    )
    .expect("bind daemon with space");
    let addr = server.local_addr().to_string();
    let handle = std::thread::spawn(move || {
        server.run_blocking().unwrap();
    });

    let (st_code, st_body) =
        lunasense::send_daemon_request(&addr, "GET", "/space/status", None).unwrap();
    assert_eq!(st_code, 200);
    assert!(st_body.contains("claude-1"));

    let (int_code, int_body) =
        lunasense::send_daemon_request(&addr, "POST", "/space/integrate", Some("{}")).unwrap();
    assert_eq!(int_code, 200);
    assert!(int_body.contains("\"passed\":true"));

    let _ = lunasense::send_daemon_request(&addr, "POST", "/shutdown", Some("{}")).unwrap();
    handle.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn e2e_cli_zero_worktree_map_staging_and_deferred_oracle_overlap() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_lunasense");
    let base_tmp =
        std::env::temp_dir().join(format!("lunasense_e2e_oracle_map_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_tmp);
    let repo = base_tmp.join("repo");
    let ext_scratch = base_tmp.join("ext_scratch");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(&ext_scratch).unwrap();

    assert!(Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["init", "-b", "main"])
        .status()
        .unwrap()
        .success());
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["config", "user.name", "E2E"])
        .status();
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["config", "user.email", "e2e@lunasense.local"])
        .status();

    std::fs::write(
        repo.join("src/config.rs"),
        "pub const LIVE_TAG: &str = \"DEFERRED_ORACLE_SLOT\";\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        "pub mod config;\npub fn tag() -> &'static str { config::LIVE_TAG }\n",
    )
    .unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["add", "."])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["commit", "-m", "baseline with deferred slot"])
        .status()
        .unwrap()
        .success());

    let reg_out = Command::new(bin)
        .args([
            "space",
            "register-oracle",
            "--slot",
            "serde_ver",
            "--module",
            "oracle_cfg",
            "--path",
            "src/config.rs",
            "--placeholder",
            "DEFERRED_ORACLE_SLOT",
            "--repo",
        ])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(
        reg_out.status.success(),
        "register-oracle stderr: {}",
        String::from_utf8_lossy(&reg_out.stderr)
    );

    let claim_out = Command::new(bin)
        .args([
            "space",
            "claim",
            "--agent",
            "wave0-worker",
            "--module",
            "core_lib",
            "--path",
            "src/lib.rs",
            "--repo",
        ])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(claim_out.status.success());
    let claim_json =
        lunasense::JsonVal::parse(&String::from_utf8_lossy(&claim_out.stdout)).unwrap();
    let tok = claim_json.get_u64("fencing_token").unwrap();

    let ext_lib = ext_scratch.join("staged_lib.rs");
    std::fs::write(
        &ext_lib,
        "pub mod config;\npub fn resolved_banner() -> String { format!(\"serde@{}\", config::LIVE_TAG) }\n",
    )
    .unwrap();
    let map_arg = format!("src/lib.rs={}", ext_lib.display());

    let sub_out = Command::new(bin)
        .args([
            "space",
            "submit",
            "--agent",
            "wave0-worker",
            "--token",
            &tok.to_string(),
            "--map",
            &map_arg,
            "-m",
            "zero-worktree external map stage",
            "--repo",
        ])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(
        sub_out.status.success(),
        "submit --map stderr: {}",
        String::from_utf8_lossy(&sub_out.stderr)
    );

    let wt_status_1 = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&wt_status_1.stdout)
            .trim()
            .is_empty(),
        "working tree must remain 100% clean during --map staging"
    );

    let bind_out = Command::new(bin)
        .args([
            "space",
            "bind-oracle",
            "--slot",
            "serde_ver",
            "--value",
            "v1.0.230",
            "--repo",
        ])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(
        bind_out.status.success(),
        "bind-oracle stderr: {}",
        String::from_utf8_lossy(&bind_out.stderr)
    );

    let wt_status_2 = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&wt_status_2.stdout)
            .trim()
            .is_empty(),
        "working tree must remain 100% clean after bind-oracle prior to CAS promotion"
    );
    assert!(std::fs::read_to_string(repo.join("src/config.rs"))
        .unwrap()
        .contains("DEFERRED_ORACLE_SLOT"));

    let int_out = Command::new(bin)
        .args(["space", "integrate", "--sync-worktree", "--repo"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(
        int_out.status.success(),
        "integrate stderr: {}",
        String::from_utf8_lossy(&int_out.stderr)
    );

    let promoted_cfg = std::fs::read_to_string(repo.join("src/config.rs")).unwrap();
    let promoted_lib = std::fs::read_to_string(repo.join("src/lib.rs")).unwrap();
    assert!(promoted_cfg.contains("\"v1.0.230\""));
    assert!(!promoted_cfg.contains("DEFERRED_ORACLE_SLOT"));
    assert!(promoted_lib.contains("resolved_banner"));

    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[test]
fn e2e_speculative_abort_leaves_worktree_and_head_untouched() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_lunasense");
    let base_tmp =
        std::env::temp_dir().join(format!("lunasense_e2e_spec_abort_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_tmp);
    let repo = base_tmp.join("repo");
    let ext_scratch = base_tmp.join("ext");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(&ext_scratch).unwrap();

    let space = lunasense::AgentGitSpace::open_or_init(&repo, "main").unwrap();
    let initial_head = space.head_commit().unwrap();

    let slot = space
        .register_oracle_slot(
            "oauth_client",
            "auth_cfg",
            "src/auth.rs",
            "DEFERRED_CLIENT_ID",
        )
        .unwrap();
    assert_eq!(slot.slot_id, "oauth_client");

    let focus = space
        .claim_and_focus(
            "spec-worker-1",
            "api_client",
            "Speculative client build while waiting for user confirmation",
            vec!["src/client.rs".to_string()],
            vec![],
            vec![],
        )
        .unwrap();

    let ext_client = ext_scratch.join("client.rs");
    std::fs::write(&ext_client, "pub fn connect() -> bool { true }\n").unwrap();
    space.flush_state().unwrap();

    let map_arg = format!("src/client.rs={}", ext_client.display());
    assert!(Command::new(bin)
        .args([
            "space",
            "submit",
            "--agent",
            "spec-worker-1",
            "--token",
            &focus.fencing_token.to_string(),
            "--map",
            &map_arg,
            "--repo",
        ])
        .arg(&repo)
        .status()
        .unwrap()
        .success());

    assert!(Command::new(bin)
        .args(["space", "abort", "--agent", "spec-worker-1", "--repo"])
        .arg(&repo)
        .status()
        .unwrap()
        .success());
    assert!(Command::new(bin)
        .args(["space", "abort", "--slot", "oauth_client", "--repo"])
        .arg(&repo)
        .status()
        .unwrap()
        .success());

    let reopened = lunasense::AgentGitSpace::open_or_init(&repo, "main").unwrap();
    assert_eq!(reopened.head_commit().unwrap(), initial_head);
    let st = reopened.status_json();
    assert_eq!(st.get_u64("active_leases_count"), Some(0));
    assert_eq!(st.get_u64("oracle_slots_count"), Some(0));
    assert!(!repo.join("src/client.rs").exists());

    let _ = std::fs::remove_dir_all(&base_tmp);
}

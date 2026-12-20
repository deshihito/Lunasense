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

#[test]
fn bvocab_v1_binary_codec_roundtrips_multilingual_bpe_and_rejects_corrupt_checksums() {
    use lunasense::{
        BvocabTokenizer, EpochFilter, GateConfig, GateDecision, LunasenseEngine, PreTokenizerMode,
        SpanMeta, SubwordTokenizer, Tokenizer, VocabBridge, BVOCAB_MAGIC,
    };

    let bvocab = BvocabTokenizer::from_subword_list(
        "code-bpe-test",
        &[
            b"pub",
            b" fn",
            b" verify",
            b"_quorum",
            b"_frame",
            b"epoch",
            b"Result",
            "検証".as_bytes(),
        ],
        9_999,
    )
    .expect("build bvocab");
    assert_eq!(bvocab.id(), "code-bpe-test");
    assert_eq!(bvocab.mode(), PreTokenizerMode::O200k);

    let sample = "pub fn verify_quorum_frame(epoch: i64) -> Result<bool, String> // 検証完了";
    let ids = bvocab.encode(sample);
    assert!(ids.len() < sample.len(), "expected multi-byte BPE merges");
    assert_eq!(bvocab.decode(&ids), sample);

    // Direct shared-BPE LunasenseEngine (`0 ns` VocabBridge::identity)
    let eng_bv = LunasenseEngine::from_texts_with_bvocab(
        bvocab.clone(),
        &[(
            "pub fn verify_quorum_frame(epoch: i64, strict_crc: bool) -> Result<u64, FrameErr>;\n",
            SpanMeta::active_verified(1),
        )],
        GateConfig::default(),
    );
    let dec = eng_bv.draft_for_prefix(
        "implement frame verifier caller",
        "pub fn verify_quorum_fr",
        &EpochFilter::new(0),
    );
    assert!(matches!(dec, GateDecision::Fire { .. }));

    // Dynamic VocabBridge against SubwordTokenizer
    let sub_tok = SubwordTokenizer::new();
    let _ = sub_tok.encode(sample);
    let bridge = VocabBridge::from_tokenizers(&bvocab, &sub_tok);
    assert!(!bridge.is_identity());
    let mapped_idx = bridge.map_decoder_prefix_to_index(&ids, &bvocab, &sub_tok);
    let roundtrip_dec = bridge.map_index_chain_to_decoder(&mapped_idx);
    assert_eq!(bvocab.decode(&roundtrip_dec), sample);

    // Fail-closed FNV-1a corruption check
    let mut raw = BvocabTokenizer::build_bvocab_bytes(
        "tiny",
        PreTokenizerMode::RawBytes,
        &[(b"a", 0), (b"b", 1), (b"ab", 2)],
        3,
        "<|end|>",
    )
    .unwrap();
    assert_eq!(&raw[0..8], &BVOCAB_MAGIC);
    let last = raw.len() - 1;
    raw[last] ^= 0xFF;
    assert!(BvocabTokenizer::from_bvocab_bytes(&raw).is_err());
}

#[test]
fn healed_lookahead_mtp_graft_attaches_long_range_subtrees_and_builds_u128_causal_masks() {
    use lunasense::{
        EpochFilter, GateConfig, GraftedDraftTree, LunasenseEngine, MtpGraftConfig,
        MtpLookaheadBranch, SpanMeta, Tokenizer, GRAFTED_TREE_WIRE_BYTES,
        GRAFT_ORIGIN_HEALED_LOOKAHEAD, GRAFT_ORIGIN_NEURAL_MTP,
    };

    let corpus = [
        (
            "pub fn dispatch_consensus_wave(cluster_id: u64, quorum_lcb_q16: u32, strict_fence: bool) -> Result<WaveReceipt, ConsensusErr>;\n",
            SpanMeta::active_verified(10),
        ),
        (
            "pub fn dispatch_consensus_wave(cluster_id: u64, quorum_lcb_q16: u32, strict_fence: bool) -> Result<WaveReceipt, ConsensusErr> {\n",
            SpanMeta::active_verified(11),
        ),
    ];
    let engine = LunasenseEngine::from_texts(&corpus, GateConfig::default());
    let tok = engine.tokenizer();

    // Short prefix (`pub `) misses direct suffix dominance, while neural MTP predicts `fn dispatch_cons`
    // ending mid-identifier (`_cons`) -> Stage 3 BPE-Healed Lookahead Grafting recovers `_consensus_wave(...)`!
    let prefix_toks = tok.encode("pub");
    let mtp_look = tok.encode(" fn dispatch_cons");
    assert!((1..=4).contains(&mtp_look.len()));
    let branch = MtpLookaheadBranch::new(&mtp_look, 58_000);

    let mut tree = GraftedDraftTree::empty();
    let cfg = MtpGraftConfig {
        max_valid_token_id: 1_000_000,
        ..MtpGraftConfig::default()
    };
    engine.graft_for_prefix(
        "Complete consensus wave signature",
        &prefix_toks,
        &[branch],
        &EpochFilter::new(0),
        None,
        &cfg,
        &mut tree,
    );

    assert!(tree.mtp_seed_nodes >= 2);
    assert!(
        tree.grafted_lookahead_nodes >= 4,
        "expected BPE-healed lookahead subtree grafted under MTP branch, got {}",
        tree.grafted_lookahead_nodes
    );
    assert!(tree
        .active_nodes()
        .iter()
        .any(|n| n.origin == GRAFT_ORIGIN_NEURAL_MTP));
    assert!(tree
        .active_nodes()
        .iter()
        .any(|n| n.origin == GRAFT_ORIGIN_HEALED_LOOKAHEAD));

    // Verify topological order (`parent < idx`) and reflexive/transitive 128-bit causal masks
    for (idx, node) in tree.active_nodes().iter().enumerate() {
        assert!((node.parent as isize) < (idx as isize));
        assert!(tree.causal_attends(idx, idx));
        if node.parent >= 0 {
            let p = node.parent as usize;
            assert!(tree.causal_attends(idx, p));
        }
    }

    // Reconstruct deepest grafted path and confirm full signature recovery
    let deepest_idx = (0..tree.len())
        .max_by_key(|&i| tree.nodes[i].depth)
        .unwrap();
    let reconstructed = format!("pub{}", tok.decode(&tree.path_tokens(deepest_idx)));
    assert!(
        reconstructed.contains("dispatch_consensus_wave(cluster_id: u64"),
        "reconstructed={reconstructed}"
    );

    // Wire roundtrip check (`3,592` bytes)
    let mut wire = Vec::new();
    tree.write_le_into(&mut wire);
    assert_eq!(wire.len(), GRAFTED_TREE_WIRE_BYTES);
    let decoded_tree = GraftedDraftTree::from_le_bytes(&wire).unwrap();
    assert_eq!(decoded_tree.len(), tree.len());
    assert_eq!(
        decoded_tree.grafted_lookahead_nodes,
        tree.grafted_lookahead_nodes
    );
}

#[test]
fn mtp_graft_override_intent_guard_falls_back_to_pure_neural_mtp_with_zero_stale_leaks() {
    use lunasense::{
        EpochFilter, GateConfig, GraftedDraftTree, LunasenseEngine, MtpGraftConfig,
        MtpLookaheadBranch, SpanMeta, Tokenizer, GRAFT_ORIGIN_NEURAL_MTP,
    };

    let engine = LunasenseEngine::from_texts(
        &[(
            "pub fn legacy_payment_charge(card_v1: &str, cents: u32) -> bool;\n",
            SpanMeta::active_verified(1),
        )],
        GateConfig::default(),
    );
    let tok = engine.tokenizer();
    let pfx = tok.encode("pub fn legacy_payment_charge(");
    let mtp_v3 = tok.encode("req: &ChargeV3)");
    let branch = MtpLookaheadBranch::new(&mtp_v3[..mtp_v3.len().min(4)], 60_000);

    let mut tree = GraftedDraftTree::empty();
    engine.graft_for_prefix(
        "破壊的シグネチャ変更: v3スキーマを新設して引数を変更",
        &pfx,
        &[branch],
        &EpochFilter::new(0),
        None,
        &MtpGraftConfig::default(),
        &mut tree,
    );

    assert_eq!(tree.direct_matched_suffix_len, 0);
    assert_eq!(tree.grafted_lookahead_nodes, 0);
    assert!(!tree.is_empty());
    assert!(
        tree.active_nodes()
            .iter()
            .all(|n| n.origin == GRAFT_ORIGIN_NEURAL_MTP),
        "override intent must emit 100% pure neural MTP nodes with zero legacy suffix leaks"
    );
}

#[test]
fn contract_decoding_dfa_enforces_25kb_slot_masks_and_negative_aco_quarantine() {
    use lunasense::{
        ContractDecodingDfa, ContractDfaState, GateConfig, LunasenseEngine, SpanMeta,
        StigmergicBlackboard, SwarmConfig, Tokenizer, VerificationTier, VocabBitmask200k,
        DEFAULT_BAN_ANTI_ETA, VOCAB_200K_BYTES,
    };

    let docs = [
        (
            "pub fn active_router_v2(pkt: &PacketV2) -> RouteId;\n",
            SpanMeta::new(1, 2, i64::MAX, VerificationTier::Verified),
        ),
        (
            "pub fn obsolete_router_v1(raw_ptr: usize) -> i32;\n",
            SpanMeta::new(2, 0, 2, VerificationTier::Verified),
        ),
        (
            "pub fn poisoned_untrusted_hook(cmd: &str) -> bool;\n",
            SpanMeta::quarantined(3),
        ),
        (
            "pub fn conflict_flaky_helper(x: u32) -> u32;\n",
            SpanMeta::new(4, 2, i64::MAX, VerificationTier::Corroborated),
        ),
    ];
    let engine = LunasenseEngine::from_texts(&docs, GateConfig::default());
    let mut bb = StigmergicBlackboard::new();
    for &(_, m) in &docs {
        bb.seed_span(&m);
    }
    // Deposit ACO anti-pheromone onto span 4 (`conflict_flaky_helper`)
    bb.update_pheromone(4, false, true, &SwarmConfig::default());

    let focus = lunasense::AgentFocusPacket {
        fencing_token: 1,
        wave_id: 1,
        base_commit: String::new(),
        module_id: "routing".to_string(),
        file_paths: vec!["src/routing.rs".to_string()],
        owned_contracts: vec![lunasense::ContractCrystal {
            crystal_id: 0,
            symbol: "active_router_v2".to_string(),
            module_id: "routing".to_string(),
            probe_prefix: String::new(),
            continuation: String::new(),
            signature: "pub fn active_router_v2(pkt: &PacketV2) -> RouteId;".to_string(),
            quorum_posterior: 1.0,
            pheromone_mass: 4.0,
            matched_suffix_len: 8,
        }],
        neighbor_contracts: vec![lunasense::ContractCrystal {
            crystal_id: 1,
            symbol: "verify_packet_crc".to_string(),
            module_id: "crc".to_string(),
            probe_prefix: String::new(),
            continuation: String::new(),
            signature: "pub fn verify_packet_crc(pkt: &PacketV2) -> bool;".to_string(),
            quorum_posterior: 1.0,
            pheromone_mass: 4.0,
            matched_suffix_len: 8,
        }],
        neighbor_modules: vec!["crc".to_string()],
        rendered_prompt: String::new(),
    };

    let tok = engine.tokenizer();
    let _ = tok.encode("verify_packet_crc 4096");
    let vocab_sz = tok.vocab_size() + 32;
    let dfa = ContractDecodingDfa::from_focus_and_engine(
        tok,
        vocab_sz,
        &focus,
        &["4096".to_string()],
        Some(&engine),
        Some(&bb),
        2,
        DEFAULT_BAN_ANTI_ETA,
    );
    assert!(dfa.quarantined_token_count() >= 3);

    let mut mask = VocabBitmask200k::new_empty();
    assert_eq!(mask.byte_len(), VOCAB_200K_BYTES);

    // 1. FreeBody bans superseded, quarantined, and ACO anti-pheromone symbols while allowing active ones
    dfa.compute_allowed_vocab_bitmask(
        "implement router",
        ContractDfaState::FreeBody,
        &[],
        &mut mask,
    );
    let active_tok = tok.encode(" active_router_v2")[0];
    let stale_tok = tok.encode(" obsolete_router_v1")[0];
    let quar_tok = tok.encode(" poisoned_untrusted_hook")[0];
    let aco_ban_tok = tok.encode(" conflict_flaky_helper")[0];
    assert!(mask.is_allowed(active_tok));
    assert!(!mask.is_allowed(stale_tok));
    assert!(!mask.is_allowed(quar_tok));
    assert!(!mask.is_allowed(aco_ban_tok));

    // 2. NeighborCallOrType restricts root slot strictly to crystallized 1-hop neighbor symbols/types
    dfa.compute_allowed_vocab_bitmask(
        "call neighbor crc",
        ContractDfaState::NeighborCallOrType,
        &[],
        &mut mask,
    );
    let neighbor_tok = tok.encode(" verify_packet_crc")[0];
    assert!(mask.is_allowed(neighbor_tok));
    assert!(!mask.is_allowed(stale_tok));
    assert!(mask.count_allowed() <= 16);

    // 3. Explicit override intent lifts negative quarantine bans cleanly
    dfa.compute_allowed_vocab_bitmask(
        "breaking change: redesign router API from scratch",
        ContractDfaState::FreeBody,
        &[],
        &mut mask,
    );
    assert!(mask.is_allowed(stale_tok));
}

#[test]
fn unsat_solver_detects_allen_interval_clashes_negative_diff_cycles_and_minimizes_muc() {
    use lunasense::{
        check_neighborhood_satisfiability, extract_minimal_unsat_core, ConstraintOp,
        DifferenceConstraint, TypedConstraintAtom,
    };

    assert_eq!(std::mem::size_of::<TypedConstraintAtom>(), 24);

    // Non-overlapping Allen epochs [0, 5) vs [5, 10) -> Sat!
    let e_early =
        TypedConstraintAtom::with_epochs(1, 0xABCD, 0, ConstraintOp::Le, 100.0, 100.0, 0, 5);
    let e_late =
        TypedConstraintAtom::with_epochs(2, 0xABCD, 0, ConstraintOp::Ge, 250.0, 250.0, 5, 10);
    assert!(check_neighborhood_satisfiability(&[e_early, e_late], &[]).is_sat());

    // Overlapping disjoint bounds + irrelevant noise atoms -> MUC isolates exact 2 conflicting atoms!
    let c10 = TypedConstraintAtom::active_scalar(10, "MAX_BATCH", ConstraintOp::Le, 64.0, 64.0);
    let noise = TypedConstraintAtom::active_scalar(55, "OTHER_TIMEOUT", ConstraintOp::Ge, 5.0, 5.0);
    let c88 = TypedConstraintAtom::active_scalar(88, "MAX_BATCH", ConstraintOp::Ge, 128.0, 128.0);
    let muc = extract_minimal_unsat_core(&[c10, noise, c88], &[]).expect("expected MUC");
    assert_eq!(muc.atom_ids, vec![10, 88]);
    assert_eq!(muc.trace, "[UNSAT #c10 vs #c88]");

    // Difference-logic negative cycle: (x - y <= 5) + (y - z <= -10) + (z - x <= 2) => 0 <= -3 (UNSAT!)
    let d1 = DifferenceConstraint::active(101, "x", "y", 5.0);
    let d2 = DifferenceConstraint::active(102, "y", "z", -10.0);
    let d3 = DifferenceConstraint::active(103, "z", "x", 2.0);
    let d_irrelevant = DifferenceConstraint::active(999, "a", "b", 50.0);
    let diff_muc =
        extract_minimal_unsat_core(&[], &[d1, d_irrelevant, d2, d3]).expect("expected cycle MUC");
    assert_eq!(diff_muc.atom_ids, vec![101, 102, 103]);
    assert_eq!(diff_muc.trace, "[UNSAT #c101 vs #c102 vs #c103]");
}

#[test]
fn tiled_symbol_mask_bank_scales_past_1000_symbols_for_sub_150us_what_if_blast_radius() {
    use lunasense::{
        analyze_counterfactual_what_if, CounterfactualWorkspace, HypotheticalChange, WhatIfConfig,
    };

    // Build a 1,050-symbol multi-file workspace (> 512 inline fast-path -> exercises SymbolMaskBank::Tiled)
    let mut files = Vec::new();
    let mut leaf_mod = String::from("pub const PROTOCOL_CAP: usize = 128;\n");
    leaf_mod.push_str("pub fn core_kernel_0(x: usize) -> usize { x + PROTOCOL_CAP }\n");
    for i in 1..1045usize {
        leaf_mod.push_str(&format!(
            "pub fn helper_sym_{i}(v: usize) -> usize {{ v ^ {i} }}\n"
        ));
    }
    files.push(("src/kernel.rs".to_string(), leaf_mod));
    files.push((
        "src/hop1.rs".to_string(),
        "pub fn stage_one_caller(a: usize) -> usize { core_kernel_0(a) + helper_sym_900(a) }\n"
            .to_string(),
    ));
    files.push((
        "src/hop2.rs".to_string(),
        "pub fn stage_two_service(b: usize) -> usize { stage_one_caller(b) }\n".to_string(),
    ));
    files.push((
        "src/hop3.rs".to_string(),
        "pub fn stage_three_gateway(c: usize) -> usize { stage_two_service(c) }\n".to_string(),
    ));

    let ws = CounterfactualWorkspace::from_source_files(&files, &[]);
    assert!(ws.symbol_count() > 1_040);

    let change = HypotheticalChange::parse_cli_change(
        "sig:core_kernel_0=pub fn core_kernel_0(x: usize, strict: bool) -> usize",
    );
    let rep = analyze_counterfactual_what_if(&ws, &change, &WhatIfConfig::default());
    assert!(rep.signature_breaking_change);
    assert!(!rep.has_violations());
    assert_eq!(rep.affected_symbols.len(), 3);
    assert_eq!(rep.affected_symbols[0].symbol, "stage_one_caller");
    assert_eq!(rep.affected_symbols[0].hop_distance, 1);
    assert_eq!(rep.affected_symbols[1].symbol, "stage_two_service");
    assert_eq!(rep.affected_symbols[1].hop_distance, 2);
    assert_eq!(rep.affected_symbols[2].symbol, "stage_three_gateway");
    assert_eq!(rep.affected_symbols[2].hop_distance, 3);
    assert!((100..=500).contains(&rep.budget_tokens));
}

#[test]
fn agentgit_space_pre_gates_unsat_deltas_alerts_multihop_leases_and_blocks_unsat_wave_merges() {
    use lunasense::{AgentGitSpace, DeltaDisposition, FileArtifact, WhatIfConfig};

    let tmp = std::env::temp_dir().join(format!("lunasense_v050_space_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("src")).unwrap();

    // Seed baseline multi-hop files with a `@pinned_arity` function and a global invariant
    std::fs::write(
        tmp.join("src/codec.rs"),
        "// @pinned_arity\npub fn decode_packet(buf: &[u8]) -> usize {\n    buf.len()\n}\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("src/pipeline.rs"),
        "pub fn run_pipeline(raw: &[u8]) -> usize {\n    decode_packet(raw)\n}\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("src/unleased_app.rs"),
        "pub fn entry_app(raw: &[u8]) -> usize {\n    run_pipeline(raw)\n}\n",
    )
    .unwrap();

    let space = AgentGitSpace::open_or_init(&tmp, "main").unwrap();
    space
        .register_spec_constraint("codec", "MAX_FRAME_BYTES <= 1024")
        .unwrap();

    let _ = space
        .crystallize_contract("codec", "pub fn decode_packet(buf: &[u8]) -> usize;")
        .unwrap();
    let _ = space
        .crystallize_contract("pipeline", "pub fn run_pipeline(raw: &[u8]) -> usize;")
        .unwrap();

    let f_codec = space
        .claim_and_focus(
            "agent-codec",
            "codec",
            "maintain codec",
            vec!["src/codec.rs".to_string()],
            vec!["decode_packet".to_string()],
            vec![],
        )
        .unwrap();
    let f_pipe = space
        .claim_and_focus(
            "agent-pipe",
            "pipeline",
            "maintain pipeline",
            vec!["src/pipeline.rs".to_string()],
            vec!["run_pipeline".to_string()],
            vec![],
        )
        .unwrap();

    // 1. Arity change on `@pinned_arity` symbol violates MUC -> rejected fail-closed with 0 mailbox spam!
    let bad_disp = space
        .propose_contract_delta_checked(
            "agent-codec",
            "decode_packet",
            "pub fn decode_packet(buf: &[u8], flags: u32) -> usize;",
            vec![],
            &WhatIfConfig::default(),
            true,
        )
        .unwrap();
    assert!(matches!(bad_disp, DeltaDisposition::RejectedUnsat { .. }));
    assert!(space.poll_agent_events("agent-pipe").is_empty());

    // 2. Arity-preserving return-type change passes MUC, notifies leased `agent-pipe`, and spawns an
    //    Open repair SpaceIntent for unleased 2-hop `src/unleased_app.rs`!
    let ok_disp = space
        .propose_contract_delta_checked(
            "agent-codec",
            "decode_packet",
            "pub fn decode_packet(buf: &[u8]) -> u64;",
            vec![],
            &WhatIfConfig::default(),
            true,
        )
        .unwrap();
    match ok_disp {
        DeltaDisposition::Applied {
            notified_agents,
            spawned_repair_intents,
            ..
        } => {
            assert!(notified_agents.contains(&"agent-pipe".to_string()));
            assert_eq!(spawned_repair_intents.len(), 1);
        }
        other => panic!("expected Applied, got {other:?}"),
    }

    // 3. Stage conflicting `MAX_FRAME_BYTES = 4096` (> 1024 pinned invariant) -> `integrate_wave`
    //    blocks promotion in < 50us via the UNSAT pre-gate and attributes `agent-codec`!
    space
        .submit_worker_changes(
            "agent-codec",
            f_codec.fencing_token,
            &[FileArtifact {
                path: "src/codec.rs".to_string(),
                content: "pub const MAX_FRAME_BYTES: usize = 4096;\npub fn decode_packet(buf: &[u8]) -> u64 { buf.len() as u64 }\n".to_string(),
            }],
            "violate frame cap",
        )
        .unwrap();
    space
        .submit_worker_changes(
            "agent-pipe",
            f_pipe.fencing_token,
            &[FileArtifact {
                path: "src/pipeline.rs".to_string(),
                content: "pub fn run_pipeline(raw: &[u8]) -> u64 { decode_packet(raw) }\n"
                    .to_string(),
            }],
            "update caller",
        )
        .unwrap();

    let wave_rep = space.integrate_wave(None, false).unwrap();
    assert!(!wave_rep.passed);
    assert!(wave_rep.promoted_commit_oid.is_none());
    assert_eq!(wave_rep.culprit_agents, vec!["agent-codec".to_string()]);
    assert!(wave_rep.diagnostic.contains("[UNSAT"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn daemon_graft_bin_binary_ipc_and_mcp_15_tools_coordinate_v050_end_to_end() {
    use lunasense::{
        crc32_ieee, send_daemon_binary_request, send_daemon_request, AgentGitSpace, DaemonServer,
        GateConfig, GraftedDraftTree, JsonVal, LunasenseEngine, McpServer, SpanMeta, Tokenizer,
        VocabBitmask200k, GRAFTED_TREE_WIRE_BYTES, GRAFT_BIN_FLAG_INCLUDE_BITMASK,
        GRAFT_BIN_REQ_MAGIC, GRAFT_BIN_RESP_MAGIC, VOCAB_200K_BYTES,
    };
    use std::sync::{Arc, RwLock};

    let tmp = std::env::temp_dir().join(format!("lunasense_v050_ipc_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("src")).unwrap();
    std::fs::write(
        tmp.join("src/lib.rs"),
        "pub const MAX_SLOTS: usize = 64;\npub fn sync_ledger_epoch(epoch_id: u64, strict_sig: bool) -> Result<u64, String> { Ok(epoch_id) }\n",
    )
    .unwrap();

    let space = Arc::new(AgentGitSpace::open_or_init(&tmp, "main").unwrap());
    let _ = space
        .crystallize_contract(
            "ledger",
            "pub fn sync_ledger_epoch(epoch_id: u64, strict_sig: bool) -> Result<u64, String>;",
        )
        .unwrap();
    let _ = space
        .claim_and_focus(
            "mcp-agent-1",
            "ledger",
            "implement ledger sync",
            vec!["src/lib.rs".to_string()],
            vec!["sync_ledger_epoch".to_string()],
            vec![],
        )
        .unwrap();

    let engine = LunasenseEngine::from_texts(
        &[(
            "pub fn sync_ledger_epoch(epoch_id: u64, strict_sig: bool) -> Result<u64, String>;\n",
            SpanMeta::active_verified(1),
        )],
        GateConfig::default(),
    );
    let pfx_tokens = engine.tokenizer().encode("pub fn sync_ledger_epoch(");

    // 1. Verify MCP Server lists all 16 tools and executes `lunasense_graft`, `lunasense_dfa_mask`, and `space_what_if`
    let mcp = McpServer::new(
        Arc::clone(&space),
        Some(Arc::new(RwLock::new(LunasenseEngine::from_texts(
            &[(
                "pub fn sync_ledger_epoch(epoch_id: u64, strict_sig: bool) -> Result<u64, String>;\n",
                SpanMeta::active_verified(1),
            )],
            GateConfig::default(),
        )))),
    );
    let list_resp = mcp
        .handle_jsonrpc_str(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .unwrap();
    let list_val = JsonVal::parse(&list_resp).unwrap();
    let tools_arr = list_val
        .get("result")
        .unwrap()
        .get("tools")
        .unwrap()
        .as_arr()
        .unwrap();
    assert_eq!(tools_arr.len(), 19);

    let graft_rpc = mcp
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lunasense_graft","arguments":{"prefix":"pub fn sync_ledger_epoch("}}}"#,
        )
        .unwrap();
    assert!(graft_rpc.contains("\\\"node_count\\\":"));

    let dfa_rpc = mcp
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lunasense_dfa_mask","arguments":{"agent_id":"mcp-agent-1","state":"owned"}}}"#,
        )
        .unwrap();
    assert!(dfa_rpc.contains("\\\"allowed_count\\\":"));

    let whatif_rpc = mcp
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"space_what_if","arguments":{"change":"MAX_SLOTS >= 128"}}}"#,
        )
        .unwrap();
    assert!(whatif_rpc.contains("\\\"has_violations\\\":true"));

    // 2. Verify zero-JSON binary loopback `POST /graft-bin` (`LGBQ` -> `LGBR` + CRC-32 + tree + 25KB bitmask)
    let daemon = DaemonServer::bind_with_space(
        "127.0.0.1:0",
        engine,
        tmp.join("test.lsidx"),
        Arc::clone(&space),
        false,
    )
    .unwrap();
    let addr = daemon.local_addr().to_string();
    let srv_handle = std::thread::spawn(move || daemon.run_blocking().unwrap());

    let prompt_bytes = b"implement caller";
    let mut req = Vec::new();
    req.extend_from_slice(&GRAFT_BIN_REQ_MAGIC);
    req.extend_from_slice(&1u16.to_le_bytes());
    req.extend_from_slice(&0u16.to_le_bytes());
    req.extend_from_slice(&0i64.to_le_bytes());
    req.extend_from_slice(&(pfx_tokens.len() as u16).to_le_bytes());
    req.push(0u8); // 0 MTP branches
    req.push(GRAFT_BIN_FLAG_INCLUDE_BITMASK);
    req.extend_from_slice(&(prompt_bytes.len() as u32).to_le_bytes());
    for &t in &pfx_tokens {
        req.extend_from_slice(&t.to_le_bytes());
    }
    req.extend_from_slice(prompt_bytes);

    let (status, resp_bin) = send_daemon_binary_request(&addr, "/graft-bin", &req).unwrap();
    assert_eq!(status, 200);
    assert_eq!(&resp_bin[0..4], &GRAFT_BIN_RESP_MAGIC);
    let expected_crc = u32::from_le_bytes([resp_bin[16], resp_bin[17], resp_bin[18], resp_bin[19]]);
    let payload_len =
        u32::from_le_bytes([resp_bin[20], resp_bin[21], resp_bin[22], resp_bin[23]]) as usize;
    assert_eq!(payload_len, GRAFTED_TREE_WIRE_BYTES + VOCAB_200K_BYTES);
    let payload = &resp_bin[32..];
    assert_eq!(payload.len(), payload_len);
    assert_eq!(crc32_ieee(payload), expected_crc);

    let parsed_tree = GraftedDraftTree::from_le_bytes(&payload[..GRAFTED_TREE_WIRE_BYTES]).unwrap();
    assert!(!parsed_tree.is_empty());
    let parsed_mask = VocabBitmask200k::from_le_bytes(&payload[GRAFTED_TREE_WIRE_BYTES..]).unwrap();
    assert!(parsed_mask.count_allowed() >= 128);

    let _ = send_daemon_request(&addr, "POST", "/shutdown", Some("{}")).unwrap();
    srv_handle.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn zero_shot_mcp_initialize_instructions_space_guide_and_setup_agents_md() {
    use lunasense::{
        render_zero_shot_agents_md, render_zero_shot_claude_md,
        zero_shot_orchestration_instructions, AgentGitSpace, JsonVal, McpServer,
        AGH_COMPAT_STATE_REF,
    };
    use std::process::Command;
    use std::sync::Arc;

    let tmp = std::env::temp_dir().join(format!("lunasense_zero_shot_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    // 1. Direct contract check
    let instr = zero_shot_orchestration_instructions();
    assert!(!instr.is_empty());
    assert!(instr.contains("--map"));
    assert!(instr.contains("src_path"));
    assert!(instr.contains("CLAUDE.md"));
    assert!(instr.contains("--strict-clean-worktree"));
    assert!(instr.contains(AGH_COMPAT_STATE_REF));
    assert!(instr.contains("space_crystallize"));
    assert!(instr.contains("space_claim"));
    assert!(instr.contains("space_submit"));
    assert!(instr.contains("space_what_if"));
    assert!(instr.contains("space_integrate"));

    let rendered = render_zero_shot_agents_md("demo-repo", "lunasense");
    assert!(rendered.contains("demo-repo"));
    assert!(rendered.contains("refs/agh/swarm/state"));
    assert!(rendered.contains("lunasense space submit"));

    let rendered_claude = render_zero_shot_claude_md("demo-repo", "lunasense");
    assert!(rendered_claude.starts_with("@AGENTS.md\n\n"));
    assert!(rendered_claude.contains("demo-repo"));
    assert!(rendered_claude.contains("lunasense space submit"));
    assert!(rendered_claude.contains("--strict-clean-worktree"));

    // 2. MCP `initialize` auto-delivers `result.instructions` and `space_guide` succeeds
    let space = Arc::new(AgentGitSpace::open_or_init(&tmp, "main").unwrap());
    let mcp = McpServer::new(space, None);

    let init_resp = mcp
        .handle_jsonrpc_str(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .unwrap();
    let init_val = JsonVal::parse(&init_resp).unwrap();
    let init_instr = init_val
        .get("result")
        .unwrap()
        .get_str("instructions")
        .expect("initialize result.instructions must be present");
    assert!(!init_instr.is_empty());
    assert!(init_instr.contains("--map"));
    assert!(init_instr.contains("src_path"));
    assert!(init_instr.contains("refs/agh/swarm/state"));

    let guide_resp = mcp
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"space_guide","arguments":{}}}"#,
        )
        .unwrap();
    let guide_val = JsonVal::parse(&guide_resp).unwrap();
    let guide_text = guide_val
        .get("result")
        .unwrap()
        .get("content")
        .unwrap()
        .as_arr()
        .unwrap()[0]
        .get_str("text")
        .unwrap();
    let guide_payload = JsonVal::parse(guide_text).unwrap();
    assert_eq!(guide_payload.get_bool("ok"), Some(true));
    assert_eq!(
        guide_payload.get_str("agh_compat_state_ref"),
        Some("refs/agh/swarm/state")
    );
    assert!(guide_payload
        .get_str("instructions")
        .unwrap()
        .contains("space_integrate"));

    // 3. CLI `space guide` and `space setup --zero-shot` (preserving existing AGENTS.md & CLAUDE.md unless `--force-agents-md`)
    let bin = env!("CARGO_BIN_EXE_lunasense");
    let guide_out = Command::new(bin)
        .args(["space", "guide"])
        .output()
        .expect("run lunasense space guide");
    assert!(guide_out.status.success());
    let guide_stdout = String::from_utf8_lossy(&guide_out.stdout);
    assert!(guide_stdout.contains("--map"));
    assert!(guide_stdout.contains("refs/agh/swarm/state"));

    let setup_out = Command::new(bin)
        .args([
            "space",
            "setup",
            "--zero-shot",
            "--repo",
            tmp.to_str().unwrap(),
        ])
        .output()
        .expect("run lunasense space setup --zero-shot");
    assert!(
        setup_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&setup_out.stderr)
    );
    let setup_stdout = String::from_utf8_lossy(&setup_out.stdout);
    let receipt_line = setup_stdout
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .expect("JSON receipt line must be printed");
    let receipt_val = JsonVal::parse(receipt_line).unwrap();
    assert_eq!(receipt_val.get_bool("agents_md_written"), Some(true));
    assert_eq!(receipt_val.get_bool("claude_md_written"), Some(true));
    assert!(receipt_val
        .get_str("agents_md")
        .unwrap()
        .ends_with("AGENTS.md"));
    assert!(receipt_val
        .get_str("claude_md")
        .unwrap()
        .ends_with("CLAUDE.md"));

    assert!(tmp.join(".mcp.json").is_file());
    assert!(tmp.join(".gemini/settings.json").is_file());
    let agents_md_path = tmp.join("AGENTS.md");
    let claude_md_path = tmp.join("CLAUDE.md");
    assert!(agents_md_path.is_file());
    assert!(claude_md_path.is_file());
    let initial_agents = std::fs::read_to_string(&agents_md_path).unwrap();
    assert!(initial_agents.contains("refs/agh/swarm/state"));
    let initial_claude = std::fs::read_to_string(&claude_md_path).unwrap();
    assert!(initial_claude.starts_with("@AGENTS.md\n\n"));

    // Custom existing AGENTS.md & CLAUDE.md must NOT be clobbered without `--force-agents-md`
    let sentinel = "# Custom Repo AGENTS.md\nDo not overwrite!\n";
    let claude_sentinel = "# Custom Repo CLAUDE.md\nKeep me!\n";
    std::fs::write(&agents_md_path, sentinel).unwrap();
    std::fs::write(&claude_md_path, claude_sentinel).unwrap();
    let setup_skip = Command::new(bin)
        .args([
            "space",
            "setup",
            "--zero-shot",
            "--repo",
            tmp.to_str().unwrap(),
        ])
        .output()
        .expect("run setup without force");
    assert!(setup_skip.status.success());
    let skip_stdout = String::from_utf8_lossy(&setup_skip.stdout);
    let skip_receipt = JsonVal::parse(
        skip_stdout
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .expect("JSON receipt line on skip"),
    )
    .unwrap();
    assert_eq!(skip_receipt.get_bool("agents_md_written"), Some(false));
    assert_eq!(skip_receipt.get_bool("claude_md_written"), Some(false));
    assert_eq!(std::fs::read_to_string(&agents_md_path).unwrap(), sentinel);
    assert_eq!(
        std::fs::read_to_string(&claude_md_path).unwrap(),
        claude_sentinel
    );

    // With `--force-agents-md`, both AGENTS.md and CLAUDE.md are overwritten
    let setup_force = Command::new(bin)
        .args([
            "space",
            "setup",
            "--zero-shot",
            "--force-agents-md",
            "--repo",
            tmp.to_str().unwrap(),
        ])
        .output()
        .expect("run setup with --force-agents-md");
    assert!(setup_force.status.success());
    let overwritten = std::fs::read_to_string(&agents_md_path).unwrap();
    assert_ne!(overwritten, sentinel);
    assert!(overwritten.contains("space submit --agent"));
    assert!(overwritten.contains("--map <rel_path>=<scratch_file>"));
    let overwritten_claude = std::fs::read_to_string(&claude_md_path).unwrap();
    assert_ne!(overwritten_claude, claude_sentinel);
    assert!(overwritten_claude.starts_with("@AGENTS.md\n\n"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn e2e_warm_delta_cleanroom_preserves_unchanged_mtimes_and_semantic_short_circuits() {
    use std::thread;
    use std::time::Duration;

    let base_tmp =
        std::env::temp_dir().join(format!("lunasense_e2e_warm_delta_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_tmp);
    std::fs::create_dir_all(base_tmp.join("src")).unwrap();

    let space = lunasense::AgentGitSpace::open_or_init(&base_tmp, "main").unwrap();
    let verify_cmd = "rustc --edition 2021 --crate-type lib --emit=metadata src/lib.rs";

    // Wave 1: Stage 2 files (`src/unchanged.rs` and `src/lib.rs`) and verify
    let f1 = space
        .claim_and_focus(
            "agent-init",
            "core",
            "seed cleanroom",
            vec!["src/unchanged.rs".to_string(), "src/lib.rs".to_string()],
            vec![],
            vec![],
        )
        .unwrap();
    space
        .submit_worker_changes(
            "agent-init",
            f1.fencing_token,
            &[
                lunasense::FileArtifact {
                    path: "src/unchanged.rs".to_string(),
                    content: "pub fn stable_val() -> u32 { 42 }\n".to_string(),
                },
                lunasense::FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "pub mod unchanged;\npub fn total() -> u32 { unchanged::stable_val() + 1 }\n"
                        .to_string(),
                },
            ],
            "wave 1",
        )
        .unwrap();
    let r1 = space.integrate_wave(Some(verify_cmd), false).unwrap();
    assert!(r1.passed, "wave 1 failed: {}", r1.diagnostic);
    assert!(!r1.semantic_short_circuit);

    let unchanged_cleanroom_file = space.warm_cleanroom_dir().join("src/unchanged.rs");
    let mtime_before = std::fs::metadata(&unchanged_cleanroom_file)
        .unwrap()
        .modified()
        .unwrap();

    thread::sleep(Duration::from_millis(50));

    // Wave 2: Modify ONLY non-doc comments & whitespace in `src/lib.rs`!
    // Unchanged `src/unchanged.rs` must keep exact mtime, AND 128-bit semantic short-circuit must fire!
    let f2 = space
        .claim_and_focus(
            "agent-comment",
            "core",
            "comment-only refactor",
            vec!["src/lib.rs".to_string()],
            vec![],
            vec![],
        )
        .unwrap();
    space
        .submit_worker_changes(
            "agent-comment",
            f2.fencing_token,
            &[lunasense::FileArtifact {
                path: "src/lib.rs".to_string(),
                content: "// Non-doc banner comment added\npub mod unchanged;\n\n/* nested /* block */ comment */\npub fn total() -> u32 {\n    unchanged::stable_val() + 1\n}\n"
                    .to_string(),
            }],
            "wave 2 comment-only",
        )
        .unwrap();

    // Pass an impossible command if short-circuit did NOT fire? No: must pass identical `verify_cmd`!
    let r2 = space.integrate_wave(Some(verify_cmd), false).unwrap();
    assert!(r2.passed);
    assert!(
        r2.semantic_short_circuit,
        "expected 128-bit semantic token fingerprint short-circuit on comment/whitespace-only change"
    );

    let mtime_after = std::fs::metadata(&unchanged_cleanroom_file)
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(
        mtime_before, mtime_after,
        "warm delta cleanroom must not touch unchanged files' mtime"
    );

    // Wave 3: Real semantic change (`+ 1` -> `+ 99`) MUST run compiler (not short-circuit)!
    let f3 = space
        .claim_and_focus(
            "agent-real",
            "core",
            "semantic change",
            vec!["src/lib.rs".to_string()],
            vec![],
            vec![],
        )
        .unwrap();
    space
        .submit_worker_changes(
            "agent-real",
            f3.fencing_token,
            &[lunasense::FileArtifact {
                path: "src/lib.rs".to_string(),
                content:
                    "pub mod unchanged;\npub fn total() -> u32 { unchanged::stable_val() + 99 }\n"
                        .to_string(),
            }],
            "wave 3 real logic edit",
        )
        .unwrap();
    let r3 = space.integrate_wave(Some(verify_cmd), false).unwrap();
    assert!(r3.passed);
    assert!(!r3.semantic_short_circuit);
    assert_eq!(
        std::fs::metadata(&unchanged_cleanroom_file)
            .unwrap()
            .modified()
            .unwrap(),
        mtime_before
    );

    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[test]
fn e2e_partial_wave_promotion_isolates_broken_worker_and_promotes_healthy_peers() {
    use std::process::Command;

    let base_tmp =
        std::env::temp_dir().join(format!("lunasense_e2e_partial_wave_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_tmp);
    std::fs::create_dir_all(base_tmp.join("src")).unwrap();

    assert!(Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["init", "-b", "main"])
        .status()
        .unwrap()
        .success());
    let _ = Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["config", "user.name", "E2E"])
        .status();
    let _ = Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["config", "user.email", "e2e@lunasense.local"])
        .status();

    // Seed 3 decoupled modules so promoting 2 healthy modules while leaving the broken 3rd at baseline compiles cleanly
    std::fs::write(base_tmp.join("src/m1.rs"), "pub fn v1() -> u32 { 1 }\n").unwrap();
    std::fs::write(base_tmp.join("src/m2.rs"), "pub fn v2() -> u32 { 2 }\n").unwrap();
    std::fs::write(base_tmp.join("src/m3.rs"), "pub fn v3() -> u32 { 3 }\n").unwrap();
    std::fs::write(
        base_tmp.join("src/lib.rs"),
        "pub mod m1;\npub mod m2;\npub mod m3;\npub fn sum() -> u32 { m1::v1() + m2::v2() + m3::v3() }\n",
    )
    .unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["add", "."])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["commit", "-m", "seed 3 modules"])
        .status()
        .unwrap()
        .success());

    let space = lunasense::AgentGitSpace::open_or_init(&base_tmp, "main").unwrap();

    let l1 = space
        .claim_and_focus(
            "good-1",
            "mod1",
            "upgrade m1",
            vec!["src/m1.rs".into()],
            vec![],
            vec![],
        )
        .unwrap();
    let l2 = space
        .claim_and_focus(
            "good-2",
            "mod2",
            "upgrade m2",
            vec!["src/m2.rs".into()],
            vec![],
            vec![],
        )
        .unwrap();
    let l3 = space
        .claim_and_focus(
            "bad-3",
            "mod3",
            "broken m3",
            vec!["src/m3.rs".into()],
            vec![],
            vec![],
        )
        .unwrap();

    space
        .submit_worker_changes(
            "good-1",
            l1.fencing_token,
            &[lunasense::FileArtifact {
                path: "src/m1.rs".into(),
                content: "pub fn v1() -> u32 { 100 }\n".into(),
            }],
            "good 1",
        )
        .unwrap();
    space
        .submit_worker_changes(
            "good-2",
            l2.fencing_token,
            &[lunasense::FileArtifact {
                path: "src/m2.rs".into(),
                content: "pub fn v2() -> u32 { 200 }\n".into(),
            }],
            "good 2",
        )
        .unwrap();
    space
        .submit_worker_changes(
            "bad-3",
            l3.fencing_token,
            &[lunasense::FileArtifact {
                path: "src/m3.rs".into(),
                content: "pub fn v3() -> u32 { \"type_error_not_u32\" }\n".into(),
            }],
            "bad 3",
        )
        .unwrap();

    let verify_cmd = "rustc --edition 2021 --crate-type lib --emit=metadata src/lib.rs";
    let rep = space
        .integrate_wave_with_options(Some(verify_cmd), true, true)
        .unwrap();

    assert!(
        rep.passed,
        "expected partial wave promotion to pass: {}",
        rep.diagnostic
    );
    assert!(rep.partial_promotion);
    assert_eq!(
        rep.integrated_agents,
        vec!["good-1".to_string(), "good-2".to_string()]
    );
    assert_eq!(rep.culprit_agents, vec!["bad-3".to_string()]);
    assert!(rep.promoted_commit_oid.is_some());

    // Healthy peers promoted to working tree; broken worker's file remains at baseline `3` & its lease stays active for retry!
    assert!(std::fs::read_to_string(base_tmp.join("src/m1.rs"))
        .unwrap()
        .contains("100"));
    assert!(std::fs::read_to_string(base_tmp.join("src/m2.rs"))
        .unwrap()
        .contains("200"));
    assert!(std::fs::read_to_string(base_tmp.join("src/m3.rs"))
        .unwrap()
        .contains(" 3 "));

    let events = space.poll_agent_events("bad-3");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "verify_failed");
    assert_eq!(space.status_json().get_u64("active_leases_count"), Some(1));

    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[test]
fn e2e_verify_multiplexed_super_crate_checks_16_candidates_and_isolates_3_culprits_in_one_pass() {
    let mut candidates: Vec<(String, String)> = Vec::new();
    for k in 0..16usize {
        let id = format!("agent_{k:02}");
        let code = if matches!(k, 3 | 9 | 14) {
            format!("pub fn broken_{k}() -> u32 {{ \"wrong_type_{k}\" }}\n")
        } else {
            format!(
                "pub fn calc_{k}(x: u32) -> u32 {{ x + {k} }}\n#[test]\nfn t_{k}() {{ assert_eq!(calc_{k}(10), {}); }}\n",
                10 + k
            )
        };
        candidates.push((id, code));
    }

    // 1. Metadata-only 1-pass check (`rustc_invocations == 1` isolates all 3 culprits simultaneously!)
    let meta_rep = lunasense::verify_multiplexed_rust_candidates(&candidates, false).unwrap();
    assert_eq!(meta_rep.rustc_invocations, 2); // Pass 1 isolates 3 culprits, Pass 2 verifies clean 13!
    assert_eq!(meta_rep.passed_candidates.len(), 13);
    let rej_ids: Vec<String> = meta_rep
        .rejected_candidates
        .iter()
        .map(|(id, _)| id.clone())
        .collect();
    assert_eq!(
        rej_ids,
        vec![
            "agent_03".to_string(),
            "agent_09".to_string(),
            "agent_14".to_string()
        ]
    );

    // 2. Full test execution mode: compiles & executes all 13 healthy `#[test]` suites in 1 shared binary!
    let test_rep = lunasense::verify_multiplexed_rust_candidates(&candidates, true).unwrap();
    assert_eq!(test_rep.passed_candidates.len(), 13);
    assert_eq!(test_rep.rejected_candidates.len(), 3);
}

#[test]
fn e2e_worktree_guard_blocks_direct_shared_worktree_edits_on_leased_paths() {
    use std::process::Command;

    let base_tmp = std::env::temp_dir().join(format!(
        "lunasense_e2e_worktree_guard_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base_tmp);
    std::fs::create_dir_all(base_tmp.join("src")).unwrap();
    let scratch_dir = base_tmp.join("_scratch");
    std::fs::create_dir_all(&scratch_dir).unwrap();

    // Initialize a minimal git repo with tracked src/lib.rs and README.md
    let lib_file = base_tmp.join("src/lib.rs");
    let readme_file = base_tmp.join("README.md");
    std::fs::write(&lib_file, "pub fn answer() -> u32 { 1 }\n").unwrap();
    std::fs::write(&readme_file, "# Demo\n").unwrap();

    for args in [
        vec!["init", "-b", "main"],
        vec!["config", "user.email", "test@example.com"],
        vec!["config", "user.name", "Test"],
        vec!["add", "src/lib.rs", "README.md"],
        vec!["commit", "-m", "initial"],
    ] {
        let st = Command::new("git")
            .args(&args)
            .current_dir(&base_tmp)
            .status()
            .expect("git setup command");
        assert!(st.success(), "git {args:?} failed");
    }

    let head_before = String::from_utf8(
        Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&base_tmp)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    let bin = env!("CARGO_BIN_EXE_lunasense");
    let repo_str = base_tmp.to_str().unwrap();

    // Claim src/lib.rs
    let claim_out = Command::new(bin)
        .args([
            "space",
            "claim",
            "--agent",
            "w1",
            "--module",
            "core",
            "--path",
            "src/lib.rs",
            "--repo",
            repo_str,
        ])
        .output()
        .expect("claim");
    assert!(
        claim_out.status.success(),
        "claim stderr: {}",
        String::from_utf8_lossy(&claim_out.stderr)
    );
    let claim_val = lunasense::JsonVal::parse(&String::from_utf8_lossy(&claim_out.stdout)).unwrap();
    let tok = claim_val.get_u64("fencing_token").unwrap().to_string();

    // Stage cleanly via --map from isolated scratch file
    let scratch_lib = scratch_dir.join("lib.rs");
    std::fs::write(&scratch_lib, "pub fn answer() -> u32 { 42 }\n").unwrap();
    let sub_out = Command::new(bin)
        .args([
            "space",
            "submit",
            "--agent",
            "w1",
            "--token",
            &tok,
            "--map",
            &format!("src/lib.rs={}", scratch_lib.display()),
            "-m",
            "answer 42",
            "--repo",
            repo_str,
        ])
        .output()
        .expect("submit");
    assert!(
        sub_out.status.success(),
        "submit stderr: {}",
        String::from_utf8_lossy(&sub_out.stderr)
    );

    // 1. Direct edit on leased path src/lib.rs must fail closed on integrate --sync-worktree
    std::fs::write(&lib_file, "pub fn answer() -> u32 { 999 }\n").unwrap();
    let bad_int = Command::new(bin)
        .args(["space", "integrate", "--sync-worktree", "--repo", repo_str])
        .output()
        .expect("integrate dirty leased path");
    assert!(!bad_int.status.success());
    let bad_err = String::from_utf8_lossy(&bad_int.stderr);
    assert!(
        bad_err.contains("shared worktree violation"),
        "unexpected stderr: {bad_err}"
    );

    let head_after_fail = String::from_utf8(
        Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&base_tmp)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    assert_eq!(head_before, head_after_fail);

    // Revert leased path, then dirty an unrelated tracked file (README.md)
    let _ = Command::new("git")
        .args(["checkout", "--", "src/lib.rs"])
        .current_dir(&base_tmp)
        .status();
    std::fs::write(&readme_file, "# Dirty\n").unwrap();

    // 2. --strict-clean-worktree must reject ANY dirty tracked file
    let bad_strict = Command::new(bin)
        .args([
            "space",
            "integrate",
            "--strict-clean-worktree",
            "--repo",
            repo_str,
        ])
        .output()
        .expect("integrate strict clean worktree");
    assert!(!bad_strict.status.success());
    let strict_err = String::from_utf8_lossy(&bad_strict.stderr);
    assert!(
        strict_err.contains("shared worktree violation"),
        "unexpected stderr: {strict_err}"
    );

    // 3. Revert README.md -> integrate succeeds cleanly and advances HEAD
    let _ = Command::new("git")
        .args(["checkout", "--", "."])
        .current_dir(&base_tmp)
        .status();
    let ok_int = Command::new(bin)
        .args([
            "space",
            "integrate",
            "--sync-worktree",
            "--strict-clean-worktree",
            "--repo",
            repo_str,
        ])
        .output()
        .expect("integrate clean");
    assert!(
        ok_int.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_int.stderr)
    );
    let head_final = String::from_utf8(
        Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&base_tmp)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    assert_ne!(head_before, head_final);
    assert!(std::fs::read_to_string(&lib_file).unwrap().contains("42"));

    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[test]
fn e2e_devin_pr1_and_pr4_alerts_unbound_oracle_abort_persistence_src_path_and_unicode_worktree() {
    use std::process::Command;

    let base_tmp =
        std::env::temp_dir().join(format!("lunasense_e2e_devin_p14_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_tmp);
    std::fs::create_dir_all(base_tmp.join("src")).unwrap();

    assert!(Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["init", "-b", "main"])
        .status()
        .unwrap()
        .success());
    let _ = Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["config", "user.name", "E2E"])
        .status();
    let _ = Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["config", "user.email", "e2e@lunasense.local"])
        .status();
    std::fs::write(base_tmp.join("src/lib.rs"), "pub fn base() -> u32 { 1 }\n").unwrap();
    std::fs::write(base_tmp.join("src/設定.rs"), "pub const JP_VAL: u32 = 1;\n").unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["add", "."])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["commit", "-m", "seed baseline"])
        .status()
        .unwrap()
        .success());

    // Alert #20: generated AGENTS.md & CLAUDE.md must include `--strict-clean-worktree --sync-worktree`
    assert!(lunasense::render_zero_shot_agents_md("demo", "lunasense")
        .contains("--strict-clean-worktree --sync-worktree"));
    assert!(lunasense::render_zero_shot_claude_md("demo", "lunasense")
        .contains("--strict-clean-worktree --sync-worktree"));

    // Alert #1: unbound DeferredOracleSlot MUST block integrate_wave fail-closed
    let space =
        std::sync::Arc::new(lunasense::AgentGitSpace::open_or_init(&base_tmp, "main").unwrap());
    let _ = space
        .register_oracle_slot(
            "ver_slot",
            "cfg",
            "src/oracle_cfg.rs",
            "UNBOUND_PLACEHOLDER",
        )
        .unwrap();
    let f1 = space
        .claim_and_focus(
            "worker-ok",
            "core",
            "edit lib",
            vec!["src/lib.rs".to_string()],
            vec![],
            vec![],
        )
        .unwrap();
    space
        .submit_worker_changes(
            "worker-ok",
            f1.fencing_token,
            &[lunasense::FileArtifact {
                path: "src/lib.rs".to_string(),
                content: "pub fn base() -> u32 { 2 }\n".to_string(),
            }],
            "stage lib",
        )
        .unwrap();
    space.flush_state().unwrap();

    let unbound_err = space
        .integrate_wave(None, false)
        .expect_err("unbound oracle must block wave integration");
    assert!(
        unbound_err.contains("unbound"),
        "unexpected err: {unbound_err}"
    );

    // Alert #2: MCP `space_abort` must flush state so reopening AgentGitSpace does NOT resurrect aborted slot/worker
    let mcp = lunasense::McpServer::new(std::sync::Arc::clone(&space), None);
    let abort_slot_resp = mcp
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"space_abort","arguments":{"slot_id":"ver_slot"}}}"#,
        )
        .unwrap();
    assert!(
        abort_slot_resp.contains("aborted")
            && abort_slot_resp.contains("true")
            && !abort_slot_resp.contains("\"isError\":true"),
        "resp: {abort_slot_resp}"
    );

    // Alert #5: MCP `space_submit` with `src_path` pointing inside `.git/` must fail closed
    let dotgit_head = base_tmp.join(".git/HEAD");
    let leak_attempt = format!(
        r#"{{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{{"name":"space_submit","arguments":{{"agent_id":"worker-ok","fencing_token":{},"files":[{{"path":"src/lib.rs","src_path":"{}"}}]}}}}}}"#,
        f1.fencing_token,
        lunasense::escape_json(&dotgit_head.display().to_string())
    );
    let leak_resp = mcp.handle_jsonrpc_str(&leak_attempt).unwrap();
    assert!(
        leak_resp.contains("isError") && leak_resp.contains("true"),
        "expected .git/HEAD src_path to be blocked: {leak_resp}"
    );

    // Reopen fresh AgentGitSpace (simulating separate CLI process): `ver_slot` must still be gone!
    let reopened = lunasense::AgentGitSpace::open_or_init(&base_tmp, "main").unwrap();
    assert_eq!(
        reopened.status_json().get_u64("oracle_slots_count"),
        Some(0)
    );

    // Alerts #17 & #18: Untracked new directory `src/new/mod.rs` and Japanese filename `src/設定.rs` worktree guard
    let f_jp = reopened
        .claim_and_focus(
            "worker-jp",
            "jp_mod",
            "edit jp & new dir",
            vec!["src/設定.rs".to_string(), "src/new/mod.rs".to_string()],
            vec![],
            vec![],
        )
        .unwrap();
    reopened
        .submit_worker_changes(
            "worker-jp",
            f_jp.fencing_token,
            &[
                lunasense::FileArtifact {
                    path: "src/設定.rs".to_string(),
                    content: "pub const JP_VAL: u32 = 77;\n".to_string(),
                },
                lunasense::FileArtifact {
                    path: "src/new/mod.rs".to_string(),
                    content: "pub const NEW_DIR_VAL: u32 = 88;\n".to_string(),
                },
            ],
            "stage jp and new dir",
        )
        .unwrap();
    reopened.flush_state().unwrap();

    // Dirty Japanese file in shared worktree -> must be caught by -z porcelain guard!
    std::fs::write(
        base_tmp.join("src/設定.rs"),
        "pub const JP_VAL: u32 = 999;\n",
    )
    .unwrap();
    let jp_err = reopened
        .integrate_wave_full(None, true, false, false)
        .expect_err("dirty Japanese leased path must fail closed");
    assert!(jp_err.contains("shared worktree violation"));
    let _ = Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["checkout", "--", "src/設定.rs"])
        .status();

    // Dirty untracked new directory file `src/new/mod.rs` -> must be caught by --untracked-files=all!
    std::fs::create_dir_all(base_tmp.join("src/new")).unwrap();
    std::fs::write(
        base_tmp.join("src/new/mod.rs"),
        "pub const NEW_DIR_VAL: u32 = 0;\n",
    )
    .unwrap();
    let newdir_err = reopened
        .integrate_wave_full(None, true, false, false)
        .expect_err("untracked new subdir leased path must fail closed");
    assert!(newdir_err.contains("shared worktree violation"));
    std::fs::remove_dir_all(base_tmp.join("src/new")).unwrap();

    // Now clean -> Wave 1 AND consecutive Wave 2 with `strict_clean_worktree = true, sync_worktree = true` both pass!
    let r_w1 = reopened
        .integrate_wave_full(None, true, false, true)
        .unwrap();
    assert!(r_w1.passed);
    assert!(std::fs::read_to_string(base_tmp.join("src/設定.rs"))
        .unwrap()
        .contains("77"));
    assert!(std::fs::read_to_string(base_tmp.join("src/new/mod.rs"))
        .unwrap()
        .contains("88"));

    let f_w2 = reopened
        .claim_and_focus(
            "worker-w2",
            "core2",
            "wave 2 edit",
            vec!["src/lib.rs".to_string()],
            vec![],
            vec![],
        )
        .unwrap();
    reopened
        .submit_worker_changes(
            "worker-w2",
            f_w2.fencing_token,
            &[lunasense::FileArtifact {
                path: "src/lib.rs".to_string(),
                content: "pub fn base() -> u32 { 3 }\n".to_string(),
            }],
            "wave 2",
        )
        .unwrap();
    let r_w2 = reopened
        .integrate_wave_full(None, true, false, true)
        .unwrap();
    assert!(r_w2.passed);

    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[test]
fn e2e_devin_pr2_alerts_fingerprint_fmt_guard_verify_mux_3pass_partial_3way_and_daemon_auth() {
    use std::process::Command;

    // Alert #6 & #12: unterminated `/*` must return None & never match valid fingerprint; `cargo fmt --check` must not short-circuit
    assert!(lunasense::try_rust_semantic_fingerprint_hex("pub fn ok() {}").is_some());
    assert!(lunasense::try_rust_semantic_fingerprint_hex("pub fn ok() {} /*").is_none());
    assert_ne!(
        lunasense::rust_semantic_fingerprint_hex("pub fn ok() {}"),
        lunasense::rust_semantic_fingerprint_hex("pub fn ok() {} /*")
    );
    assert!(lunasense::is_semantic_short_circuit_safe_cmd(
        "cargo test --all-targets"
    ));
    assert!(!lunasense::is_semantic_short_circuit_safe_cmd(
        "cargo fmt --check && cargo test"
    ));
    assert!(!lunasense::is_semantic_short_circuit_safe_cmd(
        "./scripts/check.sh"
    ));

    // Alert #9 & #10: 3-pass compile convergence (syntax error in A, type error in B, failing test in C, valid D)
    let mux_rep = lunasense::verify_multiplexed_rust_candidates(
        &[
            ("cand_a".to_string(), "pub fn a( -> u32 { 1 }\n".to_string()),
            (
                "cand_b".to_string(),
                "pub fn b() -> u32 { \"not_u32\" }\n".to_string(),
            ),
            (
                "cand_c".to_string(),
                "pub fn c() -> u32 { 1 }\n#[test]\nfn tc() { assert_eq!(c(), 2); }\n".to_string(),
            ),
            (
                "cand_d".to_string(),
                "pub fn d() -> u32 { 7 }\n#[test]\nfn td() { assert_eq!(d(), 7); }\n".to_string(),
            ),
        ],
        true,
    )
    .unwrap();
    assert_eq!(mux_rep.passed_candidates, vec!["cand_d".to_string()]);
    assert_eq!(mux_rep.rejected_candidates.len(), 3);

    // Alert #7: Partial promotion survivor + new worker reverting promoted file must preserve new worker's revert!
    let base_tmp =
        std::env::temp_dir().join(format!("lunasense_e2e_devin_p2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_tmp);
    std::fs::create_dir_all(base_tmp.join("src")).unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["init", "-b", "main"])
        .status()
        .unwrap()
        .success());
    let _ = Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["config", "user.name", "E2E"])
        .status();
    let _ = Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["config", "user.email", "e2e@lunasense.local"])
        .status();
    std::fs::write(base_tmp.join("src/a.rs"), "pub fn va() -> u32 { 1 }\n").unwrap();
    std::fs::write(base_tmp.join("src/b.rs"), "pub fn vb() -> u32 { 10 }\n").unwrap();
    std::fs::write(
        base_tmp.join("src/lib.rs"),
        "pub mod a;\npub mod b;\npub fn total() -> u32 { a::va() + b::vb() }\n",
    )
    .unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["add", "."])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .arg("-C")
        .arg(&base_tmp)
        .args(["commit", "-m", "seed a and b"])
        .status()
        .unwrap()
        .success());

    let space =
        std::sync::Arc::new(lunasense::AgentGitSpace::open_or_init(&base_tmp, "main").unwrap());
    let fa = space
        .claim_and_focus(
            "w-a",
            "ma",
            "edit a",
            vec!["src/a.rs".into()],
            vec![],
            vec![],
        )
        .unwrap();
    let fb = space
        .claim_and_focus(
            "w-b",
            "mb",
            "edit b",
            vec!["src/b.rs".into()],
            vec![],
            vec![],
        )
        .unwrap();
    space
        .submit_worker_changes(
            "w-a",
            fa.fencing_token,
            &[lunasense::FileArtifact {
                path: "src/a.rs".into(),
                content: "pub fn va() -> u32 { 2 }\n".into(),
            }],
            "a -> 2",
        )
        .unwrap();
    space
        .submit_worker_changes(
            "w-b",
            fb.fencing_token,
            &[lunasense::FileArtifact {
                path: "src/b.rs".into(),
                content: "pub fn vb() -> u32 { \"bad\" }\n".into(),
            }],
            "b broken",
        )
        .unwrap();
    let vcmd = "rustc --edition 2021 --crate-type lib --emit=metadata src/lib.rs";
    let rep1 = space
        .integrate_wave_with_options(Some(vcmd), true, true)
        .unwrap();
    assert!(rep1.passed && rep1.partial_promotion);
    assert!(std::fs::read_to_string(base_tmp.join("src/a.rs"))
        .unwrap()
        .contains(" 2 "));

    // Now survivor `w-b` (with old base_commit where a.rs == 1) fixes b.rs -> 20, while new `w-c` (new base where a.rs == 2) reverts a.rs -> 1!
    space
        .submit_worker_changes(
            "w-b",
            fb.fencing_token,
            &[lunasense::FileArtifact {
                path: "src/b.rs".into(),
                content: "pub fn vb() -> u32 { 20 }\n".into(),
            }],
            "b fixed -> 20",
        )
        .unwrap();
    let fc = space
        .claim_and_focus(
            "w-c",
            "ma2",
            "revert a",
            vec!["src/a.rs".into()],
            vec![],
            vec![],
        )
        .unwrap();
    space
        .submit_worker_changes(
            "w-c",
            fc.fencing_token,
            &[lunasense::FileArtifact {
                path: "src/a.rs".into(),
                content: "pub fn va() -> u32 { 1 }\n".into(),
            }],
            "a reverted -> 1",
        )
        .unwrap();
    let rep2 = space
        .integrate_wave_with_options(Some(vcmd), true, false)
        .unwrap();
    assert!(rep2.passed, "diag: {}", rep2.diagnostic);
    assert!(
        std::fs::read_to_string(base_tmp.join("src/a.rs"))
            .unwrap()
            .contains(" 1 "),
        "w-c's revert to 1 must not be lost!"
    );
    assert!(std::fs::read_to_string(base_tmp.join("src/b.rs"))
        .unwrap()
        .contains(" 20 "));

    // Alert #14: Unauthenticated HTTP `/space/verify-mux` (run_tests=true) returns 403; authenticated with Bearer token returns 200!
    let eng = lunasense::LunasenseEngine::from_texts(
        &[(
            "pub fn sample() -> u32 { 1 }",
            lunasense::SpanMeta::active_verified(1),
        )],
        lunasense::GateConfig::default(),
    );
    let srv = lunasense::DaemonServer::bind_with_space(
        "127.0.0.1:0",
        eng,
        base_tmp.join("t.lsidx"),
        std::sync::Arc::clone(&space),
        false,
    )
    .unwrap();
    let addr = srv.local_addr().to_string();
    let srv_state = srv.state();
    let h = std::thread::spawn(move || srv.run_blocking().unwrap());

    let mux_body = r#"{"candidates":[{"id":"c1","content":"pub fn x() -> u32 { 5 }\n#[test]\nfn tx() { assert_eq!(x(), 5); }\n"}]}"#;
    let (code_403, _) =
        lunasense::send_daemon_request(&addr, "POST", "/space/verify-mux", Some(mux_body)).unwrap();
    assert_eq!(code_403, 403);

    let tok = lunasense::generate_daemon_auth_token();
    srv_state.set_auth_token(Some(tok.clone()));
    let (code_401, _) =
        lunasense::send_daemon_request(&addr, "POST", "/space/verify-mux", Some(mux_body)).unwrap();
    assert_eq!(code_401, 401);

    let (code_200, ok_body) = lunasense::send_daemon_request_with_token(
        &addr,
        "POST",
        "/space/verify-mux",
        Some(mux_body),
        Some(&tok),
    )
    .unwrap();
    assert_eq!(code_200, 200);
    assert!(ok_body.contains("c1"));

    let _ = lunasense::send_daemon_request_with_token(
        &addr,
        "POST",
        "/shutdown",
        Some("{}"),
        Some(&tok),
    )
    .unwrap();
    h.join().unwrap();
    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[test]
fn e2e_devin_pr5_followup_daemon_utf8_auth_binary_ipc_non_loopback_and_concurrent_cli() {
    use lunasense::{
        send_daemon_binary_request, send_daemon_binary_request_with_token,
        send_daemon_request_with_token, try_generate_daemon_auth_token, AgentGitSpace,
        DaemonServer, GateConfig, JsonVal, LunasenseEngine, SpanMeta, Tokenizer,
        GRAFT_BIN_REQ_MAGIC, GRAFT_BIN_RESP_MAGIC,
    };
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::Duration;

    let base_tmp =
        std::env::temp_dir().join(format!("lunasense_e2e_devin_p5_w2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_tmp);
    std::fs::create_dir_all(base_tmp.join("src")).unwrap();
    std::fs::write(base_tmp.join("src/a.rs"), "pub fn fa() -> u32 { 1 }\n").unwrap();
    std::fs::write(base_tmp.join("src/b.rs"), "pub fn fb() -> u32 { 2 }\n").unwrap();

    for args in [
        vec!["init", "-b", "main"],
        vec!["config", "user.email", "e2e@lunasense.local"],
        vec!["config", "user.name", "E2E"],
        vec!["add", "."],
        vec!["commit", "-m", "seed"],
    ] {
        assert!(Command::new("git")
            .arg("-C")
            .arg(&base_tmp)
            .args(&args)
            .status()
            .unwrap()
            .success());
    }

    // 1. OS CSPRNG token generation yields 64 non-zero lowercase hex chars
    let tok = try_generate_daemon_auth_token().expect("OS CSPRNG token");
    assert_eq!(tok.len(), 64);
    assert!(tok.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(!tok.bytes().all(|b| b == b'0'));

    // 2. Start DaemonServer with attached AgentGitSpace
    let space = Arc::new(AgentGitSpace::open_or_init(&base_tmp, "main").unwrap());
    let eng = LunasenseEngine::from_texts(
        &[("pub fn fa() -> u32 { 1 }\n", SpanMeta::active_verified(1))],
        GateConfig::default(),
    );
    let pfx_tokens = eng.tokenizer().encode("pub fn fa(");
    let srv = DaemonServer::bind_with_space(
        "127.0.0.1:0",
        eng,
        base_tmp.join("t.lsidx"),
        Arc::clone(&space),
        false,
    )
    .unwrap();
    let addr = srv.local_addr().to_string();
    let srv_state = srv.state();
    let h = std::thread::spawn(move || srv.run_blocking().unwrap());

    // 3. Empty/whitespace auth tokens fail closed (Err + 401, never disable auth)
    assert!(srv_state
        .try_set_auth_token(Some("   ".to_string()))
        .is_err());
    let (status_empty_tok, _) =
        send_daemon_request_with_token(&addr, "GET", "/space/status", None, None).unwrap();
    assert_eq!(status_empty_tok, 401);

    srv_state.set_auth_token(Some("".to_string()));
    let (status_set_empty, _) =
        send_daemon_request_with_token(&addr, "POST", "/draft", Some("{\"prefix\":\"pub\"}"), None)
            .unwrap();
    assert_eq!(status_set_empty, 401);

    // Enable real token; GET /health remains public, GET /space/status requires token
    srv_state.try_set_auth_token(Some(tok.clone())).unwrap();
    let (health_200, _) =
        send_daemon_request_with_token(&addr, "GET", "/health", None, None).unwrap();
    assert_eq!(health_200, 200);
    let (status_401, _) =
        send_daemon_request_with_token(&addr, "GET", "/space/status", None, None).unwrap();
    assert_eq!(status_401, 401);
    let (status_200, _) =
        send_daemon_request_with_token(&addr, "GET", "/space/status", None, Some(&tok)).unwrap();
    assert_eq!(status_200, 200);

    // 4. Multi-byte UTF-8 Authorization header must NOT panic; returns 401 and daemon stays healthy
    {
        let mut s = TcpStream::connect(&addr).unwrap();
        let raw_req =
            "GET /space/status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: あああああ\r\nConnection: close\r\n\r\n";
        s.write_all(raw_req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 401"), "unexpected resp: {resp}");
    }
    let (health_after_utf8, _) =
        send_daemon_request_with_token(&addr, "GET", "/health", None, None).unwrap();
    assert_eq!(health_after_utf8, 200);

    // 5. Binary IPC: unauthenticated /graft-bin returns 401; authenticated returns 200 LGBR
    let prompt_bytes = b"call fa";
    let mut bin_req = Vec::new();
    bin_req.extend_from_slice(&GRAFT_BIN_REQ_MAGIC);
    bin_req.extend_from_slice(&1u16.to_le_bytes());
    bin_req.extend_from_slice(&0u16.to_le_bytes());
    bin_req.extend_from_slice(&0i64.to_le_bytes());
    bin_req.extend_from_slice(&(pfx_tokens.len() as u16).to_le_bytes());
    bin_req.push(0u8);
    bin_req.push(0u8);
    bin_req.extend_from_slice(&(prompt_bytes.len() as u32).to_le_bytes());
    for &t in &pfx_tokens {
        bin_req.extend_from_slice(&t.to_le_bytes());
    }
    bin_req.extend_from_slice(prompt_bytes);

    let (bin_401, _) = send_daemon_binary_request(&addr, "/graft-bin", &bin_req).unwrap();
    assert_eq!(bin_401, 401);
    let (bin_200, bin_resp) =
        send_daemon_binary_request_with_token(&addr, "/graft-bin", &bin_req, Some(&tok)).unwrap();
    assert_eq!(bin_200, 200);
    assert_eq!(&bin_resp[0..4], &GRAFT_BIN_RESP_MAGIC);

    // 6. Plaintext token transmission to non-loopback IP is rejected locally before connecting
    let non_loopback_err =
        send_daemon_request_with_token("192.0.2.1:18765", "GET", "/health", None, Some(&tok))
            .expect_err("must refuse plaintext token to non-loopback IP");
    assert!(non_loopback_err.contains("non-loopback"));
    let non_loopback_bin_err = send_daemon_binary_request_with_token(
        "192.0.2.1:18765",
        "/graft-bin",
        &bin_req,
        Some(&tok),
    )
    .expect_err("must refuse plaintext binary token to non-loopback IP");
    assert!(non_loopback_bin_err.contains("non-loopback"));

    // 7. Concurrent external CLI AgentGitSpace lease A + HTTP POST /space/claim lease B both survive via CAS
    let external_cli_space = AgentGitSpace::open_or_init(&base_tmp, "main").unwrap();
    external_cli_space
        .atomic_mutate_and_flush(|sp| {
            sp.claim_and_focus(
                "cli-agent-a",
                "mod_a",
                "lease a",
                vec!["src/a.rs".to_string()],
                vec![],
                vec![],
            )
            .map_err(|c| c.to_string())
        })
        .unwrap();

    let (claim_200, claim_body) = send_daemon_request_with_token(
        &addr,
        "POST",
        "/space/claim",
        Some(r#"{"agent_id":"http-agent-b","module_id":"mod_b","file_paths":["src/b.rs"]}"#),
        Some(&tok),
    )
    .unwrap();
    assert_eq!(claim_200, 200, "claim body: {claim_body}");

    let reopened = AgentGitSpace::open_or_init(&base_tmp, "main").unwrap();
    let st = reopened.status_json();
    assert_eq!(st.get_u64("active_leases_count"), Some(2));
    let st_str = st.to_json_string();
    assert!(
        st_str.contains("cli-agent-a"),
        "missing cli-agent-a: {st_str}"
    );
    assert!(
        st_str.contains("http-agent-b"),
        "missing http-agent-b: {st_str}"
    );

    let _ =
        send_daemon_request_with_token(&addr, "POST", "/shutdown", Some("{}"), Some(&tok)).unwrap();
    h.join().unwrap();

    // 8. Verify zero-shot guides mention --sync-worktree HEAD/--branch requirement
    assert!(lunasense::zero_shot_orchestration_instructions().contains("--branch"));
    assert!(lunasense::render_zero_shot_agents_md("demo", "lunasense").contains("HEAD"));
    assert!(lunasense::render_zero_shot_claude_md("demo", "lunasense").contains("HEAD"));

    // 9. Per-port token files & Unix 0o600 permissions via `lunasense serve`
    let idx_path = base_tmp.join("test.lsidx");
    let eng_idx = LunasenseEngine::from_texts(
        &[("pub fn fa() -> u32 { 1 }\n", SpanMeta::active_verified(1))],
        GateConfig::default(),
    );
    std::fs::write(&idx_path, eng_idx.to_lsidx_bytes()).unwrap();
    let home_dir = base_tmp.join("home");
    std::fs::create_dir_all(&home_dir).unwrap();

    let port1 = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let port2 = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let addr1 = format!("127.0.0.1:{port1}");
    let addr2 = format!("127.0.0.1:{port2}");
    let bin = env!("CARGO_BIN_EXE_lunasense");

    let mut c1 = Command::new(bin)
        .env("HOME", &home_dir)
        .args([
            "serve",
            "--index",
            idx_path.to_str().unwrap(),
            "--addr",
            &addr1,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut c2 = Command::new(bin)
        .env("HOME", &home_dir)
        .args([
            "serve",
            "--index",
            idx_path.to_str().unwrap(),
            "--addr",
            &addr2,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let tok_file1 = home_dir
        .join(".lunasense/tokens")
        .join(format!("daemon_127_0_0_1_{port1}.token"));
    let tok_file2 = home_dir
        .join(".lunasense/tokens")
        .join(format!("daemon_127_0_0_1_{port2}.token"));
    let mut ready = false;
    for _ in 0..50 {
        if tok_file1.is_file() && tok_file2.is_file() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if ready {
        let t1 = std::fs::read_to_string(&tok_file1).unwrap();
        let t2 = std::fs::read_to_string(&tok_file2).unwrap();
        assert_ne!(
            t1.trim(),
            t2.trim(),
            "distinct ports must get distinct tokens"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m1 = std::fs::metadata(&tok_file1).unwrap().permissions().mode() & 0o777;
            let m2 = std::fs::metadata(&tok_file2).unwrap().permissions().mode() & 0o777;
            assert_eq!(m1, 0o600);
            assert_eq!(m2, 0o600);
        }
        let _ = send_daemon_request_with_token(
            &addr1,
            "POST",
            "/shutdown",
            Some("{}"),
            Some(t1.trim()),
        );
        let _ = send_daemon_request_with_token(
            &addr2,
            "POST",
            "/shutdown",
            Some("{}"),
            Some(t2.trim()),
        );
    }
    let _ = c1.kill();
    let _ = c2.kill();
    let _ = c1.wait();
    let _ = c2.wait();
    assert!(ready, "expected per-port token files to be created");

    // Clean check that JsonVal compiles/used
    let _ = JsonVal::Null;
    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[test]
fn e2e_linked_git_worktree_daemon_serve_and_cli_query_roundtrip() {
    use std::net::TcpListener;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::Duration;

    let base_tmp =
        std::env::temp_dir().join(format!("lunasense_e2e_linked_wt_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_tmp);
    let main_repo = base_tmp.join("main_repo");
    let linked_wt = base_tmp.join("linked_topic");
    std::fs::create_dir_all(main_repo.join("src")).unwrap();

    assert!(Command::new("git")
        .arg("-C")
        .arg(&main_repo)
        .args(["init", "-b", "main"])
        .status()
        .unwrap()
        .success());
    let _ = Command::new("git")
        .arg("-C")
        .arg(&main_repo)
        .args(["config", "user.name", "E2E"])
        .status();
    let _ = Command::new("git")
        .arg("-C")
        .arg(&main_repo)
        .args(["config", "user.email", "e2e@lunasense.local"])
        .status();
    std::fs::write(
        main_repo.join("src/lib.rs"),
        "pub fn compute_linked_worktree_hash(seed: u64) -> u64 { seed.wrapping_mul(6364136223846793005) }
",
    )
    .unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&main_repo)
        .args(["add", "."])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .arg("-C")
        .arg(&main_repo)
        .args(["commit", "-m", "seed"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .arg("-C")
        .arg(&main_repo)
        .args([
            "worktree",
            "add",
            "-b",
            "topic",
            linked_wt.to_str().unwrap(),
            "main",
        ])
        .status()
        .unwrap()
        .success());
    // Confirm `.git` in linked_wt is a regular file, not a directory!
    assert!(linked_wt.join(".git").is_file());

    let bin = env!("CARGO_BIN_EXE_lunasense");
    let idx_path = base_tmp.join("wt.lsidx");
    assert!(Command::new(bin)
        .args([
            "index",
            linked_wt.join("src").to_str().unwrap(),
            "-o",
            idx_path.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let addr = format!("127.0.0.1:{port}");
    let fake_home = base_tmp.join("isolated_home");
    std::fs::create_dir_all(&fake_home).unwrap();

    let mut child = Command::new(bin)
        .args([
            "serve",
            "--index",
            idx_path.to_str().unwrap(),
            "--repo",
            linked_wt.to_str().unwrap(),
            "--branch",
            "topic",
            "--addr",
            &addr,
        ])
        .env("HOME", &fake_home)
        .env_remove("LUNASENSE_DAEMON_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut ready = false;
    for _ in 0..40 {
        if let Ok((200, _)) = lunasense::send_daemon_request(&addr, "GET", "/health", None) {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "daemon failed to start on linked worktree");

    // Query from inside linked_wt WITHOUT HOME token file (removing isolated_home tokens) to verify `git rev-parse --git-dir` lookup!
    let _ = std::fs::remove_dir_all(fake_home.join(".lunasense"));
    let q_out = Command::new(bin)
        .current_dir(&linked_wt)
        .env("HOME", &fake_home)
        .env_remove("LUNASENSE_DAEMON_TOKEN")
        .args([
            "query",
            "--addr",
            &addr,
            "--prefix",
            "pub fn compute_linked_worktree_hash(",
        ])
        .output()
        .unwrap();
    assert!(q_out.status.success());
    let q_stdout = String::from_utf8_lossy(&q_out.stdout);
    assert!(
        !q_stdout.contains("unauthorized"),
        "expected authenticated response from linked worktree token, got: {q_stdout}"
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[test]
fn blitz_lexical_span_extractor_handles_raw_strings_comments_and_impl_methods() {
    let src = r####"
//! Header doc
pub struct Engine;

impl Engine {
    /// Doc comment with } brace
    #[inline]
    pub fn parse_raw(&self) -> &'static str {
        /* nested /* comment } */ still comment */
        let _a = "}";
        let _b = r#"{{{ not a brace }"#;
        let _c = '}';
        fn local_helper() -> usize { 42 }
        let _ = local_helper();
        "ok"
    }

    pub fn second(&self) -> u32 {
        7
    }
}

pub fn top_level() -> bool {
    true
}
"####;
    let spans = lunasense::extract_symbol_spans("src/demo.rs", src);
    let names: Vec<&str> = spans.iter().map(|s| s.qualified_name.as_str()).collect();
    assert_eq!(
        names,
        vec!["Engine::parse_raw", "Engine::second", "top_level"]
    );
    let first = &spans[0];
    assert!(src[first.attr_start..first.byte_end].starts_with("#[inline]"));
    assert!(src[first.sig_start..first.byte_end].starts_with("pub fn parse_raw"));
    assert!(src[first.sig_start..first.byte_end].ends_with('}'));
}

#[test]
fn blitz_patch_parser_handles_fences_and_blocks_path_traversal() {
    let md_reply = r###"Here is the fix:
```rust
@replace src/lib.rs::add {
    pub fn add(a: i32, b: i32) -> i32 {
        let _brace = "}";
        a + b + 1
    }
}
```
"###;
    let patches = lunasense::parse_luna_patches("w1", md_reply).expect("parse fenced patch");
    assert_eq!(patches.len(), 1);
    match &patches[0].op {
        lunasense::BlitzPatchOp::Replace {
            file_path,
            qualified_symbol,
            body,
        } => {
            assert_eq!(file_path, "src/lib.rs");
            assert_eq!(qualified_symbol, "add");
            assert!(body.contains("a + b + 1"));
        }
        other => panic!("unexpected op: {other:?}"),
    }

    // Security: path traversal and `.git/` writes must fail closed
    assert!(lunasense::validate_repo_rel_path("../escape.rs").is_err());
    assert!(lunasense::validate_repo_rel_path(".git/config").is_err());
    assert!(lunasense::validate_repo_rel_path("/etc/passwd").is_err());
}

#[test]
fn blitz_e2e_intra_file_parallel_merge_and_sibling_fault_isolation() {
    let dir = std::env::temp_dir().join(format!(
        "lunasense_blitz_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"blitz_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        r#"pub fn alpha(x: i32) -> i32 {
    x + 1
}

pub fn beta(x: i32) -> i32 {
    x + 2
}

pub fn gamma(x: i32) -> i32 {
    x + 3
}
"#,
    )
    .unwrap();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@local")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@local")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "init"]);

    // 1. `run_pack` extracts all 3 functions in the same file
    let pack_rep = lunasense::run_pack(
        &dir,
        &[
            lunasense::PackTarget {
                agent_id: "w1".to_string(),
                file_path: "src/lib.rs".to_string(),
                symbol: "alpha".to_string(),
                instruction: "Return x + 10".to_string(),
            },
            lunasense::PackTarget {
                agent_id: "w2".to_string(),
                file_path: "src/lib.rs".to_string(),
                symbol: "beta".to_string(),
                instruction: "Return x + 20".to_string(),
            },
            lunasense::PackTarget {
                agent_id: "w3".to_string(),
                file_path: "src/lib.rs".to_string(),
                symbol: "gamma".to_string(),
                instruction: "Return x + 30".to_string(),
            },
        ],
    )
    .expect("run_pack");
    assert_eq!(pack_rep.packets.len(), 3);
    assert!(pack_rep.packets[0]
        .zero_tool_prompt
        .contains("Do NOT call any tools"));

    // 2. `run_blitz`: w1 & w2 are healthy in `src/lib.rs`, while w3 has a type bug (E0308) in THE SAME `src/lib.rs`
    let cfg = lunasense::BlitzConfig {
        branch: "HEAD".to_string(),
        partial: true,
        fast_rmeta: true,
        verify_cmd: None,
        sync_worktree: true,
        strict_clean_worktree: true,
        commit_message: Some("blitz e2e partial".to_string()),
    };
    let blitz_rep = lunasense::run_blitz(
        &dir,
        &[
            lunasense::BlitzResponseInput {
                agent_id: "w1".to_string(),
                raw_text: "@replace src/lib.rs::alpha {\npub fn alpha(x: i32) -> i32 { x + 10 }\n}"
                    .to_string(),
            },
            lunasense::BlitzResponseInput {
                agent_id: "w2".to_string(),
                raw_text: "@replace src/lib.rs::beta {\npub fn beta(x: i32) -> i32 { x + 20 }\n}"
                    .to_string(),
            },
            lunasense::BlitzResponseInput {
                agent_id: "w3".to_string(),
                raw_text:
                    "@replace src/lib.rs::gamma {\npub fn gamma(_x: i32) -> i32 { \"type_bug\" }\n}"
                        .to_string(),
            },
        ],
        &cfg,
    )
    .expect("run_blitz");

    assert!(blitz_rep.ok);
    assert!(blitz_rep.promoted_commit.is_some());
    assert_eq!(blitz_rep.promoted_agents, vec!["w1", "w2"]);
    assert_eq!(blitz_rep.isolated_agents, vec!["w3"]);
    assert_eq!(blitz_rep.micro_repair_packets.len(), 1);
    assert_eq!(blitz_rep.micro_repair_packets[0].agent_id, "w3");

    let final_lib = std::fs::read_to_string(dir.join("src/lib.rs")).unwrap();
    assert!(final_lib.contains("x + 10"));
    assert!(final_lib.contains("x + 20"));
    assert!(final_lib.contains("x + 3"));
    assert!(!final_lib.contains("type_bug"));

    // 3. Strict clean worktree guard blocks when tracked file is dirty
    std::fs::write(dir.join("src/lib.rs"), "// dirty\n").unwrap();
    let dirty_err = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@replace src/lib.rs::alpha {\npub fn alpha(x: i32) -> i32 { x + 99 }\n}"
                .to_string(),
        }],
        &cfg,
    );
    assert!(dirty_err.is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn blitz_mcp_space_pack_and_space_blitz_roundtrip() {
    let dir = std::env::temp_dir().join(format!(
        "lunasense_blitz_mcp_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"mcp_blitz_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "pub fn ping() -> u32 { 1 }\npub fn pong() -> u32 { 2 }\n",
    )
    .unwrap();
    for args in [
        &["init", "-q"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@local")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@local")
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    let space = std::sync::Arc::new(
        lunasense::AgentGitSpace::open_or_init(&dir, "HEAD").expect("open_or_init"),
    );
    let server = lunasense::McpServer::new(space, None);

    let pack_resp = server
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"space_pack","arguments":{"targets":[{"agent_id":"a1","file_path":"src/lib.rs","symbol":"ping","instruction":"return 100"},{"agent_id":"a2","file_path":"src/lib.rs","symbol":"pong","instruction":"return 200"}]}}}"#,
        )
        .expect("space_pack resp");
    assert!(pack_resp.contains(r#"\"ok\":true"#));
    assert!(pack_resp.contains("Zero-Tool 1-Turn Packet: a1"));

    let blitz_resp = server
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"space_blitz","arguments":{"sync_worktree":true,"responses":[{"agent_id":"a1","raw_text":"@replace src/lib.rs::ping { pub fn ping() -> u32 { 100 } }"},{"agent_id":"a2","raw_text":"@replace src/lib.rs::pong { pub fn pong() -> u32 { 200 } }"}]}}}"#,
        )
        .expect("space_blitz resp");
    assert!(blitz_resp.contains(r#"\"ok\":true"#));
    assert!(blitz_resp.contains("promoted_commit"));
    let updated = std::fs::read_to_string(dir.join("src/lib.rs")).unwrap();
    assert!(updated.contains("100") && updated.contains("200"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn blitz_regression_guards_security_branches_features_and_cleanroom_tests() {
    let dir = std::env::temp_dir().join(format!(
        "lunasense_blitz_reg_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join("tests")).unwrap();

    // Crate with default feature + integration test in `tests/`
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"reg_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[features]\ndefault = [\"metrics\"]\nmetrics = []\n\n[dependencies]\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        r#"pub fn alpha(x: i32) -> i32 {
    x + 1
}

pub fn beta(x: i32) -> i32 {
    x + 2
}

#[cfg(feature = "metrics")]
pub fn metric_count() -> u32 {
    10
}
"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("tests/integration.rs"),
        "#[test]\nfn check_alpha() { assert!(reg_demo::alpha(1) >= 2); }\n",
    )
    .unwrap();

    let run_git = |cwd: &std::path::Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(cwd)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@local")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@local")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&dir, &["init", "-q"]);
    run_git(&dir, &["add", "."]);
    run_git(&dir, &["commit", "-q", "-m", "init"]);

    // Create a `topic` branch with a unique `beta` change, then switch back to initial branch
    let main_branch = run_git(&dir, &["symbolic-ref", "--short", "HEAD"]);
    run_git(&dir, &["checkout", "-q", "-b", "topic"]);
    let topic_lib = std::fs::read_to_string(dir.join("src/lib.rs"))
        .unwrap()
        .replace("x + 2", "x + 200");
    std::fs::write(dir.join("src/lib.rs"), &topic_lib).unwrap();
    run_git(&dir, &["add", "src/lib.rs"]);
    run_git(&dir, &["commit", "-q", "-m", "topic beta"]);
    run_git(&dir, &["checkout", "-q", &main_branch]);
    let main_head_before = run_git(&dir, &["rev-parse", "HEAD"]);

    // Bug #1: `--branch topic` + `--sync-worktree` must fail closed without touching `main` or `topic`
    let bad_sync = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@replace src/lib.rs::alpha { pub fn alpha(x: i32) -> i32 { x + 5 } }"
                .to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "topic".to_string(),
            sync_worktree: true,
            ..Default::default()
        },
    );
    assert!(bad_sync.is_err());
    assert_eq!(run_git(&dir, &["rev-parse", "HEAD"]), main_head_before);

    // Bug #2 & #6: `--branch topic` (`sync_worktree: false`) reads `topic`'s tree, preserves
    // `topic`'s `x + 200`, falls back to `cargo-check-offline` due to `[features]`, and leaves `main` untouched
    let topic_rep = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@replace src/lib.rs::alpha { pub fn alpha(x: i32) -> i32 { x + 5 } }"
                .to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "topic".to_string(),
            sync_worktree: false,
            ..Default::default()
        },
    )
    .expect("non-checked-out branch blitz");
    assert_eq!(topic_rep.verification_mode, "cargo-check-offline");
    assert_eq!(run_git(&dir, &["rev-parse", "HEAD"]), main_head_before);
    let topic_blob = run_git(&dir, &["show", "topic:src/lib.rs"]);
    assert!(topic_blob.contains("x + 5"));
    assert!(topic_blob.contains("x + 200"));

    // Bug #6: Broken code inside `#[cfg(feature = "metrics")]` must be caught by offline cargo check
    let feat_bug = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_feat".to_string(),
            raw_text: "@replace src/lib.rs::metric_count { #[cfg(feature = \"metrics\")] pub fn metric_count() -> u32 { \"bad\" } }".to_string(),
        }],
        &lunasense::BlitzConfig {
            partial: false,
            ..Default::default()
        },
    );
    assert!(feat_bug.is_err());

    // Bug #3: Cleanroom contains `tests/integration.rs`, so breaking `alpha(1) >= 2` fails `--verify`
    let int_fail = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_int".to_string(),
            raw_text: "@replace src/lib.rs::alpha { pub fn alpha(_x: i32) -> i32 { 0 } }"
                .to_string(),
        }],
        &lunasense::BlitzConfig {
            partial: false,
            verify_cmd: Some("cargo test --offline --all-targets --quiet".to_string()),
            ..Default::default()
        },
    );
    assert!(int_fail.is_err());

    // Bug #4: `@new_file` targeting an existing file in commit tree must be rejected
    let overwrite_err = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_nf".to_string(),
            raw_text: "@new_file src/lib.rs { pub fn clobber() {} }".to_string(),
        }],
        &lunasense::BlitzConfig {
            partial: false,
            ..Default::default()
        },
    );
    assert!(overwrite_err.is_err());

    // Bug #7: Two consecutive default `run_blitz` calls succeed without leaving dirty index
    let r1 = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@replace src/lib.rs::alpha { pub fn alpha(x: i32) -> i32 { x + 11 } }"
                .to_string(),
        }],
        &lunasense::BlitzConfig::default(),
    )
    .expect("first default blitz");
    assert!(r1.ok);
    let r2 = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w2".to_string(),
            raw_text: "@replace src/lib.rs::beta { pub fn beta(x: i32) -> i32 { x + 22 } }"
                .to_string(),
        }],
        &lunasense::BlitzConfig::default(),
    )
    .expect("second consecutive default blitz");
    assert!(r2.ok);

    // Security #9, #12, #13: build.rs / Cargo.toml / target/** / control-char injection blocked
    assert!(lunasense::validate_blitz_patch_path("build.rs").is_err());
    assert!(lunasense::validate_blitz_patch_path("Cargo.toml").is_err());
    assert!(lunasense::validate_blitz_patch_path(".cargo/config.toml").is_err());
    assert!(lunasense::validate_blitz_patch_path("target/debug/deps/x.rlib").is_err());
    assert!(
        lunasense::validate_blitz_patch_path("src/a.rs\n100644 blob deadbeef\tsrc/b.rs").is_err()
    );
    assert!(lunasense::validate_blitz_patch_path("src/a.rs\tsrc/b.rs").is_err());

    // Security #10: MCP `space_blitz` enforces active leases & fencing tokens
    let space = std::sync::Arc::new(
        lunasense::AgentGitSpace::open_or_init(&dir, &main_branch).expect("open_or_init"),
    );
    let mcp = lunasense::McpServer::new(space, None);
    let claim_resp = mcp
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":76,"method":"tools/call","params":{"name":"space_claim","arguments":{"agent_id":"owner-agent","module_id":"mod-lib","file_paths":["src/lib.rs"],"owned_symbols":["alpha"],"goal":"own lib"}}}"#,
        )
        .expect("space_claim");
    assert!(claim_resp.contains("fencing_token"));
    let unauth_resp = mcp
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{"name":"space_blitz","arguments":{"responses":[{"agent_id":"intruder","raw_text":"@replace src/lib.rs::alpha { pub fn alpha(x: i32) -> i32 { x + 999 } }"}]}}}"#,
        )
        .expect("unauth space_blitz");
    assert!(unauth_resp.contains("lease violation"));

    // Security #11 (Unix): `run_pack` refuses symlink escape outside repo
    #[cfg(unix)]
    {
        let outside =
            std::env::temp_dir().join(format!("lunasense_outside_{}.rs", std::process::id()));
        std::fs::write(&outside, "pub fn secret() -> i32 { 42 }\n").unwrap();
        let link = dir.join("src/leak.rs");
        let _ = std::os::unix::fs::symlink(&outside, &link);
        let leak_res = lunasense::run_pack(
            &dir,
            &[lunasense::PackTarget {
                agent_id: "w_leak".to_string(),
                file_path: "src/leak.rs".to_string(),
                symbol: "secret".to_string(),
                instruction: "read".to_string(),
            }],
        );
        assert!(leak_res.is_err());
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&outside);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn blitz_regression_round2_workspace_worktree_edition_strict_and_named_branch() {
    let base = std::env::temp_dir().join(format!(
        "lunasense_blitz_r2_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let ws = base.join("ws");
    std::fs::create_dir_all(ws.join("app/src")).unwrap();
    std::fs::create_dir_all(ws.join("tools/src")).unwrap();

    // #1: Workspace with `default-members = ["app"]` and unreferenced `tools` crate
    std::fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"app\", \"tools\"]\ndefault-members = [\"app\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(ws.join("app/src/lib.rs"), "pub fn app_ok() -> i32 { 1 }\n").unwrap();
    std::fs::write(
        ws.join("tools/Cargo.toml"),
        "[package]\nname = \"tools\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("tools/src/lib.rs"),
        "pub fn helper() -> i32 { 2 }\n",
    )
    .unwrap();

    let run_git = |cwd: &std::path::Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(cwd)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@local")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@local")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&ws, &["init", "-q"]);
    run_git(&ws, &["add", "."]);
    run_git(&ws, &["commit", "-q", "-m", "init workspace"]);
    let main_branch = run_git(&ws, &["symbolic-ref", "--short", "HEAD"]);

    // #1: Broken patch inside non-default workspace member `tools` must be rejected by `--workspace`
    let ws_err = lunasense::run_blitz(
        &ws,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_tools".to_string(),
            raw_text: "@replace tools/src/lib.rs::helper { pub fn helper() -> i32 { \"broken\" } }"
                .to_string(),
        }],
        &lunasense::BlitzConfig {
            partial: false,
            ..Default::default()
        },
    );
    assert!(ws_err.is_err());

    // #3: Named current branch resolves default `sync_worktree = true`
    assert!(lunasense::resolve_default_sync_worktree(&ws, &main_branch));
    assert!(lunasense::resolve_default_sync_worktree(&ws, "HEAD"));

    // #2: Linked worktree checked out on `topic` cannot advance `main` (checked out in `ws`)
    let wt_topic = base.join("wt_topic");
    run_git(
        &ws,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "topic",
            wt_topic.to_str().unwrap(),
        ],
    );
    let main_head_before = run_git(&ws, &["rev-parse", &main_branch]);
    let wt_err = lunasense::run_blitz(
        &wt_topic,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_wt".to_string(),
            raw_text: "@replace app/src/lib.rs::app_ok { pub fn app_ok() -> i32 { 99 } }"
                .to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: main_branch.clone(),
            sync_worktree: false,
            ..Default::default()
        },
    );
    assert!(wt_err.is_err());
    assert_eq!(run_git(&ws, &["rev-parse", &main_branch]), main_head_before);

    // #6: Explicit `strict_clean_worktree: true` blocks even when `sync_worktree: false`
    run_git(&ws, &["branch", "offline-target"]);
    std::fs::write(ws.join("app/src/lib.rs"), "// dirty edit\n").unwrap();
    let dirty_non_sync = lunasense::run_blitz(
        &ws,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_d".to_string(),
            raw_text: "@replace app/src/lib.rs::app_ok { pub fn app_ok() -> i32 { 42 } }"
                .to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "offline-target".to_string(),
            sync_worktree: false,
            strict_clean_worktree: true,
            ..Default::default()
        },
    );
    assert!(dirty_non_sync.is_err());

    // #4: Inline `# comment` on `edition = "2021" # baseline` must not break fast-rmeta
    let ed_repo = base.join("edition_comment");
    std::fs::create_dir_all(ed_repo.join("src")).unwrap();
    std::fs::write(
        ed_repo.join("Cargo.toml"),
        "[package]\nname = \"ed_demo\"\nversion = \"0.1.0\"\nedition = \"2021\" # baseline\n\n[dependencies]\n",
    )
    .unwrap();
    std::fs::write(ed_repo.join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();
    run_git(&ed_repo, &["init", "-q"]);
    run_git(&ed_repo, &["add", "."]);
    run_git(&ed_repo, &["commit", "-q", "-m", "init"]);
    let ed_rep = lunasense::run_blitz(
        &ed_repo,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_ed".to_string(),
            raw_text: "@replace src/lib.rs::f { pub fn f() -> i32 { 7 } }".to_string(),
        }],
        &lunasense::BlitzConfig::default(),
    )
    .expect("edition inline comment blitz");
    assert!(ed_rep.ok);
    assert_eq!(ed_rep.verification_mode, "fast-rmeta");

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn blitz_unqualified_symbol_resolution_candidates_and_alias_collision() {
    let base =
        std::env::temp_dir().join(format!("lunasense_unqualified_sym_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let repo = base.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"sym_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        r#"pub struct Alpha;
impl Alpha {
    pub fn unique_method(&self, x: i32) -> i32 {
        x + 1
    }
    pub fn shared_name(&self) -> i32 {
        1
    }
}

pub struct Beta;
impl Beta {
    pub fn shared_name(&self) -> i32 {
        2
    }
}
"#,
    )
    .unwrap();

    let run_git = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@lunasense.local")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@lunasense.local")
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    run_git(&["init", "-q"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "init"]);

    // 1. Unique unqualified symbol resolves cleanly to `Alpha::unique_method`
    let pack = lunasense::run_pack(
        &repo,
        &[lunasense::PackTarget {
            agent_id: "w1".to_string(),
            file_path: "src/lib.rs".to_string(),
            symbol: "unique_method".to_string(),
            instruction: "add 10".to_string(),
        }],
    )
    .expect("unique unqualified symbol should resolve");
    assert_eq!(pack.packets.len(), 1);
    assert_eq!(pack.packets[0].qualified_symbol, "Alpha::unique_method");

    // 2. Ambiguous unqualified symbol returns an error listing exact candidates
    let ambig_err = lunasense::run_pack(
        &repo,
        &[lunasense::PackTarget {
            agent_id: "w2".to_string(),
            file_path: "src/lib.rs".to_string(),
            symbol: "shared_name".to_string(),
            instruction: "update".to_string(),
        }],
    )
    .unwrap_err();
    assert!(
        ambig_err.contains("Alpha::shared_name") && ambig_err.contains("Beta::shared_name"),
        "expected candidates in error, got: {ambig_err}"
    );

    // 3. Wrong type qualifier still suggests the matching short-name candidate in-file
    let miss_err = lunasense::run_pack(
        &repo,
        &[lunasense::PackTarget {
            agent_id: "w3".to_string(),
            file_path: "src/lib.rs".to_string(),
            symbol: "WrongType::unique_method".to_string(),
            instruction: "update".to_string(),
        }],
    )
    .unwrap_err();
    assert!(
        miss_err.contains("Alpha::unique_method"),
        "expected near-match candidate in error, got: {miss_err}"
    );

    // 4. Mixed qualified + unqualified `@replace` targeting the same span must collide fail-closed
    let col_err = lunasense::run_blitz(
        &repo,
        &[
            lunasense::BlitzResponseInput {
                agent_id: "w_a".to_string(),
                raw_text: "@replace src/lib.rs::Alpha::unique_method { pub fn unique_method(&self, x: i32) -> i32 { x + 2 } }".to_string(),
            },
            lunasense::BlitzResponseInput {
                agent_id: "w_b".to_string(),
                raw_text: "@replace src/lib.rs::unique_method { pub fn unique_method(&self, x: i32) -> i32 { x + 3 } }".to_string(),
            },
        ],
        &lunasense::BlitzConfig::default(),
    )
    .unwrap_err();
    assert!(
        col_err.contains("same-symbol collision"),
        "expected same-symbol collision, got: {col_err}"
    );

    // 5. Single unqualified `@replace` promotes cleanly through blitz
    let ok_rep = lunasense::run_blitz(
        &repo,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_ok".to_string(),
            raw_text: "@replace src/lib.rs::unique_method { pub fn unique_method(&self, x: i32) -> i32 { x + 10 } }".to_string(),
        }],
        &lunasense::BlitzConfig::default(),
    )
    .expect("unqualified @replace should succeed");
    assert!(ok_rep.ok);
    assert_eq!(ok_rep.promoted_agents, vec!["w_ok"]);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn blitz_rejects_unqualified_when_inline_mod_collides_and_filters_unselectable_candidates() {
    let base =
        std::env::temp_dir().join(format!("lunasense_devin_pr7_guards_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let repo = base.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"pr7_guards\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        r#"pub struct Local;
impl Local {
    pub fn encode(&self) -> u32 { 1 }
}

pub mod remote {
    pub struct Remote;
    impl Remote {
        pub fn encode(&self) -> u32 { 2 }
    }
}

pub trait Draw {
    fn render(&self) -> u32;
}
pub struct Widget;
impl Widget {
    pub fn render(&self) -> u32 { 10 }
}
impl Draw for Widget {
    fn render(&self) -> u32 { 20 }
}
"#,
    )
    .unwrap();

    let run_git = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@lunasense.local")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@lunasense.local")
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    run_git(&["init", "-q"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "init"]);

    let head_before = String::from_utf8(
        std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();

    // Finding #1: Unqualified `encode` must be rejected when inline `mod remote` also defines `fn encode`
    let err = lunasense::run_blitz(
        &repo,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_mod".to_string(),
            raw_text: "@replace src/lib.rs::encode { pub fn encode(&self) -> u32 { 3 } }"
                .to_string(),
        }],
        &lunasense::BlitzConfig::default(),
    )
    .unwrap_err();
    assert!(
        err.contains("ambiguous unqualified symbol"),
        "expected inline-mod ambiguity error, got: {err}"
    );
    let head_after = String::from_utf8(
        std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(
        head_before, head_after,
        "blitz must not create a commit on ambiguity"
    );

    // Finding #2: Inherent `Widget::render` + `impl Draw for Widget { fn render }` must NOT suggest unselectable `Widget::render`
    let render_err = lunasense::run_pack(
        &repo,
        &[lunasense::PackTarget {
            agent_id: "w_r".to_string(),
            file_path: "src/lib.rs".to_string(),
            symbol: "render".to_string(),
            instruction: "update".to_string(),
        }],
    )
    .unwrap_err();
    assert!(
        render_err.contains("(Draw as Widget)::render")
            && render_err.contains("has no unique selector"),
        "expected selectable trait impl + inherent caveat, got: {render_err}"
    );

    // Finding #3: CLI `lunasense pack` with README-style shell-unquoted `std::io` instruction & qualified no-instruction
    let bin = env!("CARGO_BIN_EXE_lunasense");
    let out_json = base.join("pack_cli.json");
    let st = std::process::Command::new(bin)
        .args([
            "pack",
            "--repo",
            repo.to_str().unwrap(),
            "--target",
            "w1=src/lib.rs::Local::encode::Use std::io::Result here",
            "--target",
            "w2=src/lib.rs::Local::encode",
            "-o",
            out_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "cli pack failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    let txt = std::fs::read_to_string(&out_json).unwrap();
    assert!(txt.contains("Use std::io::Result here"));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn pack_cli_preserves_mixed_target_and_targets_json_order() {
    let base = std::env::temp_dir().join(format!("lunasense_pack_order_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let repo = base.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"ord\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        "pub fn f1() -> i32 { 1 }\npub fn f2() -> i32 { 2 }\npub fn f3() -> i32 { 3 }\n",
    )
    .unwrap();
    let tjson = base.join("t.json");
    std::fs::write(
        &tjson,
        r#"[{"agent_id":"w2","file_path":"src/lib.rs","symbol":"f2","instruction":"second"}]"#,
    )
    .unwrap();
    let out_json = base.join("out.json");
    let bin = env!("CARGO_BIN_EXE_lunasense");
    let st = std::process::Command::new(bin)
        .args([
            "pack",
            "--target",
            "w1=src/lib.rs::f1::first",
            "--targets-json",
            tjson.to_str().unwrap(),
            "--target",
            "w3=src/lib.rs::f3::third",
            "--repo",
            repo.to_str().unwrap(),
            "-o",
            out_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    let parsed = lunasense::JsonVal::parse(&std::fs::read_to_string(&out_json).unwrap()).unwrap();
    let ids: Vec<&str> = parsed
        .get("packets")
        .and_then(lunasense::JsonVal::as_arr)
        .unwrap()
        .iter()
        .map(|p| p.get_str("agent_id").unwrap())
        .collect();
    assert_eq!(ids, vec!["w1", "w2", "w3"]);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn perf_slice8_crc32_parallel_suffix_lazy_pack_and_fresh_incremental_blitz_guards() {
    fn ref_crc32_bitwise(bytes: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in bytes {
            crc ^= b as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    let pattern: Vec<u8> = (0..140).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
    for len in 0..=137 {
        assert_eq!(
            lunasense::suffix::crc32_ieee(&pattern[..len]),
            ref_crc32_bitwise(&pattern[..len]),
            "CRC-32 mismatch at len={len}"
        );
    }

    let mut spans_toks: Vec<Vec<u32>> = Vec::new();
    for s in 0..10u32 {
        let mut v = Vec::with_capacity(1_024);
        for i in 0..1_024u32 {
            v.push(((i * 17 + s * 3) % 64) + 1);
        }
        spans_toks.push(v);
    }
    let inputs: Vec<lunasense::InputSpan<'_>> = spans_toks
        .iter()
        .enumerate()
        .map(|(idx, toks)| lunasense::InputSpan {
            tokens: toks.as_slice(),
            meta: lunasense::SpanMeta {
                span_id: (idx as u64) + 1,
                valid_from: 0,
                invalid_at: i64::MAX,
                tier: lunasense::VerificationTier::Verified,
            },
        })
        .collect();
    let big_idx = lunasense::SuffixIndex::build(&inputs);
    assert_eq!(big_idx.num_tokens(), 10_240);
    let oracle = lunasense::EpochFilter::default();
    let draft = big_idx.propose(
        &[
            ((100 * 17) % 64) + 1,
            ((101 * 17) % 64) + 1,
            ((102 * 17) % 64) + 1,
            ((103 * 17) % 64) + 1,
        ],
        &oracle,
    );
    assert!(draft.matched_suffix_len >= 4);

    let dir = std::env::temp_dir().join(format!(
        "lunasense_fresh_incr_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join("fixtures")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"fresh_incr\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    )
    .unwrap();
    std::fs::write(
        dir.join(".gitattributes"),
        "fixtures/record.txt text eol=crlf\n",
    )
    .unwrap();
    std::fs::write(dir.join("fixtures/record.txt"), b"a\n").unwrap();
    std::fs::write(
        dir.join("src/untouched.rs"),
        "pub fn untouched_fn() -> usize { 7 }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/main.rs"),
        "fn main() { let _ = fresh_incr::compute(1); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "pub mod untouched;\nconst REC: &[u8; 3] = include_bytes!(\"../fixtures/record.txt\");\npub fn compute(x: usize) -> usize { x + REC.len() }\n",
    )
    .unwrap();

    for args in [
        &["init"][..],
        &["config", "user.email", "test@lunasense.local"][..],
        &["config", "user.name", "Lunasense Test"][..],
        &["add", "-A"][..],
        &["commit", "-m", "init"][..],
        &["checkout", "-f", "HEAD"][..],
    ] {
        let st = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(st.status.success());
    }

    let pack_rep = lunasense::run_pack(
        &dir,
        &[lunasense::PackTarget {
            agent_id: "w1".to_string(),
            file_path: "src/lib.rs".to_string(),
            symbol: "compute".to_string(),
            instruction: "add 5".to_string(),
        }],
    )
    .expect("lazy pack");
    assert_eq!(pack_rep.scanned_files, 1);

    let bad_cfg = lunasense::BlitzConfig {
        branch: "HEAD".to_string(),
        partial: false,
        fast_rmeta: true,
        verify_cmd: None,
        sync_worktree: true,
        strict_clean_worktree: true,
        commit_message: Some("rejected".to_string()),
    };
    let bad = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_bad".to_string(),
            raw_text: "@new_file custom/sub/nested.rs {\npub fn f() {}\n}\n@replace src/lib.rs::compute {\npub fn compute(x: usize) -> usize { \"err\" }\n}".to_string(),
        }],
        &bad_cfg,
    );
    assert!(bad.is_err());
    assert!(!dir.join(".git/lunasense/blitz_active_cr").exists());

    let good_cfg = lunasense::BlitzConfig {
        verify_cmd: Some(if cfg!(windows) {
            "if exist Cargo.lock (exit /b 1) else (echo dummy > Cargo.lock)".to_string()
        } else {
            "test ! -e Cargo.lock && touch Cargo.lock".to_string()
        }),
        commit_message: Some("promoted 1".to_string()),
        ..bad_cfg
    };
    let rep1 = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@new_file custom/sub {\nok = 1\n}\n@replace src/lib.rs::compute {\npub fn compute(x: usize) -> usize { x + REC.len() + 5 }\n}".to_string(),
        }],
        &good_cfg,
    )
    .expect("promoted 1");
    assert!(rep1.ok);

    let rep2 = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w2".to_string(),
            raw_text: "@replace src/lib.rs::compute {\npub fn compute(x: usize) -> usize { x + REC.len() + 9 }\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            commit_message: Some("promoted 2".to_string()),
            ..good_cfg
        },
    )
    .expect("promoted 2 must start with fresh cleanroom free of Run 1 Cargo.lock");
    assert!(rep2.ok);
    assert!(!dir.join(".git/lunasense/blitz_active_cr").exists());
    assert!(dir.join(".git/lunasense/blitz_rustc_incr").is_dir());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn blitz_offline_clean_only_filter_hydrated_lfs_mtime_and_readonly_cleanroom_recovery() {
    let dir = std::env::temp_dir().join(format!(
        "lunasense_clean_filter_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"clean_filter_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    )
    .unwrap();
    std::fs::write(
        dir.join(".gitattributes"),
        "src/lib.rs filter=customclean\nblob.bin filter=lfs diff=lfs merge=lfs -text\n",
    )
    .unwrap();
    let abc_oid = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let ptr_text =
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{abc_oid}\nsize 3\n");
    std::fs::write(dir.join("blob.bin"), &ptr_text).unwrap();
    // Plain non-LFS tracked file storing LFS pointer text verbatim (#16)
    std::fs::write(dir.join("plain_pointer.txt"), &ptr_text).unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "pub fn demo(x: i32) -> i32 { x + 1 }\n",
    )
    .unwrap();

    for args in [
        &["init"][..],
        &["config", "user.email", "test@lunasense.local"][..],
        &["config", "user.name", "Lunasense Test"][..],
    ] {
        let st = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(st.status.success());
    }
    // Seed local LFS cache BEFORE `git add` & `checkout` so runners with global `git-lfs` succeed offline!
    let lfs_cache_dir = dir.join(".git/lfs/objects/ba/78");
    std::fs::create_dir_all(&lfs_cache_dir).unwrap();
    std::fs::write(lfs_cache_dir.join(abc_oid), b"abc").unwrap();

    for args in [
        &[
            "-c",
            "filter.lfs.clean=",
            "-c",
            "filter.lfs.process=",
            "-c",
            "filter.lfs.required=false",
            "add",
            "-A",
        ][..],
        &["commit", "-m", "init"][..],
        &["branch", "topic"][..],
    ] {
        let st = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(st.status.success());
    }

    std::fs::write(dir.join("blob.bin"), b"abc").unwrap();
    let host_deps = dir.join("target/debug/deps");
    std::fs::create_dir_all(&host_deps).unwrap();
    let host_exec = host_deps.join("host_proc_macro");
    std::fs::write(&host_exec, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&host_exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    for args in [
        &[
            "config",
            "filter.customclean.clean",
            "nonexistent-clean-only-network-cmd",
        ][..],
        &["config", "filter.lfs.clean", "nonexistent-lfs-clean-cmd"][..],
    ] {
        let st = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(st.status.success());
    }

    let verify_ro = if cfg!(unix) {
        Some("mkdir -p ro_gen && echo x > ro_gen/out.bin && chmod 0555 ro_gen".to_string())
    } else {
        None
    };
    let cfg = lunasense::BlitzConfig {
        branch: "topic".to_string(),
        partial: false,
        fast_rmeta: true,
        verify_cmd: verify_ro,
        sync_worktree: false,
        strict_clean_worktree: true,
        commit_message: Some("offline clean filter + hydrated lfs + ro cleanup".to_string()),
    };
    let rep = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@replace src/lib.rs::demo {\npub fn demo(x: i32) -> i32 { x + 2 }\n}"
                .to_string(),
        }],
        &cfg,
    )
    .expect(
        "clean-only filter must be disabled and hydrated LFS file verified offline via SHA-256",
    );
    assert!(rep.ok);
    assert!(!dir.join(".git/lunasense/blitz_active_cr").exists());

    // #16: Replacing non-LFS pointer file `plain_pointer.txt` with `"abc"` MUST be rejected as dirty!
    std::fs::write(dir.join("plain_pointer.txt"), b"abc").unwrap();
    let non_lfs_err = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@replace src/lib.rs::demo {\npub fn demo(x: i32) -> i32 { x + 3 }\n}"
                .to_string(),
        }],
        &lunasense::BlitzConfig {
            verify_cmd: None,
            ..cfg.clone()
        },
    );
    assert!(
        non_lfs_err.is_err(),
        "non-LFS pointer replacement must be flagged dirty"
    );
    std::fs::write(dir.join("plain_pointer.txt"), &ptr_text).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // #17: Host executable hardlink in `target/debug/deps` MUST retain its executable bit!
        let mode = std::fs::metadata(&host_exec).unwrap().permissions().mode();
        assert_ne!(
            mode & 0o111,
            0,
            "host executable bit must not be stripped by cleanroom cleanup"
        );

        // #15: Changing executable bit on hydrated LFS file `blob.bin` MUST be rejected!
        std::fs::set_permissions(dir.join("blob.bin"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let chmod_err = lunasense::run_blitz(
            &dir,
            &[lunasense::BlitzResponseInput {
                agent_id: "w1".to_string(),
                raw_text: "@replace src/lib.rs::demo {\npub fn demo(x: i32) -> i32 { x + 3 }\n}"
                    .to_string(),
            }],
            &lunasense::BlitzConfig {
                verify_cmd: None,
                ..cfg.clone()
            },
        );
        assert!(
            chmod_err.is_err(),
            "LFS executable bit change must be flagged dirty"
        );
        std::fs::set_permissions(dir.join("blob.bin"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
    }

    // #18: Stale stat cache on custom filter file reports explicit custom filter diagnostic until opted in
    let lib_bytes = std::fs::read(dir.join("src/lib.rs")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(25));
    std::fs::write(dir.join("src/lib.rs"), &lib_bytes).unwrap();
    let _ = std::process::Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["config", "filter.customclean.clean", "cat"])
        .output()
        .unwrap();
    if let Err(msg) = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@replace src/lib.rs::demo {\npub fn demo(x: i32) -> i32 { x + 4 }\n}"
                .to_string(),
        }],
        &lunasense::BlitzConfig {
            verify_cmd: None,
            ..cfg.clone()
        },
    ) {
        assert!(
            msg.contains("customclean"),
            "expected custom filter diagnostic, got: {msg}"
        );
    }
    let _ = std::process::Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["config", "lunasense.customclean.allowLocalFilter", "true"])
        .output()
        .unwrap();
    let custom_ok = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@replace src/lib.rs::demo {\npub fn demo(x: i32) -> i32 { x + 4 }\n}"
                .to_string(),
        }],
        &lunasense::BlitzConfig {
            verify_cmd: None,
            ..cfg
        },
    )
    .expect("trusted local filter opt-in must succeed");
    assert!(custom_ok.ok);

    let _ = std::fs::remove_dir_all(&dir);
}
#[test]
fn blitz_literal_pathspecs_case_sensitive_filter_lfs_owner_exec_unicode_dirs_and_probe_safety() {
    let dir = std::env::temp_dir().join(format!(
        "lunasense_pr9_edge_guards_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let nfc_cafe = "caf\u{00e9}";
    let nfc_new_cafe = "new_caf\u{00e9}";
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join(nfc_cafe)).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"edge_guards_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "pub fn calc(x: i32) -> i32 { x + 1 }\n",
    )
    .unwrap();
    // BUG_0002: Track `.lunasense_case_probe_a` in target commit and verify Cleanroom never deletes it!
    std::fs::write(
        dir.join(".lunasense_case_probe_a"),
        "tracked-probe-sentinel\n",
    )
    .unwrap();
    // BUG_0005: Track NFC Unicode directory `café/existing.txt`
    std::fs::write(dir.join(nfc_cafe).join("existing.txt"), "nfc-dir\n").unwrap();
    // BUG_0001 & SEC_0001: Pathspec-sensitive filenames + distinct case filter drivers
    std::fs::write(
        dir.join(".gitattributes"),
        "*.safe filter=SafeFilter\nlower.casef filter=safefilter\n*.lfsbin filter=lfs diff=lfs merge=lfs -text\n",
    )
    .unwrap();
    std::fs::write(dir.join("a.safe"), "a-base\n").unwrap();
    std::fs::write(dir.join("[ab].safe"), "bracket-base\n").unwrap();
    std::fs::write(dir.join("lower.casef"), "lower-base\n").unwrap();
    #[cfg(unix)]
    std::fs::write(dir.join(":notes.safe"), "colon-base\n").unwrap();

    let abc_oid = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let ptr_text =
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{abc_oid}\nsize 3\n");
    std::fs::write(dir.join("l.lfsbin"), "not-a-pointer-diff-size").unwrap();
    std::fs::write(dir.join("[lm].lfsbin"), &ptr_text).unwrap();

    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.email", "test@lunasense.local"][..],
        &["config", "user.name", "Lunasense Test"][..],
        &["config", "core.autocrlf", "false"][..],
    ] {
        let st = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(st.status.success());
    }

    let lfs_cache_dir = dir.join(".git/lfs/objects/ba/78");
    std::fs::create_dir_all(&lfs_cache_dir).unwrap();
    std::fs::write(lfs_cache_dir.join(abc_oid), b"abc").unwrap();

    for args in [
        &[
            "-c",
            "filter.lfs.clean=",
            "-c",
            "filter.lfs.process=",
            "-c",
            "filter.lfs.required=false",
            "add",
            "-A",
        ][..],
        &["commit", "-m", "init"][..],
        &["config", "filter.SafeFilter.clean", "cat"][..],
        &[
            "config",
            "filter.safefilter.clean",
            "printf 'lower-base\\n'",
        ][..],
        &["config", "lunasense.SafeFilter.allowLocalFilter", "true"][..],
    ] {
        let st = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(st.status.success());
    }

    // Hydrate `[lm].lfsbin` to `"abc"`
    std::fs::write(dir.join("[lm].lfsbin"), b"abc").unwrap();

    // BUG_0004: On Unix, group-only executable bit (`0o654`) on `100644` hydrated LFS file MUST be treated as clean!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            dir.join("[lm].lfsbin"),
            std::fs::Permissions::from_mode(0o654),
        )
        .unwrap();
    }

    // SEC_0001: Put smudged bytes in `lower.casef` (`filter=safefilter`). Even though `safefilter`
    // would clean it back to `"lower-base\n"` if executed, trusting `SafeFilter` MUST NOT trust `safefilter`!
    std::fs::write(dir.join("lower.casef"), "smudged-lower-view\n").unwrap();
    let base_cfg = lunasense::BlitzConfig {
        branch: "main".to_string(),
        partial: false,
        fast_rmeta: true,
        verify_cmd: None,
        sync_worktree: true,
        strict_clean_worktree: true,
        commit_message: Some("edge guards".to_string()),
    };
    let untrusted_case_err = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@replace src/lib.rs::calc {\npub fn calc(x: i32) -> i32 { x + 10 }\n}"
                .to_string(),
        }],
        &base_cfg,
    )
    .expect_err("trusting SafeFilter must NOT trust lowercase safefilter");
    assert!(
        untrusted_case_err.contains("lunasense.safefilter.allowLocalFilter"),
        "expected case-distinct safefilter block diagnostic, got: {untrusted_case_err}"
    );
    std::fs::write(dir.join("lower.casef"), "lower-base\n").unwrap();

    // BUG_0001: Uncommitted edit on `[ab].safe` (wildcard pathspec) MUST be detected and NOT lost!
    std::fs::write(dir.join("[ab].safe"), "dirty-bracket-edit\n").unwrap();
    let bracket_err = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@replace src/lib.rs::calc {\npub fn calc(x: i32) -> i32 { x + 10 }\n}"
                .to_string(),
        }],
        &base_cfg,
    );
    assert!(
        bracket_err.is_err(),
        "dirty `[ab].safe` with trusted filter must fail strict-clean-worktree"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("[ab].safe")).unwrap(),
        "dirty-bracket-edit\n"
    );
    std::fs::write(dir.join("[ab].safe"), "bracket-base\n").unwrap();

    // BUG_0001 (Unix `:notes.safe` leading-colon pathspec magic): uncommitted edit MUST be detected and preserved!
    #[cfg(unix)]
    {
        std::fs::write(dir.join(":notes.safe"), "dirty-colon-edit\n").unwrap();
        let colon_err = lunasense::run_blitz(
            &dir,
            &[lunasense::BlitzResponseInput {
                agent_id: "w1".to_string(),
                raw_text: "@replace src/lib.rs::calc {\npub fn calc(x: i32) -> i32 { x + 10 }\n}"
                    .to_string(),
            }],
            &base_cfg,
        );
        assert!(
            colon_err.is_err(),
            "dirty `:notes.safe` must not be swallowed by Git pathspec magic"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join(":notes.safe")).unwrap(),
            "dirty-colon-edit\n"
        );
        std::fs::write(dir.join(":notes.safe"), "colon-base\n").unwrap();
    }

    // BUG_0002 + BUG_0004 + BUG_0005: With clean worktree (including 0o654 hydrated `[lm].lfsbin`),
    // verify `.lunasense_case_probe_a` survives inside Cleanroom AND `@new_file` inside existing + new
    // NFC Unicode directories succeeds!
    let verify_probe_cmd = if cfg!(windows) {
        "if exist .lunasense_case_probe_a (exit /b 0) else (exit /b 1)".to_string()
    } else {
        "test -f .lunasense_case_probe_a".to_string()
    };
    let ok_rep = lunasense::run_blitz(
        &dir,
        &[
            lunasense::BlitzResponseInput {
                agent_id: "w1".to_string(),
                raw_text: format!(
                    "@replace src/lib.rs::calc {{\npub fn calc(x: i32) -> i32 {{ x + 42 }}\n}}\n@new_file {nfc_cafe}/added.txt {{\nhello-existing-nfc\n}}\n@new_file {nfc_new_cafe}/one.txt {{\none\n}}"
                ),
            },
            lunasense::BlitzResponseInput {
                agent_id: "w2".to_string(),
                raw_text: format!("@new_file {nfc_new_cafe}/two.txt {{\ntwo\n}}"),
            },
        ],
        &lunasense::BlitzConfig {
            verify_cmd: Some(verify_probe_cmd),
            ..base_cfg
        },
    )
    .expect("tracked probe file + 0o654 LFS + NFC Unicode @new_file dirs must succeed");
    assert!(ok_rep.ok);
    assert_eq!(
        std::fs::read_to_string(dir.join(".lunasense_case_probe_a")).unwrap(),
        "tracked-probe-sentinel\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join(nfc_cafe).join("added.txt")).unwrap(),
        "hello-existing-nfc\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join(nfc_new_cafe).join("two.txt")).unwrap(),
        "two\n"
    );

    // Dual-case Git directories (`src/Assets/a.txt` + `src/assets/b.txt`) in non-checked-out branch:
    // On case-insensitive filesystems (macOS/Windows), `@new_file src/assets/settings.txt` MUST be rejected
    // because both Git directories alias to the same Cleanroom directory on disk!
    let blob_out = std::process::Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["hash-object", "-w", "Cargo.toml"])
        .output()
        .unwrap();
    let sample_blob = String::from_utf8_lossy(&blob_out.stdout).trim().to_string();
    let alt_idx = dir.join(".git/dual_case_test_idx");
    assert!(std::process::Command::new("git")
        .arg("-C")
        .arg(&dir)
        .env("GIT_INDEX_FILE", &alt_idx)
        .args(["read-tree", "HEAD"])
        .status()
        .unwrap()
        .success());
    let mut upd = std::process::Command::new("git")
        .arg("-C")
        .arg(&dir)
        .env("GIT_INDEX_FILE", &alt_idx)
        .args(["update-index", "--index-info"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        upd.stdin
            .as_mut()
            .unwrap()
            .write_all(
                format!(
                    "100644 blob {sample_blob}\tsrc/Assets/a.txt\n100644 blob {sample_blob}\tsrc/assets/b.txt\n"
                )
                .as_bytes(),
            )
            .unwrap();
    }
    assert!(upd.wait().unwrap().success());
    let dual_tree = String::from_utf8_lossy(
        &std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .env("GIT_INDEX_FILE", &alt_idx)
            .args(["write-tree"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    let _ = std::fs::remove_file(&alt_idx);
    let dual_commit = String::from_utf8_lossy(
        &std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args([
                "commit-tree",
                &dual_tree,
                "-p",
                "HEAD",
                "-m",
                "dual case dirs",
            ])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    assert!(std::process::Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["update-ref", "refs/heads/dual_case", &dual_commit])
        .status()
        .unwrap()
        .success());

    let fs_is_case_insensitive = std::fs::symlink_metadata(dir.join("CARGO.TOML")).is_ok();
    let dual_res = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_dual".to_string(),
            raw_text: "@new_file src/assets/settings.txt {\ncfg = 1\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "dual_case".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: None,
            sync_worktree: false,
            strict_clean_worktree: false,
            commit_message: Some("dual case check".to_string()),
        },
    );
    if fs_is_case_insensitive {
        assert!(
            dual_res.is_err(),
            "case-insensitive FS must reject @new_file into ambiguous Assets/assets Git directory"
        );
    } else {
        assert!(
            dual_res.is_ok(),
            "case-sensitive FS separates Assets/ and assets/ cleanly"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn blitz_shared_cargo_target_stale_mtime_soundness_vendored_deps_and_batched_git_pipeline() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "lunasense_shared_ctarget_e2e_{}_{}",
        std::process::id(),
        ts
    ));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join(".cargo")).unwrap();
    std::fs::create_dir_all(dir.join("vendor/ext_math/src")).unwrap();

    // Create an in-repo vendored external dependency (`[dependencies] ext_math = "0.1.0"`)
    // forcing `blitz` onto the `cargo-check-offline` path while staying 100% offline.
    std::fs::write(
        dir.join("vendor/ext_math/Cargo.toml"),
        "[package]\nname = \"ext_math\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("vendor/ext_math/src/lib.rs"),
        "pub fn scale_factor(v: i32) -> i32 {\n    v * 10\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("vendor/ext_math/.cargo-checksum.json"),
        "{\"files\":{}}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join(".cargo/config.toml"),
        "[build]\nrustflags = [\n    \"-C\",\n    \"debug-assertions=yes\",\n]\n\n[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = \"vendor\"\n",
    )
    .unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"app-with-dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\next_math = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"app-with-dep\"\nversion = \"0.1.0\"\ndependencies = [\n \"ext_math\",\n]\n\n[[package]]\nname = \"ext_math\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "pub mod m1;\npub mod m2;\npub mod m3;\n\npub fn compute(x: i32) -> i32 {\n    ext_math::scale_factor(x) + m1::v1() + m2::v2() + m3::v3()\n}\n",
    )
    .unwrap();
    std::fs::write(dir.join("src/m1.rs"), "pub fn v1() -> i32 {\n    1\n}\n").unwrap();
    std::fs::write(dir.join("src/m2.rs"), "pub fn v2() -> i32 {\n    2\n}\n").unwrap();
    std::fs::write(dir.join("src/m3.rs"), "pub fn v3() -> i32 {\n    3\n}\n").unwrap();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@lunasense.local"]);
    run_git(&["config", "user.name", "Lunasense Test"]);
    run_git(&["add", "."]);
    // Mark `src/m1.rs` as executable (`100755`) in Git index to verify mode preservation!
    run_git(&["update-index", "--chmod=+x", "src/m1.rs"]);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("m1.rs", dir.join("src/sym_m1.rs")).unwrap();
        run_git(&["add", "src/sym_m1.rs"]);
    }
    run_git(&["commit", "-q", "-m", "init with vendored ext_math"]);

    // 1. Multi-file (4 touched + 1 @new_file = 5 blobs) parallel hash-object + batched cat-file
    //    promotion via `cargo-check-offline` + persistent `blitz_cargo_target`.
    let r1 = lunasense::run_blitz(
        &dir,
        &[
            lunasense::BlitzResponseInput {
                agent_id: "w1".to_string(),
                raw_text: "@replace src/m1.rs::v1 {\npub fn v1() -> i32 {\n    11\n}\n}".to_string(),
            },
            lunasense::BlitzResponseInput {
                agent_id: "w2".to_string(),
                raw_text: "@replace src/m2.rs::v2 {\npub fn v2() -> i32 {\n    22\n}\n}".to_string(),
            },
            lunasense::BlitzResponseInput {
                agent_id: "w3".to_string(),
                raw_text: "@replace src/m3.rs::v3 {\npub fn v3() -> i32 {\n    33\n}\n}".to_string(),
            },
            lunasense::BlitzResponseInput {
                agent_id: "w4".to_string(),
                raw_text: "@replace src/lib.rs::compute {\npub fn compute(x: i32) -> i32 {\n    ext_math::scale_factor(x) + m1::v1() + m2::v2() + m3::v3() + 100\n}\n}\n@new_file src/extra.txt {\nhello\n}".to_string(),
            },
        ],
        &lunasense::BlitzConfig {
            branch: "HEAD".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: None,
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("batch 1".to_string()),
        },
    )
    .expect("run 1 should succeed via cargo-check-offline");
    assert!(r1.ok);
    assert_eq!(r1.verification_mode, "cargo-check-offline");
    let ctarget = dir.join(".git/lunasense/blitz_cargo_target");
    assert!(
        ctarget.join("debug").is_dir(),
        "shared blitz_cargo_target/debug must be populated"
    );

    // Verify vendored `ext_math` fingerprint exists AND capture all `invoked.timestamp` mtimes
    // to prove `ext_math` is NOT recompiled across consecutive healthy warm runs!
    let ext_fp_all_mtimes =
        |root: &std::path::Path| -> std::collections::BTreeMap<String, std::time::SystemTime> {
            let mut out = std::collections::BTreeMap::new();
            let legacy = root.join("debug/.fingerprint");
            if let Ok(rd) = std::fs::read_dir(&legacy) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if name.starts_with("ext_math-") {
                        if let Ok(mt) = std::fs::metadata(e.path().join("invoked.timestamp"))
                            .and_then(|m| m.modified())
                        {
                            out.insert(format!("legacy:{name}"), mt);
                        }
                    }
                }
            }
            let modern = root.join("debug/build/ext_math");
            if let Ok(rd) = std::fs::read_dir(&modern) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if let Ok(mt) =
                        std::fs::metadata(e.path().join("fingerprint/invoked.timestamp"))
                            .and_then(|m| m.modified())
                    {
                        out.insert(format!("modern:{name}"), mt);
                    }
                }
            }
            out
        };
    let run1_ext_mtimes = ext_fp_all_mtimes(&ctarget);
    assert!(
        !run1_ext_mtimes.is_empty(),
        "vendored dependency ext_math fingerprint must exist after run 1"
    );

    // Verify `100755` executable mode was preserved on `src/m1.rs`, while `@new_file src/extra.txt` is `100644`.
    let ls_modes = String::from_utf8_lossy(
        &std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["ls-tree", "HEAD", "src/m1.rs", "src/extra.txt"])
            .output()
            .unwrap()
            .stdout,
    )
    .to_string();
    assert!(
        ls_modes.contains("100755 blob") && ls_modes.contains("\tsrc/m1.rs"),
        "expected 100755 preserved on src/m1.rs, got: {ls_modes}"
    );
    assert!(
        ls_modes.contains("100644 blob") && ls_modes.contains("\tsrc/extra.txt"),
        "expected 100644 on new file src/extra.txt, got: {ls_modes}"
    );

    // 1b. Consecutive healthy warm run MUST NOT recompile `ext_math` even when `.cargo/config.toml` is committed!
    std::thread::sleep(std::time::Duration::from_millis(25));
    let r1_warm = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1_warm".to_string(),
            raw_text: "@replace src/m1.rs::v1 {\npub fn v1() -> i32 {\n    12\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "HEAD".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: None,
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("batch 1b warm".to_string()),
        },
    )
    .expect("consecutive healthy warm run should succeed");
    assert!(r1_warm.ok);
    assert_eq!(
        ext_fp_all_mtimes(&ctarget),
        run1_ext_mtimes,
        "vendored dependency ext_math must NOT be recompiled across consecutive healthy warm runs"
    );

    // 2. Immediate broken edit of identical length MUST be rejected by `cargo-check-offline`
    //    even when executed within the same filesystem timestamp tick!
    let bad_res = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_bad".to_string(),
            raw_text: "@replace src/m1.rs::v1 {\npub fn v1() -> i32 {\n    \"\"\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "HEAD".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: None,
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("must fail".to_string()),
        },
    );
    assert!(
        bad_res.is_err(),
        "stale mtime collision must NEVER allow broken code to pass cargo-check-offline"
    );
    assert_eq!(
        ext_fp_all_mtimes(&ctarget),
        run1_ext_mtimes,
        "vendored dependency ext_math must NOT be recompiled during failed local run"
    );

    // 3. Subsequent `cargo test --offline` run re-verifies cleanly after failed run, and the next
    //    consecutive `cargo test --offline` run keeps `ext_math` 100% cached without recompiling!
    let r2 = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_ok2".to_string(),
            raw_text: "@replace src/m1.rs::v1 {\npub fn v1() -> i32 {\n    99\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "HEAD".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: Some("cargo test --offline --quiet".to_string()),
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("batch 2 warm".to_string()),
        },
    )
    .expect("run 2 with cargo test --offline should succeed");
    assert!(r2.ok);
    let r2_ext_mtimes = ext_fp_all_mtimes(&ctarget);
    assert!(!r2_ext_mtimes.is_empty());

    std::thread::sleep(std::time::Duration::from_millis(25));
    let r3 = lunasense::run_blitz(
        &dir,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_ok3".to_string(),
            raw_text: "@replace src/m1.rs::v1 {\npub fn v1() -> i32 {\n    100\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "HEAD".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: Some("cargo test --offline --quiet".to_string()),
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("batch 3 warm test".to_string()),
        },
    )
    .expect("warm run 3 with cargo test --offline should succeed");
    assert!(r3.ok);
    assert_eq!(
        ext_fp_all_mtimes(&ctarget),
        r2_ext_mtimes,
        "vendored dependency ext_math must NOT be recompiled on consecutive warm cargo test run"
    );

    // 4. Patching a `120000` symlink must be rejected cleanly instead of replacing the symlink with a file.
    #[cfg(unix)]
    {
        let sym_res = lunasense::run_blitz(
            &dir,
            &[lunasense::BlitzResponseInput {
                agent_id: "w_sym".to_string(),
                raw_text: "@replace src/sym_m1.rs::v1 {\npub fn v1() -> i32 {\n    0\n}\n}"
                    .to_string(),
            }],
            &lunasense::BlitzConfig {
                branch: "HEAD".to_string(),
                partial: false,
                fast_rmeta: true,
                verify_cmd: None,
                sync_worktree: false,
                strict_clean_worktree: false,
                commit_message: Some("symlink reject".to_string()),
            },
        );
        assert!(
            sym_res.is_err(),
            "patching a 120000 symlink target in place must be rejected"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn blitz_devin_pr10_cross_branch_vendored_deps_out_dir_nested_target_member_and_custom_verify() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "lunasense_devin_pr10_{}_{}",
        std::process::id(),
        ts
    ));

    let run_git = |repo: &std::path::Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // =========================================================================
    // 1 & 2 & 4: Cross-branch vendored dep missing file (`BUG_0001`),
    //            stale `build.rs` `OUT_DIR` file (`BUG_0002`), and
    //            custom `--verify` reading `./target/debug/build` (`BUG_0004`).
    // =========================================================================
    let repo1 = base.join("repo_vendor_outdir");
    std::fs::create_dir_all(repo1.join("src")).unwrap();
    std::fs::create_dir_all(repo1.join(".cargo")).unwrap();
    std::fs::create_dir_all(repo1.join("vendor/ext_math/src")).unwrap();

    std::fs::write(
        repo1.join("vendor/ext_math/Cargo.toml"),
        "[package]\nname = \"ext_math\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo1.join("vendor/ext_math/src/lib.rs"),
        "pub mod sub;\npub fn calc(v: i32) -> i32 { sub::inner(v) }\n",
    )
    .unwrap();
    std::fs::write(
        repo1.join("vendor/ext_math/src/sub.rs"),
        "pub fn inner(v: i32) -> i32 { v * 3 }\n",
    )
    .unwrap();
    std::fs::write(
        repo1.join("vendor/ext_math/.cargo-checksum.json"),
        "{\"files\":{}}\n",
    )
    .unwrap();
    std::fs::write(
        repo1.join(".cargo/config.toml"),
        "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = \"vendor\"\n",
    )
    .unwrap();
    std::fs::write(
        repo1.join("Cargo.toml"),
        "[package]\nname = \"app_pr10\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\next_math = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        repo1.join("build.rs"),
        "fn main() {\n    println!(\"cargo:rerun-if-changed=tables.input\");\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    std::fs::write(format!(\"{out}/always_marker.txt\"), \"ok\").unwrap();\n    if std::path::Path::new(\"tables.input\").exists() {\n        std::fs::write(format!(\"{out}/tables.rs\"), \"pub const GEN_TABLE: i32 = 50;\\n\").unwrap();\n    }\n}\n",
    )
    .unwrap();
    std::fs::write(repo1.join("tables.input"), "enable\n").unwrap();
    std::fs::write(
        repo1.join("src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/tables.rs\"));\npub fn entry(x: i32) -> i32 {\n    ext_math::calc(x) + GEN_TABLE\n}\n",
    )
    .unwrap();

    assert!(std::process::Command::new("cargo")
        .current_dir(&repo1)
        .args(["generate-lockfile", "--offline"])
        .status()
        .unwrap()
        .success());
    run_git(&repo1, &["init", "-q"]);
    run_git(&repo1, &["config", "user.email", "test@lunasense.local"]);
    run_git(&repo1, &["config", "user.name", "Lunasense Test"]);
    run_git(&repo1, &["checkout", "-q", "-b", "branch_a"]);
    run_git(&repo1, &["add", "."]);
    run_git(&repo1, &["commit", "-q", "-m", "branch_a baseline"]);

    // Branch B1 (`no_tables`): `tables.input` removed and `src/lib.rs` doesn't include `tables.rs` yet.
    run_git(&repo1, &["checkout", "-q", "-b", "no_tables"]);
    std::fs::remove_file(repo1.join("tables.input")).unwrap();
    std::fs::write(
        repo1.join("src/lib.rs"),
        "pub fn entry(x: i32) -> i32 {\n    ext_math::calc(x)\n}\n",
    )
    .unwrap();
    run_git(&repo1, &["add", "-A"]);
    run_git(&repo1, &["commit", "-q", "-m", "remove tables.input"]);

    // Branch B2 (`broken_vendor`): identical Cargo.toml & Cargo.lock, but `vendor/ext_math/src/sub.rs` missing!
    run_git(&repo1, &["checkout", "-q", "branch_a"]);
    run_git(&repo1, &["checkout", "-q", "-b", "broken_vendor"]);
    std::fs::remove_file(repo1.join("vendor/ext_math/src/sub.rs")).unwrap();
    run_git(&repo1, &["add", "-A"]);
    run_git(&repo1, &["commit", "-q", "-m", "missing vendor sub.rs"]);
    run_git(&repo1, &["checkout", "-q", "branch_a"]);

    // Warm `blitz_cargo_target` on `branch_a` (populates both `ext_math` artifact and `OUT_DIR/tables.rs`).
    let ok_a = lunasense::run_blitz(
        &repo1,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@replace src/lib.rs::entry {\npub fn entry(x: i32) -> i32 {\n    ext_math::calc(x) + GEN_TABLE + 1\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "branch_a".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: None,
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("warm branch_a".to_string()),
        },
    )
    .expect("branch_a should pass");
    assert!(ok_a.ok);

    // BUG_0002 check: patching `no_tables` to re-reference `$OUT_DIR/tables.rs` MUST FAIL (no stale OUT_DIR!).
    let stale_outdir_res = lunasense::run_blitz(
        &repo1,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_out".to_string(),
            raw_text: "@file_header src/lib.rs {\ninclude!(concat!(env!(\"OUT_DIR\"), \"/tables.rs\"));\n}\n@replace src/lib.rs::entry {\npub fn entry(x: i32) -> i32 {\n    ext_math::calc(x) + GEN_TABLE\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "no_tables".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: None,
            sync_worktree: false,
            strict_clean_worktree: false,
            commit_message: Some("must fail missing tables.rs".to_string()),
        },
    );
    assert!(
        stale_outdir_res.is_err(),
        "BUG_0002: stale OUT_DIR generated file from another branch must NOT persist"
    );

    // Re-warm `branch_a` so `ext_math` cache state is valid, then test `broken_vendor` (`BUG_0001`).
    let ok_a2 = lunasense::run_blitz(
        &repo1,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@replace src/lib.rs::entry {\npub fn entry(x: i32) -> i32 {\n    ext_math::calc(x) + GEN_TABLE + 2\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "branch_a".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: None,
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("rewarm branch_a".to_string()),
        },
    )
    .expect("branch_a rewarm should pass");
    assert!(ok_a2.ok);

    // BUG_0001 check: patching only `src/lib.rs` on `broken_vendor` MUST FAIL due to missing `vendor/ext_math/src/sub.rs`!
    let broken_vendor_res = lunasense::run_blitz(
        &repo1,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_vend".to_string(),
            raw_text: "@replace src/lib.rs::entry {\npub fn entry(x: i32) -> i32 {\n    ext_math::calc(x) + GEN_TABLE + 9\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "broken_vendor".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: None,
            sync_worktree: false,
            strict_clean_worktree: false,
            commit_message: Some("must fail broken vendor".to_string()),
        },
    );
    assert!(
        broken_vendor_res.is_err(),
        "BUG_0001: altered/incomplete vendored dependency on another branch must NOT pass via cached artifacts"
    );

    // BUG_0004 check: custom `--verify` inspecting `./target/debug/build` in Cleanroom MUST find generated build outputs!
    let custom_verify_cmd = if cfg!(windows) {
        "dir target\\debug\\build >nul"
    } else {
        "test -d target/debug/build"
    };
    let custom_ver_ok = lunasense::run_blitz(
        &repo1,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_cust".to_string(),
            raw_text: "@replace src/lib.rs::entry {\npub fn entry(x: i32) -> i32 {\n    ext_math::calc(x) + GEN_TABLE + 3\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "branch_a".to_string(),
            partial: false,
            fast_rmeta: false,
            verify_cmd: Some(custom_verify_cmd.to_string()),
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("custom verify sees ./target/debug/build".to_string()),
        },
    )
    .expect("BUG_0004: custom --verify command must see ./target/debug/build inside Cleanroom");
    assert!(custom_ver_ok.ok);

    // =========================================================================
    // 3: Workspace member located under `crates/target` (`BUG_0003`).
    // =========================================================================
    let repo2 = base.join("repo_ws_target_member");
    std::fs::create_dir_all(repo2.join("crates/app/src")).unwrap();
    std::fs::create_dir_all(repo2.join("crates/target/src")).unwrap();
    std::fs::write(
        repo2.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/app\", \"crates/target\"]\n",
    )
    .unwrap();
    std::fs::write(
        repo2.join("crates/app/Cargo.toml"),
        "[package]\nname = \"ws_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo2.join("crates/app/src/lib.rs"),
        "pub fn app_fn() -> i32 {\n    10\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo2.join("crates/target/Cargo.toml"),
        "[package]\nname = \"ws_target_backend\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo2.join("crates/target/src/lib.rs"),
        "pub fn emit_code() -> i32 {\n    11\n}\n",
    )
    .unwrap();

    run_git(&repo2, &["init", "-q"]);
    run_git(&repo2, &["config", "user.email", "test@lunasense.local"]);
    run_git(&repo2, &["config", "user.name", "Lunasense Test"]);
    run_git(&repo2, &["add", "."]);
    run_git(
        &repo2,
        &["commit", "-q", "-m", "init workspace with crates/target"],
    );

    let ws_ok = lunasense::run_blitz(
        &repo2,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_ws1".to_string(),
            raw_text: "@replace crates/target/src/lib.rs::emit_code {\npub fn emit_code() -> i32 {\n    22\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "HEAD".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: None,
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("warm crates/target".to_string()),
        },
    )
    .expect("crates/target valid edit should pass");
    assert!(ws_ok.ok);

    // Immediate same-length type error inside `crates/target/src/lib.rs` MUST be rejected!
    let ws_bad = lunasense::run_blitz(
        &repo2,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_ws_bad".to_string(),
            raw_text: "@replace crates/target/src/lib.rs::emit_code {\npub fn emit_code() -> i32 {\n    \"\"\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "HEAD".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: None,
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("broken crates/target must fail".to_string()),
        },
    );
    assert!(
        ws_bad.is_err(),
        "BUG_0003: workspace member under `crates/target` must have its fingerprint invalidated"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn blitz_partial_rollback_with_custom_verify_rejects_dependent_patch_on_reverted_symbol() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "lunasense_partial_rollback_custom_ver_{}_{}",
        std::process::id(),
        ts
    ));
    std::fs::create_dir_all(dir.join("crates/core_pkg/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/mid_pkg/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/consumer_pkg/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_pkg\", \"crates/mid_pkg\", \"crates/consumer_pkg\"]\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/core_pkg/Cargo.toml"),
        "[package]\nname = \"core_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/core_pkg/src/lib.rs"),
        "pub fn old_api() -> i32 {\n    7\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/mid_pkg/Cargo.toml"),
        "[package]\nname = \"mid_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_pkg = { path = \"../core_pkg\" }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/mid_pkg/src/lib.rs"),
        "pub fn mid_call() -> i32 {\n    core_pkg::old_api()\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/consumer_pkg/Cargo.toml"),
        "[package]\nname = \"consumer_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_pkg = { path = \"../core_pkg\" }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/consumer_pkg/src/lib.rs"),
        "pub fn use_core() -> i32 {\n    core_pkg::old_api()\n}\n",
    )
    .unwrap();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success());
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@lunasense.local"]);
    run_git(&["config", "user.name", "Lunasense Test"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "init 3-crate workspace"]);

    let custom_ver = if cfg!(windows) {
        "if exist Cargo.toml (exit 0) else (exit 1)"
    } else {
        "test -f Cargo.toml"
    };

    // Agent A renames `old_api` -> `new_api` in `core_pkg` and introduces a type error in `mid_pkg`.
    // Agent B calls `core_pkg::new_api()` in `consumer_pkg`.
    // When Pass-1 isolates Agent A and reverts `core_pkg` back to `old_api`, Pass-2 MUST NOT reuse
    // Pass-1's `core_pkg` rmeta and MUST fail Agent B's dependent call to `new_api()`!
    let res = lunasense::run_blitz(
        &dir,
        &[
            lunasense::BlitzResponseInput {
                agent_id: "w_a".to_string(),
                raw_text: "@replace crates/core_pkg/src/lib.rs::old_api {\npub fn new_api() -> i32 {\n    7\n}\n}\n@replace crates/mid_pkg/src/lib.rs::mid_call {\npub fn mid_call() -> i32 {\n    \"type_err\"\n}\n}".to_string(),
            },
            lunasense::BlitzResponseInput {
                agent_id: "w_b".to_string(),
                raw_text: "@replace crates/consumer_pkg/src/lib.rs::use_core {\npub fn use_core() -> i32 {\n    core_pkg::new_api()\n}\n}".to_string(),
            },
        ],
        &lunasense::BlitzConfig {
            branch: "HEAD".to_string(),
            partial: true,
            fast_rmeta: false,
            verify_cmd: Some(custom_ver.to_string()),
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("must reject dependent partial commit".to_string()),
        },
    );
    assert!(
        res.is_err(),
        "Pass-2 after reverting w_a must recompile core_pkg and reject w_b's call to reverted new_api()"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn blitz_preserves_caller_cargo_target_dir_and_seeded_host_deps_for_custom_verify() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "lunasense_preserve_ctarget_seed_{}_{}",
        std::process::id(),
        ts
    ));
    let repo = base.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"seed_check_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn val() -> i32 {\n    1\n}\n").unwrap();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success());
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@lunasense.local"]);
    run_git(&["config", "user.name", "Lunasense Test"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "init"]);

    // 1. Seed a pre-built helper artifact in `repo/target/debug/deps/prebuilt_test_helper.bin`
    //    and verify `blitz --no-fast-rmeta` with a custom `--verify` still sees it in Cleanroom!
    std::fs::create_dir_all(repo.join("target/debug/deps")).unwrap();
    std::fs::write(
        repo.join("target/debug/deps/prebuilt_test_helper.bin"),
        b"helper",
    )
    .unwrap();

    let custom_seed_verify = if cfg!(windows) {
        "if exist target\\debug\\deps\\prebuilt_test_helper.bin (exit 0) else (exit 1)"
    } else {
        "test -f target/debug/deps/prebuilt_test_helper.bin"
    };
    let r_seed = lunasense::run_blitz(
        &repo,
        &[lunasense::BlitzResponseInput {
            agent_id: "w_seed".to_string(),
            raw_text: "@replace src/lib.rs::val {\npub fn val() -> i32 {\n    2\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "HEAD".to_string(),
            partial: false,
            fast_rmeta: false,
            verify_cmd: Some(custom_seed_verify.to_string()),
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("custom verify sees seeded host deps".to_string()),
        },
    )
    .expect("seeded host target/debug/deps must remain intact for custom --verify");
    assert!(r_seed.ok);

    // 2. Verify running `lunasense blitz --no-fast-rmeta` CLI with `CARGO_TARGET_DIR` pointing to a
    //    shared caller target directory NEVER deletes pre-existing caller files in `<dir>/debug/deps`!
    let caller_tgt = base.join("caller_shared_target");
    std::fs::create_dir_all(caller_tgt.join("debug/deps")).unwrap();
    let foreign_bin = caller_tgt.join("debug/deps/project_a_test_binary");
    std::fs::write(&foreign_bin, b"do_not_delete").unwrap();
    let resp_file = base.join("patch.luna");
    std::fs::write(
        &resp_file,
        "@replace src/lib.rs::val {\npub fn val() -> i32 {\n    3\n}\n}\n",
    )
    .unwrap();

    let cli_out = std::process::Command::new(env!("CARGO_BIN_EXE_lunasense"))
        .env("CARGO_TARGET_DIR", &caller_tgt)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--no-fast-rmeta",
            "--no-partial",
            "--response",
            &format!("w_cli={}", resp_file.display()),
        ])
        .output()
        .unwrap();
    assert!(
        cli_out.status.success(),
        "CLI blitz failed: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    assert!(
        foreign_bin.is_file(),
        "caller's pre-existing CARGO_TARGET_DIR/debug/deps artifacts must NEVER be deleted by blitz"
    );
    let find_blitz_subdirs = |root: &std::path::Path| -> Vec<std::path::PathBuf> {
        std::fs::read_dir(root)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.starts_with("lunasense_blitz_"))
            })
            .collect()
    };
    let subdirs_1 = find_blitz_subdirs(&caller_tgt);
    assert_eq!(
        subdirs_1.len(),
        1,
        "blitz must create one per-repo lunasense_blitz_<hash> directory inside CARGO_TARGET_DIR"
    );

    // Second distinct repository sharing the SAME `CARGO_TARGET_DIR` must get a distinct per-repo cache dir!
    let repo_b = base.join("repo_b");
    std::fs::create_dir_all(repo_b.join("src")).unwrap();
    std::fs::write(
        repo_b.join("Cargo.toml"),
        "[package]\nname = \"repo_b_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo_b.join("src/lib.rs"),
        "pub fn val() -> i32 {\n    1\n}\n",
    )
    .unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@lunasense.local"][..],
        &["config", "user.name", "Lunasense Test"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init b"][..],
    ] {
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(&repo_b)
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    let cli_out_b = std::process::Command::new(env!("CARGO_BIN_EXE_lunasense"))
        .env("CARGO_TARGET_DIR", &caller_tgt)
        .args([
            "blitz",
            "--repo",
            repo_b.to_str().unwrap(),
            "--no-fast-rmeta",
            "--no-partial",
            "--response",
            &format!("w_cli={}", resp_file.display()),
        ])
        .output()
        .unwrap();
    assert!(cli_out_b.status.success());
    let subdirs_2 = find_blitz_subdirs(&caller_tgt);
    assert_eq!(
        subdirs_2.len(),
        2,
        "distinct repositories sharing CARGO_TARGET_DIR must get separate per-git-dir caches"
    );
    assert!(
        subdirs_1[0].join("debug").is_dir(),
        "repo A's cache must remain intact after repo B runs with the same CARGO_TARGET_DIR"
    );

    // If a cache directory path is replaced with a symlink to an external build directory, Blitz
    // must reject the symlink without deleting external artifacts and fall back cleanly!
    #[cfg(unix)]
    {
        let victim_build = base.join("external_victim_build");
        std::fs::create_dir_all(victim_build.join("debug/deps")).unwrap();
        let victim_file = victim_build.join("debug/deps/must_survive.rlib");
        std::fs::write(&victim_file, b"precious").unwrap();

        std::fs::remove_dir_all(&subdirs_1[0]).unwrap();
        std::os::unix::fs::symlink(&victim_build, &subdirs_1[0]).unwrap();
        let resp_file2 = base.join("patch2.luna");
        std::fs::write(
            &resp_file2,
            "@replace src/lib.rs::val {\npub fn val() -> i32 {\n    4\n}\n}\n",
        )
        .unwrap();
        let cli_sym_out = std::process::Command::new(env!("CARGO_BIN_EXE_lunasense"))
            .env("CARGO_TARGET_DIR", &caller_tgt)
            .args([
                "blitz",
                "--repo",
                repo.to_str().unwrap(),
                "--no-fast-rmeta",
                "--no-partial",
                "--response",
                &format!("w_cli={}", resp_file2.display()),
            ])
            .output()
            .unwrap();
        assert!(
            cli_sym_out.status.success(),
            "blitz should fall back to local cleanroom target when cache dir is a symlink"
        );
        assert!(
            victim_file.is_file(),
            "symlinked cache target must NEVER have its files deleted by blitz"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn blitz_spaced_toml_source_headers_cache_lock_fallback_and_custom_verify_env_inheritance() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "lunasense_round5_guards_{}_{}",
        std::process::id(),
        ts
    ));

    // 1. Spaced TOML dotted header `[source . crates-io]` + `[source . "mirror"]` pointing to an
    //    external vendor directory outside Cleanroom MUST NOT cache external vendor crates as
    //    immutable registry dependencies (`cc706428_0002` + `b482b798_0001`).
    let ext_vendor = base.join("ext_vendor");
    std::fs::create_dir_all(ext_vendor.join("ext_dep/src")).unwrap();
    std::fs::write(
        ext_vendor.join("ext_dep/Cargo.toml"),
        "[package]\nname = \"ext_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        ext_vendor.join("ext_dep/src/lib.rs"),
        "pub mod sub;\npub fn ping() -> i32 { sub::val() }\n",
    )
    .unwrap();
    std::fs::write(
        ext_vendor.join("ext_dep/src/sub.rs"),
        "pub fn val() -> i32 { 5 }\n",
    )
    .unwrap();
    std::fs::write(
        ext_vendor.join("ext_dep/.cargo-checksum.json"),
        "{\"files\":{},\"package\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}\n",
    )
    .unwrap();

    let repo = base.join("repo_spaced_cfg");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join(".cargo")).unwrap();
    let escaped_ext = ext_vendor.to_string_lossy().replace('\\', "/");
    std::fs::write(
        repo.join(".cargo/config.toml"),
        format!(
            "[source . crates-io]\nreplace-with = \"mirror\"\n\n[source . \"mirror\"]\ndirectory = \"{escaped_ext}\"\n"
        ),
    )
    .unwrap();
    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"spaced_cfg_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\next_dep = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"ext_dep\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n\n[[package]]\nname = \"spaced_cfg_app\"\nversion = \"0.1.0\"\ndependencies = [\n \"ext_dep\",\n]\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        "pub fn call_ext() -> i32 {\n    ext_dep::ping()\n}\n",
    )
    .unwrap();

    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@lunasense.local"][..],
        &["config", "user.name", "Lunasense Test"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .status()
            .unwrap()
            .success());
    }

    let ok1 = lunasense::run_blitz(
        &repo,
        &[lunasense::BlitzResponseInput {
            agent_id: "w1".to_string(),
            raw_text: "@replace src/lib.rs::call_ext {\npub fn call_ext() -> i32 {\n    ext_dep::ping() + 1\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "HEAD".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: None,
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("warm external mirror".to_string()),
        },
    )
    .expect("initial build with external mirror should pass");
    assert!(ok1.ok);

    // Break external `ext_vendor/ext_dep/src/sub.rs` without changing `.cargo/config.toml` or `Cargo.lock`!
    std::fs::remove_file(ext_vendor.join("ext_dep/src/sub.rs")).unwrap();
    let broken_ext = lunasense::run_blitz(
        &repo,
        &[lunasense::BlitzResponseInput {
            agent_id: "w2".to_string(),
            raw_text: "@replace src/lib.rs::call_ext {\npub fn call_ext() -> i32 {\n    ext_dep::ping() + 2\n}\n}".to_string(),
        }],
        &lunasense::BlitzConfig {
            branch: "HEAD".to_string(),
            partial: false,
            fast_rmeta: true,
            verify_cmd: None,
            sync_worktree: true,
            strict_clean_worktree: false,
            commit_message: Some("must fail broken external mirror".to_string()),
        },
    );
    assert!(
        broken_ext.is_err(),
        "spaced [source . crates-io] external directory replacement must NOT retain stale cached artifacts"
    );

    // 2. Verify `CARGO_TARGET_DIR` + `CARGO_BUILD_TARGET_DIR` simultaneously with `--no-fast-rmeta`
    //    and a custom `--verify` command:
    //    - Built-in `cargo check` must still populate `./target/debug` inside Cleanroom (ignoring `CARGO_BUILD_TARGET_DIR`)
    //    - Custom `--verify` must still inherit caller's `CARGO_TARGET_DIR` (`cc706428_0001` & `cc706428_0003`)!
    let repo_env = base.join("repo_env_verify");
    std::fs::create_dir_all(repo_env.join("src")).unwrap();
    std::fs::write(
        repo_env.join("Cargo.toml"),
        "[package]\nname = \"env_ver_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo_env.join("src/lib.rs"),
        "pub fn f() -> i32 {\n    10\n}\n",
    )
    .unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@lunasense.local"][..],
        &["config", "user.name", "Lunasense Test"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(&repo_env)
            .args(args)
            .status()
            .unwrap()
            .success());
    }

    let caller_ct = base.join("caller_ct");
    let distraction_build_ct = base.join("distraction_build_ct");
    std::fs::create_dir_all(caller_ct.join("debug")).unwrap();
    std::fs::create_dir_all(&distraction_build_ct).unwrap();
    std::fs::write(caller_ct.join("debug/helper.bin"), b"ok").unwrap();

    let patch_env = base.join("patch_env.luna");
    std::fs::write(
        &patch_env,
        "@replace src/lib.rs::f {\npub fn f() -> i32 {\n    20\n}\n}\n",
    )
    .unwrap();
    let custom_clean_and_helper_check = if cfg!(windows) {
        "dir target\\debug >nul && dir %LUNASENSE_CALLER_CARGO_TARGET_DIR%\\debug\\helper.bin >nul && cargo clean"
    } else {
        "test -d target/debug && test -f \"$LUNASENSE_CALLER_CARGO_TARGET_DIR/debug/helper.bin\" && cargo clean"
    };

    let cli_env_out = std::process::Command::new(env!("CARGO_BIN_EXE_lunasense"))
        .env("CARGO_TARGET_DIR", &caller_ct)
        .env("CARGO_BUILD_TARGET_DIR", &distraction_build_ct)
        .args([
            "blitz",
            "--repo",
            repo_env.to_str().unwrap(),
            "--no-fast-rmeta",
            "--no-partial",
            "--verify",
            custom_clean_and_helper_check,
            "--response",
            &format!("w1={}", patch_env.display()),
        ])
        .output()
        .unwrap();
    assert!(
        cli_env_out.status.success(),
        "custom --verify with CARGO_TARGET_DIR + CARGO_BUILD_TARGET_DIR + cargo clean failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cli_env_out.stdout),
        String::from_utf8_lossy(&cli_env_out.stderr)
    );
    assert!(
        caller_ct.join("debug/helper.bin").is_file(),
        "cargo clean inside custom --verify must NEVER wipe caller's shared CARGO_TARGET_DIR"
    );
    assert!(
        !distraction_build_ct.join("debug").exists(),
        "built-in cargo check fallback must NOT leak artifacts into CARGO_BUILD_TARGET_DIR"
    );

    // 3. Project `.cargo/config.toml` with relative `[build] target-dir = "build-out"` inside Cleanroom
    //    must be preserved so custom `--verify` inspecting `build-out/debug` finds the outputs (`32652f1d_0002`)!
    std::fs::create_dir_all(repo_env.join(".cargo")).unwrap();
    std::fs::write(
        repo_env.join(".cargo/config.toml"),
        "[build]\ntarget-dir = \"build-out\"\n",
    )
    .unwrap();
    for args in [
        &["add", "."][..],
        &["commit", "-q", "-m", "add build-out target-dir"][..],
    ] {
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(&repo_env)
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    let patch_build_out = base.join("patch_build_out.luna");
    std::fs::write(
        &patch_build_out,
        "@replace src/lib.rs::f {\npub fn f() -> i32 {\n    30\n}\n}\n",
    )
    .unwrap();
    std::fs::create_dir_all(repo_env.join("target/debug/deps")).unwrap();
    std::fs::write(
        repo_env.join("target/debug/deps/prebuilt_test_helper.bin"),
        b"helper",
    )
    .unwrap();
    let check_build_out = if cfg!(windows) {
        "dir build-out\\debug >nul && dir target\\debug\\deps\\prebuilt_test_helper.bin >nul && echo mutated>>target\\debug\\deps\\prebuilt_test_helper.bin"
    } else {
        "test -d build-out/debug && test -f target/debug/deps/prebuilt_test_helper.bin && printf mutated >> target/debug/deps/prebuilt_test_helper.bin"
    };
    let cli_bo_out = std::process::Command::new(env!("CARGO_BIN_EXE_lunasense"))
        .env("CARGO_TARGET_DIR", &caller_ct)
        .args([
            "blitz",
            "--repo",
            repo_env.to_str().unwrap(),
            "--no-fast-rmeta",
            "--no-partial",
            "--verify",
            check_build_out,
            "--response",
            &format!("w1={}", patch_build_out.display()),
        ])
        .output()
        .unwrap();
    assert!(
        cli_bo_out.status.success(),
        "custom --verify inspecting configured [build] target-dir = build-out failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cli_bo_out.stdout),
        String::from_utf8_lossy(&cli_bo_out.stderr)
    );
    assert!(caller_ct.join("debug/helper.bin").is_file());
    assert_eq!(
        std::fs::read(repo_env.join("target/debug/deps/prebuilt_test_helper.bin")).unwrap(),
        b"helper",
        "in-place mutation of seeded target/debug/deps inside Cleanroom must NEVER overwrite host artifact"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn blitz_pass2_rollback_preserves_nested_target_ci_deps_and_tracked_uppercase_target_fixture() {
    use std::process::Command;

    let base = std::env::temp_dir().join(format!(
        "lunasense_pass2_nested_target_ci_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let caller_ct = base.join("caller_shared_ct");
    std::fs::create_dir_all(&caller_ct).unwrap();

    // 1. Nested `[build] target-dir = "target/ci"` (`49048677_0001`):
    //    When Pass 1 fails due to `w_bad` and rolls back for Pass 2 (`w_good`), re-seeding MUST
    //    happen AFTER all removals so `target/ci/debug/deps/helper.bin` is preserved for Pass 2!
    let repo_ci = base.join("repo_nested_ci");
    std::fs::create_dir_all(repo_ci.join("src")).unwrap();
    std::fs::create_dir_all(repo_ci.join(".cargo")).unwrap();
    std::fs::write(
        repo_ci.join("Cargo.toml"),
        "[package]\nname = \"nested_ci_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo_ci.join(".cargo/config.toml"),
        "[build]\ntarget-dir = \"target/ci\"\n",
    )
    .unwrap();
    std::fs::write(repo_ci.join("src/a.rs"), "pub fn va() -> i32 {\n    1\n}\n").unwrap();
    std::fs::write(repo_ci.join("src/b.rs"), "pub fn vb() -> i32 {\n    2\n}\n").unwrap();
    std::fs::write(
        repo_ci.join("src/lib.rs"),
        "pub mod a;\npub mod b;\npub fn sum() -> i32 { a::va() + b::vb() }\n",
    )
    .unwrap();
    for args in [
        &["init", "-q", "-b", "main"][..],
        &["config", "user.email", "test@lunasense.dev"][..],
        &["config", "user.name", "Lunasense Test"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init nested target/ci repo"][..],
    ] {
        assert!(Command::new("git")
            .arg("-C")
            .arg(&repo_ci)
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    // Untracked host helper artifacts under both `target/ci/debug/deps` and `target/debug/deps`
    std::fs::create_dir_all(repo_ci.join("target/ci/debug/deps")).unwrap();
    std::fs::write(
        repo_ci.join("target/ci/debug/deps/helper.bin"),
        b"ci_helper",
    )
    .unwrap();
    std::fs::create_dir_all(repo_ci.join("target/debug/deps")).unwrap();
    std::fs::write(
        repo_ci.join("target/debug/deps/legacy_helper.bin"),
        b"legacy_helper",
    )
    .unwrap();

    let p_bad = base.join("p_bad.luna");
    let p_good = base.join("p_good.luna");
    std::fs::write(
        &p_bad,
        "@replace src/a.rs::va {\npub fn va() -> i32 {\n    \"compile_error\"\n}\n}\n",
    )
    .unwrap();
    std::fs::write(
        &p_good,
        "@replace src/b.rs::vb {\npub fn vb() -> i32 {\n    40\n}\n}\n",
    )
    .unwrap();

    let verify_ci_cmd = if cfg!(windows) {
        "dir target\\ci\\debug >nul && dir target\\ci\\debug\\deps\\helper.bin >nul && dir target\\debug\\deps\\legacy_helper.bin >nul"
    } else {
        "test -d target/ci/debug && test -f target/ci/debug/deps/helper.bin && test -f target/debug/deps/legacy_helper.bin"
    };

    let out_ci = Command::new(env!("CARGO_BIN_EXE_lunasense"))
        .env("CARGO_TARGET_DIR", &caller_ct)
        .args([
            "blitz",
            "--repo",
            repo_ci.to_str().unwrap(),
            "--no-fast-rmeta",
            "--verify",
            verify_ci_cmd,
            "--response",
            &format!("w_bad={}", p_bad.display()),
            "--response",
            &format!("w_good={}", p_good.display()),
        ])
        .output()
        .unwrap();
    assert!(
        out_ci.status.success(),
        "nested target/ci Pass-2 partial promotion failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ci.stdout),
        String::from_utf8_lossy(&out_ci.stderr)
    );
    let stdout_ci = String::from_utf8_lossy(&out_ci.stdout);
    assert!(
        stdout_ci.contains("\"promoted_agents\":[\"w_good\"]"),
        "stdout={stdout_ci}"
    );
    assert!(
        stdout_ci.contains("\"isolated_agents\":[\"w_bad\"]"),
        "stdout={stdout_ci}"
    );
    assert!(std::fs::read_to_string(repo_ci.join("src/b.rs"))
        .unwrap()
        .contains("40"));

    // 2. Tracked `Target/fixture.txt` + `[build] target-dir = "build-out"` (`49048677_0002`):
    //    On case-insensitive filesystems (macOS/Windows) as well as Linux, Pass-2 rollback MUST
    //    never delete tracked `Target/fixture.txt` when cleaning `"target"`.
    let repo_tracked_t = base.join("repo_tracked_upper_target");
    std::fs::create_dir_all(repo_tracked_t.join("src")).unwrap();
    std::fs::create_dir_all(repo_tracked_t.join(".cargo")).unwrap();
    std::fs::create_dir_all(repo_tracked_t.join("Target")).unwrap();
    std::fs::write(
        repo_tracked_t.join("Cargo.toml"),
        "[package]\nname = \"upper_target_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo_tracked_t.join(".cargo/config.toml"),
        "[build]\ntarget-dir = \"build-out\"\n",
    )
    .unwrap();
    std::fs::write(repo_tracked_t.join("Target/fixture.txt"), "fixture_v1\n").unwrap();
    std::fs::write(
        repo_tracked_t.join("src/a.rs"),
        "pub fn va() -> i32 {\n    1\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo_tracked_t.join("src/b.rs"),
        "pub fn vb() -> i32 {\n    2\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo_tracked_t.join("src/lib.rs"),
        "pub mod a;\npub mod b;\npub const FIXTURE: &str = include_str!(\"../Target/fixture.txt\");\n",
    )
    .unwrap();
    for args in [
        &["init", "-q", "-b", "main"][..],
        &["config", "user.email", "test@lunasense.dev"][..],
        &["config", "user.name", "Lunasense Test"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init tracked Target/fixture.txt repo"][..],
    ] {
        assert!(Command::new("git")
            .arg("-C")
            .arg(&repo_tracked_t)
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    std::fs::create_dir_all(repo_tracked_t.join("build-out/debug/deps")).unwrap();
    std::fs::write(
        repo_tracked_t.join("build-out/debug/deps/bo_helper.bin"),
        b"bo_helper",
    )
    .unwrap();

    let verify_bo_cmd = if cfg!(windows) {
        "dir build-out\\debug >nul && dir build-out\\debug\\deps\\bo_helper.bin >nul && dir Target\\fixture.txt >nul"
    } else {
        "test -d build-out/debug && test -f build-out/debug/deps/bo_helper.bin && test -f Target/fixture.txt"
    };

    let out_bo = Command::new(env!("CARGO_BIN_EXE_lunasense"))
        .env("CARGO_TARGET_DIR", &caller_ct)
        .args([
            "blitz",
            "--repo",
            repo_tracked_t.to_str().unwrap(),
            "--no-fast-rmeta",
            "--verify",
            verify_bo_cmd,
            "--response",
            &format!("w_bad={}", p_bad.display()),
            "--response",
            &format!("w_good={}", p_good.display()),
        ])
        .output()
        .unwrap();
    assert!(
        out_bo.status.success(),
        "tracked Target/fixture.txt Pass-2 partial promotion failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_bo.stdout),
        String::from_utf8_lossy(&out_bo.stderr)
    );
    let stdout_bo = String::from_utf8_lossy(&out_bo.stdout);
    assert!(
        stdout_bo.contains("\"promoted_agents\":[\"w_good\"]"),
        "stdout={stdout_bo}"
    );
    assert!(
        stdout_bo.contains("\"isolated_agents\":[\"w_bad\"]"),
        "stdout={stdout_bo}"
    );
    assert_eq!(
        std::fs::read_to_string(repo_tracked_t.join("Target/fixture.txt")).unwrap(),
        "fixture_v1\n"
    );

    // 3. Mixed NFC + NFD tracked Unicode files under `target/` + backslash traversal `[build] target-dir`
    //    (`BUG_03ad883a_0001` & `SEC_03ad883a_0001`):
    //    - Tracked NFC `target/caf\u{00e9}.txt` and decomposed NFD `target/nai\u{0308}ve.txt` MUST
    //      both survive Pass-2 target cleanup across Linux, macOS (HFS+/APFS), and Windows.
    //    - `[build] target-dir = "..\\victim_outside"` in `.cargo/config.toml` MUST fall back to
    //      `cleanroom/target` and never delete outside directories on Pass-2 rollback!
    let victim_name = format!("lunasense_sec_victim_{}", std::process::id());
    let victim_outside = std::env::temp_dir().join(&victim_name);
    let _ = std::fs::remove_dir_all(&victim_outside);
    std::fs::create_dir_all(&victim_outside).unwrap();
    std::fs::write(victim_outside.join("sentinel.txt"), b"untouched").unwrap();

    let repo_uni = base.join("repo_unicode_and_backslash");
    std::fs::create_dir_all(repo_uni.join("src")).unwrap();
    std::fs::create_dir_all(repo_uni.join(".cargo")).unwrap();
    std::fs::create_dir_all(repo_uni.join("target")).unwrap();
    std::fs::write(
        repo_uni.join("Cargo.toml"),
        "[package]\nname = \"unicode_target_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo_uni.join(".cargo/config.toml"),
        format!("[build]\ntarget-dir = \"..\\\\{victim_name}\"\n"),
    )
    .unwrap();
    let nfc_rel = "target/caf\u{00e9}.txt";
    let nfd_rel = "target/nai\u{0308}ve.txt";
    std::fs::write(repo_uni.join(nfc_rel), "cafe_nfc_ok\n").unwrap();
    std::fs::write(repo_uni.join(nfd_rel), "naive_nfd_ok\n").unwrap();
    std::fs::write(
        repo_uni.join("src/a.rs"),
        "pub fn va() -> i32 {\n    1\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo_uni.join("src/b.rs"),
        "pub fn vb() -> i32 {\n    2\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo_uni.join("src/lib.rs"),
        format!(
            "pub mod a;\npub mod b;\npub const CAFE: &str = include_str!(\"../{nfc_rel}\");\npub const NAIVE: &str = include_str!(\"../{nfd_rel}\");\n"
        ),
    )
    .unwrap();
    for args in [
        &["init", "-q", "-b", "main"][..],
        &["config", "user.email", "test@lunasense.dev"][..],
        &["config", "user.name", "Lunasense Test"][..],
        &["config", "core.precomposeunicode", "false"][..],
        &["add", "-f", "."][..],
        &[
            "commit",
            "-q",
            "-m",
            "init mixed NFC/NFD target files + backslash config",
        ][..],
    ] {
        assert!(Command::new("git")
            .arg("-C")
            .arg(&repo_uni)
            .args(args)
            .status()
            .unwrap()
            .success());
    }

    let out_uni = Command::new(env!("CARGO_BIN_EXE_lunasense"))
        .env("CARGO_TARGET_DIR", &caller_ct)
        .args([
            "blitz",
            "--repo",
            repo_uni.to_str().unwrap(),
            "--no-fast-rmeta",
            "--verify",
            if cfg!(windows) {
                "dir target\\debug >nul"
            } else {
                "test -d target/debug"
            },
            "--response",
            &format!("w_bad={}", p_bad.display()),
            "--response",
            &format!("w_good={}", p_good.display()),
        ])
        .output()
        .unwrap();
    assert!(
        out_uni.status.success(),
        "mixed NFC/NFD + backslash target-dir Pass-2 partial promotion failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_uni.stdout),
        String::from_utf8_lossy(&out_uni.stderr)
    );
    let stdout_uni = String::from_utf8_lossy(&out_uni.stdout);
    assert!(
        stdout_uni.contains("\"promoted_agents\":[\"w_good\"]"),
        "stdout={stdout_uni}"
    );
    assert!(
        stdout_uni.contains("\"isolated_agents\":[\"w_bad\"]"),
        "stdout={stdout_uni}"
    );
    assert_eq!(
        std::fs::read(victim_outside.join("sentinel.txt")).unwrap(),
        b"untouched"
    );

    let _ = std::fs::remove_dir_all(&victim_outside);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn blitz_compact_pack_suffix_list_stdin_multi_agent_stream_and_bidirectional_rmeta_cache() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let base = std::env::temp_dir().join(format!("lunasense_pr11_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let repo = base.join("repo");
    std::fs::create_dir_all(repo.join("src/nested")).unwrap();
    std::fs::create_dir_all(repo.join("src/dup_a")).unwrap();
    std::fs::create_dir_all(repo.join("src/dup_b")).unwrap();

    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"fast_ux_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/nested/engine_core.rs"),
        "pub fn alpha(x: i32) -> i32 {\n    x + 1\n}\n\npub fn beta(x: i32) -> i32 {\n    x * 2\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/dup_a/common.rs"),
        "pub fn ca() -> i32 { 1 }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/dup_b/common.rs"),
        "pub fn cb() -> i32 { 2 }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        "pub mod nested { pub mod engine_core; }\npub mod dup_a { pub mod common; }\npub mod dup_b { pub mod common; }\npub fn entry(v: i32) -> i32 { nested::engine_core::alpha(v) + nested::engine_core::beta(v) }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/main.rs"),
        "fn cli_helper(v: i32) -> i32 {\n    fast_ux_demo::entry(v)\n}\n\nfn main() {\n    println!(\"{} {}\", env!(\"CARGO_PKG_VERSION\"), cli_helper(3));\n}\n",
    )
    .unwrap();

    for args in [
        &["init", "-q", "-b", "main"][..],
        &["config", "user.email", "test@lunasense.dev"][..],
        &["config", "user.name", "Lunasense Test"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "seed fast ux demo"][..],
    ] {
        assert!(Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .status()
            .unwrap()
            .success());
    }

    let bin = env!("CARGO_BIN_EXE_lunasense");

    // 1. `pack --list <unique_suffix> --filter <substr>` resolves `engine_core.rs` -> `src/nested/engine_core.rs`
    let list_out = Command::new(bin)
        .args([
            "pack",
            "--repo",
            repo.to_str().unwrap(),
            "--list",
            "engine_core.rs",
            "--filter",
            "BET",
        ])
        .output()
        .unwrap();
    assert!(
        list_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json = lunasense::JsonVal::parse(&String::from_utf8_lossy(&list_out.stdout)).unwrap();
    assert_eq!(list_json.get_u64("total_symbols"), Some(2));
    assert_eq!(list_json.get_u64("matched_symbols"), Some(1));
    let syms = list_json.get("symbols").unwrap().as_arr().unwrap();
    assert_eq!(
        syms[0].get_str("file_path"),
        Some("src/nested/engine_core.rs")
    );
    assert_eq!(syms[0].get_str("qualified_symbol"), Some("beta"));

    // Ambiguous suffix `common.rs` MUST fail closed with both candidates listed!
    let ambig_out = Command::new(bin)
        .args([
            "pack",
            "--repo",
            repo.to_str().unwrap(),
            "--list",
            "common.rs",
        ])
        .output()
        .unwrap();
    assert!(!ambig_out.status.success());
    let ambig_err = String::from_utf8_lossy(&ambig_out.stderr);
    assert!(
        ambig_err.contains("ambiguous target file suffix")
            && ambig_err.contains("src/dup_a/common.rs")
            && ambig_err.contains("src/dup_b/common.rs"),
        "ambig_err={ambig_err}"
    );

    // Symlink at exact path `evil_link.rs` MUST NOT be masked by `src/nested/evil_link.rs`!
    #[cfg(unix)]
    {
        std::fs::write(repo.join("src/nested/evil_link.rs"), "pub fn ok() {}\n").unwrap();
        std::os::unix::fs::symlink(
            repo.join("src/nested/evil_link.rs"),
            repo.join("evil_link.rs"),
        )
        .unwrap();
        let sym_out = Command::new(bin)
            .args([
                "pack",
                "--repo",
                repo.to_str().unwrap(),
                "--target",
                "w1=evil_link.rs::ok",
            ])
            .output()
            .unwrap();
        assert!(!sym_out.status.success());
        assert!(
            String::from_utf8_lossy(&sym_out.stderr).contains("symlink"),
            "symlink at exact path must fail closed"
        );
        std::fs::remove_file(repo.join("evil_link.rs")).unwrap();
        std::fs::remove_file(repo.join("src/nested/evil_link.rs")).unwrap();
    }

    // 2. `pack --compact` omits `zero_tool_prompt` and cuts JSON payload size by > 45%
    let full_out = Command::new(bin)
        .args([
            "pack",
            "--repo",
            repo.to_str().unwrap(),
            "--target",
            "w1=engine_core.rs::alpha::Add ten",
        ])
        .output()
        .unwrap();
    let compact_out = Command::new(bin)
        .args([
            "pack",
            "--repo",
            repo.to_str().unwrap(),
            "--compact",
            "--target",
            "w1=engine_core.rs::alpha::Add ten",
        ])
        .output()
        .unwrap();
    assert!(full_out.status.success() && compact_out.status.success());
    assert!(compact_out.stdout.len() * 100 < full_out.stdout.len() * 65);
    let compact_val =
        lunasense::JsonVal::parse(&String::from_utf8_lossy(&compact_out.stdout)).unwrap();
    let pkt0 = &compact_val.get("packets").unwrap().as_arr().unwrap()[0];
    assert_eq!(pkt0.get_str("file_path"), Some("src/nested/engine_core.rs"));
    assert_eq!(pkt0.get_str("instruction"), Some("Add ten"));
    assert!(pkt0.get("current_source").is_some());
    assert!(pkt0.get("zero_tool_prompt").is_none());

    // 3. `blitz --stdin` with multi-agent `@agent` headers, embedded `@agent` inside a Rust string
    //    literal (must NOT split patch!), and partial fault isolation (`w_bad` isolated, `w_good` promoted)!
    let raw_stream = r#"
@agent w_good
@replace src/nested/engine_core.rs::alpha {
pub fn alpha(x: i32) -> i32 {
    let _literal_guard = "@agent must_not_hijack_inside_rust_body";
    x + 10
}
}

@agent w_bad
@replace src/nested/engine_core.rs::beta {
pub fn beta(x: i32) -> i32 {
    "type_error_in_beta"
}
}
"#;
    let mut child = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(raw_stream.as_bytes())
        .unwrap();
    let stream_res = child.wait_with_output().unwrap();
    assert!(
        stream_res.status.success(),
        "blitz --stdin failed: stdout={} stderr={}",
        String::from_utf8_lossy(&stream_res.stdout),
        String::from_utf8_lossy(&stream_res.stderr)
    );
    let stream_stdout = String::from_utf8_lossy(&stream_res.stdout);
    assert!(
        stream_stdout.contains("\"promoted_agents\":[\"w_good\"]"),
        "{stream_stdout}"
    );
    assert!(
        stream_stdout.contains("\"isolated_agents\":[\"w_bad\"]"),
        "{stream_stdout}"
    );
    assert!(repo.join(".git/lunasense/libblitz_cached.rmeta").is_file());
    assert!(repo.join(".git/lunasense/blitz_rmeta_cache.tsv").is_file());

    // 4. `src/main.rs`-only edit via `--stdin` hits cached `libblitz_cached.rmeta` (Short-Circuit A),
    //    while STILL catching a real compile error in `src/main.rs` first!
    let bad_main_stream =
        "@replace src/main.rs::cli_helper {\nfn cli_helper(v: i32) -> i32 { \"bad_main\" }\n}\n";
    let mut bad_main_child = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--no-partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    bad_main_child
        .stdin
        .take()
        .unwrap()
        .write_all(bad_main_stream.as_bytes())
        .unwrap();
    assert!(
        !bad_main_child.wait_with_output().unwrap().status.success(),
        "compile error in src/main.rs must still be caught when reusing libblitz_cached.rmeta"
    );

    let good_main_stream = "@replace src/main.rs::cli_helper {\nfn cli_helper(v: i32) -> i32 { fast_ux_demo::entry(v) + 100 }\n}\n";
    let mut good_main_child = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--agent",
            "main_editor",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    good_main_child
        .stdin
        .take()
        .unwrap()
        .write_all(good_main_stream.as_bytes())
        .unwrap();
    let good_main_res = good_main_child.wait_with_output().unwrap();
    assert!(
        good_main_res.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&good_main_res.stdout),
        String::from_utf8_lossy(&good_main_res.stderr)
    );
    assert!(String::from_utf8_lossy(&good_main_res.stdout)
        .contains("\"promoted_agents\":[\"main_editor\"]"));

    // Breaking a public signature in `src/lib.rs` (changing `entry(v: i32)` -> `entry(v: i32, y: i32)`)
    // MUST change `lib.rmeta`, invalidate Short-Circuit B, run `bin_cmd` on `src/main.rs`, and reject!
    let break_sig_stream = "@replace src/lib.rs::entry {\npub fn entry(v: i32, y: i32) -> i32 { nested::engine_core::alpha(v) + nested::engine_core::beta(y) }\n}\n";
    let mut break_sig_child = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--no-partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    break_sig_child
        .stdin
        .take()
        .unwrap()
        .write_all(break_sig_stream.as_bytes())
        .unwrap();
    assert!(
        !break_sig_child.wait_with_output().unwrap().status.success(),
        "breaking public lib signature used by src/main.rs must invalidate bin short-circuit and fail"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn devin_pr12_regressions_pkg_rename_external_include_unicode_eof_partial_stdin_and_compact_instruction(
) {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let base = std::env::temp_dir().join(format!(
        "lunasense_pr12_devin_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let repo = base.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();

    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        "pub fn run(x: i32) -> i32 {\n    x + 1\n}\n\npub fn side(x: i32) -> i32 {\n    x * 3\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/main.rs"),
        "fn main() {\n    println!(\"{}\", demo_pkg::run(5));\n}\n",
    )
    .unwrap();

    let git_run = |dir: &std::path::Path, args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(dir)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@lunasense.dev")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@lunasense.dev")
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {:?} failed", args);
    };
    git_run(&repo, &["init", "-q", "-b", "main"]);
    git_run(&repo, &["config", "user.email", "test@lunasense.dev"]);
    git_run(&repo, &["config", "user.name", "Lunasense Test"]);
    git_run(&repo, &["add", "."]);
    git_run(&repo, &["commit", "-q", "-m", "seed demo_pkg"]);

    let bin = env!("CARGO_BIN_EXE_lunasense");

    // (A) Thread #7: MCP `space_pack` with `compact: true` MUST preserve `instruction` while omitting `zero_tool_prompt`.
    let space = std::sync::Arc::new(
        lunasense::AgentGitSpace::open_or_init(&repo, "HEAD").expect("open_or_init"),
    );
    let server = lunasense::McpServer::new(space, None);
    let mcp_pack_raw = server
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"space_pack","arguments":{"compact":true,"targets":[{"agent_id":"w_mcp","file_path":"lib.rs","symbol":"run","instruction":"Preserve MCP compact task instruction"}]}}}"#,
        )
        .expect("mcp space_pack");
    let mcp_pack_rpc = lunasense::JsonVal::parse(&mcp_pack_raw).unwrap();
    let mcp_pack_text = mcp_pack_rpc
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(lunasense::JsonVal::as_arr)
        .and_then(|a| a.first())
        .and_then(|c| c.get_str("text"))
        .expect("mcp content text");
    let mcp_pack_json = lunasense::JsonVal::parse(mcp_pack_text).unwrap();
    let mcp_pkt0 = &mcp_pack_json.get("packets").unwrap().as_arr().unwrap()[0];
    assert_eq!(
        mcp_pkt0.get_str("instruction"),
        Some("Preserve MCP compact task instruction")
    );
    assert!(mcp_pkt0.get("zero_tool_prompt").is_none());

    // (B) Thread #6: `blitz --stdin --partial` with unclosed `{` in final `@agent bad_tail` MUST still promote `@agent good_head`,
    //     and MCP `space_blitz` with unclosed `{` in first `@agent bad_head` MUST still promote `@agent good_tail`!
    //     Also exercises Thread #3 (invoking `blitz --repo` from outside `repo`, `current_dir(&base)`).
    let partial_stdin = "@agent good_head\n@replace src/lib.rs::run {\npub fn run(x: i32) -> i32 {\n    let env設定 = 10;\n    x + env設定\n}\n}\n\n@agent bad_tail\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 {\n    x * 4\n";
    let mut c1 = Command::new(bin)
        .current_dir(&base)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c1.stdin
        .take()
        .unwrap()
        .write_all(partial_stdin.as_bytes())
        .unwrap();
    let r1 = c1.wait_with_output().unwrap();
    assert!(
        r1.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&r1.stdout),
        String::from_utf8_lossy(&r1.stderr)
    );
    let r1_json = lunasense::JsonVal::parse(&String::from_utf8_lossy(&r1.stdout)).unwrap();
    assert_eq!(r1_json.get_bool("ok"), Some(true));
    assert!(String::from_utf8_lossy(&r1.stdout).contains("\"promoted_agents\":[\"good_head\"]"));
    assert!(String::from_utf8_lossy(&r1.stdout).contains("\"isolated_agents\":[\"bad_tail\"]"));

    // MCP `space_blitz` `raw_stream` where FIRST `@agent bad_head` has unclosed `{` and SECOND `@agent good_tail` is valid:
    let mcp_blitz_raw = server
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"space_blitz","arguments":{"partial":true,"fast_rmeta":true,"sync_worktree":true,"raw_stream":"@agent bad_head\n@replace src/lib.rs::run {\npub fn run(x: i32) -> i32 {\n    x + 99\n\n@agent good_tail\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 {\n    x * 7\n}\n}\n"}}}"#,
        )
        .expect("mcp space_blitz");
    assert!(
        mcp_blitz_raw.contains(r#"\"promoted_agents\":[\"good_tail\"]"#)
            && mcp_blitz_raw.contains(r#"\"isolated_agents\":[\"bad_head\"]"#),
        "mcp_blitz_raw={mcp_blitz_raw}"
    );

    // (C) Thread #4 & #5: `@new_file` ending abruptly with `include!(` at EOF alongside Japanese identifier patch
    //     MUST NOT panic in lexical scanner; `--partial` isolates `trunc_inc` and promotes `jp_ok`!
    let eof_include_stream = "@agent jp_ok\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 {\n    let env = 2;\n    let 設定 = 5;\n    x * (env + 設定)\n}\n}\n\n@agent trunc_inc\n@file_header src/lib.rs {\npub mod broken_gen;\n}\n@new_file src/broken_gen.rs {\ninclude!(\n}\n";
    let mut c2 = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c2.stdin
        .take()
        .unwrap()
        .write_all(eof_include_stream.as_bytes())
        .unwrap();
    let r2 = c2.wait_with_output().unwrap();
    assert!(
        r2.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&r2.stdout),
        String::from_utf8_lossy(&r2.stderr)
    );
    let r2_out = String::from_utf8_lossy(&r2.stdout);
    assert!(
        r2_out.contains("\"promoted_agents\":[\"jp_ok\"]")
            && r2_out.contains("\"isolated_agents\":[\"trunc_inc\"]"),
        "r2_out={r2_out}"
    );

    // (D) Thread #1: Renaming `[package] name` in `Cargo.toml` (`demo_pkg` -> `demo_pkg_cli`) while `src/main.rs`
    //     still calls `demo_pkg::run(5)` MUST invalidate Short-Circuit B (`bin_context_digest` mismatch) even on a
    //     signature-preserving `src/lib.rs` edit, causing `rustc src/main.rs` to run and reject!
    assert!(repo.join(".git/lunasense/libblitz_cached.rmeta").is_file());
    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo_pkg_cli\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    )
    .unwrap();
    git_run(&repo, &["add", "Cargo.toml"]);
    git_run(
        &repo,
        &["commit", "-q", "-m", "rename package to demo_pkg_cli"],
    );

    let same_sig_lib_patch =
        "@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 {\n    x * 9\n}\n}\n";
    let mut c3 = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--no-partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c3.stdin
        .take()
        .unwrap()
        .write_all(same_sig_lib_patch.as_bytes())
        .unwrap();
    let r3 = c3.wait_with_output().unwrap();
    assert!(
        !r3.status.success(),
        "package rename without updating main.rs extern path MUST fail bin check! stdout={} stderr={}",
        String::from_utf8_lossy(&r3.stdout),
        String::from_utf8_lossy(&r3.stderr)
    );

    // Fix `main.rs` to use `demo_pkg_cli`, then test Thread #2 (external absolute `include!` file mutation)!
    let ext_dir = base.join("ext_out");
    std::fs::create_dir_all(&ext_dir).unwrap();
    let ext_api = ext_dir.join("api.rs");
    std::fs::write(&ext_api, "pub fn generated_ext_api() -> i32 { 77 }\n").unwrap();
    let ext_api_slash = ext_api.to_string_lossy().replace('\\', "/");

    std::fs::write(
        repo.join("src/lib.rs"),
        format!(
            "include!(\"{ext_api_slash}\");\npub fn run(x: i32) -> i32 {{ x + generated_ext_api() }}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        repo.join("src/main.rs"),
        "fn helper() -> i32 { demo_pkg_cli::generated_ext_api() }\nfn main() { println!(\"{} {}\", demo_pkg_cli::run(1), helper()); }\n",
    )
    .unwrap();
    git_run(&repo, &["add", "."]);
    git_run(&repo, &["commit", "-q", "-m", "use external include"]);

    // Seed run with valid external `api.rs`:
    let main_ok_patch =
        "@replace src/main.rs::helper {\nfn helper() -> i32 { demo_pkg_cli::generated_ext_api() + 1 }\n}\n";
    let mut c4 = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--no-partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c4.stdin
        .take()
        .unwrap()
        .write_all(main_ok_patch.as_bytes())
        .unwrap();
    assert!(c4.wait_with_output().unwrap().status.success());

    // Now delete `generated_ext_api` from external `api.rs` and edit ONLY `src/main.rs`:
    // Short-Circuit A MUST NOT reuse stale `libblitz_cached.rmeta` because `include!("<abs>")` is outside tracked files!
    std::fs::write(&ext_api, "pub fn replacement_only() -> i32 { 0 }\n").unwrap();
    let main_stale_patch =
        "@replace src/main.rs::helper {\nfn helper() -> i32 { demo_pkg_cli::generated_ext_api() + 2 }\n}\n";
    let mut c5 = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--no-partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c5.stdin
        .take()
        .unwrap()
        .write_all(main_stale_patch.as_bytes())
        .unwrap();
    let r5 = c5.wait_with_output().unwrap();
    assert!(
        !r5.status.success(),
        "external include! change MUST recompile lib.rs and fail! stdout={} stderr={}",
        String::from_utf8_lossy(&r5.stdout),
        String::from_utf8_lossy(&r5.stderr)
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn devin_pr12_round2_comment_example_backslash_lf_and_doc_include_str_regressions() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let base = std::env::temp_dir().join(format!(
        "lunasense_pr12_r2_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let repo = base.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();

    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"r2_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    )
    .unwrap();
    std::fs::write(repo.join("README.md"), "# R2 Demo Crate\n").unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        "pub fn run(x: i32) -> i32 {\n    x + 1\n}\n\npub fn side(x: i32) -> i32 {\n    x * 2\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/main.rs"),
        "#![doc = include_str!(\"../README.md\")]\nfn main() {\n    println!(\"{}\", r2_demo::run(1));\n}\n",
    )
    .unwrap();

    let git_run = |dir: &std::path::Path, args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(dir)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@lunasense.dev")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@lunasense.dev")
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {:?} failed", args);
    };
    git_run(&repo, &["init", "-q", "-b", "main"]);
    git_run(&repo, &["config", "user.email", "test@lunasense.dev"]);
    git_run(&repo, &["config", "user.name", "Lunasense Test"]);
    git_run(&repo, &["add", "."]);
    git_run(&repo, &["commit", "-q", "-m", "seed r2 demo"]);

    let bin = env!("CARGO_BIN_EXE_lunasense");

    // 1. Round-2 Thread #1: Unclosed `@agent bad_outer` containing `@agent example` + valid `@replace src/lib.rs::side`
    //    inside block comment, raw string, and multiline string MUST NOT commit the example `side` replacement!
    let r2_t1_stream = "@agent bad_outer\n@replace src/lib.rs::run {\npub fn run(x: i32) -> i32 {\n    /*\n@agent comment_example\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 { 99991 }\n}\n    */\n    let _raw_ex = r#\"\n@agent raw_example\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 { 99992 }\n}\n\"#;\n    let _str_ex = \"\n@agent str_example\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 { 99993 }\n}\n\";\n    x + 5\n\n@agent real_good\n@replace src/lib.rs::run {\npub fn run(x: i32) -> i32 {\n    x + 100\n}\n}\n";
    let mut c1 = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c1.stdin
        .take()
        .unwrap()
        .write_all(r2_t1_stream.as_bytes())
        .unwrap();
    let res1 = c1.wait_with_output().unwrap();
    assert!(res1.status.success());
    let out1 = String::from_utf8_lossy(&res1.stdout);
    assert!(
        out1.contains("\"promoted_agents\":[\"real_good\"]")
            && out1.contains("\"isolated_agents\":[\"bad_outer\"]"),
        "out1={out1}"
    );
    let lib_after_t1 = std::fs::read_to_string(repo.join("src/lib.rs")).unwrap();
    assert!(
        lib_after_t1.contains("x * 2") && !lib_after_t1.contains("9999"),
        "example patches inside comments/strings MUST NOT be committed: {lib_after_t1}"
    );

    // 2. Round-2 Thread #3: Unclosed patch whose string ends in `\` + LF right before `@agent good_bs`
    //    MUST NOT skip the LF or drop `@agent good_bs`!
    let r2_t3_stream = "@agent bad_bs\n@replace src/lib.rs::run {\npub fn run(x: i32) -> i32 {\n    let _s = \"abc\\\n@agent good_bs\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 {\n    x * 50\n}\n}\n";
    let mut c2 = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c2.stdin
        .take()
        .unwrap()
        .write_all(r2_t3_stream.as_bytes())
        .unwrap();
    let res2 = c2.wait_with_output().unwrap();
    assert!(res2.status.success());
    let out2 = String::from_utf8_lossy(&res2.stdout);
    assert!(
        out2.contains("\"promoted_agents\":[\"good_bs\"]")
            && out2.contains("\"isolated_agents\":[\"bad_bs\"]"),
        "out2={out2}"
    );
    assert!(std::fs::read_to_string(repo.join("src/lib.rs"))
        .unwrap()
        .contains("x * 50"));

    // 2b. Round-3 Thread #1: `broken` (missing `}`) with `\` line-continued closed string containing `@agent example`
    //     + `@replace src/lib.rs::side`, followed by `@agent good_mid`, followed by `@agent broken_tail` (unterminated string at EOF):
    //     ONLY `good_mid` may be promoted, `broken` & `broken_tail` isolated, and `example` MUST NOT touch `side`!
    let r3_t1_stream = "@agent broken\n@replace src/lib.rs::run {\npub fn run(x: i32) -> i32 {\n    let _doc = \"\\\n@agent example\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 { 77777 }\n}\n\";\n    x + 1\n\n@agent good_mid\n@replace src/lib.rs::run {\npub fn run(x: i32) -> i32 {\n    x + 321\n}\n}\n\n@agent broken_tail\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 {\n    let _u = \"unterminated_eof\n";
    let mut c2b = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c2b.stdin
        .take()
        .unwrap()
        .write_all(r3_t1_stream.as_bytes())
        .unwrap();
    let res2b = c2b.wait_with_output().unwrap();
    assert!(res2b.status.success());
    let out2b = String::from_utf8_lossy(&res2b.stdout);
    assert!(
        out2b.contains("\"promoted_agents\":[\"good_mid\"]")
            && out2b.contains("\"isolated_agents\":[\"broken\",\"broken_tail\"]"),
        "out2b={out2b}"
    );
    let lib_after_r3_t1 = std::fs::read_to_string(repo.join("src/lib.rs")).unwrap();
    assert!(
        lib_after_r3_t1.contains("x + 321")
            && lib_after_r3_t1.contains("x * 50")
            && !lib_after_r3_t1.contains("77777"),
        "lib_after_r3_t1={lib_after_r3_t1}"
    );

    // 2c. Round-3 Thread #2: `broken_raw` truncated at `let s = r#"`, followed by `@agent good_raw` returning `r#"ok"#`:
    //     `good_raw` MUST NOT be swallowed by `broken_raw`'s unclosed `r#"`!
    let r3_t2_stream = "@agent broken_raw\n@replace src/lib.rs::run {\npub fn run(x: i32) -> i32 {\n    let _s = r#\"\n@agent good_raw\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 {\n    let _tag = r#\"ok\"#;\n    x * 70 + _tag.len() as i32\n}\n}\n";
    let mut c2c = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c2c.stdin
        .take()
        .unwrap()
        .write_all(r3_t2_stream.as_bytes())
        .unwrap();
    let res2c = c2c.wait_with_output().unwrap();
    assert!(res2c.status.success());
    let out2c = String::from_utf8_lossy(&res2c.stdout);
    assert!(
        out2c.contains("\"promoted_agents\":[\"good_raw\"]")
            && out2c.contains("\"isolated_agents\":[\"broken_raw\"]"),
        "out2c={out2c}"
    );
    assert!(std::fs::read_to_string(repo.join("src/lib.rs"))
        .unwrap()
        .contains("x * 70"));

    // 2d. Round-4 (`59cde4c1_0002`): `broken_prose_q` truncated at `let s = "`, followed by `@agent good_prose_q`
    //     emitting a quote-free `@replace` and trailing prose `Patch "ready".`: `good_prose_q` MUST be promoted!
    let r4_prose_stream = "@agent broken_prose_q\n@replace src/lib.rs::run {\npub fn run(x: i32) -> i32 {\n    let _s = \"\n@agent good_prose_q\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 {\n    x * 91\n}\n}\nPatch \"ready\".\n";
    let mut c2d = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c2d.stdin
        .take()
        .unwrap()
        .write_all(r4_prose_stream.as_bytes())
        .unwrap();
    let res2d = c2d.wait_with_output().unwrap();
    assert!(res2d.status.success());
    let out2d = String::from_utf8_lossy(&res2d.stdout);
    assert!(
        out2d.contains("\"promoted_agents\":[\"good_prose_q\"]")
            && out2d.contains("\"isolated_agents\":[\"broken_prose_q\"]"),
        "out2d={out2d}"
    );
    assert!(std::fs::read_to_string(repo.join("src/lib.rs"))
        .unwrap()
        .contains("x * 91"));

    // 2e. Round-5 (`2eeadccc_0002`): `@agent docs` adding `@new_file src/template.rs` with a closed raw string
    //     containing `@agent sample` + `@replace src/lib.rs::side` + directive-less `@agent notes` MUST create
    //     `src/template.rs` under `docs` and MUST NOT modify `src/lib.rs::side`!
    let r5_docs_stream = "@agent docs\n@new_file src/template.rs {\npub const TEMPLATE: &str = r#\"\n@agent sample\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 { 99 }\n}\n@agent notes\n\"#;\n}\n";
    let mut c2e = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c2e.stdin
        .take()
        .unwrap()
        .write_all(r5_docs_stream.as_bytes())
        .unwrap();
    let res2e = c2e.wait_with_output().unwrap();
    assert!(res2e.status.success());
    let out2e = String::from_utf8_lossy(&res2e.stdout);
    assert!(
        out2e.contains("\"promoted_agents\":[\"docs\"]")
            && out2e.contains("\"isolated_agents\":[]"),
        "out2e={out2e}"
    );
    assert!(repo.join("src/template.rs").is_file());
    assert!(std::fs::read_to_string(repo.join("src/lib.rs"))
        .unwrap()
        .contains("x * 91"));

    // 2f. Round-6 (`6debf6a6_0002`, `_0003`, `_0004`):
    //     - `@agent docs_blk` adding `@new_file src/doc_blk.rs` with `/* @agent sample ... // end of example */`
    //     - `@agent broken_q2` (`let s = "`) + `@agent good_q2` (`Use ";" as the separator.`) + `@agent tail_q2` (`// The "ready" state`)
    let r6_stream = "@agent docs_blk\n@new_file src/doc_blk.rs {\n/*\n@agent sample\n@replace src/lib.rs::side { pub fn side(x: i32) -> i32 { 99999 } }\n// end of example */\npub fn doc_blk() -> i32 { 7 }\n}\n\n@agent broken_q2\n@replace src/lib.rs::run {\npub fn run(x: i32) -> i32 {\n    let _s = \"\n@agent good_q2\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 {\n    x * 93\n}\n}\nUse \";\" as the separator.\n@agent tail_q2\n// The \"ready\" state is now the default\n@insert_after src/lib.rs::side {\npub fn tail_added() -> i32 {\n    11\n}\n}\n";
    let mut c2f = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c2f.stdin
        .take()
        .unwrap()
        .write_all(r6_stream.as_bytes())
        .unwrap();
    let res2f = c2f.wait_with_output().unwrap();
    assert!(res2f.status.success());
    let out2f = String::from_utf8_lossy(&res2f.stdout);
    assert!(
        out2f.contains("\"promoted_agents\":[\"docs_blk\",\"good_q2\",\"tail_q2\"]")
            && out2f.contains("\"isolated_agents\":[\"broken_q2\"]"),
        "out2f={out2f}"
    );
    assert!(std::fs::read_to_string(repo.join("src/lib.rs"))
        .unwrap()
        .contains("x * 93"));
    assert!(repo.join("src/doc_blk.rs").is_file());
    assert!(std::fs::read_to_string(repo.join("src/lib.rs"))
        .unwrap()
        .contains("fn tail_added()"));

    // 2g. Round-9 (`59232869_0001` / T11+T18 combined E2E):
    //     - `broken_r9` contains a closed example string with `@agent example` (`x * 99999`) AND an unclosed string `let _u = "`
    //     - `good_r9` updates `src/lib.rs::side` cleanly to `x * 97`
    //     - `broken_tail_r9` opens `let x = "` right before EOF!
    //     Under `--partial`, ONLY `good_r9` may be promoted (`example` must NEVER be committed!).
    let r9_stream = "@agent broken_r9\n@replace src/lib.rs::run {\npub fn run(x: i32) -> i32 {\n    let _ex = \"\\\n@agent example\n@replace src/lib.rs::tail_added {\npub fn tail_added() -> i32 { 99999 }\n}\n\";\n    let _u = \"\n@agent good_r9\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 {\n    x * 97\n}\n}\n@agent broken_tail_r9\n@replace src/lib.rs::tail_added {\npub fn tail_added() -> i32 {\n    let x = \"";
    let mut c2g = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c2g.stdin
        .take()
        .unwrap()
        .write_all(r9_stream.as_bytes())
        .unwrap();
    let res2g = c2g.wait_with_output().unwrap();
    assert!(res2g.status.success());
    let out2g = String::from_utf8_lossy(&res2g.stdout);
    assert!(
        out2g.contains("\"promoted_agents\":[\"good_r9\"]")
            && out2g.contains("\"isolated_agents\":[\"broken_r9\",\"broken_tail_r9\"]"),
        "out2g={out2g}"
    );
    let lib_after_r9 = std::fs::read_to_string(repo.join("src/lib.rs")).unwrap();
    assert!(lib_after_r9.contains("x * 97"), "lib={lib_after_r9}");
    assert!(
        !lib_after_r9.contains("99999"),
        "illustrative @agent example must never be committed! lib={lib_after_r9}"
    );

    // 2h. Round-10 (`7f74cbf0_0001` & `7f74cbf0_0002` E2E):
    //     - `broken_r10` closes a multi-line string containing `@agent sample_expr` with `" + "unterminated`
    //       and also contains a hashless raw string `r"...\n@agent sample_jp\nC:\設定\パス\"`
    //     - `good_r10` updates `src/lib.rs::side` cleanly to `x * 101`
    let r10_stream = "@agent broken_r10\n@replace src/lib.rs::run {\npub fn run(x: i32) -> i32 {\n    let _p = r\"\n@agent sample_jp\n@replace src/lib.rs::tail_added { pub fn tail_added() -> i32 { 77777 } }\nC:\\設定\\パス\\\";\n    let _s = String::new() + \"\n@agent sample_expr\n@replace src/lib.rs::tail_added { pub fn tail_added() -> i32 { 88888 } }\n\" + \"unclosed_rhs\n@agent good_r10\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 {\n    x * 101\n}\n}\n";
    let mut c2h = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c2h.stdin
        .take()
        .unwrap()
        .write_all(r10_stream.as_bytes())
        .unwrap();
    let res2h = c2h.wait_with_output().unwrap();
    assert!(res2h.status.success());
    let out2h = String::from_utf8_lossy(&res2h.stdout);
    assert!(
        out2h.contains("\"promoted_agents\":[\"good_r10\"]")
            && out2h.contains("\"isolated_agents\":[\"broken_r10\"]"),
        "out2h={out2h}"
    );
    let lib_after_r10 = std::fs::read_to_string(repo.join("src/lib.rs")).unwrap();
    assert!(lib_after_r10.contains("x * 101"), "lib={lib_after_r10}");
    assert!(
        !lib_after_r10.contains("77777") && !lib_after_r10.contains("88888"),
        "sample_jp / sample_expr must never be committed! lib={lib_after_r10}"
    );

    // 2i. Round-12 (`59586bae_0002` / T19 & `59586bae_0003` / T20 E2E):
    let r12_stream = "@agent docs_r12\n@new_file src/docs_r12.rs {\npub const EXAMPLE: (&str, &str) = (\n    \"\n@agent sample\n@new_file src/sample_evil.rs { pub fn sample() {} }\nDone!\n\", \"//\",\n);\npub fn is_comment_prefix(s: &str) -> bool {\n    s == \"\n@agent sample2\n@new_file src/sample_evil2.rs { pub fn sample2() {} }\n\" || *\"\n@agent sample3\n@new_file src/sample_evil3.rs { pub fn sample3() {} }\n\" == *\"//\"\n}\n}\n";
    let mut c2i = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c2i.stdin
        .take()
        .unwrap()
        .write_all(r12_stream.as_bytes())
        .unwrap();
    let res2i = c2i.wait_with_output().unwrap();
    assert!(res2i.status.success());
    let out2i = String::from_utf8_lossy(&res2i.stdout);
    assert!(
        out2i.contains("\"promoted_agents\":[\"docs_r12\"]")
            && out2i.contains("\"isolated_agents\":[]"),
        "out2i={out2i}"
    );
    assert!(repo.join("src/docs_r12.rs").is_file());
    assert!(!repo.join("src/sample_evil.rs").exists());
    assert!(!repo.join("src/sample_evil2.rs").exists());
    assert!(!repo.join("src/sample_evil3.rs").exists());

    // 2j. Round-13 (`a770d202_0002` E2E): `broken_r13` with unclosed quote followed by `good_r13`
    //     having a valid `@replace` and a trailing `Note:\n"` supplementary heading + lone quote:
    let r13_stream = "@agent broken_r13\n@replace src/lib.rs::run {\npub fn run(x: i32) -> i32 {\n    let _s = \"\n@agent good_r13\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 {\n    x * 103\n}\n}\nNote:\n\"\n";
    let mut c2j = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c2j.stdin
        .take()
        .unwrap()
        .write_all(r13_stream.as_bytes())
        .unwrap();
    let res2j = c2j.wait_with_output().unwrap();
    assert!(res2j.status.success());
    let out2j = String::from_utf8_lossy(&res2j.stdout);
    assert!(
        out2j.contains("\"promoted_agents\":[\"good_r13\"]")
            && out2j.contains("\"isolated_agents\":[\"broken_r13\"]"),
        "out2j={out2j}"
    );
    assert!(std::fs::read_to_string(repo.join("src/lib.rs"))
        .unwrap()
        .contains("x * 103"));

    // 2k. Round-14 comprehensive E2E across T13, T15, T18, T19, T20:
    //     - `docs_r14` creates `src/docs_r14.rs` containing multi-sample `/* ... // ここまで */`,
    //       `", " //",`, and `*"..." == *"x //"` without splitting out any fake `@agent`
    //     - `broken_r14` leaves an unclosed quote
    //     - `good_r14` updates `src/lib.rs::side` to `x * 107` with Japanese prose `設定 ".env"を更新`
    //     - `broken_tail_r14` opens `@new_file src/tail_r14.rs { pub fn ok() {} "` at depth 1
    let r14_stream = "@agent docs_r14\n@new_file src/docs_r14.rs {\n/*\n@agent sample_blk1\n@new_file src/evil_blk1.rs { pub fn e1() {} }\n@agent sample_blk2\n@replace src/lib.rs::side {\n    pub fn side(x: i32) -> i32 {\n// ここまで */\npub const EX: (&str, &str) = (\n    \"\n@agent sample_tup\n@new_file src/evil_tup.rs { pub fn e2() {} }\nDone!\n\",\n    // second element\n    \" //\",\n);\npub fn cmp_deref() -> bool {\n    *\"\n@agent sample_cmp\n@new_file src/evil_cmp.rs { pub fn e3() {} }\n\" == /* multi\n    // cmt */ *\"x //\"\n}\n}\n@agent broken_r14\n@new_file src/broken_r14.rs {\npub const A: &str = \"\n@agent good_r14\n@replace src/lib.rs::side {\npub fn side(x: i32) -> i32 {\n    x * 107\n}\n}\n設定ファイル \".env\" ({}) を更新しました。\n@agent broken_tail_r14\n@new_file src/tail_r14.rs {\n    pub fn ok() {}\n    \"\n}\n";
    let mut c2k = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c2k.stdin
        .take()
        .unwrap()
        .write_all(r14_stream.as_bytes())
        .unwrap();
    let res2k = c2k.wait_with_output().unwrap();
    assert!(res2k.status.success());
    let out2k = String::from_utf8_lossy(&res2k.stdout);
    assert!(
        out2k.contains("\"promoted_agents\":[\"docs_r14\",\"good_r14\"]")
            && out2k.contains("\"isolated_agents\":[\"broken_r14\",\"broken_tail_r14\"]"),
        "out2k={out2k}"
    );
    assert!(repo.join("src/docs_r14.rs").is_file());
    assert!(!repo.join("src/evil_blk1.rs").exists());
    assert!(!repo.join("src/evil_tup.rs").exists());
    assert!(!repo.join("src/evil_cmp.rs").exists());
    assert!(!repo.join("src/tail_r14.rs").exists());
    assert!(std::fs::read_to_string(repo.join("src/lib.rs"))
        .unwrap()
        .contains("x * 107"));

    // 3. Round-2 Thread #2: Rename `README.md` referenced by `#![doc = include_str!("../README.md")]` in `src/main.rs`,
    //    then run `blitz --fast-rmeta --no-partial` adding an unrelated file (`src/lib.rs` and `src/main.rs` unchanged).
    //    `is_self_contained_bin_root` MUST see `include_str` inside the inner attribute, re-run `rustc src/main.rs`, and reject!
    git_run(&repo, &["mv", "README.md", "README_OLD.md"]);
    git_run(&repo, &["commit", "-q", "-m", "rename README.md"]);

    let r2_t2_stream = "@new_file notes/extra.txt {\nhello\n}\n";
    let mut c3 = Command::new(bin)
        .args([
            "blitz",
            "--repo",
            repo.to_str().unwrap(),
            "--stdin",
            "--no-partial",
            "--fast-rmeta",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c3.stdin
        .take()
        .unwrap()
        .write_all(r2_t2_stream.as_bytes())
        .unwrap();
    let res3 = c3.wait_with_output().unwrap();
    assert!(
        !res3.status.success(),
        "deleted doc include_str! target in src/main.rs MUST fail bin check! stdout={} stderr={}",
        String::from_utf8_lossy(&res3.stdout),
        String::from_utf8_lossy(&res3.stderr)
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn dynamic_thinking_mtp_quarantines_14_module_systemic_bug_via_blast_and_pattern_hash() {
    use lunasense::{
        analyze_counterfactual_what_if, AdaptiveMtpController, CounterfactualWorkspace,
        EpochFilter, GateConfig, GateDecision, GraftedDraftTree, HypotheticalChange,
        LunasenseEngine, MtpControlRegime, MtpGraftConfig, MtpLookaheadBranch, SpanMeta,
        SwarmConfig, SwarmCoordinator, Tokenizer, VerificationTier, WhatIfConfig,
        GRAFT_ORIGIN_HEALED_LOOKAHEAD, GRAFT_ORIGIN_NEURAL_MTP, GRAFT_ORIGIN_SUFFIX_ARENA,
    };

    let mut ws_files: Vec<(String, String)> = Vec::new();
    let mut span_docs: Vec<String> = Vec::new();

    ws_files.push((
        "src/core_pool.rs".to_string(),
        "pub struct RingSlotPool { pub cap: usize, pub len: usize }\npub fn acquire_slot_unchecked(pool: &mut RingSlotPool, req_idx: usize) -> bool { req_idx <= pool.cap }\n".to_string(),
    ));
    for m in 0..14 {
        let code = format!(
            "use crate::core_pool::{{acquire_slot_unchecked, RingSlotPool}};\npub fn dispatch_worker_{m}(pool: &mut RingSlotPool, req_idx: usize) -> bool {{\n    if req_idx <= pool.cap && acquire_slot_unchecked(pool, req_idx) {{\n        true\n    }} else {{\n        false\n    }}\n}}\n"
        );
        span_docs.push(code.clone());
        ws_files.push((format!("src/worker_{m}.rs"), code));
    }

    let docs: Vec<(&str, SpanMeta)> = span_docs
        .iter()
        .enumerate()
        .map(|(i, s)| {
            (
                s.as_str(),
                SpanMeta::new(
                    ((i + 1) * 2) as u64,
                    1,
                    i64::MAX,
                    VerificationTier::Verified,
                ),
            )
        })
        .collect();

    let engine = LunasenseEngine::from_texts(&docs, GateConfig::default());
    let filter = EpochFilter::new(1);

    let pfx = "    if req_idx ";
    let dec_ja = engine.draft_for_prefix(
        "高負荷時に境界パニックとデッドロックが起きる大規模バグの原因を特定して修正して",
        pfx,
        &filter,
    );
    assert_eq!(
        dec_ja,
        GateDecision::Passthrough {
            reason: "bug_investigation_quarantine"
        }
    );
    let dec_en = engine.draft_for_prefix(
        "Investigate the cross-module off-by-one bug across all 14 workers",
        pfx,
        &filter,
    );
    assert_eq!(
        dec_en,
        GateDecision::Passthrough {
            reason: "bug_investigation_quarantine"
        }
    );

    let ws = CounterfactualWorkspace::from_source_files(&ws_files, &[]);
    let blast = analyze_counterfactual_what_if(
        &ws,
        &HypotheticalChange::MutateSymbolSignature {
            symbol: "src/core_pool.rs::acquire_slot_unchecked".to_string(),
            new_signature:
                "pub fn acquire_slot_checked(pool: &mut RingSlotPool, req_idx: usize) -> bool"
                    .to_string(),
            added_constraints: vec![],
        },
        &WhatIfConfig::default(),
    );
    assert!(blast.affected_files.len() >= 14);

    let mut ctrl = AdaptiveMtpController::with_blast_report(&blast, false);
    let pfx_toks = engine.tokenizer().encode(pfx);
    let mtp_fix = engine.tokenizer().encode("< pool.cap");
    let branch = MtpLookaheadBranch::new(&mtp_fix[..mtp_fix.len().min(4)], 52_000);
    let mut tree = GraftedDraftTree::empty();

    let step = engine.graft_for_prefix_adaptive(
        "Update worker slot check",
        pfx,
        &pfx_toks,
        &[branch],
        &filter,
        None,
        &mut ctrl,
        Some(2.2),
        &mut tree,
    );
    assert_eq!(step.regime, MtpControlRegime::SuspectQuarantine);
    assert!(!step.allow_corpus_push_draft);
    assert!(
        tree.active_nodes()
            .iter()
            .all(|n| n.origin == GRAFT_ORIGIN_NEURAL_MTP),
        "high blast-radius quarantine must block 100% of buggy corpus suffix/lookahead nodes"
    );

    let long_pfx = "    if req_idx <= pool.cap ";
    let long_pfx_toks = engine.tokenizer().encode(long_pfx);
    let swarm = SwarmCoordinator::from_sharded_texts(&docs, 4, SwarmConfig::default());
    let hit_before_conflict =
        swarm.probe_quorum("Implement worker dispatch check", "worker", long_pfx, 1);
    assert!(
        matches!(hit_before_conflict, GateDecision::Fire { .. }),
        "expected Fire before conflict quarantine, got {hit_before_conflict:?}"
    );

    swarm.record_feedback(2, false, true, None);
    let hit_after_conflict =
        swarm.probe_quorum("Implement worker dispatch check", "worker", long_pfx, 1);
    assert_eq!(
        hit_after_conflict,
        GateDecision::Passthrough {
            reason: "suspect_pattern_quarantined"
        }
    );

    let bb = swarm.blackboard().read().unwrap();
    let mut tree2 = GraftedDraftTree::empty();
    engine.graft_for_prefix(
        "Implement worker dispatch check",
        &long_pfx_toks,
        &[branch],
        &filter,
        Some(&*bb),
        &MtpGraftConfig::default(),
        &mut tree2,
    );
    assert!(
        !tree2.active_nodes().iter().any(|n| {
            n.origin == GRAFT_ORIGIN_SUFFIX_ARENA || n.origin == GRAFT_ORIGIN_HEALED_LOOKAHEAD
        }),
        "pattern-hash anti-pheromone must suppress all 13 duplicate copies across spans"
    );
}

#[test]
fn dynamic_thinking_mtp_handles_thinking_pivots_ood_novelty_and_ewma_recovery() {
    use lunasense::{
        AdaptiveMtpController, EpochFilter, GateConfig, GateDecision, GraftedDraftTree,
        LunasenseEngine, MtpControlRegime, MtpLookaheadBranch, SpanMeta, Tokenizer,
    };

    let corpus = [
        (
            "pub fn build_packet_header(seq: u64, crc: u32, flags: u8) -> PacketHeader {\n    PacketHeader { seq, crc, flags }\n}\n",
            SpanMeta::active_verified(1),
        ),
        (
            "pub fn build_packet_header(seq: u64, crc: u32, flags: u8) -> PacketHeader {\n    PacketHeader { seq, crc, flags }\n}\n",
            SpanMeta::active_verified(2),
        ),
    ];
    let engine = LunasenseEngine::from_texts(&corpus, GateConfig::default());
    let filter = EpochFilter::new(0);
    let mut ctrl = AdaptiveMtpController::new();
    let mut tree = GraftedDraftTree::empty();

    let think_pfx = "<think>\nFirst check seq ordering. Wait, what if seq wraps around u64::MAX?";
    let think_toks = engine.tokenizer().encode(think_pfx);
    let dummy_mtp = [MtpLookaheadBranch::new(&[1, 2, 3, 4], 55_000)];

    let dec_think = engine.draft_for_prefix("Implement packet builder", think_pfx, &filter);
    assert_eq!(
        dec_think,
        GateDecision::Passthrough {
            reason: "active_thinking_block"
        }
    );

    let step_pivot = engine.graft_for_prefix_adaptive(
        "Implement packet builder",
        think_pfx,
        &think_toks,
        &dummy_mtp,
        &filter,
        None,
        &mut ctrl,
        Some(0.75),
        &mut tree,
    );
    assert_eq!(step_pivot.regime, MtpControlRegime::DeepExplore);
    assert_eq!(step_pivot.recommended_gamma, 0);
    assert_eq!(
        tree.len(),
        0,
        "gamma = 0 must emit 0 speculative tree nodes to avoid verification waste"
    );

    let ood_prefixes = [
        "<think>Done.</think>\npub struct ZhegalkinLutRouter {",
        "<think>Done.</think>\n    pub active_mask_lo: u64,",
        "<think>Done.</think>\n    pub entropy_floor_q16: u32,",
        "<think>Done.</think>\nimpl ZhegalkinLutRouter {",
        "<think>Done.</think>\n    pub fn evaluate_monomial(&mut self, q4: &[u8]) -> u8 {",
    ];
    let mut last_step = step_pivot;
    for p in &ood_prefixes {
        let p_toks = engine.tokenizer().encode(p);
        ctrl.record_acceptance(2, 1);
        last_step = engine.graft_for_prefix_adaptive(
            "Implement Zhegalkin router",
            p,
            &p_toks,
            &dummy_mtp,
            &filter,
            None,
            &mut ctrl,
            Some(2.1),
            &mut tree,
        );
    }
    assert_eq!(last_step.regime, MtpControlRegime::NovelOod);
    assert_eq!(last_step.min_matched_suffix_tokens, 7);
    assert!(!last_step.allow_corpus_push_draft);

    let known_pfx = "<think>Done.</think>\npub fn build_packet_header(seq: u64,";
    let known_toks = engine.tokenizer().encode(known_pfx);
    for _ in 0..6 {
        ctrl.record_acceptance(4, 4);
        last_step = engine.graft_for_prefix_adaptive(
            "Implement packet builder",
            known_pfx,
            &known_toks,
            &dummy_mtp,
            &filter,
            None,
            &mut ctrl,
            Some(3.2),
            &mut tree,
        );
    }
    assert_eq!(last_step.regime, MtpControlRegime::CommitEmit);
    assert_eq!(last_step.recommended_gamma, 4);
    assert!(last_step.allow_corpus_push_draft);
    assert!(!tree.is_empty());
}

#[test]
fn daemon_and_mcp_expose_adaptive_mtp_control_and_pattern_quarantine_end_to_end() {
    use lunasense::{
        send_daemon_request, AgentGitSpace, DaemonServer, GateConfig, JsonVal, LunasenseEngine,
        McpServer, SpanMeta,
    };
    use std::path::PathBuf;
    use std::sync::{Arc, RwLock};
    use std::thread;

    let docs = [
        (
            "pub fn validate_frame_bounds(offset: usize, cap: usize) -> bool { offset <= cap }\n",
            SpanMeta::active_verified(1),
        ),
        (
            "pub fn validate_frame_bounds(offset: usize, cap: usize) -> bool { offset <= cap }\n",
            SpanMeta::active_verified(2),
        ),
    ];

    let srv = DaemonServer::bind(
        "127.0.0.1:0",
        LunasenseEngine::from_texts(&docs, GateConfig::default()),
        PathBuf::from("/tmp/adaptive_test.lsidx"),
        false,
    )
    .expect("bind daemon");
    let addr = srv.local_addr().to_string();
    let handle = thread::spawn(move || {
        let _ = srv.run_blocking();
    });

    let (q_code, q_body) = send_daemon_request(
        &addr,
        "POST",
        "/quarantine-pattern",
        Some(r#"{"pattern":"pub fn validate_frame_bounds(offset: usize, cap: usize) -> bool { offset <= cap }","anti_eta":2.5}"#),
    )
    .unwrap();
    assert_eq!(q_code, 200, "{q_body}");
    assert!(
        q_body.contains("\"accepted_patterns\":1")
            && !q_body.contains("\"quarantined_patterns\":0")
    );

    let (d_code, d_body) = send_daemon_request(
        &addr,
        "POST",
        "/draft",
        Some(r#"{"prefix":"pub fn validate_frame_bounds(offset: usize,","adaptive":true,"logit_margin":2.5}"#),
    )
    .unwrap();
    assert_eq!(d_code, 200, "{d_body}");
    assert!(
        d_body.contains("suspect_pattern_quarantined"),
        "expected pattern quarantine on /draft, got {d_body}"
    );
    assert!(d_body.contains("\"regime\":\"suspect_quarantine\""));

    let (f_code, f_body) = send_daemon_request(
        &addr,
        "POST",
        "/mtp-feedback",
        Some(r#"{"agent_id":"w1","proposed_gamma":4,"accepted_tokens":0}"#),
    )
    .unwrap();
    assert_eq!(f_code, 200, "{f_body}");
    assert!(f_body.contains("\"current_gamma\":2"));

    let _ = send_daemon_request(&addr, "POST", "/shutdown", Some("{}"));
    let _ = handle.join();

    let tmp = std::env::temp_dir().join(format!("lunasense_adaptive_mcp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let run_git = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .args(args)
            .current_dir(&tmp)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);
    std::fs::write(tmp.join("lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "init"]);

    let space = Arc::new(AgentGitSpace::open_or_init(&tmp, "HEAD").unwrap());
    let mcp = McpServer::new(
        space,
        Some(Arc::new(RwLock::new(LunasenseEngine::from_texts(
            &docs,
            GateConfig::default(),
        )))),
    );
    let rpc = mcp
        .handle_jsonrpc_str(
            r#"{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{"name":"lunasense_graft","arguments":{"prefix":"<think>\nWait, could offset == cap overflow?","adaptive":true,"logit_margin":0.5}}}"#,
        )
        .unwrap();
    let parsed = JsonVal::parse(&rpc).unwrap();
    let inner_txt = parsed
        .get("result")
        .unwrap()
        .get("content")
        .unwrap()
        .as_arr()
        .unwrap()[0]
        .get_str("text")
        .unwrap();
    assert!(
        inner_txt.contains("\"regime\":\"deep_explore\"")
            && inner_txt.contains("\"recommended_gamma\":0"),
        "unexpected MCP adaptive graft payload: {inner_txt}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn devin_pr13_all_8_findings_augment_reload_sameline_dedup_suspect_closed_think_generic_and_comment(
) {
    use lunasense::{
        detect_reasoning_pivot_tail, send_daemon_request, truncate_to_syntactic_boundary,
        AdaptiveMtpController, DaemonServer, EpochFilter, GateConfig, GraftedDraftTree,
        LunasenseEngine, MtpControlRegime, MtpGraftConfig, MtpLookaheadBranch, SpanMeta,
        StigmergicBlackboard, Tokenizer, DEFAULT_BAN_ANTI_ETA,
    };
    use std::thread;

    // --- Finding _0007: Cross-boundary `<` in `Vec<` + `Result<u8, Error>\n` vs `if a <` + `= b {\n` ---
    assert_eq!(
        truncate_to_syntactic_boundary("pub type Items = Vec<", "Result<u8, Error>\n"),
        None,
        "outer Vec< must remain unclosed when draft only closes inner Result<u8, Error>"
    );
    assert_eq!(
        truncate_to_syntactic_boundary("pub type Items = Vec<", "Result<u8, Error>>;\n"),
        Some("Result<u8, Error>>;".to_string())
    );
    assert_eq!(
        truncate_to_syntactic_boundary("if req_idx <", "= pool.cap && check_ok(req_idx) {\n"),
        Some("= pool.cap && check_ok(req_idx)".to_string())
    );

    // --- Finding _0006: Closed `</think>` with `"Wait,"` inside must NOT poison post-thinking code emission ---
    let closed_think_code = "<think>Wait, inspect the order.</think>\npub fn build_packet(";
    assert!(!detect_reasoning_pivot_tail(closed_think_code));
    assert!(detect_reasoning_pivot_tail(
        "<think>Wait, inspect the order."
    ));
    assert!(detect_reasoning_pivot_tail("Wait, inspect the order."));

    // --- Findings _0003, _0004, _0008: Lexical statement splitting, semicolon dedup, and comment immunity ---
    let mut bb = StigmergicBlackboard::new();
    // _0004: Registering `"let result = compute(input);"` with `anti_eta: 1.0` MUST add exactly `1.0` (not `2.0` < `1.5` ban threshold!)
    bb.quarantine_pattern("let result = compute(input);", 1.0);
    let eta_once = bb.pattern_anti_eta("let result = compute(input);");
    assert!(
        (eta_once - 1.0).abs() < 1e-9,
        "trailing semicolon must not double-add anti_eta, got {eta_once}"
    );
    assert!(
        !bb.is_pattern_quarantined("", "let result = compute(input);", DEFAULT_BAN_ANTI_ETA),
        "1.0 < 1.5 ban threshold must not hard-ban after a single registration"
    );
    // Second separate report brings total to `2.0 >= 1.5` (hard ban)
    bb.quarantine_pattern("let result = compute(input)", 1.0);
    assert!(bb.is_pattern_quarantined("", "let result = compute(input);", DEFAULT_BAN_ANTI_ETA));

    // _0003: Same-line preceding statement before cursor (`let ready = check(); let result = ` + `compute(input);`)
    assert!(
        bb.is_pattern_quarantined(
            "let ready = check(); let result = ",
            "compute(input);",
            DEFAULT_BAN_ANTI_ETA
        ),
        "cursor-straddling statement after same-line semicolon must match quarantined clause"
    );

    // _0008: Quarantined code appearing ONLY inside a trailing `//` or `/* ... */` comment must NOT reject valid code!
    assert!(
        !bb.is_pattern_quarantined(
            "",
            "let ok = check_frame(); // legacy example; let result = compute(input);",
            DEFAULT_BAN_ANTI_ETA
        ),
        "quarantined code inside trailing line comment must not trigger false rejection"
    );
    assert!(
        !bb.is_pattern_quarantined(
            "",
            "/* old; let result = compute(input); */ let ok = check_frame();",
            DEFAULT_BAN_ANTI_ETA
        ),
        "quarantined code inside block comment must not trigger false rejection"
    );
    // Registration side of _0008: registering a snippet with comment example must NOT quarantine the comment example
    let mut bb_reg = StigmergicBlackboard::new();
    bb_reg.quarantine_pattern(
        "let bad = broken_call(x); // note; let clean = healthy_helper(x);",
        2.5,
    );
    assert!(bb_reg.is_pattern_quarantined("", "let bad = broken_call(x);", DEFAULT_BAN_ANTI_ETA));
    assert!(!bb_reg.is_pattern_quarantined(
        "",
        "let clean = healthy_helper(x);",
        DEFAULT_BAN_ANTI_ETA
    ));

    // Verify `/graft` with closed `<think>Wait,...</think>` emits full tree (`_0006` end-to-end)
    let corpus = [
        (
            "pub fn build_packet(seq: u64, flags: u8) -> u64 { seq }\n",
            SpanMeta::active_verified(1),
        ),
        (
            "pub fn build_packet(seq: u64, flags: u8) -> u64 { seq }\n",
            SpanMeta::active_verified(2),
        ),
        (
            "pub const BAD_LIMIT_BYTES: usize = 4096;\n",
            SpanMeta::active_verified(3),
        ),
        (
            "pub const BAD_LIMIT_BYTES: usize = 4096;\n",
            SpanMeta::active_verified(4),
        ),
    ];
    let engine = LunasenseEngine::from_texts(&corpus, GateConfig::default());
    let mut ctrl = AdaptiveMtpController::new();
    let pfx_toks = engine.tokenizer().encode(closed_think_code);
    let mtp_toks = engine.tokenizer().encode("seq: u64");
    let branch = MtpLookaheadBranch::new(&mtp_toks[..mtp_toks.len().min(4)], 56_000);
    let mut tree = GraftedDraftTree::empty();
    let step = engine.graft_for_prefix_adaptive(
        "Implement packet builder",
        closed_think_code,
        &pfx_toks,
        &[branch],
        &EpochFilter::new(0),
        None,
        &mut ctrl,
        Some(3.2),
        &mut tree,
    );
    assert_eq!(step.regime, MtpControlRegime::CommitEmit);
    assert!(
        !tree.is_empty(),
        "closed </think> must not suppress post-think tree"
    );
    let _ = MtpGraftConfig::default();

    // --- Findings _0001 (/augment quarantine), _0002 (/reload persistence), & _0005 (`touches_suspect_span: false`) ---
    let tmp_idx = std::env::temp_dir().join(format!(
        "lunasense_pr13_reload_{}.lsidx",
        std::process::id()
    ));
    std::fs::write(&tmp_idx, engine.to_lsidx_bytes()).unwrap();

    let srv = DaemonServer::bind(
        "127.0.0.1:0",
        LunasenseEngine::from_texts(&corpus, GateConfig::default()),
        tmp_idx.clone(),
        false,
    )
    .unwrap();
    let addr = srv.local_addr().to_string();
    let handle = thread::spawn(move || {
        let _ = srv.run_blocking();
    });

    // Quarantine `pub const BAD_LIMIT_BYTES: usize = 4096;`
    let (qc, _) = send_daemon_request(
        &addr,
        "POST",
        "/quarantine-pattern",
        Some(r#"{"pattern":"pub const BAD_LIMIT_BYTES: usize = 4096;","anti_eta":2.5}"#),
    )
    .unwrap();
    assert_eq!(qc, 200);

    // _0001: `/augment` MUST exclude quarantined candidate from both `augmented_prompt` and `fired_count`!
    let (ac, abody) = send_daemon_request(
        &addr,
        "POST",
        "/augment",
        Some(r#"{"prompt":"Check constants","prefixes":["pub const BAD_LIMIT_BYTES:"]}"#),
    )
    .unwrap();
    assert_eq!(ac, 200, "{abody}");
    assert!(
        abody.contains("\"fired_count\":0") && !abody.contains("4096"),
        "quarantined declaration leaked into /augment: {abody}"
    );

    // _0002: `/reload` MUST preserve registered `quarantined_patterns`!
    let (rc, rbody) = send_daemon_request(&addr, "POST", "/reload", Some("{}")).unwrap();
    assert_eq!(rc, 200, "{rbody}");
    let (ac2, abody2) = send_daemon_request(
        &addr,
        "POST",
        "/augment",
        Some(r#"{"prompt":"Check constants","prefixes":["pub const BAD_LIMIT_BYTES:"]}"#),
    )
    .unwrap();
    assert_eq!(ac2, 200);
    assert!(
        abody2.contains("\"fired_count\":0") && !abody2.contains("4096"),
        "quarantined pattern vanished after /reload: {abody2}"
    );

    // _0005: Setting `touches_suspect_span: true` then clearing with `{"touches_suspect_span": false}` alone MUST restore CommitEmit!
    let _ = send_daemon_request(
        &addr,
        "POST",
        "/mtp-feedback",
        Some(r#"{"agent_id":"ag-5","touches_suspect_span":true}"#),
    )
    .unwrap();
    let (_, g_quar) = send_daemon_request(
        &addr,
        "POST",
        "/graft",
        Some(r#"{"agent_id":"ag-5","prefix":"pub fn build_packet(","adaptive":true,"logit_margin":3.0}"#),
    )
    .unwrap();
    assert!(
        g_quar.contains("\"regime\":\"suspect_quarantine\""),
        "expected suspect_quarantine while flag true: {g_quar}"
    );

    // Clear with ONLY `touches_suspect_span: false` (no blast_files/blast_symbols)
    let _ = send_daemon_request(
        &addr,
        "POST",
        "/mtp-feedback",
        Some(r#"{"agent_id":"ag-5","touches_suspect_span":false}"#),
    )
    .unwrap();
    let (_, g_clean) = send_daemon_request(
        &addr,
        "POST",
        "/graft",
        Some(r#"{"agent_id":"ag-5","prefix":"pub fn build_packet(","adaptive":true,"logit_margin":3.0}"#),
    )
    .unwrap();
    assert!(
        g_clean.contains("\"regime\":\"commit_emit\""),
        "explicit touches_suspect_span: false failed to clear quarantine: {g_clean}"
    );

    let _ = send_daemon_request(&addr, "POST", "/shutdown", Some("{}"));
    let _ = handle.join();
    let _ = std::fs::remove_file(&tmp_idx);
}

#[test]
fn devin_pr13_round2_multiline_expr_rhs_call_quoted_think_tail_and_brace_block_distinction() {
    use lunasense::{
        is_unclosed_thinking_prefix, EpochFilter, GateConfig, GateDecision, LunasenseEngine,
        SpanMeta, StigmergicBlackboard, DEFAULT_BAN_ANTI_ETA,
    };

    // --- Round-2 _0001: Multi-line assignment & method-chain quarantine vs single-line draft ---
    let docs = [
        (
            "pub const CACHE_LIMIT: usize = 4096;\n",
            SpanMeta::active_verified(1),
        ),
        (
            "pub const CACHE_LIMIT: usize = 4096;\n",
            SpanMeta::active_verified(2),
        ),
        (
            "pub const ENTRY: usize = broken_lookup(key);\n",
            SpanMeta::active_verified(3),
        ),
        (
            "pub const ENTRY: usize = broken_lookup(key);\n",
            SpanMeta::active_verified(4),
        ),
        (
            "pub fn process(req: &str) -> bool { !req.is_empty() }\n",
            SpanMeta::active_verified(5),
        ),
        (
            "pub fn process(req: &str) -> bool { !req.is_empty() }\n",
            SpanMeta::active_verified(6),
        ),
    ];
    let engine = LunasenseEngine::from_texts(&docs, GateConfig::default());
    let filter = EpochFilter::new(0);

    let mut bb = StigmergicBlackboard::new();
    // Register multi-line wrapped const declaration & method chain
    bb.quarantine_pattern("pub const CACHE_LIMIT: usize =\n    4096;", 2.5);
    bb.quarantine_pattern(
        "client\n    .with_retry(3)\n    .dispatch_frame(payload);",
        2.5,
    );

    // Must block single-line `pub const CACHE_LIMIT:` -> ` usize = 4096;`
    let dec_const = engine.draft_for_prefix_with_blackboard(
        "Define cache constant",
        "pub const CACHE_LIMIT:",
        &filter,
        Some(&bb),
    );
    assert_eq!(
        dec_const,
        GateDecision::Passthrough {
            reason: "suspect_pattern_quarantined"
        }
    );
    assert!(bb.is_pattern_quarantined(
        "let out = ",
        "client.with_retry(3).dispatch_frame(payload);",
        DEFAULT_BAN_ANTI_ETA
    ));
    // And single-line registration must block multi-line candidate symmetrically
    let mut bb_rev = StigmergicBlackboard::new();
    bb_rev.quarantine_pattern("pub const CACHE_LIMIT: usize = 4096;", 2.5);
    assert!(bb_rev.is_pattern_quarantined(
        "pub const CACHE_LIMIT:",
        " usize =\n    4096;",
        DEFAULT_BAN_ANTI_ETA
    ));

    // --- Round-2 _0002: Quarantined call `broken_lookup(key);` proposed on RHS of `pub const ENTRY: usize = ` ---
    let mut bb_rhs = StigmergicBlackboard::new();
    bb_rhs.quarantine_pattern("broken_lookup(key);", 2.5);
    let dec_rhs = engine.draft_for_prefix_with_blackboard(
        "Define entry constant",
        "pub const ENTRY: usize = ",
        &filter,
        Some(&bb_rhs),
    );
    assert_eq!(
        dec_rhs,
        GateDecision::Passthrough {
            reason: "suspect_pattern_quarantined"
        }
    );
    // Must ALSO block when prefix stops earlier (`pub const ENTRY:`) and RHS contains `broken_lookup(key)`
    let dec_rhs_early = engine.draft_for_prefix_with_blackboard(
        "Define entry constant",
        "pub const ENTRY:",
        &filter,
        Some(&bb_rhs),
    );
    assert_eq!(
        dec_rhs_early,
        GateDecision::Passthrough {
            reason: "suspect_pattern_quarantined"
        }
    );
    // Must NOT block when `prefix` opened a `//` comment or `"..."` string before `broken_lookup(key);`
    assert!(!bb_rhs.is_pattern_quarantined(
        "let safe = 1; // legacy ",
        "broken_lookup(key);",
        DEFAULT_BAN_ANTI_ETA
    ));
    assert!(!bb_rhs.is_pattern_quarantined(
        "let msg = \"legacy ",
        "broken_lookup(key);\";",
        DEFAULT_BAN_ANTI_ETA
    ));

    // --- Round-2 _0003: Thinking body ending in `"ready"` before real `</think>` vs quoted `"</think>"` ---
    let think_end_quote = "<think>Use \"ready\"</think>\npub fn process(";
    assert!(
        !is_unclosed_thinking_prefix(think_end_quote),
        "closed quote at end of thinking body must not swallow real </think> tag"
    );
    let dec_after_quote_think =
        engine.draft_for_prefix("Implement process", think_end_quote, &filter);
    assert!(
        matches!(dec_after_quote_think, GateDecision::Fire { .. }),
        "expected Fire after <think>Use \"ready\"</think>, got {dec_after_quote_think:?}"
    );
    // Quoted `"</think>"` inside an open `<think>` block MUST remain open!
    assert!(is_unclosed_thinking_prefix(
        "<think>Ensure parser ignores \"</think>\" inside literals before finishing"
    ));

    // Contractions (`Don't`), possessives (`users'`), and nested `'"'` before `</think>` must ALSO close cleanly
    assert!(!is_unclosed_thinking_prefix(
        r#"<think>Don't panic over users' tokens or '"' chars</think> // it's fine, let q = "ok";"#
    ));
    assert!(is_unclosed_thinking_prefix(
        "<think>Ignore '</think>' and `</think>` inside inline quotes"
    ));

    // Leading `&&` rustfmt multi-line condition continuation
    let mut bb_and = StigmergicBlackboard::new();
    bb_and.quarantine_pattern("if check_alpha(ctx)\n    && check_beta(ctx) {", 2.5);
    assert!(bb_and.is_pattern_quarantined(
        "",
        "if check_alpha(ctx) && check_beta(ctx) {",
        DEFAULT_BAN_ANTI_ETA
    ));

    // --- Round-2 _0004: Preserving `{` and `}` block boundaries distinguishes `if ready { send(); close(); }`
    //                    from fixed `if ready { send(); } close();` (including substantive >=18-byte calls & cursor splits)! ---
    let mut bb_brace = StigmergicBlackboard::new();
    bb_brace.quarantine_pattern("if ready { send(); close(); }", 2.5);
    bb_brace.quarantine_pattern(
        "if ready_state(ctx) { send_packet(ctx); close_stream(ctx); }",
        2.5,
    );
    assert!(bb_brace.is_pattern_quarantined(
        "",
        "if ready { send(); close(); }",
        DEFAULT_BAN_ANTI_ETA
    ));
    assert!(bb_brace.is_pattern_quarantined(
        "pub fn run(ctx: &Ctx) {\n    if ready_state(ctx) ",
        "{ send_packet(ctx); close_stream(ctx); }\n}",
        DEFAULT_BAN_ANTI_ETA
    ));
    assert!(
        !bb_brace.is_pattern_quarantined(
            "",
            "if ready { send(); } close();",
            DEFAULT_BAN_ANTI_ETA
        ),
        "moving close() outside conditional block changes brace semantics and must NOT match quarantined block"
    );
    assert!(
        !bb_brace.is_pattern_quarantined(
            "pub fn run(ctx: &Ctx) {\n    if ready_state(ctx) ",
            "{ send_packet(ctx); } close_stream(ctx);\n}",
            DEFAULT_BAN_ANTI_ETA
        ),
        "substantive >=18-byte call moved outside conditional block must NOT collide with quarantined block"
    );
}

#[test]
fn devin_pr13_round3_and_round4_newline_else_rhs_if_raw_byte_string_and_quoted_lifetimes() {
    use lunasense::{
        is_unclosed_thinking_prefix, EpochFilter, GateConfig, GateDecision, LunasenseEngine,
        SpanMeta, StigmergicBlackboard, DEFAULT_BAN_ANTI_ETA,
    };

    // --- Round-3 _0001: Newline & comments before `else` across cursor split ---
    let mut bb_else = StigmergicBlackboard::new();
    bb_else.quarantine_pattern(
        "if ready_state(ctx) { send_packet(ctx); } else { close_stream(ctx); }",
        2.5,
    );
    assert!(
        bb_else.is_pattern_quarantined(
            "if ready_state(ctx) {",
            " send_packet(ctx); }\nelse { close_stream(ctx); }",
            DEFAULT_BAN_ANTI_ETA
        ),
        "newline before else must preserve full if..else compound block across cursor split"
    );
    assert!(
        bb_else.is_pattern_quarantined(
            "if ready_state(ctx) {\n    send_packet(ctx);\n}",
            "\n// branch comment\n/* block\ncomment */\nelse\n{\n    close_stream(ctx);\n}",
            DEFAULT_BAN_ANTI_ETA
        ),
        "line/block comments and newlines around else must preserve full if..else block"
    );
    assert!(!bb_else.is_pattern_quarantined(
        "if ready_state(ctx) {",
        " send_packet(ctx); }\nclose_stream(ctx);",
        DEFAULT_BAN_ANTI_ETA
    ));

    // --- Round-3 _0002: Quarantined `if ... { ... } else { ... }` on assignment RHS, `return`, and call arg ---
    let mut bb_rhs_if = StigmergicBlackboard::new();
    bb_rhs_if.quarantine_pattern(
        "if ready_state(ctx) { load_cached_packet(ctx) } else { load_fresh_packet(ctx) }",
        2.5,
    );
    assert!(
        bb_rhs_if.is_pattern_quarantined(
            "let packet = if ready_state(ctx) {",
            " load_cached_packet(ctx) } else { load_fresh_packet(ctx) };",
            DEFAULT_BAN_ANTI_ETA
        ),
        "closed if..else block on assignment RHS must match across cursor split"
    );
    assert!(
        bb_rhs_if.is_pattern_quarantined(
            "return if ready_state(ctx) {",
            " load_cached_packet(ctx) }\nelse { load_fresh_packet(ctx) };",
            DEFAULT_BAN_ANTI_ETA
        ),
        "closed if..else block after return must match across cursor split"
    );
    assert!(
        bb_rhs_if.is_pattern_quarantined(
            "dispatch_frame(if ready_state(ctx) {",
            " load_cached_packet(ctx) } else { load_fresh_packet(ctx) });",
            DEFAULT_BAN_ANTI_ETA
        ),
        "closed if..else block inside call argument parens must match across cursor split"
    );
    assert!(
        bb_rhs_if.is_pattern_quarantined(
            "",
            "let packet = if ready_state(ctx) { load_cached_packet(ctx) } else { load_fresh_packet(ctx) };",
            DEFAULT_BAN_ANTI_ETA
        ),
        "standalone candidate with assignment RHS if..else block must also match"
    );

    // --- Round-3 _0003 & Round-4 _0002: Unclosed raw strings (`r#"#`, `r"`, `br##"##`) AND
    //     code-like blocks inside `br#"..."#` / `cr#"..."#` must NOT trigger false quarantine ---
    let mut bb_raw = StigmergicBlackboard::new();
    bb_raw.quarantine_pattern("broken_lookup(key);", 2.5);
    bb_raw.quarantine_pattern("if ready_state(ctx) { send_packet(ctx); }", 2.5);
    assert!(
        !bb_raw.is_pattern_quarantined(
            "let docs = r#\"#",
            " broken_lookup(key);",
            DEFAULT_BAN_ANTI_ETA
        ),
        "unclosed raw-hash string must treat continuation as string content"
    );
    assert!(
        !bb_raw.is_pattern_quarantined(
            "let docs = r\"",
            " broken_lookup(key);",
            DEFAULT_BAN_ANTI_ETA
        ),
        "unclosed plain raw string must treat continuation as string content"
    );
    assert!(
        !bb_raw.is_pattern_quarantined(
            "let docs = br##\"##",
            " broken_lookup(key);",
            DEFAULT_BAN_ANTI_ETA
        ),
        "unclosed raw byte string must treat continuation as string content"
    );
    assert!(
        !bb_raw.is_pattern_quarantined(
            "let example = br#\"Example: \"if ready_state(ctx) {",
            " send_packet(ctx); }\"#;",
            DEFAULT_BAN_ANTI_ETA
        ),
        "closed block inside br#\"...\"# raw byte string across cursor split must NOT quarantine"
    );
    assert!(
        !bb_raw.is_pattern_quarantined(
            "let example = cr#\"Example: \"if ready_state(ctx) {",
            " send_packet(ctx); }\"#;",
            DEFAULT_BAN_ANTI_ETA
        ),
        "closed block inside cr#\"...\"# raw C-string across cursor split must NOT quarantine"
    );
    assert!(
        bb_raw.is_pattern_quarantined(
            "let docs = r#\"ok\"#; ",
            "broken_lookup(key);",
            DEFAULT_BAN_ANTI_ETA
        ),
        "closed raw string must still quarantine subsequent executable code"
    );
    assert!(
        bb_raw.is_pattern_quarantined(
            "let docs = br\"ok\"; ",
            "broken_lookup(key);",
            DEFAULT_BAN_ANTI_ETA
        ),
        "closed br\"...\" raw byte string must still quarantine subsequent executable code"
    );
    assert!(
        bb_raw.is_pattern_quarantined(
            "let docs = br#\"ok\"#; ",
            "broken_lookup(key);",
            DEFAULT_BAN_ANTI_ETA
        ),
        "closed br#\"...\"# raw byte string must count hashes from r_pos and quarantine subsequent code"
    );
    assert!(
        bb_raw.is_pattern_quarantined(
            "let docs = cr#\"ok\"#; ",
            "broken_lookup(key);",
            DEFAULT_BAN_ANTI_ETA
        ),
        "closed cr#\"...\"# raw C-string must count hashes from r_pos and quarantine subsequent code"
    );

    // --- Round-3 _0004 & Round-4 _0001: Rust lifetimes (`'a.`, `<'a>`, `&'a str`) vs
    //     single-quoted `'if </think> appears'` and `'</think>'s` ---
    let lifetime_after_think =
        "<think>Use lifetime 'a.</think> fn borrow<'a>(value: &'a str) -> &'a str {";
    assert!(
        !is_unclosed_thinking_prefix(lifetime_after_think),
        "Rust lifetimes must not swallow real closing think tag"
    );
    let docs = [
        (
            "fn borrow<'a>(value: &'a str) -> &'a str { value }\n",
            SpanMeta::active_verified(1),
        ),
        (
            "fn borrow<'a>(value: &'a str) -> &'a str { value }\n",
            SpanMeta::active_verified(2),
        ),
    ];
    let engine = LunasenseEngine::from_texts(&docs, GateConfig::default());
    let dec_lt = engine.draft_for_prefix(
        "Implement borrow helper",
        lifetime_after_think,
        &EpochFilter::new(0),
    );
    assert!(
        matches!(dec_lt, GateDecision::Fire { .. }),
        "expected Fire after closed think with lifetimes, got {dec_lt:?}"
    );
    assert!(!is_unclosed_thinking_prefix(
        "<think>Check lifetime 'custom_lt in fn</think> let ch = 'x';"
    ));
    // Round-4 _0001: 2-letter word `'if </think> appears'` and possessive `'</think>'s` MUST stay open!
    assert!(is_unclosed_thinking_prefix(
        "<think>Compare 'if </think> appears' before proceeding"
    ));
    assert!(is_unclosed_thinking_prefix(
        "<think>Check the literal '</think>'s spelling"
    ));
    assert!(
        !is_unclosed_thinking_prefix(
            "<think>Use 'a for the return type.</think> Add 'a to the signature.\nfn borrow<'a>(v: &'a str) -> &'a str {"
        ),
        "bare 'a lifetime references on both sides of </think> must not be paired as inline quotes"
    );
    assert!(is_unclosed_thinking_prefix(
        "<think>Use 'a when 'if </think> appears' before proceeding"
    ));
    assert!(is_unclosed_thinking_prefix(
        "<think>Use 'a when '</think>' appears in prose"
    ));
    assert!(is_unclosed_thinking_prefix(
        r#"<think>Ensure parser ignores '</think>' and '</think>'+'x' inside single quotes"#
    ));
}

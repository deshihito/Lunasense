use lunasense::{
    EpochFilter, GateConfig, GateDecision, LunasenseEngine, SpanMeta, VerificationTier,
};

#[test]
fn bitemporal_and_quarantine_masks_block_stale_and_untrusted_candidates() {
    let docs = [
        // Superseded v1 (higher frequency: 3 occurrences, expired at epoch 2)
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
        // Quarantined L0 web-scraped snippet (4 occurrences, active epoch but untrusted)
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
        // Current active v2 Verified specification (1 occurrence at epoch >= 2)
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
    // 180 expired v1 spans (> 2 full 64-entry RSA blocks)
    for id in 1..=180 {
        docs.push((
            "pub fn commit_ledger_batch(tx_id: u64, dry_run: bool) -> Result<u64, LedgerErr>;",
            SpanMeta::new(id, 0, 5, VerificationTier::Verified),
        ));
    }
    // 80 quarantined spans (> 1 full 64-entry RSA block)
    for id in 181..=260 {
        docs.push((
            "pub fn commit_ledger_batch(tx_id: u64, skip_audit: bool) -> Result<u64, LedgerErr>;",
            SpanMeta::quarantined(id),
        ));
    }
    // Single active v2 Verified span at epoch 5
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

    // `t.` splits right before `net_minor_units` whereas SubwordTokenizer merges `.net_minor_units`!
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
        min_matched_suffix_tokens: 2, // Even if min suffix length is lowered to 2, LCB blocks 1/1!
        ..Default::default()
    };
    let engine = LunasenseEngine::from_texts(&docs, cfg);
    let filter = EpochFilter::new(0);

    // Only 2 tokens match ("In", " the") with n=1 (empirical prob = 1/1 = 100%, but LCB = 1 / (1 + 2.0) = 0.333 < 0.80)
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
    // Very long unclosed parameter list exceeding 64 tokens without reaching `)` or `;`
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

    // Prefix byte invariance check on augment_user_prompt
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

    // Flip 1 bit in payload and verify fail-closed CRC-32 rejection
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    assert!(LunasenseEngine::from_lsidx_bytes(&bytes, GateConfig::default()).is_err());
}

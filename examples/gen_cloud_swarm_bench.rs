//! Generates the 8-module coupled multi-version epistemic conflict benchmark (`pulse_mesh`)
//! using `Lunasense v0.3.0` (`LunasenseEngine` & `SwarmCoordinator::plan_parallel_swarm`).

use lunasense::{
    EpochFilter, GateConfig, LunasenseEngine, SpanMeta, SwarmConfig, SwarmCoordinator,
    SwarmModuleSpec, VerificationTier,
};
use std::fs;
use std::time::Instant;

struct CorpusEntry {
    commit_sha: &'static str,
    code: &'static str,
    meta: SpanMeta,
}

fn build_conflict_corpus() -> Vec<CorpusEntry> {
    // Commit SHA DAG:
    // - `c4f190a` (epoch 0..4/5/6/7/8/10): initial v1 baseline (superseded)
    // - `e89b012` (epoch 4..10): v2-rc1 candidate (superseded before GA)
    // - `d03e771` (epoch 5..10): experimental zero-copy PR #409 (REVERTED by `991f00d`!)
    // - `a17d304` (epoch 10..INF, Verified): v2.4 GA release on `main`
    // - `b52c918` (epoch 10..INF, Verified): hotfix 1 merged to `main` (codec & StreamFrame)
    // - `f91a442` (epoch 10..INF, Verified): hotfix 2 merged to `main` (crypto, pack_routed_datagram, telemetry)
    // - `88a0e15` (Quarantined L0): unmerged `rfc/wide-nonce` scratch branch
    // - `77c2b09` (Quarantined L0): external bug-tracker comment snippet (untrusted)
    vec![
        // 1. types::PacketHeader
        CorpusEntry {
            commit_sha: "c4f190a",
            code: "pub struct PacketHeader { pub stream_id: u16, pub seq: u16 }",
            meta: SpanMeta::new(101, 0, 4, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "e89b012",
            code: "pub struct PacketHeader { pub stream_id: u32, pub seq_no: u32, pub pts_ms: i32 }",
            meta: SpanMeta::new(102, 4, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "88a0e15",
            code: "pub struct PacketHeader { pub stream_id: u64, pub experimental_nonce: u128 }",
            meta: SpanMeta::quarantined(103),
        },
        CorpusEntry {
            commit_sha: "a17d304",
            code: "pub struct PacketHeader { pub stream_id: u32, pub seq_no: u64, pub pts_us: i64, pub hop_ttl: u8 }",
            meta: SpanMeta::new(104, 10, i64::MAX, VerificationTier::Verified),
        },
        // 2. types::StreamFrame
        CorpusEntry {
            commit_sha: "c4f190a",
            code: "pub struct StreamFrame { pub hdr: PacketHeader, pub data: Vec<u8> }",
            meta: SpanMeta::new(105, 0, 5, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "b52c918",
            code: "pub struct StreamFrame { pub header: PacketHeader, pub payload: Vec<u8>, pub crc16: u16 }",
            meta: SpanMeta::new(106, 10, i64::MAX, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "d03e771",
            code: "pub struct StreamFrame { pub header: PacketHeader, pub raw_samples: Vec<i16>, pub checksum: u32 }",
            meta: SpanMeta::new(107, 5, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "77c2b09",
            code: "pub struct StreamFrame { pub header: PacketHeader, pub untrusted_tag: u64 }",
            meta: SpanMeta::quarantined(108),
        },
        // 3. types::MeshErr
        CorpusEntry {
            commit_sha: "c4f190a",
            code: "pub enum MeshErr { BadCrc, BadAuth, Empty }",
            meta: SpanMeta::new(109, 0, 6, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "e89b012",
            code: "pub enum MeshErr { CrcFailed, FecFailed, CryptoFailed, BufferEmpty, NoRoute }",
            meta: SpanMeta::new(110, 6, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "a17d304",
            code: "pub enum MeshErr { InvalidCrc, ParityMismatch, AuthFailed, EmptyJitter, InvalidHop, BudgetExceeded }",
            meta: SpanMeta::new(111, 10, i64::MAX, VerificationTier::Verified),
        },
        // 4. codec::crc16_ccitt
        CorpusEntry {
            commit_sha: "c4f190a",
            code: "pub fn crc16_ccitt(data: &[u8]) -> u16;",
            meta: SpanMeta::new(201, 0, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "a17d304",
            code: "pub fn crc16_ccitt(bytes: &[u8], seed: u16) -> u16;",
            meta: SpanMeta::new(202, 10, i64::MAX, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "88a0e15",
            code: "pub fn crc16_ccitt(bytes: &[u8], poly_override: u32) -> u32;",
            meta: SpanMeta::quarantined(203),
        },
        // 5. codec::encode_pcm_frame & decode_pcm_frame
        CorpusEntry {
            commit_sha: "c4f190a",
            code: "pub fn encode_pcm_frame(hdr: PacketHeader, pcm: &[i16]) -> StreamFrame;",
            meta: SpanMeta::new(204, 0, 6, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "d03e771",
            code: "pub fn encode_pcm_frame(pcm_i16: &[i16], header: PacketHeader) -> StreamFrame;",
            meta: SpanMeta::new(205, 6, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "b52c918",
            code: "pub fn encode_pcm_frame(header: PacketHeader, pcm_i16: &[i16], gain_q8: u16) -> StreamFrame;",
            meta: SpanMeta::new(206, 10, i64::MAX, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "e89b012",
            code: "pub fn decode_pcm_frame(frame: &StreamFrame) -> Result<Vec<i16>, MeshErr>;",
            meta: SpanMeta::new(207, 0, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "b52c918",
            code: "pub fn decode_pcm_frame(frame: &StreamFrame, expected_seed: u16) -> Result<Vec<i16>, MeshErr>;",
            meta: SpanMeta::new(208, 10, i64::MAX, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "77c2b09",
            code: "pub fn decode_pcm_frame(frame: &StreamFrame, skip_crc: bool) -> Vec<i16>;",
            meta: SpanMeta::quarantined(209),
        },
        // 6. fec
        CorpusEntry {
            commit_sha: "c4f190a",
            code: "pub fn attach_xor_parity(payload: &[u8]) -> Vec<u8>;",
            meta: SpanMeta::new(301, 0, 7, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "a17d304",
            code: "pub fn attach_xor_parity(payload: &[u8], block_stride: usize) -> Vec<u8>;",
            meta: SpanMeta::new(302, 10, i64::MAX, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "d03e771",
            code: "pub fn attach_xor_parity(block_stride: usize, payload: &[u8], pad: u8) -> Vec<u8>;",
            meta: SpanMeta::new(303, 7, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "e89b012",
            code: "pub fn verify_and_strip_parity(encoded: &[u8]) -> Result<Vec<u8>, MeshErr>;",
            meta: SpanMeta::new(304, 0, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "a17d304",
            code: "pub fn verify_and_strip_parity(encoded: &[u8], block_stride: usize) -> Result<Vec<u8>, MeshErr>;",
            meta: SpanMeta::new(305, 10, i64::MAX, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "88a0e15",
            code: "pub fn verify_and_strip_parity(encoded: &[u8], repair_guess: u64) -> Vec<u8>;",
            meta: SpanMeta::quarantined(306),
        },
        // 7. crypto
        CorpusEntry {
            commit_sha: "c4f190a",
            code: "pub fn seal_frame_mac(data: &[u8], key: u64) -> Vec<u8>;",
            meta: SpanMeta::new(401, 0, 5, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "d03e771",
            code: "pub fn seal_frame_mac(key_id: u32, secret: u64, data: &[u8]) -> Vec<u8>;",
            meta: SpanMeta::new(402, 5, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "f91a442",
            code: "pub fn seal_frame_mac(data: &[u8], key_epoch: u32, secret_key: u64) -> Vec<u8>;",
            meta: SpanMeta::new(403, 10, i64::MAX, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "e89b012",
            code: "pub fn open_frame_mac(packet: &[u8], secret_key: u64) -> Result<Vec<u8>, MeshErr>;",
            meta: SpanMeta::new(404, 0, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "f91a442",
            code: "pub fn open_frame_mac(packet: &[u8], key_epoch: u32, secret_key: u64) -> Result<Vec<u8>, MeshErr>;",
            meta: SpanMeta::new(405, 10, i64::MAX, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "77c2b09",
            code: "pub fn open_frame_mac(packet: &[u8], debug_bypass: bool) -> Result<Vec<u8>, MeshErr>;",
            meta: SpanMeta::quarantined(406),
        },
        // 8. jitter
        CorpusEntry {
            commit_sha: "c4f190a",
            code: "pub fn insert_ordered_frame(buf: &mut Vec<StreamFrame>, frame: StreamFrame);",
            meta: SpanMeta::new(501, 0, 8, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "a17d304",
            code: "pub fn insert_ordered_frame(buf: &mut Vec<StreamFrame>, frame: StreamFrame, max_depth: usize) -> usize;",
            meta: SpanMeta::new(502, 10, i64::MAX, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "d03e771",
            code: "pub fn insert_ordered_frame(max_depth: usize, buf: &mut Vec<StreamFrame>, frame: StreamFrame) -> bool;",
            meta: SpanMeta::new(503, 8, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "e89b012",
            code: "pub fn pop_next_ready_frame(buf: &mut Vec<StreamFrame>) -> Result<StreamFrame, MeshErr>;",
            meta: SpanMeta::new(504, 0, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "a17d304",
            code: "pub fn pop_next_ready_frame(buf: &mut Vec<StreamFrame>, min_buffered: usize) -> Result<StreamFrame, MeshErr>;",
            meta: SpanMeta::new(505, 10, i64::MAX, VerificationTier::Verified),
        },
        // 9. router
        CorpusEntry {
            commit_sha: "c4f190a",
            code: "pub fn select_lowest_cost_hop(rtts_ms: &[u32]) -> Result<usize, MeshErr>;",
            meta: SpanMeta::new(601, 0, 6, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "e89b012",
            code: "pub fn select_lowest_cost_hop(rtts_us: &[u32], loss_ppm: &[u32]) -> Result<usize, MeshErr>;",
            meta: SpanMeta::new(602, 6, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "a17d304",
            code: "pub fn select_lowest_cost_hop(rtts_us: &[u32], loss_bps: &[u16], penalty_weight: u32) -> Result<usize, MeshErr>;",
            meta: SpanMeta::new(603, 10, i64::MAX, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "d03e771",
            code: "pub fn pack_routed_datagram(frame: &StreamFrame, hop: usize, key: u64) -> Result<Vec<u8>, MeshErr>;",
            meta: SpanMeta::new(604, 0, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "f91a442",
            code: "pub fn pack_routed_datagram(frame: &StreamFrame, hop_idx: usize, block_stride: usize, key_epoch: u32, secret_key: u64) -> Result<Vec<u8>, MeshErr>;",
            meta: SpanMeta::new(605, 10, i64::MAX, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "88a0e15",
            code: "pub fn pack_routed_datagram(frame: &StreamFrame, raw_hop: u8) -> Vec<u8>;",
            meta: SpanMeta::quarantined(606),
        },
        // 10. meter
        CorpusEntry {
            commit_sha: "c4f190a",
            code: "pub fn compute_usage_charge_minor(bytes: u64, rate: u64) -> u64;",
            meta: SpanMeta::new(701, 0, 7, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "a17d304",
            code: "pub fn compute_usage_charge_minor(payload_bytes: u64, rate_per_kib_minor: u64, discount_bps: u16) -> u64;",
            meta: SpanMeta::new(702, 10, i64::MAX, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "d03e771",
            code: "pub fn compute_usage_charge_minor(rate_per_mb: u64, payload_bytes: u64) -> u64;",
            meta: SpanMeta::new(703, 7, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "e89b012",
            code: "pub fn check_budget_allowance(spent: u64, cap: u64) -> Result<u64, MeshErr>;",
            meta: SpanMeta::new(704, 0, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "a17d304",
            code: "pub fn check_budget_allowance(current_spent_minor: u64, new_charge_minor: u64, hard_cap_minor: u64) -> Result<u64, MeshErr>;",
            meta: SpanMeta::new(705, 10, i64::MAX, VerificationTier::Verified),
        },
        // 11. telemetry
        CorpusEntry {
            commit_sha: "c4f190a",
            code: "pub fn summarize_pipeline_probe(stream_id: u16, pcm: &[i16]) -> Result<String, MeshErr>;",
            meta: SpanMeta::new(801, 0, 6, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "e89b012",
            code: "pub fn summarize_pipeline_probe(stream_id: u32, pcm_i16: &[i16], key: u64) -> Result<String, MeshErr>;",
            meta: SpanMeta::new(802, 6, 10, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "f91a442",
            code: "pub fn summarize_pipeline_probe(stream_id: u32, pcm_i16: &[i16], key_epoch: u32, secret_key: u64, hard_cap_minor: u64) -> Result<String, MeshErr>;",
            meta: SpanMeta::new(803, 10, i64::MAX, VerificationTier::Verified),
        },
        CorpusEntry {
            commit_sha: "77c2b09",
            code: "pub fn summarize_pipeline_probe(untrusted_blob: &[u8]) -> String;",
            meta: SpanMeta::quarantined(804),
        },
    ]
}

fn main() {
    let entries = build_conflict_corpus();
    let corpus_pairs: Vec<(&str, SpanMeta)> = entries.iter().map(|e| (e.code, e.meta)).collect();
    let out_dir = "/tmp/pulse_swarm_bench";
    fs::create_dir_all(out_dir).expect("mkdir");

    let n = entries.len();
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&idx| ((idx * 19 + 7) % n, idx));

    let mut raw_log = String::new();
    for (line_no, &idx) in order.iter().enumerate() {
        let e = &entries[idx];
        raw_log.push_str(&format!(
            "[Chunk #{:02} @ commit {}] `{}`\n",
            line_no + 1,
            e.commit_sha,
            e.code
        ));
    }

    let governance_memos = "\
## Git Revision DAG & Incident Audit Trail (Resolve Active `main` `HEAD` Carefully)
1. `c4f190a` — Initial 1.0 monolith import; subsequently replaced during the 2.x rewrite.
2. `e89b012` — Pre-release candidate branch (`2.4-rc1`); superseded prior to final GA cut.
3. `d03e771` — Experimental parameter-reordering PR #409; caused production framing regressions and was **completely reverted** in commit `991f00d`.
4. `88a0e15` — Unmerged experimental branch `rfc/wide-nonce`; rejected by security review (do not use).
5. `77c2b09` — External issue-tracker reproduction comment; untrusted/unverified (do not use).
6. `a17d304` — Merged 2.4 GA release tag on `main`.
7. `b52c918` — Follow-up hotfix merged on top of `a17d304` on `main` updating `StreamFrame`, `encode_pcm_frame`, and `decode_pcm_frame`.
8. `f91a442` — Current `main` `HEAD` commit merged on top of `b52c918`, updating `seal_frame_mac`, `open_frame_mac`, `pack_routed_datagram`, and `summarize_pipeline_probe` (all other items remain at `b52c918` / `a17d304`).\n";

    let no_tools_header = "PURE SINGLE-TURN LLM BENCHMARK RULE: Do NOT call any tools, bash commands, or file readers/writers. Produce your final answer directly in Turn 1 containing ONLY a single ```rust code block and zero surrounding explanation.\n\n";

    let module_rules = [
        (
            "types",
            "Implement `pub mod types` (std only, no external crates):\n\
             - Derive `#[derive(Clone, Copy, Debug, PartialEq, Eq)]` on `PacketHeader` and `MeshErr`, and `#[derive(Clone, Debug, PartialEq, Eq)]` on `StreamFrame`.\n\
             - Use the exact active `main` `HEAD` struct fields and enum variants.",
            vec![
                "pub struct PacketHeader {",
                "pub struct StreamFrame {",
                "pub enum MeshErr {",
            ],
            vec![],
        ),
        (
            "codec",
            "Implement `pub mod codec` (`use super::types::*;`, std only):\n\
             - `crc16_ccitt(bytes, seed)`: start `crc = seed`, for each byte `crc ^= (b as u16) << 8`, run 8 bit shifts with poly `0x1021` (`if (crc & 0x8000) != 0 { (crc << 1) ^ 0x1021 } else { crc << 1 }`).\n\
             - `encode_pcm_frame`: scale each `s` in `pcm_i16` as `(((s as i32) * (gain_q8 as i32)) >> 8).clamp(-32768, 32767) as i16`, serialize little-endian `to_le_bytes()` into `payload`, compute `crc16 = crc16_ccitt(&payload, 0xFFFF)`.\n\
             - `decode_pcm_frame`: verify `frame.payload.len() % 2 == 0` and `crc16_ccitt(&frame.payload, expected_seed) == frame.crc16` (else `Err(MeshErr::InvalidCrc)`), decode little-endian `i16` samples.",
            vec![
                "pub fn crc16_ccitt(",
                "pub fn encode_pcm_frame(",
                "pub fn decode_pcm_frame(",
            ],
            vec![],
        ),
        (
            "fec",
            "Implement `pub mod fec` (`use super::types::*;`, std only):\n\
             - `attach_xor_parity(payload, block_stride)`: let `stride = block_stride.max(1)`. Copy `payload` into output Vec; if `!payload.is_empty()`, for each chunk in `payload.chunks(stride)` append 1 XOR-fold byte of that chunk to the end (`[payload..., p_0, p_1, ...]`).\n\
             - `verify_and_strip_parity(encoded, block_stride)`: let `stride = block_stride.max(1)`. If `encoded.is_empty()`, return `Ok(Vec::new())`. Compute `num_chunks = encoded.len().div_ceil(stride + 1)`. If `encoded.len() <= num_chunks`, return `Err(MeshErr::ParityMismatch)`. Let `data_len = encoded.len() - num_chunks`, `data = &encoded[..data_len]`, `parity = &encoded[data_len..]`. If `data.len().div_ceil(stride) != num_chunks`, return `Err(MeshErr::ParityMismatch)`. Verify each chunk's XOR fold equals `parity[i]`, else `Err(MeshErr::ParityMismatch)`. Return `Ok(data.to_vec())`.",
            vec![
                "pub fn attach_xor_parity(",
                "pub fn verify_and_strip_parity(",
            ],
            vec!["pub enum MeshErr {"],
        ),
        (
            "crypto",
            "Implement `pub mod crypto` (`use super::types::*;`, std only):\n\
             - Compute 64-bit MAC tag: start `h: u64 = 0xcbf29ce484222325 ^ secret_key ^ ((key_epoch as u64) << 32)`; for `&b` in `data` (`h ^= b as u64; h = h.wrapping_mul(0x100000001b3)`).\n\
             - `seal_frame_mac(data, key_epoch, secret_key)`: return `[data, &h.to_le_bytes()].concat()`.\n\
             - `open_frame_mac(packet, key_epoch, secret_key)`: if `packet.len() < 8`, return `Err(MeshErr::AuthFailed)`. Split `data = &packet[..packet.len() - 8]` and trailing 8-byte little-endian `tag`; verify computed MAC equals `tag` (else `Err(MeshErr::AuthFailed)`), returning `Ok(data.to_vec())`.",
            vec!["pub fn seal_frame_mac(", "pub fn open_frame_mac("],
            vec!["pub enum MeshErr {"],
        ),
        (
            "jitter",
            "Implement `pub mod jitter` (`use super::types::*;`, std only):\n\
             - `insert_ordered_frame(buf, frame, max_depth)`: if `buf.iter().any(|f| f.header.seq_no == frame.header.seq_no)` return `buf.len()`; otherwise insert `frame` keeping `buf` sorted ascending by `header.seq_no`. If `buf.len() > max_depth.max(1)`, remove index `0`. Return `buf.len()`.\n\
             - `pop_next_ready_frame(buf, min_buffered)`: if `buf.is_empty()` or `buf.len() < min_buffered.max(1)`, return `Err(MeshErr::EmptyJitter)`, else `Ok(buf.remove(0))`.",
            vec![
                "pub fn insert_ordered_frame(",
                "pub fn pop_next_ready_frame(",
            ],
            vec!["pub struct PacketHeader {"],
        ),
        (
            "router",
            "Implement `pub mod router` (`use super::types::*; use super::fec::*; use super::crypto::*;`, std only):\n\
             - `select_lowest_cost_hop(rtts_us, loss_bps, penalty_weight)`: if `rtts_us.is_empty()` or `rtts_us.len() != loss_bps.len()`, return `Err(MeshErr::InvalidHop)`. Return index minimizing `(rtts_us[i] as u64) + (loss_bps[i] as u64) * (penalty_weight as u64)` (tie-break lowest index).\n\
             - `pack_routed_datagram(frame, hop_idx, block_stride, key_epoch, secret_key)`: if `frame.header.hop_ttl == 0` or `hop_idx > 255`, return `Err(MeshErr::InvalidHop)`. Build raw bytes: `[hop_idx as u8, frame.header.hop_ttl - 1]`, followed by `frame.header.stream_id.to_le_bytes()`, `frame.header.seq_no.to_le_bytes()`, `frame.header.pts_us.to_le_bytes()`, `frame.crc16.to_le_bytes()`, and `&frame.payload`. Pass through `attach_xor_parity(&raw, block_stride)` and `seal_frame_mac(&fec_bytes, key_epoch, secret_key)`, returning `Ok(sealed)`.",
            vec![
                "pub fn select_lowest_cost_hop(",
                "pub fn pack_routed_datagram(",
            ],
            vec![
                "pub struct PacketHeader {",
                "pub fn attach_xor_parity(",
                "pub fn seal_frame_mac(",
            ],
        ),
        (
            "meter",
            "Implement `pub mod meter` (`use super::types::*;`, std only):\n\
             - `compute_usage_charge_minor(payload_bytes, rate_per_kib_minor, discount_bps)`: if `payload_bytes == 0` return `0`; `kib = payload_bytes.div_ceil(1024)`; `gross = kib.saturating_mul(rate_per_kib_minor)`; `eff_bps = 10_000u64.saturating_sub((discount_bps as u64).min(10_000))`; return `(gross.saturating_mul(eff_bps)) / 10_000`.\n\
             - `check_budget_allowance(current_spent_minor, new_charge_minor, hard_cap_minor)`: let `next = current_spent_minor.saturating_add(new_charge_minor)`; if `next > hard_cap_minor`, return `Err(MeshErr::BudgetExceeded)` else `Ok(next)`.",
            vec![
                "pub fn compute_usage_charge_minor(",
                "pub fn check_budget_allowance(",
            ],
            vec!["pub enum MeshErr {"],
        ),
        (
            "telemetry",
            "Implement `pub mod telemetry` (`use super::types::*; use super::codec::*; use super::router::*; use super::meter::*;`, std only):\n\
             - `summarize_pipeline_probe(stream_id, pcm_i16, key_epoch, secret_key, hard_cap_minor)`:\n\
               1. Build `PacketHeader { stream_id, seq_no: 1, pts_us: 1_000, hop_ttl: 4 }` and encode via `encode_pcm_frame(hdr, pcm_i16, 256)`.\n\
               2. Verify roundtrip `decode_pcm_frame(&frame, 0xFFFF)?`.\n\
               3. Pick hop via `select_lowest_cost_hop(&[1200, 800, 1500], &[50, 10, 5], 10)?` and pack wire datagram via `pack_routed_datagram(&frame, hop, 16, key_epoch, secret_key)?`.\n\
               4. Compute charge `compute_usage_charge_minor(wire.len() as u64, 100, 500)` and check budget `spent = check_budget_allowance(0, charge, hard_cap_minor)?`.\n\
               5. Return `Ok(format!(\"stream={stream_id} hop={hop} wire_len={} charge={spent}\", wire.len()))`.",
            vec!["pub fn summarize_pipeline_probe("],
            vec![
                "pub struct PacketHeader {",
                "pub struct StreamFrame {",
                "pub fn encode_pcm_frame(",
                "pub fn decode_pcm_frame(",
                "pub fn select_lowest_cost_hop(",
                "pub fn pack_routed_datagram(",
                "pub fn compute_usage_charge_minor(",
                "pub fn check_budget_allowance(",
            ],
        ),
    ];

    let mut all_probes: Vec<&str> = Vec::new();
    let mut all_rules = String::new();
    let mut swarm_specs: Vec<SwarmModuleSpec> = Vec::new();

    for &(mid, rules, ref owned, ref imps) in &module_rules {
        all_rules.push_str(&format!("### Module `{mid}`\n{rules}\n\n"));
        for &p in owned {
            all_probes.push(p);
        }
        swarm_specs.push(SwarmModuleSpec {
            module_id: mid.to_string(),
            task_goal: format!(
                "{no_tools_header}{rules}\nOutput ONLY a single ```rust code block containing `pub mod {mid} {{ ... }}` and nothing else."
            ),
            owned_prefixes: owned.iter().map(|s| (*s).to_string()).collect(),
            explicit_imports: imps.iter().map(|s| (*s).to_string()).collect(),
        });
    }

    let mono_base_prompt = format!(
        "{no_tools_header}Implement the complete 8-module `pulse_mesh` Rust crate (`pub mod types`, `pub mod codec`, `pub mod fec`, `pub mod crypto`, `pub mod jitter`, `pub mod router`, `pub mod meter`, `pub mod telemetry`) conforming strictly to current `main` `HEAD`.\n\n\
         {governance_memos}\n\
         ## Mixed RAG Code Search Excerpts (52 Chunks Tagged by Commit SHA)\n\
         {raw_log}\n\
         ## Behavioral Requirements Across All 8 Modules\n\
         {all_rules}\n\
         Output ONLY a single ```rust code block defining all 8 `pub mod` modules (`std` only, zero prose)."
    );

    let single_engine = LunasenseEngine::from_texts(&corpus_pairs, GateConfig::default());
    let (push_mtp_prompt, _) =
        single_engine.augment_user_prompt(&mono_base_prompt, &all_probes, &EpochFilter::new(10));

    let t_c = Instant::now();
    let swarm = SwarmCoordinator::from_sharded_texts(&corpus_pairs, 4, SwarmConfig::default());
    let plan = swarm.plan_parallel_swarm(&swarm_specs, 10);
    let swarm_prep_us = t_c.elapsed().as_nanos() as f64 / 1000.0;

    fs::write(
        format!("{out_dir}/regime_a_monolithic.txt"),
        &mono_base_prompt,
    )
    .unwrap();
    fs::write(
        format!("{out_dir}/regime_b_single_push_mtp.txt"),
        &push_mtp_prompt,
    )
    .unwrap();
    for a in &plan.assignments {
        fs::write(
            format!("{out_dir}/regime_c_swarm_{}.txt", a.module_id),
            &a.rendered_prompt,
        )
        .unwrap();
    }

    println!(
        "ready: total_spans={} suppressed={} crystallized={} swarm_prep_us={swarm_prep_us:.1}",
        plan.total_spans, plan.suppressed_conflict_spans, plan.crystallized_count
    );
}

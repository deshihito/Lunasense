//! Opt-in Ring-1 thin C-ABI FFI wrapper (`crates/lunasense-ffi`) around safe `lunasense` v0.5.0 APIs.
//!
//! Keeps the core `lunasense` crate `100%` `#![forbid(unsafe_code)]` while exposing zero-allocation
//! `extern "C"` entry points for in-process C/C++/Python local LLM sampling loops.

#![deny(unsafe_op_in_unsafe_fn)]

use lunasense::{
    ContractDecodingDfa, ContractDfaState, EpochFilter, GateConfig, GraftedDraftTree,
    LunasenseEngine, MtpGraftConfig, MtpLookaheadBranch, SpanMeta, SubwordTokenizer,
    VocabBitmask200k, VOCAB_200K_WORDS,
};
use std::panic::catch_unwind;
use std::slice;

pub const LUNASENSE_OK: i32 = 0;
pub const LUNASENSE_ERR_NULL_PTR: i32 = -1;
pub const LUNASENSE_ERR_INVALID_LEN: i32 = -2;
pub const LUNASENSE_ERR_INVALID_STATE: i32 = -4;
pub const LUNASENSE_ERR_INVALID_UTF8: i32 = -5;
pub const LUNASENSE_ERR_INTERNAL_PANIC: i32 = -7;

/// Opaque FFI handle wrapping a resident [`LunasenseEngine`].
pub struct LunasenseHandle {
    engine: LunasenseEngine<SubwordTokenizer>,
    graft_cfg: MtpGraftConfig,
}

impl LunasenseHandle {
    /// Construct a handle from in-memory verified source documents.
    pub fn from_texts(documents: &[(&str, SpanMeta)]) -> Self {
        Self {
            engine: LunasenseEngine::from_texts(documents, GateConfig::default()),
            graft_cfg: MtpGraftConfig::default(),
        }
    }
}

/// Opaque FFI handle wrapping a precompiled [`ContractDecodingDfa`].
pub struct LunasenseDfaHandle {
    dfa: ContractDecodingDfa,
}

impl LunasenseDfaHandle {
    /// Construct a handle from an existing [`ContractDecodingDfa`].
    pub const fn new(dfa: ContractDecodingDfa) -> Self {
        Self { dfa }
    }
}

/// Free a [`LunasenseHandle`] allocated on the Rust heap.
///
/// # Safety
/// `handle` must be either null or a valid pointer previously returned by Rust and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn lunasense_handle_free(handle: *mut LunasenseHandle) {
    if !handle.is_null() {
        // SAFETY: caller guarantees `handle` is a valid uniquely owned Box pointer.
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}

/// Free a [`LunasenseDfaHandle`] allocated on the Rust heap.
///
/// # Safety
/// `dfa` must be either null or a valid pointer previously returned by Rust and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn lunasense_dfa_handle_free(dfa: *mut LunasenseDfaHandle) {
    if !dfa.is_null() {
        // SAFETY: caller guarantees `dfa` is a valid uniquely owned Box pointer.
        unsafe {
            drop(Box::from_raw(dfa));
        }
    }
}

/// Synthesize a `<= 128`-node [`GraftedDraftTree`] in-place with zero heap allocations on the C-ABI boundary.
///
/// # Safety
/// All non-empty pointer/length pairs and `out_tree` must point to valid, aligned memory for the call duration.
#[no_mangle]
pub unsafe extern "C" fn lunasense_mtp_graft_propose(
    handle: *const LunasenseHandle,
    prompt_utf8: *const u8,
    prompt_len: usize,
    prefix_tokens: *const u32,
    prefix_len: usize,
    mtp_branches: *const MtpLookaheadBranch,
    mtp_len: usize,
    current_epoch: i64,
    out_tree: *mut GraftedDraftTree,
) -> i32 {
    if handle.is_null() || out_tree.is_null() {
        return LUNASENSE_ERR_NULL_PTR;
    }
    if (prompt_len > 0 && prompt_utf8.is_null())
        || (prefix_len > 0 && prefix_tokens.is_null())
        || (mtp_len > 0 && mtp_branches.is_null())
    {
        return LUNASENSE_ERR_NULL_PTR;
    }
    if prefix_len > 65_536 || mtp_len > 64 || prompt_len > (1 << 20) {
        return LUNASENSE_ERR_INVALID_LEN;
    }

    let res = catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: validated non-null pointers and bounded lengths above.
        let (h_ref, prompt_bytes, pfx_slice, mtp_slice, tree_mut) = unsafe {
            let h = &*handle;
            let pb = if prompt_len == 0 {
                &[][..]
            } else {
                slice::from_raw_parts(prompt_utf8, prompt_len)
            };
            let ps = if prefix_len == 0 {
                &[][..]
            } else {
                slice::from_raw_parts(prefix_tokens, prefix_len)
            };
            let ms = if mtp_len == 0 {
                &[][..]
            } else {
                slice::from_raw_parts(mtp_branches, mtp_len)
            };
            (h, pb, ps, ms, &mut *out_tree)
        };

        let Ok(prompt_str) = std::str::from_utf8(prompt_bytes) else {
            return LUNASENSE_ERR_INVALID_UTF8;
        };
        let filter = EpochFilter::new(current_epoch);
        h_ref.engine.graft_for_prefix(
            prompt_str,
            pfx_slice,
            mtp_slice,
            &filter,
            None,
            &h_ref.graft_cfg,
            tree_mut,
        );
        LUNASENSE_OK
    }));

    res.unwrap_or(LUNASENSE_ERR_INTERNAL_PANIC)
}

/// Fill a caller-owned `[u64; 3125]` (`25,000`-byte) allowed-vocabulary bitmask in `< 15 µs`.
///
/// # Safety
/// `dfa` and `out_words_3125` (`3,125` `u64` words) must point to valid aligned memory.
#[no_mangle]
pub unsafe extern "C" fn lunasense_dfa_fill_bitmask(
    dfa: *const LunasenseDfaHandle,
    prompt_utf8: *const u8,
    prompt_len: usize,
    dfa_state: u32,
    recent_tokens: *const u32,
    recent_len: usize,
    out_words_3125: *mut u64,
) -> i32 {
    if dfa.is_null() || out_words_3125.is_null() {
        return LUNASENSE_ERR_NULL_PTR;
    }
    if (prompt_len > 0 && prompt_utf8.is_null()) || (recent_len > 0 && recent_tokens.is_null()) {
        return LUNASENSE_ERR_NULL_PTR;
    }
    let Some(state) = ContractDfaState::from_u32(dfa_state) else {
        return LUNASENSE_ERR_INVALID_STATE;
    };

    let res = catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: pointers checked non-null; caller owns 3,125 u64 words.
        let (dfa_ref, prompt_bytes, recent_slice, out_slice) = unsafe {
            let d = &*dfa;
            let pb = if prompt_len == 0 {
                &[][..]
            } else {
                slice::from_raw_parts(prompt_utf8, prompt_len)
            };
            let rs = if recent_len == 0 {
                &[][..]
            } else {
                slice::from_raw_parts(recent_tokens, recent_len)
            };
            let os = slice::from_raw_parts_mut(out_words_3125, VOCAB_200K_WORDS);
            (d, pb, rs, os)
        };
        let Ok(prompt_str) = std::str::from_utf8(prompt_bytes) else {
            return LUNASENSE_ERR_INVALID_UTF8;
        };
        let mut tmp = VocabBitmask200k::new_empty();
        dfa_ref
            .dfa
            .compute_allowed_vocab_bitmask(prompt_str, state, recent_slice, &mut tmp);
        out_slice.copy_from_slice(&tmp.words);
        LUNASENSE_OK
    }));

    res.unwrap_or(LUNASENSE_ERR_INTERNAL_PANIC)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lunasense::Tokenizer;

    #[test]
    fn ffi_graft_and_dfa_bitmask_roundtrip_cleanly() {
        let handle = LunasenseHandle::from_texts(&[(
            "pub fn verify_quorum_frame(epoch: i64, crc: u32) -> Result<bool, FrameErr>;\n",
            SpanMeta::active_verified(1),
        )]);
        let pfx = handle
            .engine
            .tokenizer()
            .encode("pub fn verify_quorum_frame(");
        let mut out_tree = GraftedDraftTree::empty();

        // SAFETY: stack references live across the synchronous FFI call.
        let rc = unsafe {
            lunasense_mtp_graft_propose(
                &handle,
                b"implement caller".as_ptr(),
                16,
                pfx.as_ptr(),
                pfx.len(),
                std::ptr::null(),
                0,
                0,
                &mut out_tree,
            )
        };
        assert_eq!(rc, LUNASENSE_OK);
        assert!(!out_tree.is_empty());

        let dfa = LunasenseDfaHandle::new(ContractDecodingDfa::compile(
            handle.engine.tokenizer(),
            512,
            &[
                "pub fn verify_quorum_frame(epoch: i64, crc: u32) -> Result<bool, FrameErr>;"
                    .to_string(),
            ],
            &[],
            &["4096".to_string()],
            &["deprecated_v0_frame".to_string()],
        ));
        let mut words = [0u64; VOCAB_200K_WORDS];
        // SAFETY: `words` has exact length `VOCAB_200K_WORDS` (`3125`).
        let rc_dfa = unsafe {
            lunasense_dfa_fill_bitmask(
                &dfa,
                std::ptr::null(),
                0,
                0,
                std::ptr::null(),
                0,
                words.as_mut_ptr(),
            )
        };
        assert_eq!(rc_dfa, LUNASENSE_OK);
        let ones: u32 = words.iter().map(|w| w.count_ones()).sum();
        assert!(ones > 100 && ones < 512);
    }
}

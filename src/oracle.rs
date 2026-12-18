//! Domain-agnostic validity and verification-tier contracts (`ValidityOracle`).
//!
//! Decouples speculative pre-drafting from any specific storage engine so callers can back
//! `lunasense` with Git worktrees, LSP typecheckers (`cargo check` / `tsc` / `pyright`),
//! database `information_schema` catalogs, OpenAPI/Protobuf registries, or session logs.

/// Verification integrity tier inspired by the Biba integrity lattice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum VerificationTier {
    /// Unverified external text, failed tool output, or uncompiled scratch draft.
    /// Hard-masked out of speculative Push-MTP proposals by default.
    Quarantined = 0,
    /// Multi-source corroborated or user-confirmed session span.
    Corroborated = 1,
    /// Compiler/LSP type-checked HEAD code, live DB `information_schema`, or canonical spec.
    Verified = 2,
}

impl VerificationTier {
    /// Bitmask representation (`1 << tier`).
    #[inline]
    pub const fn bit_mask(self) -> u8 {
        1u8 << (self as u8)
    }

    /// Parse from CLI / JSON label (`"quarantined"`, `"corroborated"`, `"verified"`).
    pub fn from_label(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "quarantined" | "l0" | "untrusted" => Some(Self::Quarantined),
            "corroborated" | "l1" => Some(Self::Corroborated),
            "verified" | "l2" | "head" => Some(Self::Verified),
            _ => None,
        }
    }
}

/// Bitmask permitting [`VerificationTier::Corroborated`] and [`VerificationTier::Verified`].
pub const TIER_MASK_TRUSTED_DEFAULT: u8 =
    VerificationTier::Corroborated.bit_mask() | VerificationTier::Verified.bit_mask();

/// Temporal and integrity metadata attached to an indexed token span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpanMeta {
    /// Application-defined span or symbol identifier.
    pub span_id: u64,
    /// Inclusive epoch or revision number at which this span became valid.
    pub valid_from: i64,
    /// Exclusive epoch or revision number at which this span was superseded (`i64::MAX` = active).
    pub invalid_at: i64,
    /// Verification integrity tier.
    pub tier: VerificationTier,
}

impl Default for SpanMeta {
    fn default() -> Self {
        Self::active_verified(0)
    }
}

impl SpanMeta {
    /// Construct metadata with explicit bi-temporal `[valid_from, invalid_at)` window and tier.
    #[inline]
    pub const fn new(
        span_id: u64,
        valid_from: i64,
        invalid_at: i64,
        tier: VerificationTier,
    ) -> Self {
        Self {
            span_id,
            valid_from,
            invalid_at,
            tier,
        }
    }

    /// Construct an always-active [`VerificationTier::Verified`] span metadata record.
    #[inline]
    pub const fn active_verified(span_id: u64) -> Self {
        Self {
            span_id,
            valid_from: i64::MIN,
            invalid_at: i64::MAX,
            tier: VerificationTier::Verified,
        }
    }

    /// Construct a quarantined (`L0`) span metadata record.
    #[inline]
    pub const fn quarantined(span_id: u64) -> Self {
        Self {
            span_id,
            valid_from: i64::MIN,
            invalid_at: i64::MAX,
            tier: VerificationTier::Quarantined,
        }
    }
}

/// Pluggable oracle deciding whether an indexed span is currently valid and trusted.
pub trait ValidityOracle {
    /// Returns `true` iff `meta` is active and permitted to contribute to speculative drafts.
    fn is_span_active(&self, meta: &SpanMeta) -> bool;

    /// Fast $O(1)$ block-level pruning check over a 64-entry RSA block summary.
    ///
    /// Returns `false` when no span inside `[min_valid_from, max_invalid_at)` with `tier_mask`
    /// can satisfy [`ValidityOracle::is_span_active`]. Defaults to `true` (conservative).
    #[inline]
    fn may_intersect_block(
        &self,
        _min_valid_from: i64,
        _max_invalid_at: i64,
        _tier_mask: u8,
    ) -> bool {
        true
    }
}

/// Default epoch + verification-tier filter enforcing `[valid_from, invalid_at)` and
/// `Quarantined` hard-masking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochFilter {
    /// Current query epoch or revision timestamp.
    pub current_epoch: i64,
    /// Hard-reject [`VerificationTier::Quarantined`] spans when `true` (default).
    pub reject_quarantined: bool,
    /// Bitmask of allowed [`VerificationTier`] values.
    pub allowed_tier_mask: u8,
}

impl Default for EpochFilter {
    fn default() -> Self {
        Self::new(0)
    }
}

impl EpochFilter {
    /// Create a strict filter at `current_epoch` rejecting `Quarantined` spans.
    #[inline]
    pub const fn new(current_epoch: i64) -> Self {
        Self {
            current_epoch,
            reject_quarantined: true,
            allowed_tier_mask: TIER_MASK_TRUSTED_DEFAULT,
        }
    }
}

impl ValidityOracle for EpochFilter {
    #[inline]
    fn is_span_active(&self, meta: &SpanMeta) -> bool {
        if !(meta.valid_from <= self.current_epoch && self.current_epoch < meta.invalid_at) {
            return false;
        }
        if self.reject_quarantined && matches!(meta.tier, VerificationTier::Quarantined) {
            return false;
        }
        (meta.tier.bit_mask() & self.allowed_tier_mask) != 0
    }

    #[inline]
    fn may_intersect_block(&self, min_valid_from: i64, max_invalid_at: i64, tier_mask: u8) -> bool {
        if self.current_epoch < min_valid_from || self.current_epoch >= max_invalid_at {
            return false;
        }
        let mut effective_mask = self.allowed_tier_mask;
        if self.reject_quarantined {
            effective_mask &= !VerificationTier::Quarantined.bit_mask();
        }
        (tier_mask & effective_mask) != 0
    }
}

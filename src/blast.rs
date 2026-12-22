//! Sub-10 µs Difference-Logic / Allen-Interval UNSAT & Minimal Unsatisfiable Core (MUC) Solver
//! paired with a Sub-150 µs Tiled Bit-Parallel (`SymbolMaskBank`) Counterfactual What-If
//! Blast-Radius Calculator (`SPEC_V0_5_0` §6).

use crate::bvocab::fnv1a_64_raw;
use crate::json::JsonVal;
use crate::swarm::extract_primary_symbol;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::{OnceLock, RwLock};
use std::time::Instant;

/// Maximum distinct variables per neighborhood Bellman-Ford difference-logic solve (`0` heap allocs).
pub const MAX_NEIGHBORHOOD_VARS: usize = 256;

/// Inline stack fast-path bitset capacity (`8 * 64 = 512` symbols).
pub const INLINE_BITSET_SYMBOLS: usize = 512;

/// Minimum clamped output token budget for [`BlastRadiusReport::packed_impact_summary`].
pub const MIN_WHAT_IF_BUDGET_TOKENS: usize = 100;

/// Maximum clamped output token budget for [`BlastRadiusReport::packed_impact_summary`].
pub const MAX_WHAT_IF_BUDGET_TOKENS: usize = 500;

/// Built-in property ID representing a public function's parameter arity.
pub const PROP_SIGNATURE_ARITY: u16 = 0xFF01;

const FLAG_MIN_EXCLUSIVE: u8 = 1 << 0;
const FLAG_MAX_EXCLUSIVE: u8 = 1 << 1;
const FLAG_EXACT_F64: u8 = 0x04;
const FLAG_EXACT_I64: u8 = 0x08;
const FLAG_EXACT_U64: u8 = 0x10;
const FLAG_INTERNED_128: u8 = 0x20;
const FLAG_INVALID_SENTINEL: u8 = 0x40;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum ExactScalar {
    F64(f64),
    I128(i128),
    U128(u128),
}

impl ExactScalar {
    #[inline]
    fn to_f64_lossy(self) -> f64 {
        match self {
            Self::F64(v) => v,
            Self::I128(v) => v as f64,
            Self::U128(v) => v as f64,
        }
    }

    #[inline]
    fn is_nan(self) -> bool {
        matches!(self, Self::F64(v) if v.is_nan())
    }

    #[inline]
    fn negated(self) -> Option<Self> {
        match self {
            Self::F64(v) => Some(Self::F64(-v)),
            Self::I128(v) => v.checked_neg().map(Self::I128),
            Self::U128(0) => Some(Self::I128(0)),
            Self::U128(u) => {
                if u <= (i128::MAX as u128) {
                    Some(Self::I128(-(u as i128)))
                } else if u == (i128::MAX as u128) + 1 {
                    Some(Self::I128(i128::MIN))
                } else {
                    None
                }
            }
        }
    }

    #[inline]
    fn to_ext_exact(self) -> Option<ExtExact> {
        match self {
            Self::F64(v) => {
                if v.is_nan() {
                    None
                } else if v == f64::INFINITY {
                    Some(ExtExact::PosInf)
                } else if v == f64::NEG_INFINITY {
                    Some(ExtExact::NegInf)
                } else {
                    Some(ExtExact::Finite(ExactDyadic::from_f64(v)))
                }
            }
            Self::I128(i) => Some(ExtExact::Finite(ExactDyadic::from_i128(i))),
            Self::U128(u) => Some(ExtExact::Finite(ExactDyadic::from_u128(u))),
        }
    }
}

fn intern_128_table() -> &'static RwLock<Vec<ExactScalar>> {
    static TABLE: OnceLock<RwLock<Vec<ExactScalar>>> = OnceLock::new();
    TABLE.get_or_init(|| RwLock::new(Vec::new()))
}

fn intern_wide_scalar(val: ExactScalar) -> u32 {
    {
        let r = intern_128_table().read().unwrap_or_else(|e| e.into_inner());
        for (idx, item) in r.iter().enumerate() {
            if *item == val {
                return idx as u32;
            }
        }
    }
    let mut w = intern_128_table()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    for (idx, item) in w.iter().enumerate() {
        if *item == val {
            return idx as u32;
        }
    }
    let id = w.len() as u32;
    w.push(val);
    id
}

fn lookup_wide_scalar(id: u32) -> ExactScalar {
    let r = intern_128_table().read().unwrap_or_else(|e| e.into_inner());
    r.get(id as usize)
        .copied()
        .unwrap_or(ExactScalar::F64(f64::NAN))
}

const DYADIC_LIMBS: usize = 35;
const DYADIC_INT_SHIFT: usize = 1074;

/// Exact 2240-bit two's-complement dyadic rational (`value = integer * 2^-1074`).
/// Represents EVERY finite IEEE-754 `f64`, `i128`, and `u128` bit-for-bit losslessly with
/// 142 bits of summation headroom above `f64::MAX` (`0` heap allocations).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExactDyadic([u64; DYADIC_LIMBS]);

impl ExactDyadic {
    pub(crate) const ZERO: Self = Self([0u64; DYADIC_LIMBS]);

    fn negated(mut w: [u64; DYADIC_LIMBS]) -> [u64; DYADIC_LIMBS] {
        let mut carry = 1u128;
        for limb in &mut w {
            let s = (!*limb as u128) + carry;
            *limb = s as u64;
            carry = s >> 64;
        }
        w
    }

    fn from_u128_shifted(mag: u128, bit_shift: usize, negative: bool) -> Self {
        if mag == 0 {
            return Self::ZERO;
        }
        let mut w = [0u64; DYADIC_LIMBS];
        let word_idx = bit_shift / 64;
        let bit_off = bit_shift % 64;
        let lo = mag as u64;
        let hi = (mag >> 64) as u64;
        if word_idx < DYADIC_LIMBS {
            w[word_idx] = lo << bit_off;
        }
        if bit_off == 0 {
            if word_idx + 1 < DYADIC_LIMBS {
                w[word_idx + 1] = hi;
            }
        } else {
            if word_idx + 1 < DYADIC_LIMBS {
                w[word_idx + 1] = (lo >> (64 - bit_off)) | (hi << bit_off);
            }
            if word_idx + 2 < DYADIC_LIMBS {
                w[word_idx + 2] = hi >> (64 - bit_off);
            }
        }
        if negative {
            w = Self::negated(w);
        }
        Self(w)
    }

    #[inline]
    pub(crate) fn from_f64(v: f64) -> Self {
        if v == 0.0 || !v.is_finite() {
            return Self::ZERO;
        }
        let bits = v.to_bits();
        let neg = (bits >> 63) != 0;
        let exp = ((bits >> 52) & 0x7ff) as usize;
        let frac = bits & ((1u64 << 52) - 1);
        if exp == 0 {
            Self::from_u128_shifted(frac as u128, 0, neg)
        } else {
            let mant = (1u64 << 52) | frac;
            Self::from_u128_shifted(mant as u128, exp - 1, neg)
        }
    }

    #[inline]
    pub(crate) fn from_u128(u: u128) -> Self {
        Self::from_u128_shifted(u, DYADIC_INT_SHIFT, false)
    }

    #[inline]
    pub(crate) fn from_i128(i: i128) -> Self {
        Self::from_u128_shifted(i.unsigned_abs(), DYADIC_INT_SHIFT, i < 0)
    }

    #[inline]
    pub(crate) fn is_negative(&self) -> bool {
        (self.0[DYADIC_LIMBS - 1] as i64) < 0
    }

    #[inline]
    pub(crate) fn neg(&self) -> Self {
        Self(Self::negated(self.0))
    }

    #[inline]
    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let mut out = [0u64; DYADIC_LIMBS];
        let mut carry = 0u128;
        for (slot, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(rhs.0.iter())) {
            let s = (a as u128) + (b as u128) + carry;
            *slot = s as u64;
            carry = s >> 64;
        }
        Self(out)
    }

    pub(crate) fn negative_f64_witness(&self) -> f64 {
        let mag = if self.is_negative() {
            self.neg().0
        } else {
            return 0.0;
        };
        let mut top_word = None;
        for idx in (0..DYADIC_LIMBS).rev() {
            if mag[idx] != 0 {
                top_word = Some(idx);
                break;
            }
        }
        let Some(tw) = top_word else {
            return 0.0;
        };
        let lead = mag[tw].leading_zeros() as usize;
        let msb_bit = tw * 64 + (63 - lead);
        let exp_pow2 = (msb_bit as isize) - (DYADIC_INT_SHIFT as isize);
        if exp_pow2 > 1023 {
            f64::NEG_INFINITY
        } else if exp_pow2 < -1074 {
            -f64::MIN_POSITIVE
        } else {
            // Extract up to 53 top bits for witness diagnostics
            let hi = mag[tw] as u128;
            let lo = if tw > 0 { mag[tw - 1] as u128 } else { 0 };
            let combined = (hi << 64) | lo;
            let top64 = (combined >> (64 - lead)) as u64;
            let approx = (top64 as f64) * 2.0_f64.powi((exp_pow2 as i32) - 63);
            if approx < 0.0 {
                approx
            } else if approx > 0.0 {
                -approx
            } else {
                -f64::MIN_POSITIVE
            }
        }
    }
}

impl Ord for ExactDyadic {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        let top_a = self.0[DYADIC_LIMBS - 1] as i64;
        let top_b = other.0[DYADIC_LIMBS - 1] as i64;
        match top_a.cmp(&top_b) {
            Ordering::Equal => {
                for idx in (0..(DYADIC_LIMBS - 1)).rev() {
                    match self.0[idx].cmp(&other.0[idx]) {
                        Ordering::Equal => continue,
                        non_eq => return non_eq,
                    }
                }
                Ordering::Equal
            }
            non_eq => non_eq,
        }
    }
}

impl PartialOrd for ExactDyadic {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ExtExact {
    NegInf,
    Finite(ExactDyadic),
    PosInf,
}

#[inline]
fn fnv1a_32(s: &str) -> u32 {
    let h = fnv1a_64_raw(s.trim().as_bytes());
    ((h >> 32) as u32) ^ (h as u32)
}

/// Comparison operator encoded inside a 24-byte [`TypedConstraintAtom`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstraintOp {
    /// Exact equality (`x == v`).
    Eq = 0,
    /// Point inequality exclusion (`x != v`).
    Ne = 1,
    /// Inclusive upper bound (`x <= v`).
    Le = 2,
    /// Strict upper bound (`x < v`).
    Lt = 3,
    /// Inclusive lower bound (`x >= v`).
    Ge = 4,
    /// Strict lower bound (`x > v`).
    Gt = 5,
    /// Bounded interval (`val_min <= x <= val_max`).
    InRange = 6,
}

/// 24-byte fixed-width typed constraint atom (`#[repr(C)]`) active on `[valid_from_epoch, valid_to_epoch)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TypedConstraintAtom {
    /// Monotonic atom / clause identifier (`#c<atom_id>`).
    pub atom_id: u32,
    /// 32-bit FNV-1a hash of normalized subject identifier.
    pub subj_hash32: u32,
    /// 16-bit property identifier (`0` for scalar constant/variable, or hashed attribute).
    pub prop_id: u16,
    /// Relational operator.
    pub op: ConstraintOp,
    /// Exclusivity bitflags (`FLAG_MIN_EXCLUSIVE | FLAG_MAX_EXCLUSIVE`).
    pub flags: u8,
    /// Lower numeric bound (`f32::NEG_INFINITY` when unbounded below).
    pub val_min: f32,
    /// Upper numeric bound (`f32::INFINITY` when unbounded above).
    pub val_max: f32,
    /// Inclusive start epoch (`i16::MIN` = unbounded past).
    pub valid_from_epoch: i16,
    /// Exclusive end epoch (`i16::MAX` = currently active).
    pub valid_to_epoch: i16,
}

impl TypedConstraintAtom {
    /// Construct an always-active scalar constraint on `subject` (`[i16::MIN, i16::MAX)`).
    pub fn active_scalar(atom_id: u32, subject: &str, op: ConstraintOp, a: f32, b: f32) -> Self {
        Self::with_epochs(atom_id, fnv1a_32(subject), 0, op, a, b, i16::MIN, i16::MAX)
    }

    /// Construct a constraint atom with explicit subject hash, property ID, and epoch window.
    #[allow(clippy::too_many_arguments)]
    pub const fn with_epochs(
        atom_id: u32,
        subj_hash32: u32,
        prop_id: u16,
        op: ConstraintOp,
        a: f32,
        b: f32,
        valid_from_epoch: i16,
        valid_to_epoch: i16,
    ) -> Self {
        let (val_min, val_max, flags) = match op {
            ConstraintOp::Eq | ConstraintOp::Ne => (a, a, 0),
            ConstraintOp::Le => (f32::NEG_INFINITY, a, 0),
            ConstraintOp::Lt => (f32::NEG_INFINITY, a, FLAG_MAX_EXCLUSIVE),
            ConstraintOp::Ge => (a, f32::INFINITY, 0),
            ConstraintOp::Gt => (a, f32::INFINITY, FLAG_MIN_EXCLUSIVE),
            ConstraintOp::InRange => (a, b, 0),
        };
        Self {
            atom_id,
            subj_hash32,
            prop_id,
            op,
            flags,
            val_min,
            val_max,
            valid_from_epoch,
            valid_to_epoch,
        }
    }

    #[inline]
    pub(crate) fn invalid_sentinel(
        atom_id: u32,
        subj_hash32: u32,
        valid_from_epoch: i16,
        valid_to_epoch: i16,
    ) -> Self {
        Self {
            atom_id,
            subj_hash32,
            prop_id: u16::MAX,
            op: ConstraintOp::InRange,
            flags: FLAG_INVALID_SENTINEL,
            valid_from_epoch,
            valid_to_epoch,
            val_min: 1.0,
            val_max: -1.0,
        }
    }

    #[inline]
    pub(crate) fn single_exact_with_epochs(
        atom_id: u32,
        subj_hash32: u32,
        prop_id: u16,
        op: ConstraintOp,
        exact_val: ExactScalar,
        valid_from_epoch: i16,
        valid_to_epoch: i16,
    ) -> Self {
        if exact_val.is_nan() {
            return Self::invalid_sentinel(atom_id, subj_hash32, valid_from_epoch, valid_to_epoch);
        }
        let excl = match op {
            ConstraintOp::Lt => FLAG_MAX_EXCLUSIVE,
            ConstraintOp::Gt => FLAG_MIN_EXCLUSIVE,
            _ => 0,
        };
        let (enc_flag, bits): (u8, u64) = match exact_val {
            ExactScalar::F64(v) => (FLAG_EXACT_F64, v.to_bits()),
            ExactScalar::I128(i) => {
                if let Ok(i64_v) = i64::try_from(i) {
                    (FLAG_EXACT_I64, i64_v as u64)
                } else if let Ok(u64_v) = u64::try_from(i) {
                    (FLAG_EXACT_U64, u64_v)
                } else {
                    (FLAG_INTERNED_128, intern_wide_scalar(exact_val) as u64)
                }
            }
            ExactScalar::U128(u) => {
                if let Ok(u64_v) = u64::try_from(u) {
                    (FLAG_EXACT_U64, u64_v)
                } else {
                    (FLAG_INTERNED_128, intern_wide_scalar(exact_val) as u64)
                }
            }
        };
        Self {
            atom_id,
            subj_hash32,
            prop_id,
            op,
            flags: excl | enc_flag,
            valid_from_epoch,
            valid_to_epoch,
            val_min: f32::from_bits(bits as u32),
            val_max: f32::from_bits((bits >> 32) as u32),
        }
    }

    #[inline]
    pub(crate) fn bounds_exact(&self) -> Option<(ExtExact, ExtExact)> {
        if (self.flags & FLAG_INVALID_SENTINEL) != 0 {
            return None;
        }
        let raw64 = (self.val_min.to_bits() as u64) | ((self.val_max.to_bits() as u64) << 32);
        let single_opt: Option<ExtExact> = if (self.flags & FLAG_EXACT_F64) != 0 {
            ExactScalar::F64(f64::from_bits(raw64)).to_ext_exact()
        } else if (self.flags & FLAG_EXACT_I64) != 0 {
            Some(ExtExact::Finite(ExactDyadic::from_i128(
                (raw64 as i64) as i128,
            )))
        } else if (self.flags & FLAG_EXACT_U64) != 0 {
            Some(ExtExact::Finite(ExactDyadic::from_u128(raw64 as u128)))
        } else if (self.flags & FLAG_INTERNED_128) != 0 {
            lookup_wide_scalar(raw64 as u32).to_ext_exact()
        } else {
            if self.val_min.is_nan() || self.val_max.is_nan() {
                return None;
            }
            let lo = if self.val_min == f32::NEG_INFINITY {
                ExtExact::NegInf
            } else if self.val_min == f32::INFINITY {
                ExtExact::PosInf
            } else {
                ExtExact::Finite(ExactDyadic::from_f64(self.val_min as f64))
            };
            let hi = if self.val_max == f32::NEG_INFINITY {
                ExtExact::NegInf
            } else if self.val_max == f32::INFINITY {
                ExtExact::PosInf
            } else {
                ExtExact::Finite(ExactDyadic::from_f64(self.val_max as f64))
            };
            return Some((lo, hi));
        };
        let v = single_opt?;
        Some(match self.op {
            ConstraintOp::Eq | ConstraintOp::Ne | ConstraintOp::InRange => (v, v),
            ConstraintOp::Le | ConstraintOp::Lt => (ExtExact::NegInf, v),
            ConstraintOp::Ge | ConstraintOp::Gt => (v, ExtExact::PosInf),
        })
    }
}

/// Difference-logic edge `x_u - x_v <= max_diff` active on `[valid_from_epoch, valid_to_epoch)`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DifferenceConstraint {
    /// Monotonic atom / clause identifier (`#c<atom_id>`).
    pub atom_id: u32,
    /// Left variable hash `u` in `x_u - x_v <= max_diff`.
    pub var_u: u32,
    /// Right variable hash `v` in `x_u - x_v <= max_diff`.
    pub var_v: u32,
    /// Maximum permitted difference `c`.
    pub max_diff: f32,
    /// Exact representation of `max_diff` when parsed from an exact integer or `f64` spec literal.
    pub(crate) exact_max_diff: Option<ExactScalar>,
    /// Inclusive start epoch.
    pub valid_from_epoch: i16,
    /// Exclusive end epoch.
    pub valid_to_epoch: i16,
}

impl DifferenceConstraint {
    /// Construct an always-active difference constraint `var_u - var_v <= max_diff`.
    pub fn active(atom_id: u32, var_u_name: &str, var_v_name: &str, max_diff: f32) -> Self {
        Self {
            atom_id,
            var_u: fnv1a_32(var_u_name),
            var_v: fnv1a_32(var_v_name),
            max_diff,
            exact_max_diff: None,
            valid_from_epoch: i16::MIN,
            valid_to_epoch: i16::MAX,
        }
    }

    #[inline]
    pub(crate) fn exact_weight_dyadic(&self) -> Option<ExactDyadic> {
        if let Some(sc) = self.exact_max_diff {
            match sc.to_ext_exact()? {
                ExtExact::Finite(d) => Some(d),
                _ => None,
            }
        } else if self.max_diff.is_finite() {
            Some(ExactDyadic::from_f64(self.max_diff as f64))
        } else {
            None
        }
    }
}

/// Classification of an unsatisfiability witness.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum UnsatKind {
    /// Single-valued functional attribute has disjoint numeric bounds or an `Ne` point clash
    /// on an overlapping Allen temporal window `[overlap_from_epoch, overlap_to_epoch)`.
    DisjointValueInterval {
        /// Subject hash.
        subj_hash32: u32,
        /// Property ID.
        prop_id: u16,
        /// Inclusive overlap start epoch.
        overlap_from_epoch: i16,
        /// Exclusive overlap end epoch.
        overlap_to_epoch: i16,
    },
    /// Difference-logic graph (`x_u - x_v <= c`) contains a negative-weight directed cycle.
    NegativeDifferenceCycle {
        /// Total negative weight around the elementary cycle.
        cycle_weight: f64,
        /// Inclusive overlap start epoch.
        overlap_from_epoch: i16,
        /// Exclusive overlap end epoch.
        overlap_to_epoch: i16,
    },
}

/// Witness returned when [`check_neighborhood_satisfiability`] detects an inconsistency.
#[derive(Clone, Debug, PartialEq)]
pub struct UnsatWitness {
    /// Algebraic cause of unsatisfiability.
    pub kind: UnsatKind,
    /// Conflicting `atom_id`s witnessing unsatisfiability.
    pub witness_atom_ids: Vec<u32>,
}

/// Outcome of `< 10 µs` neighborhood satisfiability checking.
#[derive(Clone, Debug, PartialEq)]
pub enum SatResult {
    /// All constraints are mutually satisfiable across every epoch.
    Sat,
    /// Unsatisfiable; carries witness atoms and overlap metadata.
    Unsat(UnsatWitness),
}

impl SatResult {
    /// Returns `true` iff satisfiable.
    #[inline]
    pub const fn is_sat(&self) -> bool {
        matches!(self, Self::Sat)
    }

    /// Returns `true` iff unsatisfiable.
    #[inline]
    pub const fn is_unsat(&self) -> bool {
        matches!(self, Self::Unsat(_))
    }
}

/// Irreducible Minimal Unsatisfiable Core (`[UNSAT #c14 vs #c88]`).
#[derive(Clone, Debug, PartialEq)]
pub struct MinimalUnsatCore {
    /// Irreducible conflicting `atom_id`s in ascending order.
    pub atom_ids: Vec<u32>,
    /// Algebraic contradiction category.
    pub kind: UnsatKind,
    /// Canonical proof trace (`[UNSAT #c14 vs #c88]`).
    pub trace: String,
}

fn intervals_conflict(a: &TypedConstraintAtom, b: &TypedConstraintAtom) -> Option<(i16, i16)> {
    if a.subj_hash32 != b.subj_hash32 || a.prop_id != b.prop_id {
        return None;
    }
    let ov_from = a.valid_from_epoch.max(b.valid_from_epoch);
    let ov_to = a.valid_to_epoch.min(b.valid_to_epoch);
    if ov_from >= ov_to {
        return None;
    }

    let Some((a_min, a_max)) = a.bounds_exact() else {
        return Some((ov_from, ov_to));
    };
    let Some((b_min, b_max)) = b.bounds_exact() else {
        return Some((ov_from, ov_to));
    };

    match (a.op, b.op) {
        (ConstraintOp::Ne, ConstraintOp::Ne) => None,
        (ConstraintOp::Ne, _) => {
            if a_min == b_min
                && a_min == b_max
                && (b.flags & (FLAG_MIN_EXCLUSIVE | FLAG_MAX_EXCLUSIVE)) == 0
            {
                Some((ov_from, ov_to))
            } else {
                None
            }
        }
        (_, ConstraintOp::Ne) => {
            if b_min == a_min
                && b_min == a_max
                && (a.flags & (FLAG_MIN_EXCLUSIVE | FLAG_MAX_EXCLUSIVE)) == 0
            {
                Some((ov_from, ov_to))
            } else {
                None
            }
        }
        _ => {
            let (lo, lo_excl) = if a_min > b_min {
                (a_min, (a.flags & FLAG_MIN_EXCLUSIVE) != 0)
            } else if b_min > a_min {
                (b_min, (b.flags & FLAG_MIN_EXCLUSIVE) != 0)
            } else {
                (a_min, ((a.flags | b.flags) & FLAG_MIN_EXCLUSIVE) != 0)
            };

            let (hi, hi_excl) = if a_max < b_max {
                (a_max, (a.flags & FLAG_MAX_EXCLUSIVE) != 0)
            } else if b_max < a_max {
                (b_max, (b.flags & FLAG_MAX_EXCLUSIVE) != 0)
            } else {
                (a_max, ((a.flags | b.flags) & FLAG_MAX_EXCLUSIVE) != 0)
            };

            if lo > hi || (lo == hi && (lo_excl || hi_excl)) {
                Some((ov_from, ov_to))
            } else {
                None
            }
        }
    }
}

/// Sub-10 µs stack-friendly Allen-Interval & Exact-Dyadic Difference-Logic satisfiability checker.
pub fn check_neighborhood_satisfiability(
    atoms: &[TypedConstraintAtom],
    diff_edges: &[DifferenceConstraint],
) -> SatResult {
    // 0. Fail-closed single-atom & non-finite difference-bound validation.
    for a in atoms {
        if a.valid_from_epoch < a.valid_to_epoch {
            let invalid = match a.bounds_exact() {
                None => true,
                Some((a_min, a_max)) => {
                    let empty_singleton = a_min == a_max
                        && (a.flags & (FLAG_MIN_EXCLUSIVE | FLAG_MAX_EXCLUSIVE)) != 0;
                    a.op != ConstraintOp::Ne && (a_min > a_max || empty_singleton)
                }
            };
            if invalid {
                return SatResult::Unsat(UnsatWitness {
                    kind: UnsatKind::DisjointValueInterval {
                        subj_hash32: a.subj_hash32,
                        prop_id: a.prop_id,
                        overlap_from_epoch: a.valid_from_epoch,
                        overlap_to_epoch: a.valid_to_epoch,
                    },
                    witness_atom_ids: vec![a.atom_id],
                });
            }
        }
    }
    for e in diff_edges {
        if e.valid_from_epoch < e.valid_to_epoch
            && (e.max_diff.is_nan()
                || e.max_diff == f32::NEG_INFINITY
                || matches!(e.exact_max_diff, Some(sc) if sc.is_nan()))
        {
            return SatResult::Unsat(UnsatWitness {
                kind: UnsatKind::NegativeDifferenceCycle {
                    cycle_weight: f64::NEG_INFINITY,
                    overlap_from_epoch: e.valid_from_epoch,
                    overlap_to_epoch: e.valid_to_epoch,
                },
                witness_atom_ids: vec![e.atom_id],
            });
        }
    }

    // 1. Pairwise & multi-way Allen temporal + exact numeric value-interval intersection check.
    if atoms.len() <= 32 {
        for i in 0..atoms.len() {
            for j in (i + 1)..atoms.len() {
                if let Some((ov_from, ov_to)) = intervals_conflict(&atoms[i], &atoms[j]) {
                    return SatResult::Unsat(UnsatWitness {
                        kind: UnsatKind::DisjointValueInterval {
                            subj_hash32: atoms[i].subj_hash32,
                            prop_id: atoms[i].prop_id,
                            overlap_from_epoch: ov_from,
                            overlap_to_epoch: ov_to,
                        },
                        witness_atom_ids: vec![atoms[i].atom_id, atoms[j].atom_id],
                    });
                }
            }
        }
    } else {
        let mut by_key: HashMap<(u32, u16), Vec<usize>> = HashMap::with_capacity(atoms.len());
        for (idx, a) in atoms.iter().enumerate() {
            by_key
                .entry((a.subj_hash32, a.prop_id))
                .or_default()
                .push(idx);
        }
        for group in by_key.values() {
            if group.len() < 2 {
                continue;
            }
            for gi in 0..group.len() {
                let ai = &atoms[group[gi]];
                for gj in (gi + 1)..group.len() {
                    let aj = &atoms[group[gj]];
                    if let Some((ov_from, ov_to)) = intervals_conflict(ai, aj) {
                        return SatResult::Unsat(UnsatWitness {
                            kind: UnsatKind::DisjointValueInterval {
                                subj_hash32: ai.subj_hash32,
                                prop_id: ai.prop_id,
                                overlap_from_epoch: ov_from,
                                overlap_to_epoch: ov_to,
                            },
                            witness_atom_ids: vec![ai.atom_id, aj.atom_id],
                        });
                    }
                }
            }
        }
    }

    // Multi-way `Ne` exclusion against a pinched `[c, c]` bound formed by `x >= c` and `x <= c`
    if atoms.len() >= 3 && atoms.iter().any(|a| a.op == ConstraintOp::Ne) {
        let mut by_key: HashMap<(u32, u16), Vec<&TypedConstraintAtom>> = HashMap::new();
        for a in atoms {
            by_key
                .entry((a.subj_hash32, a.prop_id))
                .or_default()
                .push(a);
        }
        for group in by_key.values() {
            if group.len() < 3 {
                continue;
            }
            for &ne_atom in group.iter().filter(|a| a.op == ConstraintOp::Ne) {
                let Some((target, _)) = ne_atom.bounds_exact() else {
                    continue;
                };
                let mut lb_witness: Option<(&TypedConstraintAtom, i16, i16)> = None;
                let mut ub_witness: Option<(&TypedConstraintAtom, i16, i16)> = None;
                for &other in group {
                    if other.op == ConstraintOp::Ne {
                        continue;
                    }
                    let f = ne_atom.valid_from_epoch.max(other.valid_from_epoch);
                    let t = ne_atom.valid_to_epoch.min(other.valid_to_epoch);
                    if f >= t {
                        continue;
                    }
                    let Some((o_min, o_max)) = other.bounds_exact() else {
                        continue;
                    };
                    if o_min == target && (other.flags & FLAG_MIN_EXCLUSIVE) == 0 {
                        lb_witness = Some((other, f, t));
                    }
                    if o_max == target && (other.flags & FLAG_MAX_EXCLUSIVE) == 0 {
                        ub_witness = Some((other, f, t));
                    }
                }
                if let (Some((lb, f1, t1)), Some((ub, f2, t2))) = (lb_witness, ub_witness) {
                    let ov_f = f1.max(f2);
                    let ov_t = t1.min(t2);
                    if ov_f < ov_t {
                        let mut w = vec![lb.atom_id, ub.atom_id, ne_atom.atom_id];
                        w.dedup();
                        return SatResult::Unsat(UnsatWitness {
                            kind: UnsatKind::DisjointValueInterval {
                                subj_hash32: ne_atom.subj_hash32,
                                prop_id: ne_atom.prop_id,
                                overlap_from_epoch: ov_f,
                                overlap_to_epoch: ov_t,
                            },
                            witness_atom_ids: w,
                        });
                    }
                }
            }
        }
    }

    if diff_edges.is_empty() {
        return SatResult::Sat;
    }

    // 2. Exact 2240-bit `(ExactDyadic, i32)` QF_RDL Bellman-Ford negative-cycle check across all
    //    active epoch cutpoints, rejecting any variable forced to `+inf` / `-inf` when referenced
    //    by an overlapping difference constraint (`x_u - x_v <= c` is defined over finite reals).
    const ZERO_VAR_NODE: u64 = u64::MAX;

    #[derive(Clone, Copy)]
    struct BfEdge {
        atom_id: u32,
        u: u64,
        v: u64,
        weight: ExactDyadic,
        delta: i32,
        valid_from_epoch: i16,
        valid_to_epoch: i16,
    }

    #[inline]
    fn delta_lt(lhs: &(ExactDyadic, i32), rhs: &(ExactDyadic, i32)) -> bool {
        match lhs.0.cmp(&rhs.0) {
            Ordering::Less => true,
            Ordering::Equal => lhs.1 < rhs.1,
            Ordering::Greater => false,
        }
    }

    let mut diff_vars: HashSet<u32> = HashSet::with_capacity(diff_edges.len() * 2);
    let mut bf_edges: Vec<BfEdge> = Vec::with_capacity(diff_edges.len() + atoms.len().min(64));
    for e in diff_edges {
        if e.valid_from_epoch < e.valid_to_epoch {
            if let Some(w_dyadic) = e.exact_weight_dyadic() {
                diff_vars.insert(e.var_u);
                diff_vars.insert(e.var_v);
                bf_edges.push(BfEdge {
                    atom_id: e.atom_id,
                    u: e.var_u as u64,
                    v: e.var_v as u64,
                    weight: w_dyadic,
                    delta: 0,
                    valid_from_epoch: e.valid_from_epoch,
                    valid_to_epoch: e.valid_to_epoch,
                });
            }
        }
    }

    for a in atoms {
        if a.prop_id == 0
            && a.op != ConstraintOp::Ne
            && a.valid_from_epoch < a.valid_to_epoch
            && diff_vars.contains(&a.subj_hash32)
        {
            let Some((a_min, a_max)) = a.bounds_exact() else {
                continue;
            };
            // A variable forced to `+inf` (`a_min == PosInf`) or `-inf` (`a_max == NegInf`) has
            // no finite real assignment and cannot satisfy any overlapping finite difference edge!
            if a_min == ExtExact::PosInf || a_max == ExtExact::NegInf {
                for e in diff_edges {
                    if e.valid_from_epoch < e.valid_to_epoch
                        && (e.var_u == a.subj_hash32 || e.var_v == a.subj_hash32)
                        && e.exact_weight_dyadic().is_some()
                    {
                        let ov_from = a.valid_from_epoch.max(e.valid_from_epoch);
                        let ov_to = a.valid_to_epoch.min(e.valid_to_epoch);
                        if ov_from < ov_to {
                            let mut w = vec![a.atom_id, e.atom_id];
                            w.sort_unstable();
                            w.dedup();
                            return SatResult::Unsat(UnsatWitness {
                                kind: UnsatKind::NegativeDifferenceCycle {
                                    cycle_weight: f64::NEG_INFINITY,
                                    overlap_from_epoch: ov_from,
                                    overlap_to_epoch: ov_to,
                                },
                                witness_atom_ids: w,
                            });
                        }
                    }
                }
            }
            if let ExtExact::Finite(hi_d) = a_max {
                let strict_delta = if (a.flags & FLAG_MAX_EXCLUSIVE) != 0 {
                    -1
                } else {
                    0
                };
                bf_edges.push(BfEdge {
                    atom_id: a.atom_id,
                    u: a.subj_hash32 as u64,
                    v: ZERO_VAR_NODE,
                    weight: hi_d,
                    delta: strict_delta,
                    valid_from_epoch: a.valid_from_epoch,
                    valid_to_epoch: a.valid_to_epoch,
                });
            }
            if let ExtExact::Finite(lo_d) = a_min {
                let strict_delta = if (a.flags & FLAG_MIN_EXCLUSIVE) != 0 {
                    -1
                } else {
                    0
                };
                bf_edges.push(BfEdge {
                    atom_id: a.atom_id,
                    u: ZERO_VAR_NODE,
                    v: a.subj_hash32 as u64,
                    weight: lo_d.neg(),
                    delta: strict_delta,
                    valid_from_epoch: a.valid_from_epoch,
                    valid_to_epoch: a.valid_to_epoch,
                });
            }
        }
    }

    let mut cutpoints: Vec<i16> = Vec::new();
    for e in &bf_edges {
        if !cutpoints.contains(&e.valid_from_epoch) {
            cutpoints.push(e.valid_from_epoch);
        }
    }

    for probe_epoch in cutpoints {
        let mut var_map: HashMap<u64, usize> = HashMap::new();
        let mut resolved_edges: Vec<(usize, usize, usize)> = Vec::new();
        for (ei, e) in bf_edges.iter().enumerate() {
            if e.valid_from_epoch <= probe_epoch && probe_epoch < e.valid_to_epoch {
                let next_u = var_map.len();
                let u = *var_map.entry(e.u).or_insert(next_u);
                let next_v = var_map.len();
                let v = *var_map.entry(e.v).or_insert(next_v);
                resolved_edges.push((ei, u, v));
            }
        }
        let v_cnt = var_map.len();
        if v_cnt < 2 || resolved_edges.len() < 2 {
            continue;
        }
        let mut dist = vec![(ExactDyadic::ZERO, 0_i32); v_cnt];
        let mut pred_var = vec![usize::MAX; v_cnt];
        let mut pred_edge = vec![usize::MAX; v_cnt];
        let mut last_updated = usize::MAX;
        for _round in 0..v_cnt {
            last_updated = usize::MAX;
            for &(ei, u, v) in &resolved_edges {
                let cand = (
                    dist[v].0.add(&bf_edges[ei].weight),
                    dist[v].1 + bf_edges[ei].delta,
                );
                if delta_lt(&cand, &dist[u]) {
                    dist[u] = cand;
                    pred_var[u] = v;
                    pred_edge[u] = ei;
                    last_updated = u;
                }
            }
            if last_updated == usize::MAX {
                break;
            }
        }
        if last_updated != usize::MAX {
            let mut enter = last_updated;
            for _ in 0..v_cnt {
                enter = pred_var[enter];
            }
            let mut cycle_atoms = Vec::new();
            let mut cycle_w = ExactDyadic::ZERO;
            let mut cycle_d = 0_i32;
            let mut ov_from = i16::MIN;
            let mut ov_to = i16::MAX;
            let mut cur = enter;
            let mut steps = 0usize;
            loop {
                let ei = pred_edge[cur];
                let e = &bf_edges[ei];
                if !cycle_atoms.contains(&e.atom_id) {
                    cycle_atoms.push(e.atom_id);
                }
                cycle_w = cycle_w.add(&e.weight);
                cycle_d += e.delta;
                ov_from = ov_from.max(e.valid_from_epoch);
                ov_to = ov_to.min(e.valid_to_epoch);
                cur = pred_var[cur];
                steps += 1;
                if cur == enter || steps > v_cnt {
                    break;
                }
            }
            cycle_atoms.reverse();
            let reported_weight = if cycle_w.is_negative() {
                cycle_w.negative_f64_witness()
            } else {
                (cycle_d.min(-1) as f64) * f64::EPSILON
            };
            return SatResult::Unsat(UnsatWitness {
                kind: UnsatKind::NegativeDifferenceCycle {
                    cycle_weight: reported_weight,
                    overlap_from_epoch: ov_from,
                    overlap_to_epoch: ov_to,
                },
                witness_atom_ids: cycle_atoms,
            });
        }
    }

    SatResult::Sat
}

/// Extract an irreducible [`MinimalUnsatCore`] (`[UNSAT #c14 vs #c88]`) via deletion minimization.
pub fn extract_minimal_unsat_core(
    atoms: &[TypedConstraintAtom],
    diff_edges: &[DifferenceConstraint],
) -> Option<MinimalUnsatCore> {
    let SatResult::Unsat(initial) = check_neighborhood_satisfiability(atoms, diff_edges) else {
        return None;
    };

    let mut active_ids: Vec<u32> = initial.witness_atom_ids;
    active_ids.sort_unstable();
    active_ids.dedup();

    let mut idx = 0usize;
    while idx < active_ids.len() && active_ids.len() > 1 {
        let candidate_drop = active_ids[idx];
        let sub_atoms: Vec<TypedConstraintAtom> = atoms
            .iter()
            .copied()
            .filter(|a| active_ids.contains(&a.atom_id) && a.atom_id != candidate_drop)
            .collect();
        let sub_diffs: Vec<DifferenceConstraint> = diff_edges
            .iter()
            .copied()
            .filter(|d| active_ids.contains(&d.atom_id) && d.atom_id != candidate_drop)
            .collect();
        if check_neighborhood_satisfiability(&sub_atoms, &sub_diffs).is_unsat() {
            active_ids.remove(idx);
        } else {
            idx += 1;
        }
    }

    let formatted_ids: Vec<String> = active_ids.iter().map(|id| format!("#c{id}")).collect();
    let trace = format!("[UNSAT {}]", formatted_ids.join(" vs "));
    Some(MinimalUnsatCore {
        atom_ids: active_ids,
        kind: initial.kind,
        trace,
    })
}

/// Deterministic extractor parsing `const` bounds, `@invariant:` / `@constraint:` annotations, and
/// algebraic inequalities (`A <= 100`, `A == 64`, `A != 0`, `A in 10..=50`, `X - Y <= 5`) from code or specs.
pub fn extract_constraints_from_source(
    source_text: &str,
    mut next_atom_id: u32,
    valid_from_epoch: i16,
    valid_to_epoch: i16,
) -> (Vec<TypedConstraintAtom>, Vec<DifferenceConstraint>, u32) {
    let mut atoms = Vec::new();
    let mut diffs = Vec::new();

    for raw_line in source_text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // 1. Explicit `@invariant:` or `@constraint:` lines (in comments or standalone spec statements)
        let maybe_expr = if let Some(pos) = trimmed.find("@invariant:") {
            Some(trimmed[pos + 11..].trim())
        } else if let Some(pos) = trimmed.find("@constraint:") {
            Some(trimmed[pos + 12..].trim())
        } else if !trimmed.starts_with("//")
            && !trimmed.starts_with("fn ")
            && !trimmed.starts_with("pub fn ")
            && !trimmed.starts_with("let ")
            && !trimmed.starts_with("if ")
            && !trimmed.starts_with("while ")
            && !trimmed.starts_with("for ")
            && !trimmed.contains('{')
        {
            // Direct standalone specification expression (e.g. `MAX_AGENTS <= 64`)
            Some(trimmed.trim_end_matches(';').trim())
        } else {
            None
        };

        // 2. Rust `const IDENT: <num_ty> = <number>;`
        if let Some(rest) = trimmed
            .strip_prefix("pub const ")
            .or_else(|| trimmed.strip_prefix("const "))
        {
            if let Some((lhs, rhs)) = rest.trim_end_matches(';').split_once('=') {
                let mut lhs_parts = lhs.splitn(2, ':');
                let ident = lhs_parts.next().unwrap_or("").trim();
                let ty_opt = lhs_parts.next().map(str::trim);
                if !ident.is_empty() {
                    if let Some(PreScannedConstValue::Exact(sc)) =
                        classify_rust_const_rhs_with_type(rhs, ty_opt)
                    {
                        atoms.push(TypedConstraintAtom::single_exact_with_epochs(
                            next_atom_id,
                            fnv1a_32(ident),
                            0,
                            ConstraintOp::Eq,
                            sc,
                            valid_from_epoch,
                            valid_to_epoch,
                        ));
                        next_atom_id += 1;
                    }
                }
            }
            continue;
        }

        let Some(expr) = maybe_expr else {
            continue;
        };
        parse_single_constraint_expr(
            expr,
            &mut next_atom_id,
            valid_from_epoch,
            valid_to_epoch,
            &mut atoms,
            &mut diffs,
        );
    }

    (atoms, diffs, next_atom_id)
}

#[allow(clippy::too_many_arguments)]
fn push_unary_spec_atoms(
    subj: u32,
    prop: u16,
    op: ConstraintOp,
    lo: ExactScalar,
    hi: ExactScalar,
    valid_from: i16,
    valid_to: i16,
    next_atom_id: &mut u32,
    atoms_out: &mut Vec<TypedConstraintAtom>,
    mut on_atom: impl FnMut(u32),
) {
    if op == ConstraintOp::InRange {
        let valid_order = match (lo.to_ext_exact(), hi.to_ext_exact()) {
            (Some(l_ext), Some(h_ext)) => l_ext <= h_ext,
            _ => false,
        };
        if !valid_order {
            let aid = *next_atom_id;
            *next_atom_id += 1;
            atoms_out.push(TypedConstraintAtom::invalid_sentinel(
                aid, subj, valid_from, valid_to,
            ));
            on_atom(aid);
            return;
        }
        if lo.to_ext_exact() == hi.to_ext_exact() {
            let aid = *next_atom_id;
            *next_atom_id += 1;
            atoms_out.push(TypedConstraintAtom::single_exact_with_epochs(
                aid,
                subj,
                prop,
                ConstraintOp::Eq,
                lo,
                valid_from,
                valid_to,
            ));
            on_atom(aid);
            return;
        }
        let lo_f32 = lo.to_f64_lossy() as f32;
        let hi_f32 = hi.to_f64_lossy() as f32;
        let lo_f32_exact = lo_f32.is_finite()
            && ExactScalar::F64(lo_f32 as f64).to_ext_exact() == lo.to_ext_exact();
        let hi_f32_exact = hi_f32.is_finite()
            && ExactScalar::F64(hi_f32 as f64).to_ext_exact() == hi.to_ext_exact();
        if lo_f32_exact && hi_f32_exact {
            let aid = *next_atom_id;
            *next_atom_id += 1;
            atoms_out.push(TypedConstraintAtom::with_epochs(
                aid,
                subj,
                prop,
                ConstraintOp::InRange,
                lo_f32,
                hi_f32,
                valid_from,
                valid_to,
            ));
            on_atom(aid);
        } else {
            let aid_ge = *next_atom_id;
            *next_atom_id += 1;
            atoms_out.push(TypedConstraintAtom::single_exact_with_epochs(
                aid_ge,
                subj,
                prop,
                ConstraintOp::Ge,
                lo,
                valid_from,
                valid_to,
            ));
            on_atom(aid_ge);
            let aid_le = *next_atom_id;
            *next_atom_id += 1;
            atoms_out.push(TypedConstraintAtom::single_exact_with_epochs(
                aid_le,
                subj,
                prop,
                ConstraintOp::Le,
                hi,
                valid_from,
                valid_to,
            ));
            on_atom(aid_le);
        }
    } else {
        let aid = *next_atom_id;
        *next_atom_id += 1;
        atoms_out.push(TypedConstraintAtom::single_exact_with_epochs(
            aid, subj, prop, op, lo, valid_from, valid_to,
        ));
        on_atom(aid);
    }
}

fn parse_single_constraint_expr(
    expr: &str,
    next_atom_id: &mut u32,
    valid_from: i16,
    valid_to: i16,
    atoms: &mut Vec<TypedConstraintAtom>,
    diffs: &mut Vec<DifferenceConstraint>,
) {
    let clean = expr.trim().trim_end_matches(';').trim();
    if clean.is_empty() {
        return;
    }

    if let Some((lhs, rhs)) = clean.split_once(" in ") {
        if let Some((lo_s, hi_s)) = rhs.split_once("..=") {
            if let (Some(lo), Some(hi)) = (
                parse_finite_spec_scalar(lo_s),
                parse_finite_spec_scalar(hi_s),
            ) {
                let (subj, prop) = split_subj_prop(lhs.trim());
                push_unary_spec_atoms(
                    subj,
                    prop,
                    ConstraintOp::InRange,
                    lo,
                    hi,
                    valid_from,
                    valid_to,
                    next_atom_id,
                    atoms,
                    |_| {},
                );
                return;
            }
        }
    }

    let ops: &[(&str, ConstraintOp)] = &[
        ("<=", ConstraintOp::Le),
        (">=", ConstraintOp::Ge),
        ("!=", ConstraintOp::Ne),
        ("==", ConstraintOp::Eq),
        ("<", ConstraintOp::Lt),
        (">", ConstraintOp::Gt),
        ("=", ConstraintOp::Eq),
    ];

    for &(sym, op) in ops {
        if let Some((lhs_raw, rhs_raw)) = clean.split_once(sym) {
            let lhs = lhs_raw.trim();
            let Some(val_sc) = parse_finite_spec_scalar(rhs_raw) else {
                continue;
            };

            if let Some((u_raw, v_raw)) = lhs.split_once('-') {
                let u = u_raw.trim();
                let v = v_raw.trim();
                if is_ident_like(u) && is_ident_like(v) {
                    let Some((vf32, neg_sc)) = validate_diff_scalar(val_sc) else {
                        return;
                    };
                    match op {
                        ConstraintOp::Le => {
                            diffs.push(DifferenceConstraint {
                                atom_id: *next_atom_id,
                                var_u: fnv1a_32(u),
                                var_v: fnv1a_32(v),
                                max_diff: vf32,
                                exact_max_diff: Some(val_sc),
                                valid_from_epoch: valid_from,
                                valid_to_epoch: valid_to,
                            });
                            *next_atom_id += 1;
                        }
                        ConstraintOp::Ge => {
                            diffs.push(DifferenceConstraint {
                                atom_id: *next_atom_id,
                                var_u: fnv1a_32(v),
                                var_v: fnv1a_32(u),
                                max_diff: -vf32,
                                exact_max_diff: Some(neg_sc),
                                valid_from_epoch: valid_from,
                                valid_to_epoch: valid_to,
                            });
                            *next_atom_id += 1;
                        }
                        ConstraintOp::Eq => {
                            diffs.push(DifferenceConstraint {
                                atom_id: *next_atom_id,
                                var_u: fnv1a_32(u),
                                var_v: fnv1a_32(v),
                                max_diff: vf32,
                                exact_max_diff: Some(val_sc),
                                valid_from_epoch: valid_from,
                                valid_to_epoch: valid_to,
                            });
                            *next_atom_id += 1;
                            diffs.push(DifferenceConstraint {
                                atom_id: *next_atom_id,
                                var_u: fnv1a_32(v),
                                var_v: fnv1a_32(u),
                                max_diff: -vf32,
                                exact_max_diff: Some(neg_sc),
                                valid_from_epoch: valid_from,
                                valid_to_epoch: valid_to,
                            });
                            *next_atom_id += 1;
                        }
                        _ => {}
                    }
                    return;
                }
            }

            if is_ident_or_prop(lhs) {
                let (subj, prop) = split_subj_prop(lhs);
                push_unary_spec_atoms(
                    subj,
                    prop,
                    op,
                    val_sc,
                    val_sc,
                    valid_from,
                    valid_to,
                    next_atom_id,
                    atoms,
                    |_| {},
                );
                return;
            }
        }
    }
}

fn is_ident_like(s: &str) -> bool {
    !s.is_empty()
        && !s.chars().next().unwrap_or('0').is_ascii_digit()
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_ident_or_prop(s: &str) -> bool {
    if let Some((a, b)) = s.split_once('.') {
        is_ident_like(a.trim()) && is_ident_like(b.trim())
    } else {
        is_ident_like(s)
    }
}

fn split_subj_prop(s: &str) -> (u32, u16) {
    if let Some((subj, prop)) = s.split_once('.') {
        let ph = (fnv1a_32(prop.trim()) & 0xFFFE) as u16;
        (fnv1a_32(subj.trim()), ph.max(1))
    } else {
        (fnv1a_32(s.trim()), 0)
    }
}

/// Result of scoped multi-file constraint extraction across `.rs` sources, staged non-`.rs`
/// annotations, and pinned workspace spec statements.
#[derive(Clone, Debug, Default)]
pub struct ScopedWorkspaceConstraints {
    /// Unary constraint atoms (file-scoped `const`s, global spec atoms, and projected bindings).
    pub atoms: Vec<TypedConstraintAtom>,
    /// Binary difference constraints (global and projected onto matching scoped `const` pairs).
    pub diffs: Vec<DifferenceConstraint>,
    /// Maps each `atom_id` (unary or difference) to its originating file path or spec title.
    pub atom_sources: HashMap<u32, String>,
    /// Maps each `atom_id` to a short human-readable label for diagnostics.
    pub atom_labels: HashMap<u32, String>,
    /// Discovered file-scoped Rust `const` definitions `(rel_path, ident, scoped_var_id)`.
    pub const_defs: Vec<(String, String, u32)>,
    /// All Rust source file paths in the workspace.
    pub rs_paths: Vec<String>,
    /// Set of `(rel_path, base_ident)` pairs declared as `const` or referenced by a non-global selector.
    pub active_file_vars: HashSet<(String, String)>,
    /// Active canonical module namespaces referenced by pinned specs or qualified annotations.
    pub explicit_modules: Vec<String>,
    /// Raw global unqualified spec expressions (for symmetric projection onto newly introduced modules in `what-if`).
    pub global_unqualified_exprs: Vec<String>,
    /// Any explicit constraint or annotation expressions that failed finite syntax/range parsing.
    pub unparsed_specs: Vec<String>,
    /// Next unused atom ID after extraction.
    pub next_atom_id: u32,
}

fn parse_atomic_numeric_literal(raw: &str) -> Option<ExactScalar> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed {
        "f64::INFINITY"
        | "f32::INFINITY"
        | "std::f64::INFINITY"
        | "std::f32::INFINITY"
        | "core::f64::INFINITY"
        | "core::f32::INFINITY" => return Some(ExactScalar::F64(f64::INFINITY)),
        "f64::NEG_INFINITY"
        | "f32::NEG_INFINITY"
        | "std::f64::NEG_INFINITY"
        | "std::f32::NEG_INFINITY"
        | "core::f64::NEG_INFINITY"
        | "core::f32::NEG_INFINITY" => return Some(ExactScalar::F64(f64::NEG_INFINITY)),
        "f64::MAX" | "std::f64::MAX" | "core::f64::MAX" => return Some(ExactScalar::F64(f64::MAX)),
        "f64::MIN" | "std::f64::MIN" | "core::f64::MIN" => return Some(ExactScalar::F64(f64::MIN)),
        "f32::MAX" | "std::f32::MAX" | "core::f32::MAX" => {
            return Some(ExactScalar::F64(f32::MAX as f64))
        }
        "f32::MIN" | "std::f32::MIN" | "core::f32::MIN" => {
            return Some(ExactScalar::F64(f32::MIN as f64))
        }
        "u8::MAX" | "std::u8::MAX" | "core::u8::MAX" => {
            return Some(ExactScalar::I128(u8::MAX as i128))
        }
        "u8::MIN" | "u16::MIN" | "u32::MIN" | "u64::MIN" | "u128::MIN" | "usize::MIN" => {
            return Some(ExactScalar::I128(0))
        }
        "u16::MAX" | "std::u16::MAX" | "core::u16::MAX" => {
            return Some(ExactScalar::I128(u16::MAX as i128))
        }
        "u32::MAX" | "std::u32::MAX" | "core::u32::MAX" => {
            return Some(ExactScalar::I128(u32::MAX as i128))
        }
        "u64::MAX" | "std::u64::MAX" | "core::u64::MAX" => {
            return Some(ExactScalar::I128(u64::MAX as i128))
        }
        "u128::MAX" | "std::u128::MAX" | "core::u128::MAX" => {
            return Some(ExactScalar::U128(u128::MAX))
        }
        "i8::MAX" | "std::i8::MAX" | "core::i8::MAX" => {
            return Some(ExactScalar::I128(i8::MAX as i128))
        }
        "i8::MIN" | "std::i8::MIN" | "core::i8::MIN" => {
            return Some(ExactScalar::I128(i8::MIN as i128))
        }
        "i16::MAX" | "std::i16::MAX" | "core::i16::MAX" => {
            return Some(ExactScalar::I128(i16::MAX as i128))
        }
        "i16::MIN" | "std::i16::MIN" | "core::i16::MIN" => {
            return Some(ExactScalar::I128(i16::MIN as i128))
        }
        "i32::MAX" | "std::i32::MAX" | "core::i32::MAX" => {
            return Some(ExactScalar::I128(i32::MAX as i128))
        }
        "i32::MIN" | "std::i32::MIN" | "core::i32::MIN" => {
            return Some(ExactScalar::I128(i32::MIN as i128))
        }
        "i64::MAX" | "std::i64::MAX" | "core::i64::MAX" => {
            return Some(ExactScalar::I128(i64::MAX as i128))
        }
        "i64::MIN" | "std::i64::MIN" | "core::i64::MIN" => {
            return Some(ExactScalar::I128(i64::MIN as i128))
        }
        "i128::MAX" | "std::i128::MAX" | "core::i128::MAX" => {
            return Some(ExactScalar::I128(i128::MAX))
        }
        "i128::MIN" | "std::i128::MIN" | "core::i128::MIN" => {
            return Some(ExactScalar::I128(i128::MIN))
        }
        "f64::NAN" | "f32::NAN" | "std::f64::NAN" | "std::f32::NAN" | "core::f64::NAN"
        | "core::f32::NAN" => return Some(ExactScalar::F64(f64::NAN)),
        _ => {}
    }

    let (neg, after_sign) = if let Some(r) = trimmed.strip_prefix('-') {
        (true, r.trim_start())
    } else if let Some(r) = trimmed.strip_prefix('+') {
        (false, r.trim_start())
    } else {
        (false, trimmed)
    };

    let first = after_sign.as_bytes().first().copied()?;
    if !first.is_ascii_digit() && first != b'.' {
        return None;
    }

    let suffixes = [
        "usize", "isize", "u128", "i128", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8",
        "f64", "f32",
    ];
    let is_hex = after_sign.starts_with("0x") || after_sign.starts_with("0X");
    let mut body = after_sign;
    let mut matched_suf: Option<&str> = None;
    for suf in suffixes {
        if let Some(stripped) = body.strip_suffix(suf) {
            if is_hex && (suf == "f32" || suf == "f64") {
                continue;
            }
            if !stripped.is_empty() {
                body = stripped;
                matched_suf = Some(suf);
                break;
            }
        }
    }
    let clean = body.replace('_', "");
    if clean.is_empty() {
        return None;
    }

    let u128_to_signed = |u: u128, is_neg: bool| -> Option<ExactScalar> {
        if !is_neg {
            if u <= (i128::MAX as u128) {
                Some(ExactScalar::I128(u as i128))
            } else {
                Some(ExactScalar::U128(u))
            }
        } else if u == 0 {
            Some(ExactScalar::I128(0))
        } else if u <= (i128::MAX as u128) {
            Some(ExactScalar::I128(-(u as i128)))
        } else if u == (i128::MAX as u128) + 1 {
            Some(ExactScalar::I128(i128::MIN))
        } else {
            None
        }
    };

    if let Some(hex_digits) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        if !hex_digits.is_empty() && hex_digits.chars().all(|c| c.is_ascii_hexdigit()) {
            let u = u128::from_str_radix(hex_digits, 16).ok()?;
            return u128_to_signed(u, neg);
        }
        return None;
    }
    if let Some(oct_digits) = clean
        .strip_prefix("0o")
        .or_else(|| clean.strip_prefix("0O"))
    {
        if !oct_digits.is_empty() && oct_digits.chars().all(|c| matches!(c, '0'..='7')) {
            let u = u128::from_str_radix(oct_digits, 8).ok()?;
            return u128_to_signed(u, neg);
        }
        return None;
    }
    if let Some(bin_digits) = clean
        .strip_prefix("0b")
        .or_else(|| clean.strip_prefix("0B"))
    {
        if !bin_digits.is_empty() && bin_digits.chars().all(|c| matches!(c, '0' | '1')) {
            let u = u128::from_str_radix(bin_digits, 2).ok()?;
            return u128_to_signed(u, neg);
        }
        return None;
    }

    let force_float = matches!(matched_suf, Some("f32" | "f64"))
        || clean.contains('.')
        || clean.contains('e')
        || clean.contains('E');

    if !force_float && clean.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(u) = clean.parse::<u128>() {
            if let Some(sc) = u128_to_signed(u, neg) {
                return apply_numeric_type_check(sc, matched_suf);
            }
        }
        return None;
    }

    let signed_clean = if neg { format!("-{clean}") } else { clean };
    if matched_suf == Some("f32") {
        let vf32 = signed_clean.parse::<f32>().ok()?;
        return Some(ExactScalar::F64(vf32 as f64));
    }
    let v64 = signed_clean.parse::<f64>().ok()?;
    Some(ExactScalar::F64(v64))
}

fn apply_numeric_type_check(val: ExactScalar, ty_opt: Option<&str>) -> Option<ExactScalar> {
    let Some(raw_ty) = ty_opt else {
        return Some(val);
    };
    let ty = raw_ty.trim();
    let check_int_bounds = |lo: i128, hi: u128| -> Option<ExactScalar> {
        match val {
            ExactScalar::I128(i) => {
                if i < lo || (i >= 0 && (i as u128) > hi) {
                    None
                } else {
                    Some(val)
                }
            }
            ExactScalar::U128(u) => {
                if lo <= 0 && u <= hi {
                    Some(val)
                } else {
                    None
                }
            }
            ExactScalar::F64(_) => None,
        }
    };
    match ty {
        "u8" => check_int_bounds(0, u8::MAX as u128),
        "u16" => check_int_bounds(0, u16::MAX as u128),
        "u32" => check_int_bounds(0, u32::MAX as u128),
        "u64" => check_int_bounds(0, u64::MAX as u128),
        "u128" => check_int_bounds(0, u128::MAX),
        "usize" => check_int_bounds(0, u64::MAX as u128),
        "i8" => check_int_bounds(i8::MIN as i128, i8::MAX as u128),
        "i16" => check_int_bounds(i16::MIN as i128, i16::MAX as u128),
        "i32" => check_int_bounds(i32::MIN as i128, i32::MAX as u128),
        "i64" => check_int_bounds(i64::MIN as i128, i64::MAX as u128),
        "i128" => check_int_bounds(i128::MIN, i128::MAX as u128),
        "isize" => check_int_bounds(i64::MIN as i128, i64::MAX as u128),
        "f32" => match val {
            ExactScalar::F64(v) => Some(ExactScalar::F64((v as f32) as f64)),
            _ => None,
        },
        "f64" => match val {
            ExactScalar::F64(_) => Some(val),
            _ => None,
        },
        _ => Some(val),
    }
}

fn eval_const_cast(val: ExactScalar, target_ty: &str) -> Option<ExactScalar> {
    let ty = target_ty.trim();
    let to_u128_bits = |v: ExactScalar| -> Option<u128> {
        match v {
            ExactScalar::I128(i) => Some(i as u128),
            ExactScalar::U128(u) => Some(u),
            ExactScalar::F64(_) => None,
        }
    };
    match ty {
        "u8" => to_u128_bits(val).map(|b| ExactScalar::I128((b as u8) as i128)),
        "u16" => to_u128_bits(val).map(|b| ExactScalar::I128((b as u16) as i128)),
        "u32" => to_u128_bits(val).map(|b| ExactScalar::I128((b as u32) as i128)),
        "u64" => to_u128_bits(val).map(|b| ExactScalar::I128((b as u64) as i128)),
        "u128" => to_u128_bits(val).map(ExactScalar::U128),
        "usize" => match val {
            ExactScalar::I128(i) if (0..=(u32::MAX as i128)).contains(&i) => Some(val),
            ExactScalar::U128(u) if u <= (u32::MAX as u128) => Some(ExactScalar::I128(u as i128)),
            _ => None,
        },
        "i8" => to_u128_bits(val).map(|b| ExactScalar::I128((b as i8) as i128)),
        "i16" => to_u128_bits(val).map(|b| ExactScalar::I128((b as i16) as i128)),
        "i32" => to_u128_bits(val).map(|b| ExactScalar::I128((b as i32) as i128)),
        "i64" => to_u128_bits(val).map(|b| ExactScalar::I128((b as i64) as i128)),
        "i128" => to_u128_bits(val).map(|b| ExactScalar::I128(b as i128)),
        "isize" => match val {
            ExactScalar::I128(i) if ((i32::MIN as i128)..=(i32::MAX as i128)).contains(&i) => {
                Some(val)
            }
            ExactScalar::U128(u) if u <= (i32::MAX as u128) => Some(ExactScalar::I128(u as i128)),
            _ => None,
        },
        "f64" => Some(ExactScalar::F64(val.to_f64_lossy())),
        "f32" => Some(ExactScalar::F64((val.to_f64_lossy() as f32) as f64)),
        _ => None,
    }
}

fn strip_outer_balanced_delims(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        let bytes = t.as_bytes();
        if bytes.len() < 2 {
            return t;
        }
        let (open_b, close_b) = match (bytes[0], bytes[bytes.len() - 1]) {
            (b'(', b')') => (b'(', b')'),
            (b'{', b'}') => (b'{', b'}'),
            _ => return t,
        };
        let mut depth = 0i32;
        let mut wraps_all = true;
        for (idx, &b) in bytes.iter().enumerate() {
            if b == open_b {
                depth += 1;
            } else if b == close_b {
                depth -= 1;
                if depth == 0 && idx + 1 < bytes.len() {
                    wraps_all = false;
                    break;
                }
            }
        }
        if wraps_all && depth == 0 {
            s = &t[1..t.len() - 1];
        } else {
            return t;
        }
    }
}

fn is_binary_op_boundary(before: &str) -> bool {
    let b = before.trim_end();
    if b.is_empty() {
        return false;
    }
    let last = b.as_bytes()[b.len() - 1];
    if matches!(
        last,
        b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'<' | b'>' | b'(' | b'{'
    ) {
        return false;
    }
    // Scientific notation `1e+10` / `1e-5` / `1E-5` (when NOT a hex literal `0x...e-1`)
    if matches!(last, b'e' | b'E') {
        let tok_start = b
            .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
            .map(|p| p + 1)
            .unwrap_or(0);
        let tok = &b[tok_start..];
        let is_hex_tok = tok.starts_with("0x") || tok.starts_with("0X");
        let first_b = tok.as_bytes().first().copied().unwrap_or(b' ');
        if !is_hex_tok && (first_b.is_ascii_digit() || first_b == b'.') {
            return false;
        }
    }
    true
}

fn find_last_top_level_binop(s: &str, ops: &[&'static str]) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut found: Option<(usize, &'static str)> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'(' | b'{' | b'[' => {
                depth += 1;
                i += 1;
                continue;
            }
            b')' | b'}' | b']' => {
                depth -= 1;
                i += 1;
                continue;
            }
            _ => {}
        }
        if depth == 0 {
            for &op in ops {
                let ob = op.as_bytes();
                if i + ob.len() <= bytes.len() && &bytes[i..i + ob.len()] == ob {
                    // Guard single `|`, `&`, `<`, `>` from matching inside `||`, `&&`, `<<`, `>>`
                    if ob.len() == 1 {
                        let c = ob[0];
                        if matches!(c, b'|' | b'&' | b'<' | b'>') {
                            let prev_same = i > 0 && bytes[i - 1] == c;
                            let next_same = i + 1 < bytes.len() && bytes[i + 1] == c;
                            if prev_same || next_same {
                                continue;
                            }
                        }
                    }
                    if op == " as " || is_binary_op_boundary(&s[..i]) {
                        found = Some((i, op));
                        i += ob.len();
                        break;
                    }
                }
            }
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
    }
    found
}

fn eval_const_numeric_expr(raw: &str, depth: usize) -> Option<ExactScalar> {
    if depth > 48 {
        return None;
    }
    let s = strip_outer_balanced_delims(raw);
    if s.is_empty() || s.contains(';') {
        return None;
    }
    if let Some(lit) = parse_atomic_numeric_literal(s) {
        return Some(lit);
    }

    // Precedence from lowest to highest:
    // 1. Bitwise OR `|`
    if let Some((pos, op)) = find_last_top_level_binop(s, &["|"]) {
        let l = eval_const_numeric_expr(&s[..pos], depth + 1)?;
        let r = eval_const_numeric_expr(&s[pos + op.len()..], depth + 1)?;
        return eval_int_binop(l, r, "|");
    }
    // 2. Bitwise XOR `^`
    if let Some((pos, op)) = find_last_top_level_binop(s, &["^"]) {
        let l = eval_const_numeric_expr(&s[..pos], depth + 1)?;
        let r = eval_const_numeric_expr(&s[pos + op.len()..], depth + 1)?;
        return eval_int_binop(l, r, "^");
    }
    // 3. Bitwise AND `&`
    if let Some((pos, op)) = find_last_top_level_binop(s, &["&"]) {
        let l = eval_const_numeric_expr(&s[..pos], depth + 1)?;
        let r = eval_const_numeric_expr(&s[pos + op.len()..], depth + 1)?;
        return eval_int_binop(l, r, "&");
    }
    // 4. Bit shifts `<<`, `>>`
    if let Some((pos, op)) = find_last_top_level_binop(s, &["<<", ">>"]) {
        let l = eval_const_numeric_expr(&s[..pos], depth + 1)?;
        let r = eval_const_numeric_expr(&s[pos + op.len()..], depth + 1)?;
        return eval_int_binop(l, r, op);
    }
    // 5. Additive `+`, `-`
    if let Some((pos, op)) = find_last_top_level_binop(s, &["+", "-"]) {
        let l = eval_const_numeric_expr(&s[..pos], depth + 1)?;
        let r = eval_const_numeric_expr(&s[pos + op.len()..], depth + 1)?;
        return eval_arith_binop(l, r, op);
    }
    // 6. Multiplicative `*`, `/`, `%`
    if let Some((pos, op)) = find_last_top_level_binop(s, &["*", "/", "%"]) {
        let l = eval_const_numeric_expr(&s[..pos], depth + 1)?;
        let r = eval_const_numeric_expr(&s[pos + op.len()..], depth + 1)?;
        return eval_arith_binop(l, r, op);
    }
    // 7. Cast `as <ty>`
    if let Some((pos, op)) = find_last_top_level_binop(s, &[" as "]) {
        let inner = eval_const_numeric_expr(&s[..pos], depth + 1)?;
        return eval_const_cast(inner, &s[pos + op.len()..]);
    }
    // 8. Unary `-` / `+`
    if let Some(rest) = s.strip_prefix('-') {
        let v = eval_const_numeric_expr(rest, depth + 1)?;
        return v.negated();
    }
    if let Some(rest) = s.strip_prefix('+') {
        return eval_const_numeric_expr(rest, depth + 1);
    }
    None
}

fn eval_int_binop(lhs: ExactScalar, rhs: ExactScalar, op: &str) -> Option<ExactScalar> {
    match (lhs, rhs) {
        (ExactScalar::I128(a), ExactScalar::I128(b)) => match op {
            "|" => Some(ExactScalar::I128(a | b)),
            "^" => Some(ExactScalar::I128(a ^ b)),
            "&" => Some(ExactScalar::I128(a & b)),
            "<<" => u32::try_from(b)
                .ok()
                .and_then(|sh| a.checked_shl(sh))
                .map(ExactScalar::I128),
            ">>" => u32::try_from(b)
                .ok()
                .and_then(|sh| a.checked_shr(sh))
                .map(ExactScalar::I128),
            _ => None,
        },
        (ExactScalar::U128(a), ExactScalar::U128(b)) => match op {
            "|" => Some(ExactScalar::U128(a | b)),
            "^" => Some(ExactScalar::U128(a ^ b)),
            "&" => Some(ExactScalar::U128(a & b)),
            _ => None,
        },
        (ExactScalar::U128(a), ExactScalar::I128(b)) if b >= 0 => match op {
            "|" => Some(ExactScalar::U128(a | (b as u128))),
            "^" => Some(ExactScalar::U128(a ^ (b as u128))),
            "&" => Some(ExactScalar::U128(a & (b as u128))),
            "<<" => u32::try_from(b)
                .ok()
                .and_then(|sh| a.checked_shl(sh))
                .map(ExactScalar::U128),
            ">>" => u32::try_from(b)
                .ok()
                .and_then(|sh| a.checked_shr(sh))
                .map(ExactScalar::U128),
            _ => None,
        },
        (ExactScalar::I128(a), ExactScalar::U128(b)) if a >= 0 => {
            eval_int_binop(ExactScalar::U128(a as u128), ExactScalar::U128(b), op)
        }
        _ => None,
    }
}

fn eval_arith_binop(lhs: ExactScalar, rhs: ExactScalar, op: &str) -> Option<ExactScalar> {
    let i128_or_u128_from_u = |u: u128| -> ExactScalar {
        if u <= (i128::MAX as u128) {
            ExactScalar::I128(u as i128)
        } else {
            ExactScalar::U128(u)
        }
    };
    match (lhs, rhs) {
        (ExactScalar::F64(a), ExactScalar::F64(b)) => {
            let res = match op {
                "+" => a + b,
                "-" => a - b,
                "*" => a * b,
                "/" => a / b,
                "%" => a % b,
                _ => return None,
            };
            Some(ExactScalar::F64(res))
        }
        (ExactScalar::I128(a), ExactScalar::I128(b)) => match op {
            "+" => {
                if let Some(s) = a.checked_add(b) {
                    Some(ExactScalar::I128(s))
                } else if a >= 0 && b >= 0 {
                    (a as u128).checked_add(b as u128).map(i128_or_u128_from_u)
                } else {
                    None
                }
            }
            "-" => a.checked_sub(b).map(ExactScalar::I128),
            "*" => {
                if let Some(p) = a.checked_mul(b) {
                    Some(ExactScalar::I128(p))
                } else if a >= 0 && b >= 0 {
                    (a as u128).checked_mul(b as u128).map(i128_or_u128_from_u)
                } else {
                    None
                }
            }
            "/" => {
                if b == 0 {
                    None
                } else {
                    a.checked_div(b).map(ExactScalar::I128)
                }
            }
            "%" => {
                if b == 0 {
                    None
                } else {
                    a.checked_rem(b).map(ExactScalar::I128)
                }
            }
            _ => None,
        },
        (ExactScalar::U128(a), ExactScalar::U128(b)) => match op {
            "+" => a.checked_add(b).map(i128_or_u128_from_u),
            "-" => {
                if a >= b {
                    Some(i128_or_u128_from_u(a - b))
                } else {
                    let diff = b - a;
                    if diff <= (i128::MAX as u128) {
                        Some(ExactScalar::I128(-(diff as i128)))
                    } else if diff == (i128::MAX as u128) + 1 {
                        Some(ExactScalar::I128(i128::MIN))
                    } else {
                        None
                    }
                }
            }
            "*" => a.checked_mul(b).map(i128_or_u128_from_u),
            "/" => a.checked_div(b).map(i128_or_u128_from_u),
            "%" => a.checked_rem(b).map(i128_or_u128_from_u),
            _ => None,
        },
        (ExactScalar::U128(a), ExactScalar::I128(b)) if b >= 0 => {
            eval_arith_binop(ExactScalar::U128(a), ExactScalar::U128(b as u128), op)
        }
        (ExactScalar::I128(a), ExactScalar::U128(b)) if a >= 0 => {
            eval_arith_binop(ExactScalar::U128(a as u128), ExactScalar::U128(b), op)
        }
        _ => None,
    }
}

fn is_obviously_non_numeric_rust_type(raw_ty: &str) -> bool {
    let t = raw_ty.trim();
    t.starts_with('&')
        || t.starts_with('[')
        || t.starts_with('(')
        || t.starts_with('*')
        || matches!(t, "bool" | "char" | "str" | "String")
}

fn classify_rust_const_rhs_with_type(
    raw_rhs: &str,
    ty_opt: Option<&str>,
) -> Option<PreScannedConstValue> {
    let trimmed = raw_rhs.trim();
    if trimmed.is_empty() {
        return Some(PreScannedConstValue::InvalidConstLiteral(String::new()));
    }
    if let Some(ty) = ty_opt {
        if is_obviously_non_numeric_rust_type(ty) {
            return None;
        }
    }
    if let Some(sc) = eval_const_numeric_expr(trimmed, 0) {
        if sc.is_nan() {
            return Some(PreScannedConstValue::InvalidConstLiteral(
                trimmed.to_string(),
            ));
        }
        if let Some(checked) = apply_numeric_type_check(sc, ty_opt) {
            return Some(PreScannedConstValue::Exact(checked));
        }
        return Some(PreScannedConstValue::InvalidConstLiteral(
            trimmed.to_string(),
        ));
    }
    Some(PreScannedConstValue::InvalidConstLiteral(
        trimmed.to_string(),
    ))
}

#[inline]
fn parse_finite_spec_scalar(raw: &str) -> Option<ExactScalar> {
    let sc = parse_atomic_numeric_literal(raw)?;
    let vf64 = sc.to_f64_lossy();
    // Specs require finite thresholds within finite `f32` range (`[-f32::MAX, +f32::MAX]`) while
    // retaining full `i64`/`u64`/`i128`/`u128`/`f64` mantissa precision (e.g. `16_777_217`).
    let vf32 = vf64 as f32;
    if vf64.is_finite() && vf32.is_finite() && (-vf32).is_finite() {
        Some(sc)
    } else {
        None
    }
}

#[inline]
fn validate_diff_scalar(sc: ExactScalar) -> Option<(f32, ExactScalar)> {
    let vf64 = sc.to_f64_lossy();
    let vf32 = vf64 as f32;
    if vf64.is_finite() && vf32.is_finite() && (-vf32).is_finite() {
        let neg = sc.negated()?;
        Some((vf32, neg))
    } else {
        None
    }
}

#[derive(Clone, Debug)]
struct PendingSpecExpr {
    module_id: String,
    source: String,
    label: String,
    expr: String,
    is_hypothetical: bool,
}

#[derive(Clone, Debug)]
enum PreScannedConstValue {
    Exact(ExactScalar),
    InvalidConstLiteral(String),
}

#[derive(Clone, Debug)]
struct PreScannedConst {
    raw_path: String,
    norm_path: String,
    ident: String,
    value: PreScannedConstValue,
    scoped_var_id: u32,
}

#[derive(Clone, Debug)]
struct PinnedAritySpec {
    doc_title: String,
    verbatim_text: String,
    subj_hash32: u32,
    arity: f32,
}

#[derive(Clone)]
enum ParsedSpecExpr {
    Unary {
        var_name: String,
        op: ConstraintOp,
        lo: ExactScalar,
        hi: ExactScalar,
    },
    Diff {
        u_name: String,
        v_name: String,
        max_diff: f32,
        exact_max_diff: ExactScalar,
    },
}

fn normalize_rel_spec_str(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s.trim_matches('/').to_string()
}

fn canonical_module_key(raw: &str) -> String {
    let s = normalize_rel_spec_str(raw);
    if s.is_empty() || s == "global" {
        return String::new();
    }
    if let Some(rest) = s.strip_prefix("file:") {
        return format!("file:{}", normalize_rel_spec_str(rest));
    }
    if let Some(rest) = s.strip_prefix("root:") {
        return format!("root:{}", normalize_rel_spec_str(rest));
    }
    if let Some(rest) = s.strip_prefix("mod:") {
        return format!("mod:{}", rest.trim_matches(':'));
    }
    if s.ends_with(".rs") {
        return format!("file:{s}");
    }
    if s.starts_with("src/")
        || s.starts_with("tests/")
        || s.starts_with("examples/")
        || s.starts_with("benches/")
    {
        return format!("root:{s}");
    }
    format!("mod:{}", s.replace('/', "::"))
}

fn inline_mod_logical_virtual_path(def_path: &str) -> Option<(&str, String)> {
    let (host_file, inline_rel) = def_path.split_once("#mod/")?;
    // Compute the crate-relative virtual `.rs` path of an inline module inside `host_file`:
    // - `src/lib.rs#mod/limits.rs` or `src/main.rs#mod/limits.rs` -> `src/limits.rs`
    // - `src/foo/mod.rs#mod/limits.rs` -> `src/foo/limits.rs`
    // - `src/foo.rs#mod/limits.rs` -> `src/foo/limits.rs`
    let virt = if matches!(host_file, "src/lib.rs" | "src/main.rs") {
        format!("src/{inline_rel}")
    } else if matches!(host_file, "lib.rs" | "main.rs" | "mod.rs") {
        inline_rel.to_string()
    } else if let Some(dir_prefix) = host_file.strip_suffix("/mod.rs") {
        format!("{dir_prefix}/{inline_rel}")
    } else if let Some(stem_prefix) = host_file.strip_suffix(".rs") {
        format!("{stem_prefix}/{inline_rel}")
    } else {
        format!("{host_file}/{inline_rel}")
    };
    Some((host_file, virt))
}

fn plain_rs_path_matches_non_file_prefix(d: &str, raw_p: &str) -> bool {
    let rooted_opt = raw_p.strip_prefix("root:").or_else(|| {
        if raw_p.starts_with("src/")
            || raw_p.starts_with("tests/")
            || raw_p.starts_with("examples/")
            || raw_p.starts_with("benches/")
        {
            Some(raw_p)
        } else {
            None
        }
    });
    if let Some(rooted) = rooted_opt {
        let base = normalize_rel_spec_str(rooted);
        return d == format!("{base}.rs") || d == format!("{base}/mod.rs");
    }

    let logical = raw_p.strip_prefix("mod:").unwrap_or(raw_p);
    let p_slash = logical.replace("::", "/");
    let is_mod_rs = d == "mod.rs" || d.ends_with("/mod.rs");
    if is_mod_rs {
        d == format!("{p_slash}/mod.rs") || d.ends_with(&format!("/{p_slash}/mod.rs"))
    } else {
        d == format!("{p_slash}.rs") || d.ends_with(&format!("/{p_slash}.rs"))
    }
}

fn path_matches_spec_prefix(def_path: &str, raw_prefix: &str) -> bool {
    let raw_p = normalize_rel_spec_str(raw_prefix);
    if raw_p.is_empty() || raw_p == "global" {
        return true;
    }
    let d = normalize_rel_spec_str(def_path);

    if let Some((_host_file, virt_rs)) = inline_mod_logical_virtual_path(&d) {
        if let Some(explicit_file) = raw_p.strip_prefix("file:") {
            return d == normalize_rel_spec_str(explicit_file);
        }
        if raw_p.ends_with(".rs") {
            return d == raw_p;
        }
        return plain_rs_path_matches_non_file_prefix(&virt_rs, &raw_p);
    }

    if let Some(explicit_file) = raw_p.strip_prefix("file:") {
        return d == normalize_rel_spec_str(explicit_file);
    }
    if raw_p.ends_with(".rs") {
        return d == raw_p;
    }

    plain_rs_path_matches_non_file_prefix(&d, &raw_p)
}

fn is_qualified_ident_like(s: &str) -> bool {
    if let Some((prefix, ident)) = s.rsplit_once("::") {
        !prefix.trim().is_empty()
            && prefix.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '.' | '-' | ':' | '#')
            })
            && is_ident_like(ident.trim())
    } else {
        is_ident_like(s.trim())
    }
}

fn is_qualified_ident_or_prop(s: &str) -> bool {
    if s.contains("::") {
        if let Some((prefix, ident)) = s.rsplit_once("::") {
            return !prefix.trim().is_empty()
                && prefix.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '.' | '-' | ':' | '#')
                })
                && is_ident_or_prop(ident.trim());
        }
    }
    if let Some((a, b)) = s.split_once('.') {
        is_ident_like(a.trim()) && is_ident_like(b.trim())
    } else {
        is_qualified_ident_like(s)
    }
}

fn spec_var_matches_const(
    var_name: &str,
    spec_module_id: &str,
    def_path: &str,
    def_ident: &str,
) -> bool {
    if let Some((prefix, ident)) = var_name.rsplit_once("::") {
        ident.trim() == def_ident && path_matches_spec_prefix(def_path, prefix)
    } else {
        var_name.trim() == def_ident && path_matches_spec_prefix(def_path, spec_module_id)
    }
}

fn qualify_spec_var_name(var_name: &str, spec_module_id: &str) -> String {
    if let Some((prefix, ident)) = var_name.rsplit_once("::") {
        let mk = canonical_module_key(prefix);
        if mk.is_empty() {
            ident.trim().to_string()
        } else {
            format!("{mk}::{}", ident.trim())
        }
    } else {
        let mk = canonical_module_key(spec_module_id);
        if mk.is_empty() {
            var_name.trim().to_string()
        } else {
            format!("{mk}::{}", var_name.trim())
        }
    }
}

fn spec_subj_prop(qualified_or_bare: &str) -> (u32, u16) {
    if let Some((p, ident)) = qualified_or_bare.rsplit_once("::") {
        if let Some((s, pr)) = ident.split_once('.') {
            let ph = (fnv1a_32(pr.trim()) & 0xFFFE) as u16;
            (fnv1a_32(&format!("{}::{}", p.trim(), s.trim())), ph.max(1))
        } else {
            (fnv1a_32(&format!("{}::{}", p.trim(), ident.trim())), 0)
        }
    } else {
        split_subj_prop(qualified_or_bare)
    }
}

fn parse_single_spec_expr(expr: &str) -> Vec<ParsedSpecExpr> {
    let clean = expr.trim().trim_end_matches(';').trim();
    if clean.is_empty() {
        return Vec::new();
    }

    if let Some(rest) = clean
        .strip_prefix("pub const ")
        .or_else(|| clean.strip_prefix("const "))
    {
        if let Some((lhs, rhs)) = rest.split_once('=') {
            let mut lhs_parts = lhs.splitn(2, ':');
            let ident = lhs_parts.next().unwrap_or("").trim();
            let ty_opt = lhs_parts.next().map(str::trim);
            if is_qualified_ident_like(ident) {
                if let Some(PreScannedConstValue::Exact(sc)) =
                    classify_rust_const_rhs_with_type(rhs, ty_opt)
                {
                    let vf64 = sc.to_f64_lossy();
                    let vf32 = vf64 as f32;
                    if vf64.is_finite() && vf32.is_finite() && (-vf32).is_finite() {
                        return vec![ParsedSpecExpr::Unary {
                            var_name: ident.to_string(),
                            op: ConstraintOp::Eq,
                            lo: sc,
                            hi: sc,
                        }];
                    }
                }
            }
        }
        return Vec::new();
    }

    if let Some((lhs, rhs)) = clean.split_once(" in ") {
        if let Some((lo_s, hi_s)) = rhs.split_once("..=") {
            if let (Some(lo), Some(hi)) = (
                parse_finite_spec_scalar(lo_s),
                parse_finite_spec_scalar(hi_s),
            ) {
                let lhs_trim = lhs.trim();
                if is_qualified_ident_or_prop(lhs_trim) {
                    return vec![ParsedSpecExpr::Unary {
                        var_name: lhs_trim.to_string(),
                        op: ConstraintOp::InRange,
                        lo,
                        hi,
                    }];
                }
            }
        }
    }

    let ops: &[(&str, ConstraintOp)] = &[
        ("<=", ConstraintOp::Le),
        (">=", ConstraintOp::Ge),
        ("!=", ConstraintOp::Ne),
        ("==", ConstraintOp::Eq),
        ("<", ConstraintOp::Lt),
        (">", ConstraintOp::Gt),
        ("=", ConstraintOp::Eq),
    ];

    for &(sym, op) in ops {
        if let Some((lhs_raw, rhs_raw)) = clean.split_once(sym) {
            let lhs = lhs_raw.trim();
            let Some(val_sc) = parse_finite_spec_scalar(rhs_raw) else {
                continue;
            };

            if let Some((u_raw, v_raw)) = lhs.split_once('-') {
                let u = u_raw.trim();
                let v = v_raw.trim();
                if is_qualified_ident_like(u) && is_qualified_ident_like(v) {
                    let Some((vf32, neg_sc)) = validate_diff_scalar(val_sc) else {
                        return Vec::new();
                    };
                    return match op {
                        ConstraintOp::Le => vec![ParsedSpecExpr::Diff {
                            u_name: u.to_string(),
                            v_name: v.to_string(),
                            max_diff: vf32,
                            exact_max_diff: val_sc,
                        }],
                        ConstraintOp::Ge => vec![ParsedSpecExpr::Diff {
                            u_name: v.to_string(),
                            v_name: u.to_string(),
                            max_diff: -vf32,
                            exact_max_diff: neg_sc,
                        }],
                        ConstraintOp::Eq => vec![
                            ParsedSpecExpr::Diff {
                                u_name: u.to_string(),
                                v_name: v.to_string(),
                                max_diff: vf32,
                                exact_max_diff: val_sc,
                            },
                            ParsedSpecExpr::Diff {
                                u_name: v.to_string(),
                                v_name: u.to_string(),
                                max_diff: -vf32,
                                exact_max_diff: neg_sc,
                            },
                        ],
                        _ => Vec::new(),
                    };
                }
            }

            if is_qualified_ident_or_prop(lhs) {
                return vec![ParsedSpecExpr::Unary {
                    var_name: lhs.to_string(),
                    op,
                    lo: val_sc,
                    hi: val_sc,
                }];
            }
        }
    }

    Vec::new()
}

fn collect_explicit_module_from_var(var_name: &str, modules: &mut Vec<String>) {
    if let Some((prefix, _)) = var_name.rsplit_once("::") {
        let mk = canonical_module_key(prefix);
        if !mk.is_empty() && !modules.iter().any(|x| x == &mk) {
            modules.push(mk);
        }
    }
}

fn split_var_selector_and_leaf<'a>(
    var_name: &'a str,
    spec_module_id: &'a str,
) -> (&'a str, &'a str) {
    if let Some((prefix, leaf)) = var_name.rsplit_once("::") {
        (prefix.trim(), leaf.trim())
    } else {
        (spec_module_id.trim(), var_name.trim())
    }
}

fn leaf_base_ident(leaf: &str) -> &str {
    leaf.split('.').next().unwrap_or(leaf).trim()
}

fn resolve_non_global_target_files(selector: &str, rs_paths: &[String]) -> Vec<String> {
    let norm = normalize_rel_spec_str(selector);
    if norm.is_empty() || norm == "global" {
        return Vec::new();
    }
    let mut matched: Vec<String> = rs_paths
        .iter()
        .filter(|p| path_matches_spec_prefix(p, &norm))
        .cloned()
        .collect();

    if let Some(explicit_file) = norm.strip_prefix("file:") {
        let ef = normalize_rel_spec_str(explicit_file);
        if !ef.is_empty() && !matched.iter().any(|x| x == &ef) {
            matched.push(ef);
        }
        return matched;
    }
    if norm.ends_with(".rs") {
        if !matched.iter().any(|x| x == &norm) {
            matched.push(norm);
        }
        return matched;
    }
    let rooted_opt = norm
        .strip_prefix("root:")
        .map(normalize_rel_spec_str)
        .or_else(|| {
            if norm.starts_with("src/")
                || norm.starts_with("tests/")
                || norm.starts_with("examples/")
                || norm.starts_with("benches/")
            {
                Some(norm.clone())
            } else {
                None
            }
        });
    if let Some(base) = rooted_opt {
        if matched.is_empty() {
            matched.push(format!("{base}.rs"));
            matched.push(format!("{base}/mod.rs"));
        }
        return matched;
    }
    if matched.is_empty() {
        let logical = norm.strip_prefix("mod:").unwrap_or(&norm).trim_matches(':');
        if !logical.is_empty() {
            let p_slash = logical.replace("::", "/");
            matched.push(format!("src/{p_slash}.rs"));
        }
    }
    matched
}

fn resolve_active_target_files_for_var(
    selector: &str,
    leaf: &str,
    known_rs_paths: &[String],
    active_paths: &[String],
    active_file_vars: &HashSet<(String, String)>,
) -> Vec<String> {
    if canonical_module_key(selector).is_empty() {
        let base_id = leaf_base_ident(leaf);
        return active_paths
            .iter()
            .filter(|p| active_file_vars.contains(&((*p).clone(), base_id.to_string())))
            .cloned()
            .collect();
    }
    resolve_non_global_target_files(selector, known_rs_paths)
}

fn record_active_file_var(
    tp: String,
    base_ident: &str,
    active_paths: &mut Vec<String>,
    active_file_vars: &mut HashSet<(String, String)>,
) {
    if tp.is_empty() || base_ident.is_empty() {
        return;
    }
    if !active_paths.iter().any(|p| p == &tp) {
        active_paths.push(tp.clone());
    }
    active_file_vars.insert((tp, base_ident.to_string()));
}

fn collect_explicit_rs_selector_path(
    var_name: &str,
    spec_module_id: &str,
    known_rs_paths: &mut Vec<String>,
) {
    let (sel, _) = split_var_selector_and_leaf(var_name, spec_module_id);
    let norm = normalize_rel_spec_str(sel);
    let candidate = if let Some(ef) = norm.strip_prefix("file:") {
        let clean_ef = normalize_rel_spec_str(ef);
        if clean_ef.ends_with(".rs") {
            Some(clean_ef)
        } else {
            None
        }
    } else if norm.ends_with(".rs") {
        Some(norm)
    } else {
        None
    };
    if let Some(c) = candidate {
        if !c.is_empty() && !known_rs_paths.iter().any(|p| p == &c) {
            known_rs_paths.push(c);
        }
    }
}

fn file_scoped_subj_prop(rel_path: &str, leaf: &str) -> (u32, u16) {
    if let Some((s, pr)) = leaf.split_once('.') {
        let ph = (fnv1a_32(pr.trim()) & 0xFFFE) as u16;
        (fnv1a_32(&format!("{rel_path}::{}", s.trim())), ph.max(1))
    } else {
        (fnv1a_32(&format!("{rel_path}::{}", leaf.trim())), 0)
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_parsed_spec_expr(
    parsed: ParsedSpecExpr,
    spec_module_id: &str,
    const_defs: &[(String, String, u32)],
    known_rs_paths: &[String],
    active_paths: &[String],
    active_file_vars: &HashSet<(String, String)>,
    explicit_modules: &[String],
    valid_from_epoch: i16,
    valid_to_epoch: i16,
    next_atom_id: &mut u32,
    atoms_out: &mut Vec<TypedConstraintAtom>,
    diffs_out: &mut Vec<DifferenceConstraint>,
    mut on_atom: impl FnMut(u32),
) {
    match parsed {
        ParsedSpecExpr::Unary {
            var_name,
            op,
            lo,
            hi,
        } => {
            let (sel, leaf) = split_var_selector_and_leaf(&var_name, spec_module_id);
            let is_var_global = canonical_module_key(sel).is_empty();

            let qvar = qualify_spec_var_name(&var_name, spec_module_id);
            let (subj, prop) = spec_subj_prop(&qvar);
            push_unary_spec_atoms(
                subj,
                prop,
                op,
                lo,
                hi,
                valid_from_epoch,
                valid_to_epoch,
                next_atom_id,
                atoms_out,
                &mut on_atom,
            );

            if is_var_global {
                for m in explicit_modules {
                    let mq = qualify_spec_var_name(leaf, m);
                    let (m_subj, m_prop) = spec_subj_prop(&mq);
                    push_unary_spec_atoms(
                        m_subj,
                        m_prop,
                        op,
                        lo,
                        hi,
                        valid_from_epoch,
                        valid_to_epoch,
                        next_atom_id,
                        atoms_out,
                        &mut on_atom,
                    );
                }
            }

            let mut emitted_paths: HashSet<String> = HashSet::new();
            for tp in resolve_active_target_files_for_var(
                sel,
                leaf,
                known_rs_paths,
                active_paths,
                active_file_vars,
            ) {
                if emitted_paths.insert(tp.clone()) {
                    let (f_subj, f_prop) = file_scoped_subj_prop(&tp, leaf);
                    push_unary_spec_atoms(
                        f_subj,
                        f_prop,
                        op,
                        lo,
                        hi,
                        valid_from_epoch,
                        valid_to_epoch,
                        next_atom_id,
                        atoms_out,
                        &mut on_atom,
                    );
                }
            }

            if prop == 0 {
                for (def_path, def_ident, scoped_var_id) in const_defs {
                    let is_synth = def_path.starts_with("__crystallized_contracts__/");
                    if !emitted_paths.contains(def_path)
                        && (!is_synth || is_var_global)
                        && spec_var_matches_const(&var_name, spec_module_id, def_path, def_ident)
                    {
                        push_unary_spec_atoms(
                            *scoped_var_id,
                            0,
                            op,
                            lo,
                            hi,
                            valid_from_epoch,
                            valid_to_epoch,
                            next_atom_id,
                            atoms_out,
                            &mut on_atom,
                        );
                    }
                }
            }
        }
        ParsedSpecExpr::Diff {
            u_name,
            v_name,
            max_diff,
            exact_max_diff,
        } => {
            let (u_sel, u_leaf) = split_var_selector_and_leaf(&u_name, spec_module_id);
            let (v_sel, v_leaf) = split_var_selector_and_leaf(&v_name, spec_module_id);
            let u_sel_key = canonical_module_key(u_sel);
            let v_sel_key = canonical_module_key(v_sel);

            if u_sel_key.is_empty() == v_sel_key.is_empty() {
                let qu = qualify_spec_var_name(&u_name, spec_module_id);
                let qv = qualify_spec_var_name(&v_name, spec_module_id);
                let g_aid = *next_atom_id;
                *next_atom_id += 1;
                diffs_out.push(DifferenceConstraint {
                    atom_id: g_aid,
                    var_u: fnv1a_32(&qu),
                    var_v: fnv1a_32(&qv),
                    max_diff,
                    exact_max_diff: Some(exact_max_diff),
                    valid_from_epoch,
                    valid_to_epoch,
                });
                on_atom(g_aid);
            }

            if u_sel_key.is_empty() && v_sel_key.is_empty() {
                for m in explicit_modules {
                    let mu = qualify_spec_var_name(u_leaf, m);
                    let mv = qualify_spec_var_name(v_leaf, m);
                    let m_aid = *next_atom_id;
                    *next_atom_id += 1;
                    diffs_out.push(DifferenceConstraint {
                        atom_id: m_aid,
                        var_u: fnv1a_32(&mu),
                        var_v: fnv1a_32(&mv),
                        max_diff,
                        exact_max_diff: Some(exact_max_diff),
                        valid_from_epoch,
                        valid_to_epoch,
                    });
                    on_atom(m_aid);
                }
            } else if !u_sel_key.is_empty() && v_sel_key.is_empty() {
                let mu = format!("{u_sel_key}::{u_leaf}");
                let mv = format!("{u_sel_key}::{v_leaf}");
                let m_aid = *next_atom_id;
                *next_atom_id += 1;
                diffs_out.push(DifferenceConstraint {
                    atom_id: m_aid,
                    var_u: fnv1a_32(&mu),
                    var_v: fnv1a_32(&mv),
                    max_diff,
                    exact_max_diff: Some(exact_max_diff),
                    valid_from_epoch,
                    valid_to_epoch,
                });
                on_atom(m_aid);
            } else if u_sel_key.is_empty() && !v_sel_key.is_empty() {
                let mu = format!("{v_sel_key}::{u_leaf}");
                let mv = format!("{v_sel_key}::{v_leaf}");
                let m_aid = *next_atom_id;
                *next_atom_id += 1;
                diffs_out.push(DifferenceConstraint {
                    atom_id: m_aid,
                    var_u: fnv1a_32(&mu),
                    var_v: fnv1a_32(&mv),
                    max_diff,
                    exact_max_diff: Some(exact_max_diff),
                    valid_from_epoch,
                    valid_to_epoch,
                });
                on_atom(m_aid);
            }

            let u_files = resolve_active_target_files_for_var(
                u_sel,
                u_leaf,
                known_rs_paths,
                active_paths,
                active_file_vars,
            );
            let v_files = resolve_active_target_files_for_var(
                v_sel,
                v_leaf,
                known_rs_paths,
                active_paths,
                active_file_vars,
            );

            let mut emitted_file_pairs: HashSet<(String, String)> = HashSet::new();

            if !u_sel_key.is_empty() && !v_sel_key.is_empty() && u_sel_key != v_sel_key {
                // Explicit cross-selector difference constraint (e.g. `codec::A - src/limits.rs::B <= 1`):
                // connect every candidate file of `U` with every candidate file of `V`.
                for uf in &u_files {
                    for vf in &v_files {
                        if emitted_file_pairs.insert((uf.clone(), vf.clone())) {
                            let p_aid = *next_atom_id;
                            *next_atom_id += 1;
                            diffs_out.push(DifferenceConstraint {
                                atom_id: p_aid,
                                var_u: fnv1a_32(&format!("{uf}::{u_leaf}")),
                                var_v: fnv1a_32(&format!("{vf}::{v_leaf}")),
                                max_diff,
                                exact_max_diff: Some(exact_max_diff),
                                valid_from_epoch,
                                valid_to_epoch,
                            });
                            on_atom(p_aid);
                        }
                    }
                }
            } else if !u_sel_key.is_empty() && v_sel_key.is_empty() {
                // Mixed qualified `U` + unqualified/global `V` (e.g. `codec::A - B <= 1`):
                // evaluate `V` on each resolved candidate file `uf` of `U` without leaking across the workspace.
                for uf in &u_files {
                    if emitted_file_pairs.insert((uf.clone(), uf.clone())) {
                        let p_aid = *next_atom_id;
                        *next_atom_id += 1;
                        diffs_out.push(DifferenceConstraint {
                            atom_id: p_aid,
                            var_u: fnv1a_32(&format!("{uf}::{u_leaf}")),
                            var_v: fnv1a_32(&format!("{uf}::{v_leaf}")),
                            max_diff,
                            exact_max_diff: Some(exact_max_diff),
                            valid_from_epoch,
                            valid_to_epoch,
                        });
                        on_atom(p_aid);
                    }
                }
            } else if u_sel_key.is_empty() && !v_sel_key.is_empty() {
                // Mixed unqualified/global `U` + qualified `V` (e.g. `B - src/codec.rs::A <= -2`):
                // evaluate `U` on each resolved candidate file `vf` of `V` without leaking across the workspace.
                for vf in &v_files {
                    if emitted_file_pairs.insert((vf.clone(), vf.clone())) {
                        let p_aid = *next_atom_id;
                        *next_atom_id += 1;
                        diffs_out.push(DifferenceConstraint {
                            atom_id: p_aid,
                            var_u: fnv1a_32(&format!("{vf}::{u_leaf}")),
                            var_v: fnv1a_32(&format!("{vf}::{v_leaf}")),
                            max_diff,
                            exact_max_diff: Some(exact_max_diff),
                            valid_from_epoch,
                            valid_to_epoch,
                        });
                        on_atom(p_aid);
                    }
                }
            } else {
                // Same-selector difference constraint (`u_sel_key == v_sel_key`, e.g. both global `A - B <= 0`
                // or `--module codec` `A - B <= 1`): evaluate within every file hosting both variables first,
                // and only link a unique cross-file pair when neither endpoint already pairs on its own file.
                let mut same_target_files: HashSet<String> = HashSet::new();
                for uf in &u_files {
                    if v_files.iter().any(|vf| vf == uf) {
                        same_target_files.insert(uf.clone());
                        if emitted_file_pairs.insert((uf.clone(), uf.clone())) {
                            let p_aid = *next_atom_id;
                            *next_atom_id += 1;
                            diffs_out.push(DifferenceConstraint {
                                atom_id: p_aid,
                                var_u: fnv1a_32(&format!("{uf}::{u_leaf}")),
                                var_v: fnv1a_32(&format!("{uf}::{v_leaf}")),
                                max_diff,
                                exact_max_diff: Some(exact_max_diff),
                                valid_from_epoch,
                                valid_to_epoch,
                            });
                            on_atom(p_aid);
                        }
                    }
                }
                if same_target_files.is_empty()
                    && u_files.len() == 1
                    && v_files.len() == 1
                    && emitted_file_pairs.insert((u_files[0].clone(), v_files[0].clone()))
                {
                    let p_aid = *next_atom_id;
                    *next_atom_id += 1;
                    diffs_out.push(DifferenceConstraint {
                        atom_id: p_aid,
                        var_u: fnv1a_32(&format!("{}::{u_leaf}", u_files[0])),
                        var_v: fnv1a_32(&format!("{}::{v_leaf}", v_files[0])),
                        max_diff,
                        exact_max_diff: Some(exact_max_diff),
                        valid_from_epoch,
                        valid_to_epoch,
                    });
                    on_atom(p_aid);
                } else {
                    let collect_const_candidates =
                        |sel: &str, sel_key: &str, leaf: &str| -> Vec<(String, u32)> {
                            let mut real_out: Vec<(String, u32)> = Vec::new();
                            let mut synth_out: Vec<(String, u32)> = Vec::new();
                            for (p, id, vid) in const_defs {
                                if id != leaf {
                                    continue;
                                }
                                let is_synth = p.starts_with("__crystallized_contracts__/");
                                if !sel_key.is_empty()
                                    && (is_synth || !path_matches_spec_prefix(p, sel))
                                {
                                    continue;
                                }
                                let dst = if is_synth {
                                    &mut synth_out
                                } else {
                                    &mut real_out
                                };
                                if !dst.iter().any(|(ep, _)| ep == p) {
                                    dst.push((p.clone(), *vid));
                                }
                            }
                            if !real_out.is_empty() {
                                real_out
                            } else {
                                synth_out
                            }
                        };
                    let u_consts = collect_const_candidates(u_sel, &u_sel_key, u_leaf);
                    let v_consts = collect_const_candidates(v_sel, &v_sel_key, v_leaf);
                    let u_unique = if u_consts.len() == 1 {
                        Some(u_consts[0].clone())
                    } else if u_consts.is_empty()
                        && same_target_files.is_empty()
                        && u_files.len() == 1
                    {
                        Some((
                            u_files[0].clone(),
                            fnv1a_32(&format!("{}::{u_leaf}", u_files[0])),
                        ))
                    } else {
                        None
                    };
                    let v_unique = if v_consts.len() == 1 {
                        Some(v_consts[0].clone())
                    } else if v_consts.is_empty()
                        && same_target_files.is_empty()
                        && v_files.len() == 1
                    {
                        Some((
                            v_files[0].clone(),
                            fnv1a_32(&format!("{}::{v_leaf}", v_files[0])),
                        ))
                    } else {
                        None
                    };
                    if let (Some((up, uvid)), Some((vp, vvid))) = (u_unique, v_unique) {
                        if up != vp
                            && !same_target_files.contains(&up)
                            && !same_target_files.contains(&vp)
                            && emitted_file_pairs.insert((up, vp))
                        {
                            let p_aid = *next_atom_id;
                            *next_atom_id += 1;
                            diffs_out.push(DifferenceConstraint {
                                atom_id: p_aid,
                                var_u: uvid,
                                var_v: vvid,
                                max_diff,
                                exact_max_diff: Some(exact_max_diff),
                                valid_from_epoch,
                                valid_to_epoch,
                            });
                            on_atom(p_aid);
                        }
                    }
                }
            }
        }
    }
}

fn strip_matched_backtick_spans(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'`' {
            let mut ticks = 1usize;
            while idx + ticks < bytes.len() && bytes[idx + ticks] == b'`' {
                ticks += 1;
            }
            let delim = &line[idx..idx + ticks];
            if let Some(rel_close) = line[idx + ticks..].find(delim) {
                let span_end = idx + ticks + rel_close + ticks;
                out.push(' ');
                idx = span_end;
                continue;
            }
        }
        let ch = line[idx..].chars().next().unwrap_or(' ');
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn count_commonmark_indent(line: &str) -> (usize, &str) {
    let bytes = line.as_bytes();
    let mut col = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        match bytes[idx] {
            b' ' => {
                col += 1;
                idx += 1;
            }
            b'\t' => {
                col = (col / 4 + 1) * 4;
                idx += 1;
            }
            b'\r' => {
                idx += 1;
            }
            _ => break,
        }
    }
    (col, &line[idx..])
}

fn advance_html_comment_state(line: &str, in_html_comment: &mut bool) {
    let scan_line = if *in_html_comment {
        std::borrow::Cow::Borrowed(line)
    } else {
        std::borrow::Cow::Owned(strip_matched_backtick_spans(line))
    };
    let s = scan_line.as_ref();
    let mut pos = 0usize;
    while pos < s.len() {
        if *in_html_comment {
            if let Some(rel) = s[pos..].find("-->") {
                *in_html_comment = false;
                pos += rel + 3;
            } else {
                break;
            }
        } else if let Some(rel) = s[pos..].find("<!--") {
            *in_html_comment = true;
            pos += rel + 4;
        } else {
            break;
        }
    }
}

fn filter_out_markdown_fenced_lines<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    let mut out = Vec::with_capacity(lines.len());
    let mut active_fence: Option<(u8, usize)> = None;
    let mut in_html_comment = false;
    let mut prev_blank = true;
    let mut in_indented_code = false;

    for &line in lines {
        let (indent, trimmed) = count_commonmark_indent(line);
        let bytes = trimmed.as_bytes();

        if let Some((f_ch, f_len)) = active_fence {
            if indent <= 3 {
                let mut run = 0usize;
                while run < bytes.len() && bytes[run] == f_ch {
                    run += 1;
                }
                if run >= f_len && trimmed[run..].trim().is_empty() {
                    active_fence = None;
                    prev_blank = false;
                }
            }
            continue;
        }

        // CommonMark §4.6 (HTML block type 2 `<!-- ... -->`): while an HTML comment is open,
        // neither indented code blocks nor fenced code blocks can start inside it.
        if in_html_comment {
            out.push(line);
            advance_html_comment_state(line, &mut in_html_comment);
            if !in_html_comment {
                prev_blank = false;
                in_indented_code = false;
            }
            continue;
        }

        if trimmed.is_empty() {
            prev_blank = true;
            continue;
        }

        // CommonMark §4.4: 4+ spaces of indentation after a blank line (or continuing an indented
        // code block) is an indented code block and NEVER opens a fenced code block.
        if indent >= 4 && (prev_blank || in_indented_code) {
            in_indented_code = true;
            prev_blank = false;
            continue;
        }
        in_indented_code = false;
        prev_blank = false;

        // CommonMark §4.5: opening code fences may be indented by at most 0..=3 spaces.
        if indent <= 3 {
            if let Some(&first) = bytes.first() {
                if first == b'`' || first == b'~' {
                    let mut run = 0usize;
                    while run < bytes.len() && bytes[run] == first {
                        run += 1;
                    }
                    if run >= 3 {
                        let info = &trimmed[run..];
                        if first == b'~' || !info.contains('`') {
                            active_fence = Some((first, run));
                            continue;
                        }
                    }
                }
            }
        }
        advance_html_comment_state(line, &mut in_html_comment);
        out.push(line);
    }
    out
}

fn strip_double_quoted_spans_outside_html_comments(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut cleaned = String::with_capacity(n);
    let mut i = 0usize;
    let mut in_html_comment = false;

    while i < n {
        if !in_html_comment && source[i..].starts_with("<!--") {
            in_html_comment = true;
            cleaned.push_str("<!--");
            i += 4;
            continue;
        }
        if in_html_comment && source[i..].starts_with("-->") {
            in_html_comment = false;
            cleaned.push_str("-->");
            i += 3;
            continue;
        }
        if !in_html_comment && bytes[i] == b'"' {
            let mut k = i + 1;
            let mut closed = None;
            while k < n && bytes[k] != b'\n' {
                if bytes[k] == b'\\' {
                    k += 1;
                    if k < n && bytes[k] != b'\n' {
                        let ch = source[k..].chars().next().unwrap_or(' ');
                        k += ch.len_utf8();
                    }
                    continue;
                }
                if bytes[k] == b'"' {
                    closed = Some(k + 1);
                    break;
                }
                let ch = source[k..].chars().next().unwrap_or(' ');
                k += ch.len_utf8();
            }
            if let Some(end_idx) = closed {
                cleaned.push(' ');
                i = end_idx;
                continue;
            }
        }
        let ch = source[i..].chars().next().unwrap_or(' ');
        cleaned.push(ch);
        i += ch.len_utf8();
    }

    cleaned.lines().map(str::to_string).collect()
}

fn extract_toml_comments(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut comments = Vec::new();
    let mut i = 0usize;

    while i < n {
        let b = bytes[i];

        // Multi-line basic (3x double-quote) or literal (3x single-quote) string; TOML v1.0 allows 3..=5
        // closing quotes so 1 or 2 trailing quotes can appear at the end of the string body.
        if i + 2 < n && (bytes[i..i + 3] == *b"\"\"\"" || bytes[i..i + 3] == *b"'''") {
            let delim = &source[i..i + 3];
            let q_byte = bytes[i];
            let is_double = q_byte == b'"';
            i += 3;
            while i < n {
                if is_double && bytes[i] == b'\\' {
                    i += 1;
                    if i < n {
                        let ch = source[i..].chars().next().unwrap_or(' ');
                        i += ch.len_utf8();
                    }
                    continue;
                }
                if source[i..].starts_with(delim) {
                    let mut run = 3usize;
                    while run < 5 && i + run < n && bytes[i + run] == q_byte {
                        run += 1;
                    }
                    i += run;
                    break;
                }
                let ch = source[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
            }
            continue;
        }

        if b == b'"' {
            i += 1;
            while i < n && bytes[i] != b'\n' {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < n {
                        let ch = source[i..].chars().next().unwrap_or(' ');
                        i += ch.len_utf8();
                    }
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                let ch = source[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
            }
            continue;
        }

        if b == b'\'' {
            i += 1;
            while i < n && bytes[i] != b'\n' {
                if bytes[i] == b'\'' {
                    i += 1;
                    break;
                }
                let ch = source[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
            }
            continue;
        }

        if b == b'#' {
            let start = i + 1;
            i += 1;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            comments.push(source[start..i].to_string());
            continue;
        }

        let ch = source[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
    }

    comments
}

fn extract_yaml_comments(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut comments = Vec::new();
    let mut i = 0usize;
    let mut at_line_start = true;
    let mut at_scalar_start = true;
    let mut just_closed_json_key = false;
    let mut cur_line_indent = 0usize;
    let mut line_col = 0usize;
    let mut node_key_indent = 0usize;
    let mut has_node_key_indent = false;
    let mut counting_indent = true;
    let mut flow_depth = 0usize;

    while i < n {
        let b = bytes[i];

        if b == b' ' {
            if counting_indent {
                cur_line_indent += 1;
            }
            line_col += 1;
            i += 1;
            continue;
        }
        if b == b'\t' {
            line_col += 1;
            i += 1;
            continue;
        }
        if b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\n' {
            at_line_start = true;
            at_scalar_start = true;
            just_closed_json_key = false;
            cur_line_indent = 0;
            line_col = 0;
            node_key_indent = 0;
            has_node_key_indent = false;
            counting_indent = true;
            i += 1;
            continue;
        }
        counting_indent = false;

        if b == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'\n' | b'\r')) {
            let start = i + 1;
            i += 1;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            comments.push(source[start..i].trim_end_matches('\r').to_string());
            continue;
        }

        // YAML document start/end markers (`---` / `...`) at column 0
        if at_line_start
            && cur_line_indent == 0
            && flow_depth == 0
            && i + 3 <= n
            && (&bytes[i..i + 3] == b"---" || &bytes[i..i + 3] == b"...")
            && (i + 3 == n || matches!(bytes[i + 3], b' ' | b'\t' | b'\r' | b'\n'))
        {
            at_line_start = false;
            at_scalar_start = true;
            just_closed_json_key = false;
            line_col += 3;
            i += 3;
            continue;
        }

        // YAML node properties (`&anchor`, `!tag`, `!!str`, `!<verbatim>`) preserve `at_scalar_start`!
        if at_scalar_start && matches!(b, b'&' | b'!') {
            if !has_node_key_indent {
                node_key_indent = line_col;
                has_node_key_indent = true;
            }
            if b == b'!' && i + 1 < n && bytes[i + 1] == b'<' {
                i += 2;
                line_col += 2;
                while i < n && !matches!(bytes[i], b'>' | b'\n') {
                    let ch = source[i..].chars().next().unwrap_or(' ');
                    i += ch.len_utf8();
                    line_col += 1;
                }
                if i < n && bytes[i] == b'>' {
                    i += 1;
                    line_col += 1;
                }
            } else {
                i += 1;
                line_col += 1;
                while i < n
                    && !matches!(
                        bytes[i],
                        b' ' | b'\t' | b'\r' | b'\n' | b',' | b'[' | b']' | b'{' | b'}'
                    )
                {
                    let ch = source[i..].chars().next().unwrap_or(' ');
                    i += ch.len_utf8();
                    line_col += 1;
                }
            }
            at_line_start = false;
            just_closed_json_key = false;
            continue;
        }

        // YAML block scalar (`|` or `>` with optional chomping `[+-]` and explicit indentation `1..=9`)
        if at_scalar_start && flow_depth == 0 && matches!(b, b'|' | b'>') {
            let mut k = i + 1;
            let mut explicit_indent: Option<usize> = None;
            let mut seen_chomp = false;
            let mut valid_header = true;
            while k < n && matches!(bytes[k], b'+' | b'-' | b'1'..=b'9') {
                if matches!(bytes[k], b'+' | b'-') {
                    if seen_chomp {
                        valid_header = false;
                        break;
                    }
                    seen_chomp = true;
                } else {
                    if explicit_indent.is_some() {
                        valid_header = false;
                        break;
                    }
                    explicit_indent = Some((bytes[k] - b'0') as usize);
                }
                k += 1;
            }
            let mut header_comment_start = None;
            while valid_header && k < n && bytes[k] != b'\n' {
                if matches!(bytes[k], b' ' | b'\t' | b'\r') {
                    k += 1;
                } else if bytes[k] == b'#' && matches!(bytes[k - 1], b' ' | b'\t') {
                    header_comment_start = Some(k + 1);
                    while k < n && bytes[k] != b'\n' {
                        k += 1;
                    }
                    break;
                } else {
                    valid_header = false;
                    break;
                }
            }
            if valid_header {
                if let Some(cstart) = header_comment_start {
                    comments.push(source[cstart..k].trim_end_matches('\r').to_string());
                }
                i = if k < n && bytes[k] == b'\n' { k + 1 } else { k };
                let parent_indent = if has_node_key_indent {
                    node_key_indent
                } else {
                    cur_line_indent
                };
                let mut content_min_indent: Option<usize> =
                    explicit_indent.map(|d| parent_indent + d);
                while i < n {
                    let line_start = i;
                    let mut sp = 0usize;
                    while i < n && bytes[i] == b' ' {
                        sp += 1;
                        i += 1;
                    }
                    let mut p = i;
                    while p < n && matches!(bytes[p], b' ' | b'\t' | b'\r') {
                        p += 1;
                    }
                    if p >= n || bytes[p] == b'\n' {
                        i = if p < n { p + 1 } else { p };
                        continue;
                    }
                    let min_req = content_min_indent.unwrap_or(parent_indent + 1);
                    if sp >= min_req {
                        if content_min_indent.is_none() {
                            content_min_indent = Some(sp);
                        }
                        while i < n && bytes[i] != b'\n' {
                            i += 1;
                        }
                        if i < n && bytes[i] == b'\n' {
                            i += 1;
                        }
                    } else {
                        i = line_start;
                        break;
                    }
                }
                at_line_start = true;
                at_scalar_start = true;
                just_closed_json_key = false;
                cur_line_indent = 0;
                line_col = 0;
                node_key_indent = 0;
                has_node_key_indent = false;
                counting_indent = true;
                continue;
            }
        }

        if at_scalar_start && b == b'"' {
            if !has_node_key_indent {
                node_key_indent = line_col;
                has_node_key_indent = true;
            }
            i += 1;
            line_col += 1;
            while i < n {
                if bytes[i] == b'\\' {
                    i += 1;
                    line_col += 1;
                    if i < n {
                        if bytes[i] == b'\n' {
                            line_col = 0;
                        }
                        let ch = source[i..].chars().next().unwrap_or(' ');
                        i += ch.len_utf8();
                        line_col += 1;
                    }
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    line_col += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    line_col = 0;
                    i += 1;
                    continue;
                }
                let ch = source[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
                line_col += 1;
            }
            at_line_start = false;
            at_scalar_start = false;
            just_closed_json_key = true;
            continue;
        }

        if at_scalar_start && b == b'\'' {
            if !has_node_key_indent {
                node_key_indent = line_col;
                has_node_key_indent = true;
            }
            i += 1;
            line_col += 1;
            while i < n {
                if i + 1 < n && bytes[i] == b'\'' && bytes[i + 1] == b'\'' {
                    i += 2;
                    line_col += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    i += 1;
                    line_col += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    line_col = 0;
                    i += 1;
                    continue;
                }
                let ch = source[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
                line_col += 1;
            }
            at_line_start = false;
            at_scalar_start = false;
            just_closed_json_key = true;
            continue;
        }

        if matches!(b, b'[' | b'{') {
            if !has_node_key_indent {
                node_key_indent = line_col;
                has_node_key_indent = true;
            }
            flow_depth += 1;
            at_line_start = false;
            at_scalar_start = true;
            just_closed_json_key = false;
            line_col += 1;
            i += 1;
            continue;
        }
        if matches!(b, b']' | b'}') {
            flow_depth = flow_depth.saturating_sub(1);
            at_line_start = false;
            at_scalar_start = false;
            just_closed_json_key = true;
            line_col += 1;
            i += 1;
            continue;
        }
        if b == b',' && flow_depth > 0 {
            at_line_start = false;
            at_scalar_start = true;
            just_closed_json_key = false;
            line_col += 1;
            i += 1;
            continue;
        }
        if b == b':' {
            let followed_by_delim = just_closed_json_key
                || i + 1 >= n
                || matches!(bytes[i + 1], b' ' | b'\t' | b'\n' | b'\r')
                || (flow_depth > 0
                    && matches!(
                        bytes[i + 1],
                        b',' | b']' | b'}' | b'"' | b'\'' | b'[' | b'{' | b'&' | b'!' | b'*'
                    ));
            if followed_by_delim {
                at_line_start = false;
                at_scalar_start = true;
                just_closed_json_key = false;
                line_col += 1;
                i += 1;
                continue;
            }
        }
        if at_line_start && flow_depth == 0 && matches!(b, b'-' | b'?') {
            let followed_by_ws = i + 1 >= n || matches!(bytes[i + 1], b' ' | b'\t' | b'\n' | b'\r');
            if followed_by_ws {
                at_scalar_start = true;
                just_closed_json_key = false;
                has_node_key_indent = false;
                line_col += 1;
                i += 1;
                continue;
            }
        }

        if !has_node_key_indent {
            node_key_indent = line_col;
            has_node_key_indent = true;
        }
        at_line_start = false;
        at_scalar_start = false;
        just_closed_json_key = false;
        let ch = source[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
        line_col += 1;
    }

    comments
}

fn extract_json_or_c_style_comments(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut comments = Vec::new();
    let mut i = 0usize;

    while i < n {
        let b = bytes[i];
        if b == b'"' {
            i += 1;
            while i < n {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < n {
                        let ch = source[i..].chars().next().unwrap_or(' ');
                        i += ch.len_utf8();
                    }
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                let ch = source[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
            }
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            let start = i + 2;
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            comments.push(source[start..i].to_string());
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let start = i + 2;
            i += 2;
            let mut end_pos = n;
            while i < n {
                if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    end_pos = i;
                    i += 2;
                    break;
                }
                let ch = source[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
            }
            for cline in source[start..end_pos].lines() {
                comments.push(cline.to_string());
            }
            continue;
        }
        let ch = source[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
    }
    comments
}

fn extract_annotations_from_comment_text(comment_line: &str) -> Vec<(&'static str, String)> {
    let cleaned = strip_matched_backtick_spans(comment_line);
    let mut markers: Vec<(usize, usize, &'static str)> = Vec::new();
    let mut pos = 0usize;
    while pos < cleaned.len() {
        let next_inv = cleaned[pos..]
            .find("@invariant:")
            .map(|o| (pos + o, 11usize, "@invariant"));
        let next_con = cleaned[pos..]
            .find("@constraint:")
            .map(|o| (pos + o, 12usize, "@constraint"));
        let chosen = match (next_inv, next_con) {
            (Some(a), Some(b)) => {
                if a.0 <= b.0 {
                    Some(a)
                } else {
                    Some(b)
                }
            }
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some((m_start, m_len, kind)) = chosen else {
            break;
        };
        markers.push((m_start, m_len, kind));
        pos = m_start + m_len;
    }

    let mut out = Vec::with_capacity(markers.len());
    for (idx, &(m_start, m_len, kind)) in markers.iter().enumerate() {
        let seg_end = markers
            .get(idx + 1)
            .map(|nxt| nxt.0)
            .unwrap_or(cleaned.len());
        let raw_seg = cleaned[m_start + m_len..seg_end]
            .trim_end_matches("*/")
            .trim_end_matches("-->")
            .trim();
        let expr = raw_seg.split(';').next().unwrap_or("").trim().to_string();
        out.push((kind, expr));
    }
    out
}

fn normalize_rustdoc_margin(raw_doc_line: &str) -> &str {
    raw_doc_line.strip_prefix(' ').unwrap_or(raw_doc_line)
}

fn split_rust_code_and_comments(source: &str) -> (String, Vec<String>) {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut code_out = String::with_capacity(n);
    let mut comments: Vec<String> = Vec::new();
    let mut doc_group: Vec<String> = Vec::new();
    let mut i = 0usize;

    let flush_doc_group = |doc_group: &mut Vec<String>, comments: &mut Vec<String>| {
        if !doc_group.is_empty() {
            let normalized: Vec<&str> = doc_group
                .iter()
                .map(|s| normalize_rustdoc_margin(s.as_str()))
                .collect();
            for kept in filter_out_markdown_fenced_lines(&normalized) {
                comments.push(kept.to_string());
            }
            doc_group.clear();
        }
    };

    let is_ident_continue = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80;

    while i < n {
        let b = bytes[i];

        if matches!(b, b' ' | b'\t' | b'\r') {
            code_out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'\n' {
            code_out.push('\n');
            i += 1;
            let mut peek = i;
            while peek < n && matches!(bytes[peek], b' ' | b'\t' | b'\r') {
                peek += 1;
            }
            let next_is_line_doc = peek + 2 < n
                && bytes[peek] == b'/'
                && bytes[peek + 1] == b'/'
                && (bytes[peek + 2] == b'!'
                    || (bytes[peek + 2] == b'/' && (peek + 3 >= n || bytes[peek + 3] != b'/')));
            if !next_is_line_doc {
                flush_doc_group(&mut doc_group, &mut comments);
            }
            continue;
        }

        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            let is_line_doc = i + 2 < n
                && (bytes[i + 2] == b'!'
                    || (bytes[i + 2] == b'/' && (i + 3 >= n || bytes[i + 3] != b'/')));
            let start = if is_line_doc { i + 3 } else { i + 2 };
            i = start;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            if is_line_doc {
                doc_group.push(source[start..i].to_string());
            } else {
                flush_doc_group(&mut doc_group, &mut comments);
                comments.push(source[start..i].to_string());
            }
            continue;
        }

        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            flush_doc_group(&mut doc_group, &mut comments);
            let is_block_doc = i + 2 < n
                && (bytes[i + 2] == b'!'
                    || (bytes[i + 2] == b'*'
                        && i + 3 < n
                        && bytes[i + 3] != b'*'
                        && bytes[i + 3] != b'/'));
            let start = if is_block_doc { i + 3 } else { i + 2 };
            i += 2;
            let mut depth = 1usize;
            let mut block_end = n;
            while i < n && depth > 0 {
                if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    depth -= 1;
                    if depth == 0 {
                        block_end = i;
                        i += 2;
                        break;
                    }
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        code_out.push('\n');
                    }
                    let ch = source[i..].chars().next().unwrap_or(' ');
                    i += ch.len_utf8();
                }
            }
            let body = if start <= block_end {
                &source[start..block_end]
            } else {
                ""
            };
            if is_block_doc {
                let stripped_doc_lines: Vec<String> = body
                    .lines()
                    .enumerate()
                    .map(|(line_idx, l)| {
                        let s = if line_idx == 0 {
                            l
                        } else {
                            let t = l.trim_start();
                            t.strip_prefix('*').unwrap_or(l)
                        };
                        normalize_rustdoc_margin(s).to_string()
                    })
                    .collect();
                let refs: Vec<&str> = stripped_doc_lines.iter().map(String::as_str).collect();
                for kept in filter_out_markdown_fenced_lines(&refs) {
                    comments.push(kept.to_string());
                }
            } else {
                for cline in body.lines() {
                    comments.push(cline.to_string());
                }
            }
            code_out.push(' ');
            continue;
        }

        flush_doc_group(&mut doc_group, &mut comments);

        if (b == b'r' || ((b == b'b' || b == b'c') && i + 1 < n && bytes[i + 1] == b'r'))
            && (i == 0 || (!is_ident_continue(bytes[i - 1]) && bytes[i - 1] != b'\''))
        {
            let r_pos = if b == b'r' { i } else { i + 1 };
            let mut hashes = 0usize;
            let mut k = r_pos + 1;
            while k < n && bytes[k] == b'#' {
                hashes += 1;
                k += 1;
            }
            if k < n && bytes[k] == b'"' {
                i = k + 1;
                while i < n {
                    if bytes[i] == b'\n' {
                        code_out.push('\n');
                        i += 1;
                        continue;
                    }
                    if bytes[i] == b'"'
                        && i + 1 + hashes <= n
                        && bytes[i + 1..i + 1 + hashes].iter().all(|&h| h == b'#')
                    {
                        i += 1 + hashes;
                        break;
                    }
                    let ch = source[i..].chars().next().unwrap_or(' ');
                    i += ch.len_utf8();
                }
                code_out.push_str("\"\"");
                continue;
            }
        }

        if b == b'"'
            || ((b == b'b' || b == b'c')
                && i + 1 < n
                && bytes[i + 1] == b'"'
                && (i == 0 || !is_ident_continue(bytes[i - 1])))
        {
            i += if b == b'"' { 1 } else { 2 };
            while i < n {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < n {
                        if bytes[i] == b'\n' {
                            code_out.push('\n');
                        }
                        let ch = source[i..].chars().next().unwrap_or(' ');
                        i += ch.len_utf8();
                    }
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    code_out.push('\n');
                    i += 1;
                    continue;
                }
                let ch = source[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
            }
            code_out.push_str("\"\"");
            continue;
        }

        if b == b'\''
            || (b == b'b'
                && i + 1 < n
                && bytes[i + 1] == b'\''
                && (i == 0 || !is_ident_continue(bytes[i - 1])))
        {
            let q_pos = if b == b'b' { i + 1 } else { i };
            if q_pos + 1 < n {
                if bytes[q_pos + 1] == b'\\' && q_pos + 2 < n {
                    let esc_ch = source[q_pos + 2..].chars().next().unwrap_or(' ');
                    let mut k = q_pos + 2 + esc_ch.len_utf8();
                    let mut found_close = None;
                    while k < n && bytes[k] != b'\n' && k - q_pos <= 14 {
                        if bytes[k] == b'\'' {
                            found_close = Some(k + 1);
                            break;
                        }
                        let ch = source[k..].chars().next().unwrap_or(' ');
                        k += ch.len_utf8();
                    }
                    if let Some(nxt_i) = found_close {
                        i = nxt_i;
                        code_out.push_str("'x'");
                        continue;
                    }
                } else {
                    let ch = source[q_pos + 1..].chars().next().unwrap_or('\n');
                    let after_ch = q_pos + 1 + ch.len_utf8();
                    if ch != '\'' && ch != '\n' && after_ch < n && bytes[after_ch] == b'\'' {
                        i = after_ch + 1;
                        code_out.push_str("'x'");
                        continue;
                    }
                }
            }
        }

        let ch = source[i..].chars().next().unwrap_or(' ');
        code_out.push(ch);
        i += ch.len_utf8();
    }

    flush_doc_group(&mut doc_group, &mut comments);
    (code_out, comments)
}

fn strip_leading_rust_attributes(mut item: &str) -> &str {
    loop {
        let t = item.trim_start();
        if t.starts_with("#[") || t.starts_with("#![") {
            let bytes = t.as_bytes();
            let mut depth = 0usize;
            let mut idx = 0usize;
            let mut closed = None;
            while idx < bytes.len() {
                if bytes[idx] == b'[' {
                    depth += 1;
                } else if bytes[idx] == b']' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        closed = Some(idx + 1);
                        break;
                    }
                }
                idx += 1;
            }
            if let Some(end_pos) = closed {
                item = &t[end_pos..];
                continue;
            }
        }
        return t;
    }
}

fn strip_optional_rust_vis(item: &str) -> &str {
    let t = item.trim_start();
    if let Some(after_pub) = t.strip_prefix("pub(") {
        if let Some((_, r)) = after_pub.split_once(')') {
            return r.trim_start();
        }
    }
    if let Some(r) = t.strip_prefix("pub ") {
        return r.trim_start();
    }
    if let Some(r) = t.strip_prefix("pub\t") {
        return r.trim_start();
    }
    if let Some(r) = t.strip_prefix("pub\n") {
        return r.trim_start();
    }
    t
}

fn parse_inline_mod_header_ident(raw_header: &str) -> Option<String> {
    let item = strip_leading_rust_attributes(raw_header);
    let after_vis = strip_optional_rust_vis(item);
    let after_unsafe = after_vis
        .strip_prefix("unsafe ")
        .map(str::trim_start)
        .unwrap_or(after_vis);
    let rest = after_unsafe.strip_prefix("mod ")?.trim();
    let ident = rest.strip_prefix("r#").unwrap_or(rest);
    if !ident.is_empty() && is_ident_like(ident) {
        Some(ident.to_string())
    } else {
        None
    }
}

fn parse_const_decl_item(
    raw_item: &str,
    force_report_unparseable: bool,
) -> Option<(String, PreScannedConstValue)> {
    let item = strip_leading_rust_attributes(raw_item);
    let after_vis = strip_optional_rust_vis(item);
    let rest = after_vis.strip_prefix("const ")?;
    let (lhs, rhs) = rest.split_once('=')?;
    let mut lhs_parts = lhs.splitn(2, ':');
    let raw_ident = lhs_parts.next().unwrap_or("").trim();
    let ident = raw_ident.strip_prefix("r#").unwrap_or(raw_ident);
    if ident.is_empty() || !is_ident_like(ident) {
        return None;
    }
    let ty_opt = lhs_parts.next().map(str::trim);
    match classify_rust_const_rhs_with_type(rhs, ty_opt) {
        Some(v) => Some((ident.to_string(), v)),
        None if force_report_unparseable => Some((
            ident.to_string(),
            PreScannedConstValue::InvalidConstLiteral(rhs.trim().to_string()),
        )),
        None => None,
    }
}

fn is_const_header_prefix(raw_item: &str) -> bool {
    let item = strip_leading_rust_attributes(raw_item);
    let after_vis = strip_optional_rust_vis(item);
    after_vis.starts_with("const ") && !after_vis.starts_with("const fn ")
}

type ScopedRustConstItem = (Vec<String>, String, PreScannedConstValue);

fn extract_module_scoped_rust_consts(
    code_only: &str,
    force_report_all_const_decls: bool,
) -> (Vec<ScopedRustConstItem>, Vec<Vec<String>>) {
    let mut out = Vec::new();
    let mut seen_inline_mods: Vec<Vec<String>> = Vec::new();
    // `Some(mod_ident)` for inline `mod <ident> { ... }`, `None` for `impl`/`trait`/`fn`/`struct`/etc.
    let mut scope_stack: Vec<Option<String>> = Vec::new();
    let mut const_brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut cur_top_item = String::new();

    for ch in code_only.chars() {
        let in_mod_scope = scope_stack.iter().all(|s| s.is_some());
        if !in_mod_scope {
            match ch {
                '{' => scope_stack.push(None),
                '}' => {
                    scope_stack.pop();
                    cur_top_item.clear();
                    const_brace_depth = 0;
                    paren_depth = 0;
                    bracket_depth = 0;
                }
                _ => {}
            }
            continue;
        }

        if const_brace_depth > 0 {
            cur_top_item.push(ch);
            match ch {
                '{' => const_brace_depth += 1,
                '}' => const_brace_depth = const_brace_depth.saturating_sub(1),
                _ => {}
            }
            continue;
        }

        match ch {
            '{' => {
                if paren_depth == 0 && bracket_depth == 0 && is_const_header_prefix(&cur_top_item) {
                    const_brace_depth = 1;
                    cur_top_item.push(ch);
                } else {
                    if paren_depth == 0 && bracket_depth == 0 {
                        if let Some(mod_ident) = parse_inline_mod_header_ident(&cur_top_item) {
                            scope_stack.push(Some(mod_ident));
                            let cur_mod_path: Vec<String> =
                                scope_stack.iter().filter_map(|s| s.clone()).collect();
                            if !cur_mod_path.is_empty() && !seen_inline_mods.contains(&cur_mod_path)
                            {
                                seen_inline_mods.push(cur_mod_path);
                            }
                        } else {
                            scope_stack.push(None);
                        }
                    } else {
                        scope_stack.push(None);
                    }
                    cur_top_item.clear();
                    paren_depth = 0;
                    bracket_depth = 0;
                }
            }
            '}' => {
                scope_stack.pop();
                cur_top_item.clear();
                paren_depth = 0;
                bracket_depth = 0;
            }
            '(' => {
                paren_depth += 1;
                cur_top_item.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                cur_top_item.push(ch);
            }
            '[' => {
                bracket_depth += 1;
                cur_top_item.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                cur_top_item.push(ch);
            }
            ';' if paren_depth == 0 && bracket_depth == 0 => {
                if let Some((ident, classified)) =
                    parse_const_decl_item(&cur_top_item, force_report_all_const_decls)
                {
                    let mod_path: Vec<String> =
                        scope_stack.iter().filter_map(|s| s.clone()).collect();
                    out.push((mod_path, ident, classified));
                }
                cur_top_item.clear();
            }
            _ => {
                cur_top_item.push(ch);
            }
        }
    }
    (out, seen_inline_mods)
}

fn extract_non_rust_annotation_lines(norm_rel: &str, content: &str) -> Vec<String> {
    if norm_rel.ends_with(".toml") {
        return extract_toml_comments(content);
    }
    if norm_rel.ends_with(".yaml") || norm_rel.ends_with(".yml") {
        return extract_yaml_comments(content);
    }
    if norm_rel.ends_with(".json") {
        return extract_json_or_c_style_comments(content);
    }
    if norm_rel.ends_with(".md") || norm_rel.ends_with(".txt") {
        let raw_lines: Vec<&str> = content.lines().collect();
        let kept = filter_out_markdown_fenced_lines(&raw_lines).join("\n");
        return strip_double_quoted_spans_outside_html_comments(&kept);
    }
    strip_double_quoted_spans_outside_html_comments(content)
}

fn prescan_workspace_constraint_parts(
    files: &[(String, String)],
    pinned_specs: &[(String, String)],
) -> (Vec<PreScannedConst>, Vec<String>, Vec<PendingSpecExpr>) {
    let mut const_records = Vec::new();
    let mut rs_paths = Vec::new();
    let mut pending_specs = Vec::new();

    for (rel_path, content) in files {
        let norm_rel = normalize_rel_spec_str(rel_path);
        let is_rs_source = norm_rel.ends_with(".rs");
        let is_synthetic_contracts = norm_rel == "__crystallized_contracts__.rs";
        let is_real_rs = is_rs_source && !is_synthetic_contracts;
        if is_real_rs && !rs_paths.iter().any(|x| x == &norm_rel) {
            rs_paths.push(norm_rel.clone());
        }

        if is_rs_source {
            let (code_only, comment_lines) = split_rust_code_and_comments(content);
            for cline in &comment_lines {
                for (kind, expr) in extract_annotations_from_comment_text(cline) {
                    pending_specs.push(PendingSpecExpr {
                        module_id: "global".to_string(),
                        source: rel_path.clone(),
                        label: format!("{kind} in `{rel_path}`: {expr}"),
                        expr,
                        is_hypothetical: false,
                    });
                }
            }
            let (extracted_consts, inline_mods) =
                extract_module_scoped_rust_consts(&code_only, false);
            if is_real_rs {
                for mp in &inline_mods {
                    let vpath = format!("{norm_rel}#mod/{}.rs", mp.join("/"));
                    if !rs_paths.iter().any(|x| x == &vpath) {
                        rs_paths.push(vpath);
                    }
                }
            }
            for (mod_path, ident, classified) in extracted_consts {
                let effective_norm = if is_synthetic_contracts {
                    format!("__crystallized_contracts__/{}__.rs", const_records.len())
                } else if mod_path.is_empty() {
                    norm_rel.clone()
                } else {
                    format!("{norm_rel}#mod/{}.rs", mod_path.join("/"))
                };
                let label_raw_path = if mod_path.is_empty() {
                    rel_path.clone()
                } else {
                    format!("{rel_path}::{}", mod_path.join("::"))
                };
                let scoped_var_id = fnv1a_32(&format!("{effective_norm}::{ident}"));
                const_records.push(PreScannedConst {
                    raw_path: label_raw_path,
                    norm_path: effective_norm,
                    ident,
                    value: classified,
                    scoped_var_id,
                });
            }
        } else {
            for candidate_line in extract_non_rust_annotation_lines(&norm_rel, content) {
                let trimmed = candidate_line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                for (kind, expr) in extract_annotations_from_comment_text(trimmed) {
                    pending_specs.push(PendingSpecExpr {
                        module_id: "global".to_string(),
                        source: rel_path.clone(),
                        label: format!("{kind} in `{rel_path}`: {expr}"),
                        expr,
                        is_hypothetical: false,
                    });
                }
            }
        }
    }

    for (module_id, stmt) in pinned_specs {
        append_pending_specs_from_statement(&mut pending_specs, module_id, module_id, stmt, false);
    }

    (const_records, rs_paths, pending_specs)
}

fn append_pending_specs_from_statement(
    pending_specs: &mut Vec<PendingSpecExpr>,
    module_id: &str,
    source: &str,
    stmt: &str,
    is_hypothetical: bool,
) {
    let mut emitted_any = false;
    for raw_line in stmt.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let annots = extract_annotations_from_comment_text(trimmed);
        if !annots.is_empty() {
            for (_, expr) in annots {
                emitted_any = true;
                pending_specs.push(PendingSpecExpr {
                    module_id: module_id.to_string(),
                    source: source.to_string(),
                    label: stmt.to_string(),
                    expr,
                    is_hypothetical,
                });
            }
        } else {
            let expr = trimmed.trim_end_matches(';').trim();
            emitted_any = true;
            pending_specs.push(PendingSpecExpr {
                module_id: module_id.to_string(),
                source: source.to_string(),
                label: stmt.to_string(),
                expr: expr.to_string(),
                is_hypothetical,
            });
        }
    }
    if !emitted_any {
        pending_specs.push(PendingSpecExpr {
            module_id: module_id.to_string(),
            source: source.to_string(),
            label: stmt.to_string(),
            expr: String::new(),
            is_hypothetical,
        });
    }
}

fn is_const_targeted_by_specs(
    norm_path: &str,
    ident: &str,
    parsed_specs: &[(&PendingSpecExpr, Vec<ParsedSpecExpr>)],
) -> bool {
    let is_synth = norm_path.starts_with("__crystallized_contracts__/");
    for (sp, items) in parsed_specs {
        for item in items {
            match item {
                ParsedSpecExpr::Unary { var_name, .. } => {
                    let (sel, leaf) = split_var_selector_and_leaf(var_name, &sp.module_id);
                    if leaf_base_ident(leaf) == ident {
                        let sel_key = canonical_module_key(sel);
                        if sel_key.is_empty()
                            || (!is_synth && path_matches_spec_prefix(norm_path, sel))
                        {
                            return true;
                        }
                    }
                }
                ParsedSpecExpr::Diff { u_name, v_name, .. } => {
                    let (u_sel, u_leaf) = split_var_selector_and_leaf(u_name, &sp.module_id);
                    let (v_sel, v_leaf) = split_var_selector_and_leaf(v_name, &sp.module_id);
                    let u_sel_key = canonical_module_key(u_sel);
                    let v_sel_key = canonical_module_key(v_sel);
                    let eff_u_sel = if u_sel_key.is_empty() && !v_sel_key.is_empty() {
                        v_sel
                    } else {
                        u_sel
                    };
                    let eff_v_sel = if v_sel_key.is_empty() && !u_sel_key.is_empty() {
                        u_sel
                    } else {
                        v_sel
                    };
                    for (eff_sel, leaf) in [(eff_u_sel, u_leaf), (eff_v_sel, v_leaf)] {
                        if leaf_base_ident(leaf) == ident {
                            let eff_key = canonical_module_key(eff_sel);
                            if eff_key.is_empty()
                                || (!is_synth && path_matches_spec_prefix(norm_path, eff_sel))
                            {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn compile_scoped_constraints_from_parts(
    const_records: &[PreScannedConst],
    base_rs_paths: &[String],
    pending_specs: &[PendingSpecExpr],
    mut next_atom_id: u32,
    valid_from_epoch: i16,
    valid_to_epoch: i16,
) -> (ScopedWorkspaceConstraints, HashSet<u32>) {
    let mut out = ScopedWorkspaceConstraints::default();
    let mut hypothetical_aids: HashSet<u32> = HashSet::new();
    let mut const_defs: Vec<(String, String, u32)> = Vec::with_capacity(const_records.len());
    let mut known_rs_paths: Vec<String> = base_rs_paths.to_vec();
    let mut active_paths: Vec<String> = base_rs_paths.to_vec();
    let mut active_file_vars: HashSet<(String, String)> = HashSet::new();

    let mut parsed_specs: Vec<(&PendingSpecExpr, Vec<ParsedSpecExpr>)> =
        Vec::with_capacity(pending_specs.len());
    for sp in pending_specs {
        let items = parse_single_spec_expr(&sp.expr);
        if items.is_empty() {
            out.unparsed_specs
                .push(format!("{}: `{}`", sp.source, sp.expr));
            let bad_aid = next_atom_id;
            next_atom_id += 1;
            out.atoms.push(TypedConstraintAtom::invalid_sentinel(
                bad_aid,
                fnv1a_32("__invalid_or_out_of_range_constraint__"),
                valid_from_epoch,
                valid_to_epoch,
            ));
            if sp.is_hypothetical {
                hypothetical_aids.insert(bad_aid);
            } else {
                out.atom_sources.insert(bad_aid, sp.source.clone());
                out.atom_labels.insert(
                    bad_aid,
                    format!(
                        "invalid or out-of-range constraint in `{}`: {}",
                        sp.source, sp.label
                    ),
                );
            }
        }
        for item in &items {
            match item {
                ParsedSpecExpr::Unary { var_name, .. } => {
                    collect_explicit_rs_selector_path(var_name, &sp.module_id, &mut known_rs_paths);
                }
                ParsedSpecExpr::Diff { u_name, v_name, .. } => {
                    collect_explicit_rs_selector_path(u_name, &sp.module_id, &mut known_rs_paths);
                    collect_explicit_rs_selector_path(v_name, &sp.module_id, &mut known_rs_paths);
                }
            }
        }
        parsed_specs.push((sp, items));
    }

    for c in const_records {
        let src_doc = c
            .raw_path
            .split_once("::")
            .map(|(f, _)| f.to_string())
            .unwrap_or_else(|| c.raw_path.clone());
        match &c.value {
            PreScannedConstValue::Exact(sc) => {
                let aid = next_atom_id;
                next_atom_id += 1;
                out.atoms
                    .push(TypedConstraintAtom::single_exact_with_epochs(
                        aid,
                        c.scoped_var_id,
                        0,
                        ConstraintOp::Eq,
                        *sc,
                        valid_from_epoch,
                        valid_to_epoch,
                    ));
                out.atom_sources.insert(aid, src_doc);
                let disp = match sc {
                    ExactScalar::F64(v) => format!("{v}"),
                    ExactScalar::I128(i) => format!("{i}"),
                    ExactScalar::U128(u) => format!("{u}"),
                };
                out.atom_labels.insert(
                    aid,
                    format!("const `{}::{}` = {}", c.raw_path, c.ident, disp),
                );
                record_active_file_var(
                    c.norm_path.clone(),
                    &c.ident,
                    &mut active_paths,
                    &mut active_file_vars,
                );
                const_defs.push((c.norm_path.clone(), c.ident.clone(), c.scoped_var_id));
            }
            PreScannedConstValue::InvalidConstLiteral(raw_lit) => {
                if is_const_targeted_by_specs(&c.norm_path, &c.ident, &parsed_specs) {
                    let bad_aid = next_atom_id;
                    next_atom_id += 1;
                    out.atoms.push(TypedConstraintAtom::invalid_sentinel(
                        bad_aid,
                        c.scoped_var_id,
                        valid_from_epoch,
                        valid_to_epoch,
                    ));
                    let msg = format!(
                        "const `{}::{}` = {} cannot be statically verified",
                        c.raw_path, c.ident, raw_lit
                    );
                    out.unparsed_specs.push(msg.clone());
                    out.atom_sources.insert(bad_aid, src_doc);
                    out.atom_labels.insert(bad_aid, msg);
                }
            }
        }
    }

    let mut explicit_modules: Vec<String> = Vec::new();
    for (sp, items) in &parsed_specs {
        let mk = canonical_module_key(&sp.module_id);
        if !mk.is_empty() && !explicit_modules.iter().any(|x| x == &mk) {
            explicit_modules.push(mk.clone());
        }
        for item in items {
            match item {
                ParsedSpecExpr::Unary { var_name, .. } => {
                    collect_explicit_module_from_var(var_name, &mut explicit_modules);
                    let (sel, leaf) = split_var_selector_and_leaf(var_name, &sp.module_id);
                    let sel_key = canonical_module_key(sel);
                    if sel_key.is_empty() {
                        out.global_unqualified_exprs.push(sp.expr.clone());
                    } else {
                        for tp in resolve_non_global_target_files(sel, &known_rs_paths) {
                            record_active_file_var(
                                tp,
                                leaf_base_ident(leaf),
                                &mut active_paths,
                                &mut active_file_vars,
                            );
                        }
                    }
                }
                ParsedSpecExpr::Diff { u_name, v_name, .. } => {
                    collect_explicit_module_from_var(u_name, &mut explicit_modules);
                    collect_explicit_module_from_var(v_name, &mut explicit_modules);
                    let (u_sel, u_leaf) = split_var_selector_and_leaf(u_name, &sp.module_id);
                    let (v_sel, v_leaf) = split_var_selector_and_leaf(v_name, &sp.module_id);
                    let u_sel_key = canonical_module_key(u_sel);
                    let v_sel_key = canonical_module_key(v_sel);
                    let u_base = leaf_base_ident(u_leaf);
                    let v_base = leaf_base_ident(v_leaf);

                    if !u_sel_key.is_empty() {
                        for tp in resolve_non_global_target_files(u_sel, &known_rs_paths) {
                            record_active_file_var(
                                tp.clone(),
                                u_base,
                                &mut active_paths,
                                &mut active_file_vars,
                            );
                            if v_sel_key.is_empty() {
                                record_active_file_var(
                                    tp,
                                    v_base,
                                    &mut active_paths,
                                    &mut active_file_vars,
                                );
                            }
                        }
                    }
                    if !v_sel_key.is_empty() {
                        for tp in resolve_non_global_target_files(v_sel, &known_rs_paths) {
                            record_active_file_var(
                                tp.clone(),
                                v_base,
                                &mut active_paths,
                                &mut active_file_vars,
                            );
                            if u_sel_key.is_empty() {
                                record_active_file_var(
                                    tp,
                                    u_base,
                                    &mut active_paths,
                                    &mut active_file_vars,
                                );
                            }
                        }
                    }
                    if u_sel_key.is_empty() || v_sel_key.is_empty() {
                        out.global_unqualified_exprs.push(sp.expr.clone());
                    }
                }
            }
        }
    }

    for (spec, items) in parsed_specs {
        for parsed in items {
            let src = spec.source.clone();
            let lbl = spec.label.clone();
            let is_hyp = spec.is_hypothetical;
            let sources_ref = &mut out.atom_sources;
            let labels_ref = &mut out.atom_labels;
            let hyp_ref = &mut hypothetical_aids;
            emit_parsed_spec_expr(
                parsed,
                &spec.module_id,
                &const_defs,
                &known_rs_paths,
                &active_paths,
                &active_file_vars,
                &explicit_modules,
                valid_from_epoch,
                valid_to_epoch,
                &mut next_atom_id,
                &mut out.atoms,
                &mut out.diffs,
                |aid| {
                    if is_hyp {
                        hyp_ref.insert(aid);
                    } else {
                        sources_ref.insert(aid, src.clone());
                        labels_ref.insert(aid, lbl.clone());
                    }
                },
            );
        }
    }

    out.const_defs = const_defs;
    out.rs_paths = known_rs_paths;
    out.active_file_vars = active_file_vars;
    out.explicit_modules = explicit_modules;
    out.next_atom_id = next_atom_id;
    (out, hypothetical_aids)
}

/// Extract file-scoped `const` bounds from `.rs` files, explicit `@invariant:` / `@constraint:`
/// annotations from both `.rs` and non-`.rs` files, and pinned spec statements, projecting global
/// and matching qualified/module-scoped specs onto the corresponding scoped `const` definitions.
pub fn extract_scoped_workspace_constraints(
    files: &[(String, String)],
    pinned_specs: &[(String, String)],
    next_atom_id: u32,
    valid_from_epoch: i16,
    valid_to_epoch: i16,
) -> ScopedWorkspaceConstraints {
    let (const_records, rs_paths, pending_specs) =
        prescan_workspace_constraint_parts(files, pinned_specs);
    compile_scoped_constraints_from_parts(
        &const_records,
        &rs_paths,
        &pending_specs,
        next_atom_id,
        valid_from_epoch,
        valid_to_epoch,
    )
    .0
}

/// Bit-parallel symbol adjacency mask scaling seamlessly from stack-resident `Inline512([u64; 8])`
/// (`0` heap allocations for `<= 512` symbols) to multi-slab `Tiled(Vec<[u64; 8]>)` (`> 512` symbols).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolMaskBank {
    /// Zero-allocation stack fast-path covering `0..512` symbols.
    Inline512([u64; 8]),
    /// Tiled 512-bit slabs covering `513..=65,536` symbols.
    Tiled(Vec<[u64; 8]>),
}

impl Default for SymbolMaskBank {
    fn default() -> Self {
        Self::Inline512([0u64; 8])
    }
}

impl SymbolMaskBank {
    /// Construct an empty bitset sized for `num_symbols`.
    pub fn with_capacity(num_symbols: usize) -> Self {
        if num_symbols <= INLINE_BITSET_SYMBOLS {
            Self::Inline512([0u64; 8])
        } else {
            let slabs = num_symbols.div_ceil(INLINE_BITSET_SYMBOLS);
            Self::Tiled(vec![[0u64; 8]; slabs])
        }
    }

    fn ensure_index(&mut self, idx: usize) {
        if idx < INLINE_BITSET_SYMBOLS {
            return;
        }
        let needed_slabs = (idx / INLINE_BITSET_SYMBOLS) + 1;
        match self {
            Self::Inline512(inline) => {
                let mut slabs = vec![[0u64; 8]; needed_slabs];
                slabs[0] = *inline;
                *self = Self::Tiled(slabs);
            }
            Self::Tiled(slabs) => {
                if slabs.len() < needed_slabs {
                    slabs.resize(needed_slabs, [0u64; 8]);
                }
            }
        }
    }

    /// Set bit `idx` to `1`.
    #[inline]
    pub fn set(&mut self, idx: usize) {
        self.ensure_index(idx);
        let slab_idx = idx / INLINE_BITSET_SYMBOLS;
        let rem = idx % INLINE_BITSET_SYMBOLS;
        match self {
            Self::Inline512(w) => w[rem >> 6] |= 1u64 << (rem & 63),
            Self::Tiled(slabs) => slabs[slab_idx][rem >> 6] |= 1u64 << (rem & 63),
        }
    }

    /// Test whether bit `idx` is `1`.
    #[inline]
    pub fn contains(&self, idx: usize) -> bool {
        let slab_idx = idx / INLINE_BITSET_SYMBOLS;
        let rem = idx % INLINE_BITSET_SYMBOLS;
        match self {
            Self::Inline512(w) => slab_idx == 0 && (w[rem >> 6] & (1u64 << (rem & 63))) != 0,
            Self::Tiled(slabs) => slabs
                .get(slab_idx)
                .is_some_and(|w| (w[rem >> 6] & (1u64 << (rem & 63))) != 0),
        }
    }

    /// Returns `true` iff all bits are `0`.
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Inline512(w) => *w == [0u64; 8],
            Self::Tiled(slabs) => slabs.iter().all(|w| *w == [0u64; 8]),
        }
    }

    /// Total number of set bits.
    pub fn count_ones(&self) -> u32 {
        match self {
            Self::Inline512(w) => w.iter().map(|x| x.count_ones()).sum(),
            Self::Tiled(slabs) => slabs
                .iter()
                .flat_map(|w| w.iter())
                .map(|x| x.count_ones())
                .sum(),
        }
    }

    fn as_slabs(&self) -> &[[u64; 8]] {
        match self {
            Self::Inline512(w) => std::slice::from_ref(w),
            Self::Tiled(slabs) => slabs.as_slice(),
        }
    }

    /// In-place bitwise OR (`self |= other`).
    pub fn union_assign(&mut self, other: &Self) {
        let o_slabs = other.as_slabs();
        if o_slabs.len() > 1 {
            self.ensure_index(o_slabs.len() * INLINE_BITSET_SYMBOLS - 1);
        }
        match self {
            Self::Inline512(dst) => {
                let src = &o_slabs[0];
                for i in 0..8 {
                    dst[i] |= src[i];
                }
            }
            Self::Tiled(dst_slabs) => {
                for (dst, src) in dst_slabs.iter_mut().zip(o_slabs.iter()) {
                    for i in 0..8 {
                        dst[i] |= src[i];
                    }
                }
            }
        }
    }

    /// Return `self & !mask`.
    pub fn and_not(&self, mask: &Self) -> Self {
        let a = self.as_slabs();
        let b = mask.as_slabs();
        if a.len() == 1 {
            let mut out = a[0];
            if let Some(m0) = b.first() {
                for i in 0..8 {
                    out[i] &= !m0[i];
                }
            }
            Self::Inline512(out)
        } else {
            let mut out_slabs = a.to_vec();
            for (dst, m) in out_slabs.iter_mut().zip(b.iter()) {
                for i in 0..8 {
                    dst[i] &= !m[i];
                }
            }
            Self::Tiled(out_slabs)
        }
    }

    /// Invoke `f(symbol_idx)` for every set bit in ascending order.
    pub fn for_each_one(&self, mut f: impl FnMut(usize)) {
        for (si, slab) in self.as_slabs().iter().enumerate() {
            for (wi, &word) in slab.iter().enumerate() {
                let mut bits = word;
                while bits != 0 {
                    let tz = bits.trailing_zeros() as usize;
                    f(si * INLINE_BITSET_SYMBOLS + wi * 64 + tz);
                    bits &= bits - 1;
                }
            }
        }
    }
}

/// Indexed code symbol inside [`CounterfactualWorkspace`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceSymbol {
    /// 0-based dense symbol index.
    pub symbol_index: usize,
    /// Bare symbol identifier (e.g. `propose_contract_delta`).
    pub name: String,
    /// Repo-relative file path (e.g. `src/space.rs`).
    pub file: String,
    /// 1-based declaration line number.
    pub line: usize,
    /// Extracted declaration signature line.
    pub signature: String,
    /// Whether declared inside a `tests/` file or `#[cfg(test)]` block.
    pub is_test: bool,
}

/// Pinned specification or code-level constraint record inside [`CounterfactualWorkspace`].
#[derive(Clone, Debug)]
pub struct SpecConstraintRecord {
    /// Owning file or module label.
    pub doc_title: String,
    /// Verbatim statement text.
    pub verbatim_text: String,
    /// Compiled typed constraint atoms.
    pub atoms: Vec<TypedConstraintAtom>,
    /// Compiled difference-logic edges.
    pub diff_edges: Vec<DifferenceConstraint>,
}

/// Counterfactual mutation tested against [`CounterfactualWorkspace`].
#[derive(Clone, Debug)]
pub enum HypotheticalChange {
    /// Counterfactual mutation of a numeric, range, or difference-logic specification statement.
    MutateSpecStatement {
        /// Statement expression (e.g. `"MAX_TREE_NODES == 256"` or `"A - B <= -5"`).
        statement: String,
    },
    /// Counterfactual mutation of a code symbol's public signature (plus optional spec statements).
    MutateSymbolSignature {
        /// Target symbol name.
        symbol: String,
        /// Proposed replacement signature.
        new_signature: String,
        /// Optional accompanying constraint expressions.
        added_constraints: Vec<String>,
    },
}

impl HypotheticalChange {
    /// Parse CLI / MCP shorthand:
    /// - `"sig:<symbol>=<new_signature>"` (or `"signature:<symbol>=<new_signature>"`)
    /// - Otherwise treated as [`Self::MutateSpecStatement`].
    pub fn parse_cli_change(raw: &str) -> Self {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed
            .strip_prefix("sig:")
            .or_else(|| trimmed.strip_prefix("signature:"))
        {
            if let Some((sym, new_sig)) = rest.split_once('=') {
                let sym_t = sym.trim();
                let is_selector = !sym_t.is_empty()
                    && !sym_t.chars().any(|c| {
                        c.is_whitespace()
                            || matches!(c, '(' | ')' | '<' | '>' | '[' | ']' | '{' | '}' | ';')
                    })
                    && !sym_t.replace("::", "").contains(':');
                if is_selector {
                    return Self::MutateSymbolSignature {
                        symbol: sym_t.to_string(),
                        new_signature: new_sig.trim().to_string(),
                        added_constraints: Vec::new(),
                    };
                }
            }
            let sym = extract_primary_symbol(rest);
            return Self::MutateSymbolSignature {
                symbol: sym,
                new_signature: rest.trim().to_string(),
                added_constraints: Vec::new(),
            };
        }
        Self::MutateSpecStatement {
            statement: trimmed.to_string(),
        }
    }
}

/// Configuration for [`analyze_counterfactual_what_if`].
#[derive(Clone, Copy, Debug)]
pub struct WhatIfConfig {
    /// Fixed output summary token budget (automatically clamped to `100..=500`).
    pub budget_tokens: usize,
    /// Maximum transitive caller hops (`default = 3`).
    pub max_caller_hops: usize,
    /// Include direct 1-hop callees of a mutated symbol.
    pub include_direct_callees: bool,
}

impl Default for WhatIfConfig {
    fn default() -> Self {
        Self {
            budget_tokens: 250,
            max_caller_hops: 3,
            include_direct_callees: true,
        }
    }
}

impl WhatIfConfig {
    /// Clamped token budget (`100..=500`).
    #[inline]
    pub fn effective_budget(&self) -> usize {
        self.budget_tokens
            .clamp(MIN_WHAT_IF_BUDGET_TOKENS, MAX_WHAT_IF_BUDGET_TOKENS)
    }
}

/// Transitively impacted symbol record reported by [`BlastRadiusReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImpactedSymbolSpan {
    /// Dense index in [`CounterfactualWorkspace`].
    pub symbol_index: usize,
    /// Symbol name.
    pub symbol: String,
    /// Repo-relative file path.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
    /// Declaration signature.
    pub signature: String,
    /// Shortest caller hop distance (`1..=max_caller_hops`).
    pub hop_distance: usize,
    /// Whether this symbol is in test code.
    pub is_test: bool,
}

/// Violated specification record paired with its Minimal Unsatisfiable Core trace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImpactedSpecSpan {
    /// Source document or file path.
    pub doc_title: String,
    /// Verbatim violated constraint statement.
    pub verbatim_text: String,
    /// Proof trace (`[UNSAT #c1 vs #c9]`).
    pub muc_trace: String,
}

/// Complete counterfactual blast-radius & MUC analysis output (`< 150 µs`).
#[derive(Clone, Debug)]
pub struct BlastRadiusReport {
    /// Minimal Unsatisfiable Cores triggered by the change (empty when satisfiable).
    pub violated_mucs: Vec<MinimalUnsatCore>,
    /// Violated specification spans.
    pub violated_spec_spans: Vec<ImpactedSpecSpan>,
    /// Hop-ranked transitively affected callers (and optional 1-hop callees).
    pub affected_symbols: Vec<ImpactedSymbolSpan>,
    /// Deduplicated repo-relative files containing affected symbols.
    pub affected_files: Vec<String>,
    /// Budget-clamped (`100..=500` tokens) verbatim impact summary ready for agent injection.
    pub packed_impact_summary: String,
    /// Estimated token count of `packed_impact_summary`.
    pub summary_tokens: usize,
    /// Effective token budget (`100..=500`).
    pub budget_tokens: usize,
    /// True if a symbol's parameter arity or signature changed incompatibly.
    pub signature_breaking_change: bool,
    /// Execution latency in microseconds.
    pub elapsed_micros: u64,
}

impl BlastRadiusReport {
    /// Returns `true` iff at least one Minimal Unsatisfiable Core was violated.
    #[inline]
    pub fn has_violations(&self) -> bool {
        !self.violated_mucs.is_empty()
    }

    /// Serialize into a structured [`JsonVal`] for CLI, HTTP daemon, and MCP responses.
    pub fn to_json_val(&self) -> JsonVal {
        let mucs: Vec<JsonVal> = self
            .violated_mucs
            .iter()
            .map(|m| {
                JsonVal::Obj(vec![
                    ("trace".to_string(), JsonVal::Str(m.trace.clone())),
                    (
                        "atom_ids".to_string(),
                        JsonVal::Arr(
                            m.atom_ids
                                .iter()
                                .map(|&id| JsonVal::Num(id as f64))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        let syms: Vec<JsonVal> = self
            .affected_symbols
            .iter()
            .map(|s| {
                JsonVal::Obj(vec![
                    ("symbol".to_string(), JsonVal::Str(s.symbol.clone())),
                    ("file".to_string(), JsonVal::Str(s.file.clone())),
                    ("line".to_string(), JsonVal::Num(s.line as f64)),
                    (
                        "hop_distance".to_string(),
                        JsonVal::Num(s.hop_distance as f64),
                    ),
                    ("signature".to_string(), JsonVal::Str(s.signature.clone())),
                ])
            })
            .collect();
        JsonVal::Obj(vec![
            ("ok".to_string(), JsonVal::Bool(true)),
            (
                "has_violations".to_string(),
                JsonVal::Bool(self.has_violations()),
            ),
            (
                "signature_breaking_change".to_string(),
                JsonVal::Bool(self.signature_breaking_change),
            ),
            (
                "elapsed_micros".to_string(),
                JsonVal::Num(self.elapsed_micros as f64),
            ),
            (
                "summary_tokens".to_string(),
                JsonVal::Num(self.summary_tokens as f64),
            ),
            (
                "budget_tokens".to_string(),
                JsonVal::Num(self.budget_tokens as f64),
            ),
            ("violated_mucs".to_string(), JsonVal::Arr(mucs)),
            ("affected_symbols".to_string(), JsonVal::Arr(syms)),
            (
                "affected_files".to_string(),
                JsonVal::Arr(
                    self.affected_files
                        .iter()
                        .cloned()
                        .map(JsonVal::Str)
                        .collect(),
                ),
            ),
            (
                "packed_impact_summary".to_string(),
                JsonVal::Str(self.packed_impact_summary.clone()),
            ),
        ])
    }
}

/// Pre-indexed bit-parallel call-graph & specification constraint workspace.
#[derive(Clone, Debug, Default)]
pub struct CounterfactualWorkspace {
    symbols: Vec<WorkspaceSymbol>,
    name_to_indices: HashMap<String, Vec<usize>>,
    caller_adj: Vec<SymbolMaskBank>,
    callee_adj: Vec<SymbolMaskBank>,
    specs: Vec<SpecConstraintRecord>,
    atom_to_spec_idx: HashMap<u32, usize>,
    const_records: Vec<PreScannedConst>,
    rs_paths: Vec<String>,
    base_pending_specs: Vec<PendingSpecExpr>,
    pinned_arity_specs: Vec<PinnedAritySpec>,
    next_atom_id: u32,
}

impl CounterfactualWorkspace {
    /// Index `(repo_rel_path, source_content)` pairs and explicit spec statements into a
    /// bit-parallel [`CounterfactualWorkspace`].
    pub fn from_source_files(
        files: &[(String, String)],
        extra_spec_statements: &[(String, String)],
    ) -> Self {
        let mut symbols = Vec::new();
        let mut symbol_bodies: Vec<String> = Vec::new();
        let mut name_to_indices: HashMap<String, Vec<usize>> = HashMap::new();
        let mut specs = Vec::new();
        let mut atom_to_spec_idx = HashMap::new();
        let mut pinned_arity_specs = Vec::new();
        let mut next_atom_id = 1u32;

        let (const_records, rs_paths, base_pending_specs) =
            prescan_workspace_constraint_parts(files, extra_spec_statements);
        let (scoped, _) = compile_scoped_constraints_from_parts(
            &const_records,
            &rs_paths,
            &base_pending_specs,
            next_atom_id,
            0,
            i16::MAX,
        );
        next_atom_id = scoped.next_atom_id;

        // Group scoped atoms and diffs by their originating source (file path or spec title)
        let mut source_order: Vec<String> = Vec::new();
        let mut source_atoms: HashMap<String, Vec<TypedConstraintAtom>> = HashMap::new();
        let mut source_diffs: HashMap<String, Vec<DifferenceConstraint>> = HashMap::new();
        for a in scoped.atoms {
            let src = scoped
                .atom_sources
                .get(&a.atom_id)
                .cloned()
                .unwrap_or_else(|| "global".to_string());
            if !source_atoms.contains_key(&src) && !source_diffs.contains_key(&src) {
                source_order.push(src.clone());
            }
            source_atoms.entry(src).or_default().push(a);
        }
        for d in scoped.diffs {
            let src = scoped
                .atom_sources
                .get(&d.atom_id)
                .cloned()
                .unwrap_or_else(|| "global".to_string());
            if !source_atoms.contains_key(&src) && !source_diffs.contains_key(&src) {
                source_order.push(src.clone());
            }
            source_diffs.entry(src).or_default().push(d);
        }
        for src in source_order {
            let f_atoms = source_atoms.remove(&src).unwrap_or_default();
            let f_diffs = source_diffs.remove(&src).unwrap_or_default();
            if !f_atoms.is_empty() || !f_diffs.is_empty() {
                let sidx = specs.len();
                for a in &f_atoms {
                    atom_to_spec_idx.insert(a.atom_id, sidx);
                }
                for d in &f_diffs {
                    atom_to_spec_idx.insert(d.atom_id, sidx);
                }
                specs.push(SpecConstraintRecord {
                    doc_title: src.clone(),
                    verbatim_text: format!("constraints in `{src}`"),
                    atoms: f_atoms,
                    diff_edges: f_diffs,
                });
            }
        }

        for (path, content) in files {
            if !path.ends_with(".rs") {
                continue;
            }
            let is_test_file = path.starts_with("tests/") || path.contains("/tests/");

            let lines: Vec<&str> = content.lines().collect();
            let mut in_test_mod = is_test_file;
            let mut i = 0usize;
            while i < lines.len() {
                let trimmed = lines[i].trim();
                if trimmed.starts_with("#[cfg(test)]") {
                    in_test_mod = true;
                }
                if let Some((sym_name, sig_line)) = parse_decl_header(trimmed) {
                    let sym_idx = symbols.len();
                    let mut body = String::from(trimmed);
                    body.push('\n');
                    let header_opened_brace = trimmed.contains('{');
                    let mut brace_depth =
                        count_char(trimmed, '{') as i32 - count_char(trimmed, '}') as i32;
                    let mut j = i + 1;
                    while j < lines.len()
                        && (brace_depth > 0
                            || (!header_opened_brace && j == i + 1 && lines[j].contains('{')))
                    {
                        body.push_str(lines[j]);
                        body.push('\n');
                        brace_depth += count_char(lines[j], '{') as i32;
                        brace_depth -= count_char(lines[j], '}') as i32;
                        j += 1;
                        if brace_depth <= 0 {
                            break;
                        }
                    }

                    // Pin `@pinned_arity` functions as formal arity constraints
                    if i > 0 && lines[i - 1].contains("@pinned_arity") {
                        if let Some(arity) = extract_fn_arity(&sig_line) {
                            let sidx = specs.len();
                            let subj_h = fnv1a_32(&sym_name);
                            let verbatim = format!("@pinned_arity {sig_line}");
                            let atom = TypedConstraintAtom::with_epochs(
                                next_atom_id,
                                subj_h,
                                PROP_SIGNATURE_ARITY,
                                ConstraintOp::Eq,
                                arity as f32,
                                arity as f32,
                                0,
                                i16::MAX,
                            );
                            atom_to_spec_idx.insert(next_atom_id, sidx);
                            next_atom_id += 1;
                            pinned_arity_specs.push(PinnedAritySpec {
                                doc_title: path.clone(),
                                verbatim_text: verbatim.clone(),
                                subj_hash32: subj_h,
                                arity: arity as f32,
                            });
                            specs.push(SpecConstraintRecord {
                                doc_title: path.clone(),
                                verbatim_text: verbatim,
                                atoms: vec![atom],
                                diff_edges: Vec::new(),
                            });
                        }
                    }

                    name_to_indices
                        .entry(sym_name.clone())
                        .or_default()
                        .push(sym_idx);
                    symbols.push(WorkspaceSymbol {
                        symbol_index: sym_idx,
                        name: sym_name,
                        file: path.clone(),
                        line: i + 1,
                        signature: sig_line,
                        is_test: in_test_mod,
                    });
                    symbol_bodies.push(body);
                    i = j.max(i + 1);
                    continue;
                }
                i += 1;
            }
        }

        let n_syms = symbols.len();
        let mut caller_adj = vec![SymbolMaskBank::with_capacity(n_syms); n_syms];
        let mut callee_adj = vec![SymbolMaskBank::with_capacity(n_syms); n_syms];

        for (caller_idx, body) in symbol_bodies.iter().enumerate() {
            for ident in scan_body_identifiers(body) {
                if let Some(targets) = name_to_indices.get(&ident) {
                    for &callee_idx in targets {
                        if callee_idx != caller_idx {
                            caller_adj[callee_idx].set(caller_idx);
                            callee_adj[caller_idx].set(callee_idx);
                        }
                    }
                }
            }
        }

        Self {
            symbols,
            name_to_indices,
            caller_adj,
            callee_adj,
            specs,
            atom_to_spec_idx,
            const_records,
            rs_paths,
            base_pending_specs,
            pinned_arity_specs,
            next_atom_id,
        }
    }

    #[allow(clippy::type_complexity)]
    fn compile_with_hypothetical_overrides(
        &self,
        override_consts: Option<&[PreScannedConst]>,
        statements: &[String],
    ) -> (
        Vec<TypedConstraintAtom>,
        Vec<DifferenceConstraint>,
        HashMap<u32, (String, String)>,
        u32,
    ) {
        let mut combined_pending = self.base_pending_specs.clone();
        for stmt in statements {
            append_pending_specs_from_statement(
                &mut combined_pending,
                "global",
                "__what_if_hypothetical__",
                stmt,
                true,
            );
        }
        let active_consts = override_consts.unwrap_or(&self.const_records);
        let (mut compiled, hyp_aids) = compile_scoped_constraints_from_parts(
            active_consts,
            &self.rs_paths,
            &combined_pending,
            1,
            0,
            i16::MAX,
        );
        let mut aid_to_doc: HashMap<u32, (String, String)> = HashMap::new();
        for (&aid, src) in &compiled.atom_sources {
            if !hyp_aids.contains(&aid) {
                aid_to_doc.insert(aid, (src.clone(), format!("constraints in `{src}`")));
            }
        }
        let mut next_id = compiled.next_atom_id;
        for pa in &self.pinned_arity_specs {
            let aid = next_id;
            next_id += 1;
            compiled.atoms.push(TypedConstraintAtom::with_epochs(
                aid,
                pa.subj_hash32,
                PROP_SIGNATURE_ARITY,
                ConstraintOp::Eq,
                pa.arity,
                pa.arity,
                0,
                i16::MAX,
            ));
            aid_to_doc.insert(aid, (pa.doc_title.clone(), pa.verbatim_text.clone()));
        }
        (compiled.atoms, compiled.diffs, aid_to_doc, next_id)
    }

    /// Number of indexed symbols.
    #[inline]
    pub fn symbol_count(&self) -> usize {
        self.symbols.len()
    }

    /// Borrow all indexed symbols.
    #[inline]
    pub fn symbols(&self) -> &[WorkspaceSymbol] {
        &self.symbols
    }

    /// Collect all baseline [`TypedConstraintAtom`]s and [`DifferenceConstraint`]s.
    pub fn all_constraints(&self) -> (Vec<TypedConstraintAtom>, Vec<DifferenceConstraint>) {
        let mut atoms = Vec::new();
        let mut diffs = Vec::new();
        for sp in &self.specs {
            atoms.extend_from_slice(&sp.atoms);
            diffs.extend_from_slice(&sp.diff_edges);
        }
        (atoms, diffs)
    }
}

/// Execute a `< 150 µs` counterfactual What-If blast-radius & `< 10 µs` MUC analysis.
pub fn analyze_counterfactual_what_if(
    workspace: &CounterfactualWorkspace,
    change: &HypotheticalChange,
    cfg: &WhatIfConfig,
) -> BlastRadiusReport {
    let t0 = Instant::now();
    let budget = cfg.effective_budget();

    let mut seed_mask = SymbolMaskBank::with_capacity(workspace.symbols.len());
    let mut signature_breaking_change = false;
    let mut recompiled_doc_map: Option<HashMap<u32, (String, String)>> = None;

    let (all_atoms, all_diffs) = match change {
        HypotheticalChange::MutateSpecStatement { statement } => {
            for ident in scan_body_identifiers(statement) {
                if let Some(indices) = workspace.name_to_indices.get(&ident) {
                    for &idx in indices {
                        seed_mask.set(idx);
                    }
                }
            }
            let (atoms, diffs, doc_map, _) = workspace
                .compile_with_hypothetical_overrides(None, std::slice::from_ref(statement));
            recompiled_doc_map = Some(doc_map);
            (atoms, diffs)
        }
        HypotheticalChange::MutateSymbolSignature {
            symbol,
            new_signature,
            added_constraints,
        } => {
            let (sym_sel, sym_leaf) = split_var_selector_and_leaf(symbol, "global");
            let sym_sel_key = canonical_module_key(sym_sel);
            let mut matched_indices: Vec<usize> = Vec::new();
            if let Some(indices) = workspace.name_to_indices.get(sym_leaf) {
                for &idx in indices {
                    let norm_f = normalize_rel_spec_str(&workspace.symbols[idx].file);
                    if sym_sel_key.is_empty() || path_matches_spec_prefix(&norm_f, sym_sel) {
                        matched_indices.push(idx);
                    }
                }
            }
            if !matched_indices.is_empty() {
                for &idx in &matched_indices {
                    seed_mask.set(idx);
                    let old_sig = &workspace.symbols[idx].signature;
                    if normalize_ws(old_sig) != normalize_ws(new_signature) {
                        signature_breaking_change = true;
                    }
                }
            } else {
                signature_breaking_change = true;
            }

            let mut sig_scoped_stmts: Vec<String> = added_constraints.clone();
            let (non_annotated_sig_lines, sig_comments) =
                split_rust_code_and_comments(new_signature);
            for cline in &sig_comments {
                for (_, expr) in extract_annotations_from_comment_text(cline) {
                    sig_scoped_stmts.push(expr);
                }
            }

            // Extract any top-level `const` value proposed in `new_signature` and replace matching
            // resolved declaration(s) in `const_records` while preserving other files' same-named constants!
            let mut sig_with_semi = non_annotated_sig_lines.trim().to_string();
            let sig_is_const_decl = is_const_header_prefix(&sig_with_semi);
            if !sig_with_semi.is_empty()
                && !sig_with_semi.ends_with(';')
                && (sig_is_const_decl || !sig_with_semi.ends_with('}'))
            {
                sig_with_semi.push(';');
            }
            let (raw_proposed_consts, _) = extract_module_scoped_rust_consts(&sig_with_semi, true);
            let mut proposed_consts: Vec<(String, PreScannedConstValue)> = raw_proposed_consts
                .into_iter()
                .map(|(_, id, val)| (id, val))
                .collect();
            if sig_is_const_decl && proposed_consts.is_empty() && !sym_leaf.is_empty() {
                proposed_consts.push((
                    sym_leaf.to_string(),
                    PreScannedConstValue::InvalidConstLiteral(
                        non_annotated_sig_lines.trim().to_string(),
                    ),
                ));
            }

            let resolved_target_files: HashSet<String> = matched_indices
                .iter()
                .map(|&idx| normalize_rel_spec_str(&workspace.symbols[idx].file))
                .collect();

            let norm_sel = normalize_rel_spec_str(sym_sel);
            let direct_const_match_exists = !sym_sel_key.is_empty()
                && workspace.const_records.iter().any(|rec| {
                    rec.ident == sym_leaf
                        && !rec.norm_path.starts_with("__crystallized_contracts__/")
                        && path_matches_spec_prefix(&rec.norm_path, sym_sel)
                });

            let matches_target_const_file = |norm_path: &str| -> bool {
                if !sym_sel_key.is_empty() {
                    if norm_path.starts_with("__crystallized_contracts__/") {
                        return false;
                    }
                    if path_matches_spec_prefix(norm_path, sym_sel) {
                        return true;
                    }
                    // If `sym_sel` was an explicit host `.rs` file (e.g. `src/lib.rs::CAP`) and no
                    // root-level `CAP` existed in `src/lib.rs`, match inline modules inside `src/lib.rs`!
                    if !direct_const_match_exists && norm_sel.ends_with(".rs") {
                        if let Some((host, _)) = inline_mod_logical_virtual_path(norm_path) {
                            return host == norm_sel;
                        }
                    }
                    false
                } else if !resolved_target_files.is_empty() {
                    resolved_target_files.contains(norm_path)
                } else {
                    true
                }
            };
            let had_matching_old_const = !sym_leaf.is_empty()
                && workspace
                    .const_records
                    .iter()
                    .any(|rec| rec.ident == sym_leaf && matches_target_const_file(&rec.norm_path));

            let mut patched_consts_opt: Option<Vec<PreScannedConst>> = None;
            let mut replaced_any_existing_const = false;
            if had_matching_old_const || !proposed_consts.is_empty() {
                let mut patched: Vec<PreScannedConst> =
                    Vec::with_capacity(workspace.const_records.len() + proposed_consts.len());
                let mut retired_files: Vec<String> = Vec::new();
                for rec in &workspace.const_records {
                    if had_matching_old_const
                        && rec.ident == sym_leaf
                        && matches_target_const_file(&rec.norm_path)
                    {
                        if !retired_files.contains(&rec.norm_path) {
                            retired_files.push(rec.norm_path.clone());
                        }
                        replaced_any_existing_const = true;
                        continue;
                    }
                    patched.push(rec.clone());
                }

                for (p_ident, p_val) in &proposed_consts {
                    let mut matched_existing = false;
                    for rec in &mut patched {
                        if rec.ident == *p_ident && matches_target_const_file(&rec.norm_path) {
                            rec.value = p_val.clone();
                            matched_existing = true;
                            replaced_any_existing_const = true;
                        }
                    }
                    if !matched_existing {
                        if !retired_files.is_empty() {
                            for tf in &retired_files {
                                let svid = fnv1a_32(&format!("{tf}::{p_ident}"));
                                patched.push(PreScannedConst {
                                    raw_path: "__what_if_hypothetical__".to_string(),
                                    norm_path: tf.clone(),
                                    ident: p_ident.clone(),
                                    value: p_val.clone(),
                                    scoped_var_id: svid,
                                });
                            }
                        } else {
                            let virt_norm = if !sym_sel_key.is_empty() {
                                resolve_non_global_target_files(sym_sel, &workspace.rs_paths)
                                    .into_iter()
                                    .next()
                                    .unwrap_or_else(|| {
                                        format!("__what_if_const__/{}__.rs", patched.len())
                                    })
                            } else if let Some(first_f) = resolved_target_files.iter().next() {
                                first_f.clone()
                            } else {
                                format!("__crystallized_contracts__/what_if_{}__.rs", patched.len())
                            };
                            let svid = fnv1a_32(&format!("{virt_norm}::{p_ident}"));
                            patched.push(PreScannedConst {
                                raw_path: "__what_if_hypothetical__".to_string(),
                                norm_path: virt_norm,
                                ident: p_ident.clone(),
                                value: p_val.clone(),
                                scoped_var_id: svid,
                            });
                        }
                    }
                }
                patched_consts_opt = Some(patched);
            }

            let (mut atoms, mut diffs, mut hyp_id) =
                if sig_scoped_stmts.is_empty() && patched_consts_opt.is_none() {
                    let (a, d) = workspace.all_constraints();
                    (a, d, workspace.next_atom_id.max(10_000))
                } else {
                    let (a, d, mut doc_map, nxt) = workspace.compile_with_hypothetical_overrides(
                        patched_consts_opt.as_deref(),
                        &sig_scoped_stmts,
                    );
                    doc_map.retain(|_, (title, _)| title != "__what_if_hypothetical__");
                    recompiled_doc_map = Some(doc_map);
                    (a, d, nxt.max(10_000))
                };

            if let Some(new_arity) = extract_fn_arity(new_signature) {
                atoms.push(TypedConstraintAtom::with_epochs(
                    hyp_id,
                    fnv1a_32(sym_leaf),
                    PROP_SIGNATURE_ARITY,
                    ConstraintOp::Eq,
                    new_arity as f32,
                    new_arity as f32,
                    0,
                    i16::MAX,
                ));
                hyp_id += 1;
            }
            if !replaced_any_existing_const && proposed_consts.is_empty() {
                let (sig_a, sig_d, _) =
                    extract_constraints_from_source(&non_annotated_sig_lines, hyp_id, 0, i16::MAX);
                atoms.extend(sig_a);
                diffs.extend(sig_d);
            }
            (atoms, diffs)
        }
    };

    let mut violated_mucs = Vec::new();
    let mut violated_spec_spans = Vec::new();
    if let Some(muc) = extract_minimal_unsat_core(&all_atoms, &all_diffs) {
        if let Some(doc_map) = &recompiled_doc_map {
            let mut seen_docs: HashSet<(String, String)> = HashSet::new();
            for &aid in &muc.atom_ids {
                if let Some((doc_title, verbatim_text)) = doc_map.get(&aid) {
                    if seen_docs.insert((doc_title.clone(), verbatim_text.clone())) {
                        violated_spec_spans.push(ImpactedSpecSpan {
                            doc_title: doc_title.clone(),
                            verbatim_text: verbatim_text.clone(),
                            muc_trace: muc.trace.clone(),
                        });
                    }
                }
            }
        } else {
            let mut seen_specs = HashSet::new();
            for &aid in &muc.atom_ids {
                if let Some(&sidx) = workspace.atom_to_spec_idx.get(&aid) {
                    if seen_specs.insert(sidx) {
                        let sp = &workspace.specs[sidx];
                        violated_spec_spans.push(ImpactedSpecSpan {
                            doc_title: sp.doc_title.clone(),
                            verbatim_text: sp.verbatim_text.clone(),
                            muc_trace: muc.trace.clone(),
                        });
                    }
                }
            }
        }
        violated_mucs.push(muc);
    }

    // 64-way bit-parallel multi-hop caller BFS (`1..=max_caller_hops`)
    let mut visited = seed_mask.clone();
    let mut frontier = seed_mask.clone();
    let mut affected_symbols = Vec::new();

    for hop in 1..=cfg.max_caller_hops {
        if frontier.is_empty() {
            break;
        }
        let mut next_ring = SymbolMaskBank::with_capacity(workspace.symbols.len());
        frontier.for_each_one(|sym_idx| {
            if let Some(callers) = workspace.caller_adj.get(sym_idx) {
                next_ring.union_assign(callers);
            }
        });
        let fresh = next_ring.and_not(&visited);
        if fresh.is_empty() {
            break;
        }
        fresh.for_each_one(|caller_idx| {
            let sym = &workspace.symbols[caller_idx];
            affected_symbols.push(ImpactedSymbolSpan {
                symbol_index: caller_idx,
                symbol: sym.name.clone(),
                file: sym.file.clone(),
                line: sym.line,
                signature: sym.signature.clone(),
                hop_distance: hop,
                is_test: sym.is_test,
            });
        });
        visited.union_assign(&fresh);
        frontier = fresh;
    }

    if cfg.include_direct_callees && !seed_mask.is_empty() {
        let mut direct_callees = SymbolMaskBank::with_capacity(workspace.symbols.len());
        seed_mask.for_each_one(|sym_idx| {
            if let Some(callees) = workspace.callee_adj.get(sym_idx) {
                direct_callees.union_assign(callees);
            }
        });
        let fresh_callees = direct_callees.and_not(&visited);
        fresh_callees.for_each_one(|callee_idx| {
            let sym = &workspace.symbols[callee_idx];
            affected_symbols.push(ImpactedSymbolSpan {
                symbol_index: callee_idx,
                symbol: sym.name.clone(),
                file: sym.file.clone(),
                line: sym.line,
                signature: sym.signature.clone(),
                hop_distance: 1,
                is_test: sym.is_test,
            });
        });
    }

    affected_symbols.sort_unstable_by(|a, b| {
        a.hop_distance
            .cmp(&b.hop_distance)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    let mut affected_files = Vec::new();
    for s in &affected_symbols {
        if !affected_files.contains(&s.file) {
            affected_files.push(s.file.clone());
        }
    }

    let (packed_impact_summary, summary_tokens) = build_budgeted_summary(
        &violated_mucs,
        &affected_symbols,
        signature_breaking_change,
        budget,
    );

    let elapsed_micros = (t0.elapsed().as_nanos() / 1_000) as u64;
    BlastRadiusReport {
        violated_mucs,
        violated_spec_spans,
        affected_symbols,
        affected_files,
        packed_impact_summary,
        summary_tokens,
        budget_tokens: budget,
        signature_breaking_change,
        elapsed_micros,
    }
}

fn estimate_tokens(text: &str) -> usize {
    // Fast deterministic BPE token upper-bound estimator (~3.6 chars/token + punctuation)
    let punct = text
        .bytes()
        .filter(|b| b.is_ascii_punctuation() || *b == b'\n')
        .count();
    (text.len() / 4) + (punct / 2) + 1
}

fn build_budgeted_summary(
    mucs: &[MinimalUnsatCore],
    affected: &[ImpactedSymbolSpan],
    breaking: bool,
    budget_tokens: usize,
) -> (String, usize) {
    let mut summary = format!(
        "[What-If Blast Radius | breaking={breaking} | mucs={} | callers={}]\n",
        mucs.len(),
        affected.len()
    );
    for m in mucs {
        let line = format!("- MUC: {}\n", m.trace);
        if estimate_tokens(&summary) + estimate_tokens(&line) <= budget_tokens {
            summary.push_str(&line);
        }
    }
    for s in affected {
        let line = format!(
            "- [hop {}] `{}:{}` `{}`\n",
            s.hop_distance, s.file, s.line, s.signature
        );
        if estimate_tokens(&summary) + estimate_tokens(&line) <= budget_tokens {
            summary.push_str(&line);
        } else {
            break;
        }
    }
    let toks = estimate_tokens(&summary).min(budget_tokens);
    (summary, toks)
}

fn count_char(s: &str, target: char) -> usize {
    s.chars().filter(|&c| c == target).count()
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_decl_header(trimmed: &str) -> Option<(String, String)> {
    let prefixes = [
        "pub const fn ",
        "pub fn ",
        "const fn ",
        "fn ",
        "pub struct ",
        "struct ",
        "pub enum ",
        "enum ",
        "pub trait ",
        "trait ",
    ];
    for p in prefixes {
        if trimmed.starts_with(p) {
            let header = trimmed
                .split('{')
                .next()
                .unwrap_or(trimmed)
                .trim_end_matches(';')
                .trim()
                .to_string();
            let sym = extract_primary_symbol(&header);
            if sym.len() >= 2 {
                return Some((sym, header));
            }
        }
    }
    None
}

fn extract_fn_arity(sig: &str) -> Option<usize> {
    if !sig.contains("fn ") {
        return None;
    }
    let open = sig.find('(')?;
    let close = sig[open + 1..].find(')')? + open + 1;
    let inner = sig[open + 1..close].trim();
    if inner.is_empty() {
        return Some(0);
    }
    let mut depth = 0i32;
    let mut parts = Vec::new();
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth = (depth - 1).max(0),
            ',' if depth == 0 => {
                parts.push(inner[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    let count = parts
        .into_iter()
        .filter(|p| !matches!(*p, "self" | "&self" | "&mut self" | "mut self"))
        .count();
    Some(count)
}

fn scan_body_identifiers(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else if !cur.is_empty() {
            let tok = std::mem::take(&mut cur);
            if tok.len() >= 2
                && !tok.chars().next().unwrap_or('0').is_ascii_digit()
                && seen.insert(tok.clone())
            {
                out.push(tok);
            }
        }
    }
    if cur.len() >= 2
        && !cur.chars().next().unwrap_or('0').is_ascii_digit()
        && seen.insert(cur.clone())
    {
        out.push(cur);
    }
    out
}

//! Sub-10 µs Difference-Logic / Allen-Interval UNSAT & Minimal Unsatisfiable Core (MUC) Solver
//! paired with a Sub-150 µs Tiled Bit-Parallel (`SymbolMaskBank`) Counterfactual What-If
//! Blast-Radius Calculator (`SPEC_V0_5_0` §6).

use crate::bvocab::fnv1a_64_raw;
use crate::json::JsonVal;
use crate::swarm::extract_primary_symbol;
use std::collections::{HashMap, HashSet};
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
}

/// Difference-logic edge `x_u - x_v <= max_diff` active on `[valid_from_epoch, valid_to_epoch)`.
#[repr(C)]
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
            valid_from_epoch: i16::MIN,
            valid_to_epoch: i16::MAX,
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

    match (a.op, b.op) {
        (ConstraintOp::Ne, ConstraintOp::Ne) => None,
        (ConstraintOp::Ne, _) => {
            if a.val_min == b.val_min
                && a.val_min == b.val_max
                && (b.flags & (FLAG_MIN_EXCLUSIVE | FLAG_MAX_EXCLUSIVE)) == 0
            {
                Some((ov_from, ov_to))
            } else {
                None
            }
        }
        (_, ConstraintOp::Ne) => {
            if b.val_min == a.val_min
                && b.val_min == a.val_max
                && (a.flags & (FLAG_MIN_EXCLUSIVE | FLAG_MAX_EXCLUSIVE)) == 0
            {
                Some((ov_from, ov_to))
            } else {
                None
            }
        }
        _ => {
            let (lo, lo_excl) = if a.val_min > b.val_min {
                (a.val_min, (a.flags & FLAG_MIN_EXCLUSIVE) != 0)
            } else if b.val_min > a.val_min {
                (b.val_min, (b.flags & FLAG_MIN_EXCLUSIVE) != 0)
            } else {
                (a.val_min, ((a.flags | b.flags) & FLAG_MIN_EXCLUSIVE) != 0)
            };

            let (hi, hi_excl) = if a.val_max < b.val_max {
                (a.val_max, (a.flags & FLAG_MAX_EXCLUSIVE) != 0)
            } else if b.val_max < a.val_max {
                (b.val_max, (b.flags & FLAG_MAX_EXCLUSIVE) != 0)
            } else {
                (a.val_max, ((a.flags | b.flags) & FLAG_MAX_EXCLUSIVE) != 0)
            };

            if lo > hi || (lo == hi && (lo_excl || hi_excl)) {
                Some((ov_from, ov_to))
            } else {
                None
            }
        }
    }
}

/// Sub-10 µs stack-friendly Allen-Interval & Difference-Logic satisfiability checker.
pub fn check_neighborhood_satisfiability(
    atoms: &[TypedConstraintAtom],
    diff_edges: &[DifferenceConstraint],
) -> SatResult {
    // 1. Pairwise & multi-way Allen temporal + numeric value-interval intersection check,
    //    grouped by `(subj_hash32, prop_id)` when `atoms.len() > 32` to avoid quadratic cross-variable scans.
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
                let target = ne_atom.val_min;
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
                    if other.val_min == target && (other.flags & FLAG_MIN_EXCLUSIVE) == 0 {
                        lb_witness = Some((other, f, t));
                    }
                    if other.val_max == target && (other.flags & FLAG_MAX_EXCLUSIVE) == 0 {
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

    // 2. Bellman-Ford negative-cycle check on all active epoch cutpoints (stack fast-path for
    //    `<= 128` edges, scaling dynamically to unbounded edge/variable counts with zero truncation).
    if diff_edges.len() <= MAX_NEIGHBORHOOD_VARS / 2 {
        let mut cutpoints: [i16; MAX_NEIGHBORHOOD_VARS / 2] = [0; MAX_NEIGHBORHOOD_VARS / 2];
        let mut cp_len = 0usize;
        for e in diff_edges {
            if e.valid_from_epoch < e.valid_to_epoch
                && !cutpoints[..cp_len].contains(&e.valid_from_epoch)
            {
                cutpoints[cp_len] = e.valid_from_epoch;
                cp_len += 1;
            }
        }

        let mut var_ids = [0u32; MAX_NEIGHBORHOOD_VARS];
        let mut dist = [0.0_f64; MAX_NEIGHBORHOOD_VARS];
        let mut pred_var = [usize::MAX; MAX_NEIGHBORHOOD_VARS];
        let mut pred_edge = [usize::MAX; MAX_NEIGHBORHOOD_VARS];
        let mut resolved_edges = [(0usize, 0usize, 0usize); MAX_NEIGHBORHOOD_VARS / 2];

        for &probe_epoch in &cutpoints[..cp_len] {
            let mut v_cnt = 0usize;
            let mut e_cnt = 0usize;
            for (ei, e) in diff_edges.iter().enumerate() {
                if e.valid_from_epoch <= probe_epoch && probe_epoch < e.valid_to_epoch {
                    let u = if let Some(p) = var_ids[..v_cnt].iter().position(|&x| x == e.var_u) {
                        p
                    } else {
                        var_ids[v_cnt] = e.var_u;
                        v_cnt += 1;
                        v_cnt - 1
                    };
                    let v = if let Some(p) = var_ids[..v_cnt].iter().position(|&x| x == e.var_v) {
                        p
                    } else {
                        var_ids[v_cnt] = e.var_v;
                        v_cnt += 1;
                        v_cnt - 1
                    };
                    resolved_edges[e_cnt] = (ei, u, v);
                    e_cnt += 1;
                }
            }
            if v_cnt < 2 || e_cnt < 2 {
                continue;
            }
            for i in 0..v_cnt {
                dist[i] = 0.0;
                pred_var[i] = usize::MAX;
                pred_edge[i] = usize::MAX;
            }
            let mut last_updated = usize::MAX;
            for _round in 0..v_cnt {
                last_updated = usize::MAX;
                for &(ei, u, v) in &resolved_edges[..e_cnt] {
                    let cand = dist[v] + (diff_edges[ei].max_diff as f64);
                    if cand + 1e-9 < dist[u] {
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
                let mut cycle_w = 0.0_f64;
                let mut ov_from = i16::MIN;
                let mut ov_to = i16::MAX;
                let mut cur = enter;
                loop {
                    let ei = pred_edge[cur];
                    let e = &diff_edges[ei];
                    if !cycle_atoms.contains(&e.atom_id) {
                        cycle_atoms.push(e.atom_id);
                    }
                    cycle_w += e.max_diff as f64;
                    ov_from = ov_from.max(e.valid_from_epoch);
                    ov_to = ov_to.min(e.valid_to_epoch);
                    cur = pred_var[cur];
                    if cur == enter || cycle_atoms.len() > v_cnt {
                        break;
                    }
                }
                cycle_atoms.reverse();
                return SatResult::Unsat(UnsatWitness {
                    kind: UnsatKind::NegativeDifferenceCycle {
                        cycle_weight: cycle_w,
                        overlap_from_epoch: ov_from,
                        overlap_to_epoch: ov_to,
                    },
                    witness_atom_ids: cycle_atoms,
                });
            }
        }
    } else {
        let mut cutpoints: Vec<i16> = Vec::new();
        for e in diff_edges {
            if e.valid_from_epoch < e.valid_to_epoch && !cutpoints.contains(&e.valid_from_epoch) {
                cutpoints.push(e.valid_from_epoch);
            }
        }
        for probe_epoch in cutpoints {
            let mut var_map: HashMap<u32, usize> = HashMap::new();
            let mut resolved_edges: Vec<(usize, usize, usize)> = Vec::new();
            for (ei, e) in diff_edges.iter().enumerate() {
                if e.valid_from_epoch <= probe_epoch && probe_epoch < e.valid_to_epoch {
                    let next_u = var_map.len();
                    let u = *var_map.entry(e.var_u).or_insert(next_u);
                    let next_v = var_map.len();
                    let v = *var_map.entry(e.var_v).or_insert(next_v);
                    resolved_edges.push((ei, u, v));
                }
            }
            let v_cnt = var_map.len();
            if v_cnt < 2 || resolved_edges.len() < 2 {
                continue;
            }
            let mut dist = vec![0.0_f64; v_cnt];
            let mut pred_var = vec![usize::MAX; v_cnt];
            let mut pred_edge = vec![usize::MAX; v_cnt];
            let mut last_updated = usize::MAX;
            for _round in 0..v_cnt {
                last_updated = usize::MAX;
                for &(ei, u, v) in &resolved_edges {
                    let cand = dist[v] + (diff_edges[ei].max_diff as f64);
                    if cand + 1e-9 < dist[u] {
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
                let mut cycle_w = 0.0_f64;
                let mut ov_from = i16::MIN;
                let mut ov_to = i16::MAX;
                let mut cur = enter;
                loop {
                    let ei = pred_edge[cur];
                    let e = &diff_edges[ei];
                    if !cycle_atoms.contains(&e.atom_id) {
                        cycle_atoms.push(e.atom_id);
                    }
                    cycle_w += e.max_diff as f64;
                    ov_from = ov_from.max(e.valid_from_epoch);
                    ov_to = ov_to.min(e.valid_to_epoch);
                    cur = pred_var[cur];
                    if cur == enter || cycle_atoms.len() > v_cnt {
                        break;
                    }
                }
                cycle_atoms.reverse();
                return SatResult::Unsat(UnsatWitness {
                    kind: UnsatKind::NegativeDifferenceCycle {
                        cycle_weight: cycle_w,
                        overlap_from_epoch: ov_from,
                        overlap_to_epoch: ov_to,
                    },
                    witness_atom_ids: cycle_atoms,
                });
            }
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
                let ident = lhs.split(':').next().unwrap_or("").trim();
                let val_clean = rhs.trim().replace('_', "");
                if !ident.is_empty() {
                    if let Ok(v) = val_clean.parse::<f32>() {
                        atoms.push(TypedConstraintAtom::with_epochs(
                            next_atom_id,
                            fnv1a_32(ident),
                            0,
                            ConstraintOp::Eq,
                            v,
                            v,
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

    // Range syntax: `IDENT in A..=B`
    if let Some((lhs, rhs)) = clean.split_once(" in ") {
        if let Some((lo_s, hi_s)) = rhs.split_once("..=") {
            if let (Ok(lo), Ok(hi)) = (
                lo_s.trim().replace('_', "").parse::<f32>(),
                hi_s.trim().replace('_', "").parse::<f32>(),
            ) {
                let (subj, prop) = split_subj_prop(lhs.trim());
                atoms.push(TypedConstraintAtom::with_epochs(
                    *next_atom_id,
                    subj,
                    prop,
                    ConstraintOp::InRange,
                    lo,
                    hi,
                    valid_from,
                    valid_to,
                ));
                *next_atom_id += 1;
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
            let rhs_num = rhs_raw.trim().replace('_', "");
            let Ok(val) = rhs_num.parse::<f32>() else {
                continue;
            };

            // Difference-logic form: `VAR_U - VAR_V <= C` or `VAR_U - VAR_V >= C`
            if let Some((u_raw, v_raw)) = lhs.split_once('-') {
                let u = u_raw.trim();
                let v = v_raw.trim();
                if is_ident_like(u) && is_ident_like(v) {
                    match op {
                        ConstraintOp::Le => {
                            diffs.push(DifferenceConstraint {
                                atom_id: *next_atom_id,
                                var_u: fnv1a_32(u),
                                var_v: fnv1a_32(v),
                                max_diff: val,
                                valid_from_epoch: valid_from,
                                valid_to_epoch: valid_to,
                            });
                            *next_atom_id += 1;
                        }
                        ConstraintOp::Ge => {
                            // `u - v >= val` <=> `v - u <= -val`
                            diffs.push(DifferenceConstraint {
                                atom_id: *next_atom_id,
                                var_u: fnv1a_32(v),
                                var_v: fnv1a_32(u),
                                max_diff: -val,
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
                                max_diff: val,
                                valid_from_epoch: valid_from,
                                valid_to_epoch: valid_to,
                            });
                            *next_atom_id += 1;
                            diffs.push(DifferenceConstraint {
                                atom_id: *next_atom_id,
                                var_u: fnv1a_32(v),
                                var_v: fnv1a_32(u),
                                max_diff: -val,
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
                atoms.push(TypedConstraintAtom::with_epochs(
                    *next_atom_id,
                    subj,
                    prop,
                    op,
                    val,
                    val,
                    valid_from,
                    valid_to,
                ));
                *next_atom_id += 1;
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
    /// Next unused atom ID after extraction.
    pub next_atom_id: u32,
}

struct PendingSpecExpr {
    module_id: String,
    source: String,
    label: String,
    expr: String,
}

#[derive(Clone)]
enum ParsedSpecExpr {
    Unary {
        var_name: String,
        op: ConstraintOp,
        lo: f32,
        hi: f32,
    },
    Diff {
        u_name: String,
        v_name: String,
        max_diff: f32,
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

fn path_matches_spec_prefix(def_path: &str, raw_prefix: &str) -> bool {
    let raw_p = normalize_rel_spec_str(raw_prefix);
    if raw_p.is_empty() || raw_p == "global" {
        return true;
    }
    let d = normalize_rel_spec_str(def_path);

    // 1. Explicit `.rs` file path (or `file:...` key): exact file match ONLY (never expand `foo.rs` to `foo/mod.rs`
    //    and never conflate `tests/codec.rs` with `src/tests/codec.rs`).
    if let Some(explicit_file) = raw_p.strip_prefix("file:") {
        return d == normalize_rel_spec_str(explicit_file);
    }
    if raw_p.ends_with(".rs") {
        return d == raw_p;
    }

    // 2. Explicit rooted path without `.rs` (`src/foo`, `tests/foo`, or `root:...`): keep exact root directory.
    let rooted_opt = raw_p.strip_prefix("root:").or_else(|| {
        if raw_p.starts_with("src/")
            || raw_p.starts_with("tests/")
            || raw_p.starts_with("examples/")
            || raw_p.starts_with("benches/")
        {
            Some(raw_p.as_str())
        } else {
            None
        }
    });
    if let Some(rooted) = rooted_opt {
        let base = normalize_rel_spec_str(rooted);
        return d == format!("{base}.rs") || d == format!("{base}/mod.rs");
    }

    // 3. Logical module identifier (`codec`, `net::codec`, `mod:codec`): match any crate/binary/target
    //    submodule `<root>/<m>.rs` or `<root>/<m>/mod.rs` (including `src/bin/<bin>/<m>.rs` and
    //    `src/bin/<bin>/<m>/mod.rs`), while never matching unrelated `<other>/mod.rs`.
    let logical = raw_p.strip_prefix("mod:").unwrap_or(&raw_p);
    let p_slash = logical.replace("::", "/");
    let is_mod_rs = d == "mod.rs" || d.ends_with("/mod.rs");
    if is_mod_rs {
        d == format!("{p_slash}/mod.rs") || d.ends_with(&format!("/{p_slash}/mod.rs"))
    } else {
        d == format!("{p_slash}.rs") || d.ends_with(&format!("/{p_slash}.rs"))
    }
}

fn is_qualified_ident_like(s: &str) -> bool {
    if let Some((prefix, ident)) = s.rsplit_once("::") {
        !prefix.trim().is_empty()
            && prefix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '.' | '-' | ':'))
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
                    c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '.' | '-' | ':')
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

    // Support `const IDENT: <ty> = <num>` and `pub const IDENT: <ty> = <num>` identically across
    // `register_spec_constraint`, `integrate`, and `what-if`.
    if let Some(rest) = clean
        .strip_prefix("pub const ")
        .or_else(|| clean.strip_prefix("const "))
    {
        if let Some((lhs, rhs)) = rest.split_once('=') {
            let ident = lhs.split(':').next().unwrap_or("").trim();
            let val_clean = rhs.trim().replace('_', "");
            if is_qualified_ident_like(ident) {
                if let Ok(v) = val_clean.parse::<f32>() {
                    return vec![ParsedSpecExpr::Unary {
                        var_name: ident.to_string(),
                        op: ConstraintOp::Eq,
                        lo: v,
                        hi: v,
                    }];
                }
            }
        }
        return Vec::new();
    }

    if let Some((lhs, rhs)) = clean.split_once(" in ") {
        if let Some((lo_s, hi_s)) = rhs.split_once("..=") {
            if let (Ok(lo), Ok(hi)) = (
                lo_s.trim().replace('_', "").parse::<f32>(),
                hi_s.trim().replace('_', "").parse::<f32>(),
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
            let rhs_num = rhs_raw.trim().replace('_', "");
            let Ok(val) = rhs_num.parse::<f32>() else {
                continue;
            };

            if let Some((u_raw, v_raw)) = lhs.split_once('-') {
                let u = u_raw.trim();
                let v = v_raw.trim();
                if is_qualified_ident_like(u) && is_qualified_ident_like(v) {
                    return match op {
                        ConstraintOp::Le => vec![ParsedSpecExpr::Diff {
                            u_name: u.to_string(),
                            v_name: v.to_string(),
                            max_diff: val,
                        }],
                        ConstraintOp::Ge => vec![ParsedSpecExpr::Diff {
                            u_name: v.to_string(),
                            v_name: u.to_string(),
                            max_diff: -val,
                        }],
                        ConstraintOp::Eq => vec![
                            ParsedSpecExpr::Diff {
                                u_name: u.to_string(),
                                v_name: v.to_string(),
                                max_diff: val,
                            },
                            ParsedSpecExpr::Diff {
                                u_name: v.to_string(),
                                v_name: u.to_string(),
                                max_diff: -val,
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
                    lo: val,
                    hi: val,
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
    }
    matched
}

fn resolve_active_target_files_for_var(
    selector: &str,
    leaf: &str,
    rs_paths: &[String],
    active_file_vars: &HashSet<(String, String)>,
) -> Vec<String> {
    let norm = normalize_rel_spec_str(selector);
    if norm.is_empty() || norm == "global" {
        let base_id = leaf_base_ident(leaf);
        return rs_paths
            .iter()
            .filter(|p| active_file_vars.contains(&((*p).clone(), base_id.to_string())))
            .cloned()
            .collect();
    }
    resolve_non_global_target_files(&norm, rs_paths)
}

fn register_non_global_var_targets(
    var_name: &str,
    spec_module_id: &str,
    rs_paths: &[String],
    active_file_vars: &mut HashSet<(String, String)>,
) {
    let (sel, leaf) = split_var_selector_and_leaf(var_name, spec_module_id);
    let base_id = leaf_base_ident(leaf);
    if base_id.is_empty() {
        return;
    }
    for tp in resolve_non_global_target_files(sel, rs_paths) {
        active_file_vars.insert((tp, base_id.to_string()));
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
    rs_paths: &[String],
    active_file_vars: &HashSet<(String, String)>,
    explicit_modules: &[String],
    valid_from_epoch: i16,
    valid_to_epoch: i16,
    next_atom_id: &mut u32,
    atoms_out: &mut Vec<TypedConstraintAtom>,
    diffs_out: &mut Vec<DifferenceConstraint>,
    mut on_atom: impl FnMut(u32),
) {
    let mod_key = canonical_module_key(spec_module_id);
    let is_global_mod = mod_key.is_empty();

    match parsed {
        ParsedSpecExpr::Unary {
            var_name,
            op,
            lo,
            hi,
        } => {
            let qvar = qualify_spec_var_name(&var_name, spec_module_id);
            let (subj, prop) = spec_subj_prop(&qvar);
            let g_aid = *next_atom_id;
            *next_atom_id += 1;
            atoms_out.push(TypedConstraintAtom::with_epochs(
                g_aid,
                subj,
                prop,
                op,
                lo,
                hi,
                valid_from_epoch,
                valid_to_epoch,
            ));
            on_atom(g_aid);

            if is_global_mod && !var_name.contains("::") {
                for m in explicit_modules {
                    let mq = qualify_spec_var_name(&var_name, m);
                    let (m_subj, m_prop) = spec_subj_prop(&mq);
                    let m_aid = *next_atom_id;
                    *next_atom_id += 1;
                    atoms_out.push(TypedConstraintAtom::with_epochs(
                        m_aid,
                        m_subj,
                        m_prop,
                        op,
                        lo,
                        hi,
                        valid_from_epoch,
                        valid_to_epoch,
                    ));
                    on_atom(m_aid);
                }
            }

            // Project onto active target `.rs` files (only files that actually declare or reference
            // this variable for global specs, avoiding quadratic explosion on 1,000+ unreferenced files).
            let (sel, leaf) = split_var_selector_and_leaf(&var_name, spec_module_id);
            let mut emitted_paths: HashSet<String> = HashSet::new();
            for tp in resolve_active_target_files_for_var(sel, leaf, rs_paths, active_file_vars) {
                if emitted_paths.insert(tp.clone()) {
                    let (f_subj, f_prop) = file_scoped_subj_prop(&tp, leaf);
                    let p_aid = *next_atom_id;
                    *next_atom_id += 1;
                    atoms_out.push(TypedConstraintAtom::with_epochs(
                        p_aid,
                        f_subj,
                        f_prop,
                        op,
                        lo,
                        hi,
                        valid_from_epoch,
                        valid_to_epoch,
                    ));
                    on_atom(p_aid);
                }
            }

            if prop == 0 {
                for (def_path, def_ident, scoped_var_id) in const_defs {
                    if !emitted_paths.contains(def_path)
                        && spec_var_matches_const(&var_name, spec_module_id, def_path, def_ident)
                    {
                        let p_aid = *next_atom_id;
                        *next_atom_id += 1;
                        atoms_out.push(TypedConstraintAtom::with_epochs(
                            p_aid,
                            *scoped_var_id,
                            0,
                            op,
                            lo,
                            hi,
                            valid_from_epoch,
                            valid_to_epoch,
                        ));
                        on_atom(p_aid);
                    }
                }
            }
        }
        ParsedSpecExpr::Diff {
            u_name,
            v_name,
            max_diff,
        } => {
            let qu = qualify_spec_var_name(&u_name, spec_module_id);
            let qv = qualify_spec_var_name(&v_name, spec_module_id);
            let g_aid = *next_atom_id;
            *next_atom_id += 1;
            diffs_out.push(DifferenceConstraint {
                atom_id: g_aid,
                var_u: fnv1a_32(&qu),
                var_v: fnv1a_32(&qv),
                max_diff,
                valid_from_epoch,
                valid_to_epoch,
            });
            on_atom(g_aid);

            if is_global_mod && (!u_name.contains("::") || !v_name.contains("::")) {
                for m in explicit_modules {
                    let mu = qualify_spec_var_name(&u_name, m);
                    let mv = qualify_spec_var_name(&v_name, m);
                    let m_aid = *next_atom_id;
                    *next_atom_id += 1;
                    diffs_out.push(DifferenceConstraint {
                        atom_id: m_aid,
                        var_u: fnv1a_32(&mu),
                        var_v: fnv1a_32(&mv),
                        max_diff,
                        valid_from_epoch,
                        valid_to_epoch,
                    });
                    on_atom(m_aid);
                }
            }

            let (u_sel, u_leaf) = split_var_selector_and_leaf(&u_name, spec_module_id);
            let (v_sel, v_leaf) = split_var_selector_and_leaf(&v_name, spec_module_id);
            let u_sel_key = canonical_module_key(u_sel);
            let v_sel_key = canonical_module_key(v_sel);
            let u_files =
                resolve_active_target_files_for_var(u_sel, u_leaf, rs_paths, active_file_vars);
            let v_files =
                resolve_active_target_files_for_var(v_sel, v_leaf, rs_paths, active_file_vars);

            let mut emitted_file_pairs: HashSet<(String, String)> = HashSet::new();

            if u_sel_key != v_sel_key {
                // Cross-selector difference constraint (e.g. `codec::A - src/limits.rs::B <= 1`
                // where `codec` resolves to `[src/codec.rs, src/bin/admin/codec.rs]`): connect
                // every candidate file of `U` with every candidate file of `V`!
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
                                valid_from_epoch,
                                valid_to_epoch,
                            });
                            on_atom(p_aid);
                        }
                    }
                }
            } else {
                // Same-selector difference constraint (e.g. `--module codec` `A - B <= 1` or global `A - B <= 1`):
                // close within each shared file `uf == vf`, or link a unique cross-file pair when unambiguous.
                let mut emitted_same_target = false;
                for uf in &u_files {
                    if v_files.iter().any(|vf| vf == uf)
                        && emitted_file_pairs.insert((uf.clone(), uf.clone()))
                    {
                        emitted_same_target = true;
                        let p_aid = *next_atom_id;
                        *next_atom_id += 1;
                        diffs_out.push(DifferenceConstraint {
                            atom_id: p_aid,
                            var_u: fnv1a_32(&format!("{uf}::{u_leaf}")),
                            var_v: fnv1a_32(&format!("{uf}::{v_leaf}")),
                            max_diff,
                            valid_from_epoch,
                            valid_to_epoch,
                        });
                        on_atom(p_aid);
                    }
                }
                if !emitted_same_target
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
                        valid_from_epoch,
                        valid_to_epoch,
                    });
                    on_atom(p_aid);
                }
            }

            let u_matches: Vec<&(String, String, u32)> = const_defs
                .iter()
                .filter(|(p, id, _)| spec_var_matches_const(&u_name, spec_module_id, p, id))
                .collect();
            let v_matches: Vec<&(String, String, u32)> = const_defs
                .iter()
                .filter(|(p, id, _)| spec_var_matches_const(&v_name, spec_module_id, p, id))
                .collect();

            if u_sel_key != v_sel_key {
                for u_def in &u_matches {
                    for v_def in &v_matches {
                        if emitted_file_pairs.insert((u_def.0.clone(), v_def.0.clone())) {
                            let p_aid = *next_atom_id;
                            *next_atom_id += 1;
                            diffs_out.push(DifferenceConstraint {
                                atom_id: p_aid,
                                var_u: u_def.2,
                                var_v: v_def.2,
                                max_diff,
                                valid_from_epoch,
                                valid_to_epoch,
                            });
                            on_atom(p_aid);
                        }
                    }
                }
            } else {
                let mut emitted_same_const_file = false;
                for u_def in &u_matches {
                    for v_def in &v_matches {
                        if u_def.0 == v_def.0 {
                            emitted_same_const_file = true;
                            if emitted_file_pairs.insert((u_def.0.clone(), v_def.0.clone())) {
                                let p_aid = *next_atom_id;
                                *next_atom_id += 1;
                                diffs_out.push(DifferenceConstraint {
                                    atom_id: p_aid,
                                    var_u: u_def.2,
                                    var_v: v_def.2,
                                    max_diff,
                                    valid_from_epoch,
                                    valid_to_epoch,
                                });
                                on_atom(p_aid);
                            }
                        }
                    }
                }
                if !emitted_same_const_file
                    && u_matches.len() == 1
                    && v_matches.len() == 1
                    && emitted_file_pairs.insert((u_matches[0].0.clone(), v_matches[0].0.clone()))
                {
                    let p_aid = *next_atom_id;
                    *next_atom_id += 1;
                    diffs_out.push(DifferenceConstraint {
                        atom_id: p_aid,
                        var_u: u_matches[0].2,
                        var_v: v_matches[0].2,
                        max_diff,
                        valid_from_epoch,
                        valid_to_epoch,
                    });
                    on_atom(p_aid);
                }
            }
        }
    }
}

/// Extract file-scoped `const` bounds from `.rs` files, explicit `@invariant:` / `@constraint:`
/// annotations from both `.rs` and non-`.rs` files, and pinned spec statements, projecting global
/// and matching qualified/module-scoped specs onto the corresponding scoped `const` definitions.
pub fn extract_scoped_workspace_constraints(
    files: &[(String, String)],
    pinned_specs: &[(String, String)],
    mut next_atom_id: u32,
    valid_from_epoch: i16,
    valid_to_epoch: i16,
) -> ScopedWorkspaceConstraints {
    let mut out = ScopedWorkspaceConstraints::default();
    let mut const_defs: Vec<(String, String, u32)> = Vec::new();
    let mut rs_paths: Vec<String> = Vec::new();
    let mut active_file_vars: HashSet<(String, String)> = HashSet::new();
    let mut pending_specs: Vec<PendingSpecExpr> = Vec::new();

    for (rel_path, content) in files {
        let norm_rel = normalize_rel_spec_str(rel_path);
        let is_rs = norm_rel.ends_with(".rs");
        if is_rs && !rs_paths.iter().any(|x| x == &norm_rel) {
            rs_paths.push(norm_rel);
        }
        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if let Some(pos) = trimmed.find("@invariant:") {
                let expr = trimmed[pos + 11..].trim();
                if !expr.is_empty() {
                    pending_specs.push(PendingSpecExpr {
                        module_id: "global".to_string(),
                        source: rel_path.clone(),
                        label: format!("@invariant in `{rel_path}`: {expr}"),
                        expr: expr.to_string(),
                    });
                }
                continue;
            }
            if let Some(pos) = trimmed.find("@constraint:") {
                let expr = trimmed[pos + 12..].trim();
                if !expr.is_empty() {
                    pending_specs.push(PendingSpecExpr {
                        module_id: "global".to_string(),
                        source: rel_path.clone(),
                        label: format!("@constraint in `{rel_path}`: {expr}"),
                        expr: expr.to_string(),
                    });
                }
                continue;
            }

            if !is_rs {
                continue;
            }

            if let Some(rest) = trimmed
                .strip_prefix("pub const ")
                .or_else(|| trimmed.strip_prefix("const "))
            {
                if let Some((lhs, rhs)) = rest.trim_end_matches(';').split_once('=') {
                    let ident = lhs.split(':').next().unwrap_or("").trim();
                    let val_clean = rhs.trim().replace('_', "");
                    if !ident.is_empty() {
                        if let Ok(v) = val_clean.parse::<f32>() {
                            let scoped_var_id = fnv1a_32(&format!("{rel_path}::{ident}"));
                            let aid = next_atom_id;
                            next_atom_id += 1;
                            out.atoms.push(TypedConstraintAtom::with_epochs(
                                aid,
                                scoped_var_id,
                                0,
                                ConstraintOp::Eq,
                                v,
                                v,
                                valid_from_epoch,
                                valid_to_epoch,
                            ));
                            out.atom_sources.insert(aid, rel_path.clone());
                            out.atom_labels
                                .insert(aid, format!("const `{rel_path}::{ident}` = {v}"));
                            let norm_def = normalize_rel_spec_str(rel_path);
                            active_file_vars.insert((norm_def.clone(), ident.to_string()));
                            const_defs.push((norm_def, ident.to_string(), scoped_var_id));
                        }
                    }
                }
            }
        }
    }

    for (module_id, stmt) in pinned_specs {
        for raw_line in stmt.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let expr = if let Some(pos) = trimmed.find("@invariant:") {
                trimmed[pos + 11..].trim()
            } else if let Some(pos) = trimmed.find("@constraint:") {
                trimmed[pos + 12..].trim()
            } else {
                trimmed.trim_end_matches(';').trim()
            };
            if !expr.is_empty() {
                pending_specs.push(PendingSpecExpr {
                    module_id: module_id.clone(),
                    source: module_id.clone(),
                    label: stmt.clone(),
                    expr: expr.to_string(),
                });
            }
        }
    }

    let mut explicit_modules: Vec<String> = Vec::new();
    let mut parsed_specs: Vec<(PendingSpecExpr, Vec<ParsedSpecExpr>)> =
        Vec::with_capacity(pending_specs.len());
    for sp in pending_specs {
        let mk = canonical_module_key(&sp.module_id);
        if !mk.is_empty() && !explicit_modules.iter().any(|x| x == &mk) {
            explicit_modules.push(mk.clone());
        }
        let items = parse_single_spec_expr(&sp.expr);
        for item in &items {
            match item {
                ParsedSpecExpr::Unary { var_name, .. } => {
                    collect_explicit_module_from_var(var_name, &mut explicit_modules);
                    register_non_global_var_targets(
                        var_name,
                        &sp.module_id,
                        &rs_paths,
                        &mut active_file_vars,
                    );
                    if mk.is_empty() && !var_name.contains("::") {
                        out.global_unqualified_exprs.push(sp.expr.clone());
                    }
                }
                ParsedSpecExpr::Diff { u_name, v_name, .. } => {
                    collect_explicit_module_from_var(u_name, &mut explicit_modules);
                    collect_explicit_module_from_var(v_name, &mut explicit_modules);
                    register_non_global_var_targets(
                        u_name,
                        &sp.module_id,
                        &rs_paths,
                        &mut active_file_vars,
                    );
                    register_non_global_var_targets(
                        v_name,
                        &sp.module_id,
                        &rs_paths,
                        &mut active_file_vars,
                    );
                    if mk.is_empty() && (!u_name.contains("::") || !v_name.contains("::")) {
                        out.global_unqualified_exprs.push(sp.expr.clone());
                    }
                }
            }
        }
        parsed_specs.push((sp, items));
    }

    for (spec, items) in parsed_specs {
        for parsed in items {
            let src = spec.source.clone();
            let lbl = spec.label.clone();
            let sources_ref = &mut out.atom_sources;
            let labels_ref = &mut out.atom_labels;
            emit_parsed_spec_expr(
                parsed,
                &spec.module_id,
                &const_defs,
                &rs_paths,
                &active_file_vars,
                &explicit_modules,
                valid_from_epoch,
                valid_to_epoch,
                &mut next_atom_id,
                &mut out.atoms,
                &mut out.diffs,
                |aid| {
                    sources_ref.insert(aid, src.clone());
                    labels_ref.insert(aid, lbl.clone());
                },
            );
        }
    }

    out.const_defs = const_defs;
    out.rs_paths = rs_paths;
    out.active_file_vars = active_file_vars;
    out.explicit_modules = explicit_modules;
    out.next_atom_id = next_atom_id;
    out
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
                return Self::MutateSymbolSignature {
                    symbol: sym.trim().to_string(),
                    new_signature: new_sig.trim().to_string(),
                    added_constraints: Vec::new(),
                };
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
    const_defs: Vec<(String, String, u32)>,
    rs_paths: Vec<String>,
    active_file_vars: HashSet<(String, String)>,
    explicit_modules: Vec<String>,
    global_unqualified_exprs: Vec<String>,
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
        let mut next_atom_id = 1u32;

        let scoped = extract_scoped_workspace_constraints(
            files,
            extra_spec_statements,
            next_atom_id,
            0,
            i16::MAX,
        );
        let const_defs = scoped.const_defs;
        let rs_paths = scoped.rs_paths;
        let active_file_vars = scoped.active_file_vars;
        let explicit_modules = scoped.explicit_modules;
        let global_unqualified_exprs = scoped.global_unqualified_exprs;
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
                            let atom = TypedConstraintAtom::with_epochs(
                                next_atom_id,
                                fnv1a_32(&sym_name),
                                PROP_SIGNATURE_ARITY,
                                ConstraintOp::Eq,
                                arity as f32,
                                arity as f32,
                                0,
                                i16::MAX,
                            );
                            atom_to_spec_idx.insert(next_atom_id, sidx);
                            next_atom_id += 1;
                            specs.push(SpecConstraintRecord {
                                doc_title: path.clone(),
                                verbatim_text: format!("@pinned_arity {sig_line}"),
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
            const_defs,
            rs_paths,
            active_file_vars,
            explicit_modules,
            global_unqualified_exprs,
            next_atom_id,
        }
    }

    fn project_hypothetical_statement(
        &self,
        statement: &str,
        mut next_id: u32,
    ) -> (Vec<TypedConstraintAtom>, Vec<DifferenceConstraint>, u32) {
        let mut atoms = Vec::new();
        let mut diffs = Vec::new();
        let mut parsed_items: Vec<ParsedSpecExpr> = Vec::new();
        let mut new_mods: Vec<String> = Vec::new();

        for raw_line in statement.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let expr = if let Some(pos) = trimmed.find("@invariant:") {
                trimmed[pos + 11..].trim()
            } else if let Some(pos) = trimmed.find("@constraint:") {
                trimmed[pos + 12..].trim()
            } else {
                trimmed.trim_end_matches(';').trim()
            };
            for item in parse_single_spec_expr(expr) {
                match &item {
                    ParsedSpecExpr::Unary { var_name, .. } => {
                        if let Some((prefix, _)) = var_name.rsplit_once("::") {
                            let mk = canonical_module_key(prefix);
                            if !mk.is_empty()
                                && !self.explicit_modules.iter().any(|x| x == &mk)
                                && !new_mods.iter().any(|x| x == &mk)
                            {
                                new_mods.push(mk);
                            }
                        }
                    }
                    ParsedSpecExpr::Diff { u_name, v_name, .. } => {
                        for vn in [u_name, v_name] {
                            if let Some((prefix, _)) = vn.rsplit_once("::") {
                                let mk = canonical_module_key(prefix);
                                if !mk.is_empty()
                                    && !self.explicit_modules.iter().any(|x| x == &mk)
                                    && !new_mods.iter().any(|x| x == &mk)
                                {
                                    new_mods.push(mk);
                                }
                            }
                        }
                    }
                }
                parsed_items.push(item);
            }
        }

        let mut combined_mods = self.explicit_modules.clone();
        combined_mods.extend(new_mods.iter().cloned());

        let mut combined_active = self.active_file_vars.clone();
        let mut added_active: HashSet<(String, String)> = HashSet::new();
        for item in &parsed_items {
            match item {
                ParsedSpecExpr::Unary { var_name, .. } => {
                    let mut tmp = HashSet::new();
                    register_non_global_var_targets(var_name, "global", &self.rs_paths, &mut tmp);
                    for entry in tmp {
                        if combined_active.insert(entry.clone()) {
                            added_active.insert(entry);
                        }
                    }
                }
                ParsedSpecExpr::Diff { u_name, v_name, .. } => {
                    let mut tmp = HashSet::new();
                    register_non_global_var_targets(u_name, "global", &self.rs_paths, &mut tmp);
                    register_non_global_var_targets(v_name, "global", &self.rs_paths, &mut tmp);
                    for entry in tmp {
                        if combined_active.insert(entry.clone()) {
                            added_active.insert(entry);
                        }
                    }
                }
            }
        }

        for item in parsed_items {
            emit_parsed_spec_expr(
                item,
                "global",
                &self.const_defs,
                &self.rs_paths,
                &combined_active,
                &combined_mods,
                0,
                i16::MAX,
                &mut next_id,
                &mut atoms,
                &mut diffs,
                |_| {},
            );
        }

        // If the hypothetical query introduced a new module namespace `m::VAR` or newly activated
        // file-scoped variables, project prior global unqualified specs onto them symmetrically.
        if !new_mods.is_empty() || !added_active.is_empty() {
            for gexpr in &self.global_unqualified_exprs {
                for gitem in parse_single_spec_expr(gexpr) {
                    emit_parsed_spec_expr(
                        gitem,
                        "global",
                        &[],
                        &self.rs_paths,
                        &added_active,
                        &new_mods,
                        0,
                        i16::MAX,
                        &mut next_id,
                        &mut atoms,
                        &mut diffs,
                        |_| {},
                    );
                }
            }
        }

        (atoms, diffs, next_id)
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
    let (mut all_atoms, mut all_diffs) = workspace.all_constraints();
    let mut hyp_id = workspace.next_atom_id.max(10_000);

    let mut seed_mask = SymbolMaskBank::with_capacity(workspace.symbols.len());
    let mut signature_breaking_change = false;

    match change {
        HypotheticalChange::MutateSpecStatement { statement } => {
            let (new_a, new_d, _) = workspace.project_hypothetical_statement(statement, hyp_id);
            all_atoms.extend(new_a);
            all_diffs.extend(new_d);
            for ident in scan_body_identifiers(statement) {
                if let Some(indices) = workspace.name_to_indices.get(&ident) {
                    for &idx in indices {
                        seed_mask.set(idx);
                    }
                }
            }
        }
        HypotheticalChange::MutateSymbolSignature {
            symbol,
            new_signature,
            added_constraints,
        } => {
            if let Some(indices) = workspace.name_to_indices.get(symbol) {
                for &idx in indices {
                    seed_mask.set(idx);
                    let old_sig = &workspace.symbols[idx].signature;
                    if normalize_ws(old_sig) != normalize_ws(new_signature) {
                        signature_breaking_change = true;
                    }
                }
            } else {
                signature_breaking_change = true;
            }
            if let Some(new_arity) = extract_fn_arity(new_signature) {
                all_atoms.push(TypedConstraintAtom::with_epochs(
                    hyp_id,
                    fnv1a_32(symbol),
                    PROP_SIGNATURE_ARITY,
                    ConstraintOp::Eq,
                    new_arity as f32,
                    new_arity as f32,
                    0,
                    i16::MAX,
                ));
                hyp_id += 1;
            }
            let (sig_a, sig_d, nxt) =
                extract_constraints_from_source(new_signature, hyp_id, 0, i16::MAX);
            hyp_id = nxt;
            all_atoms.extend(sig_a);
            all_diffs.extend(sig_d);
            for stmt in added_constraints {
                let (ca, cd, n2) = workspace.project_hypothetical_statement(stmt, hyp_id);
                hyp_id = n2;
                all_atoms.extend(ca);
                all_diffs.extend(cd);
            }
        }
    }

    let mut violated_mucs = Vec::new();
    let mut violated_spec_spans = Vec::new();
    if let Some(muc) = extract_minimal_unsat_core(&all_atoms, &all_diffs) {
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

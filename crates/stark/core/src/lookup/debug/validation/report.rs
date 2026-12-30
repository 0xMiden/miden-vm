//! Stable text for reviewing LogUp packing in source control.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use core::fmt::Write;

use super::{
    BaseLeaf, Branch, BranchKind, Column, Entry, Expr, ExprEF, ExtEntry, ExtLeaf, Felt, Inner,
    LookupAir, PrimeCharacteristicRing, QuadFelt, SymbolicVariableExt, ValidationBuilder, walk,
};
use crate::{
    air::{ConstraintDegrees, LiftedAir},
    log_quotient_degree,
    lookup::ConstraintLookupBuilder,
};

/// Render the symbolic cost of each lookup, from encoded fields to the AIR's quotient budget.
///
/// `fields` lists degrees in β position order. A dash denotes a missing or eliminated zero
/// coefficient. Trailing gaps are omitted and retained constants have degree zero.
/// `prefix` is shown for trace-dependent bus selection. The signed unit multiplicities use
/// `+` and `-`, other multiplicities use `*`. A batch cross-multiplies entries into (N, D)
/// before applying the shared flag to obtain (V, U). Exclusive branches take componentwise
/// maxima. Independent groups in a column cross-multiply again.
///
/// `lookup` measures the cross-multiplied equation. `guard` measures the separate activity
/// equation, or shows a dash if there is none. The larger degree determines the column's
/// contribution to the AIR degree. With the activity selector fixed, adding interactions
/// only changes the lookup equation.
///
/// `lookup_spare` is the degree available to an independent group with unit multiplicities.
/// Batch spare counts additional linear denominators with unit multiplicities under the same
/// flag. Both preserve the current quotient size. A batch's `terms` counts structural entries.
/// Only active, nonzero entries consume the declared per-row `fractions` bound. Callers must
/// check this bound and mutual exclusion separately before using the spare degree.
pub trait LookupDegreeReport {
    /// Panics on a validation failure or if the report disagrees with the emitted constraints.
    fn lookup_degree_report(&self) -> String;
}

impl<A> LookupDegreeReport for A
where
    A: LiftedAir<Felt, QuadFelt>
        + for<'ab, 'r> LookupAir<ValidationBuilder<'ab, 'r>>
        + for<'ab> LookupAir<ConstraintLookupBuilder<'ab, Inner>>,
{
    fn lookup_degree_report(&self) -> String {
        let layout = self.air_layout();
        let columns = walk(self, layout).expect("invalid lookup AIR");
        let shape = LookupAir::<ValidationBuilder>::column_shape(self);
        let width = LookupAir::<ValidationBuilder>::max_message_width(self);

        // Run only the production LogUp constraints so unrelated extension registers and
        // AIR-specific constraints cannot mask an incorrect column degree.
        let mut builder = Inner::new(layout);
        let mut lookup = ConstraintLookupBuilder::new(&mut builder, self);
        LookupAir::eval(self, &mut lookup);
        lookup.finish();
        let constraints = builder.extension_constraints();
        let (anchor, checks) = constraints.split_first().unwrap();
        assert_eq!(anchor.degree_multiple(), 2, "first-row accumulator anchor");
        let mut checks = checks.iter().map(ExprEF::degree_multiple);
        for (i, column) in columns.iter().enumerate() {
            assert_eq!(checks.next(), Some(column.lookup_degree()), "lookup column {i}");
            if let Some(guard) = column.guard_degree {
                assert_eq!(checks.next(), Some(guard), "activity guard for column {i}");
            }
        }
        assert!(checks.next().is_none(), "unexpected extra lookup constraint");

        let lookup = columns.iter().map(Column::lookup_degree).max().unwrap();
        let guard = degree_label(columns.iter().filter_map(|col| col.guard_degree).max());
        let degrees = ConstraintDegrees::from_air(self);
        assert!(constraints.iter().all(|c| c.degree_multiple() <= degrees.ext));
        let chunks = 1usize << log_quotient_degree(self);
        let cap = chunks + 1;
        assert!(degrees.max() <= cap);
        let mut out = format!(
            "degree  base={} ext={} lookup={lookup} guard={guard}\nquotient  chunks={chunks} max_degree={cap}\n\n",
            degrees.base, degrees.ext,
        );
        writeln!(out, "col  role      V  U  lookup  guard  max  lookup_spare  fractions").unwrap();
        let mut details = String::new();
        for (i, (col, &fractions)) in columns.iter().zip(shape).enumerate() {
            let role = if i == 0 { "acc" } else { "fraction" };
            let lookup = col.lookup_degree();
            let guard = degree_label(col.guard_degree);
            let max = lookup.max(col.guard_degree.unwrap_or_default());
            let spare = cap - lookup;
            writeln!(
                out,
                "{i:>3}  {role:<8} {:>2} {:>2} {lookup:>7} {guard:>6} {max:>4} {spare:>13} {fractions:>10}",
                col.v, col.u
            )
            .unwrap();
            writeln!(
                details,
                "\ncolumn {i}  V={} U={} lookup={lookup} guard={guard} max={max} lookup_spare={spare} fractions={fractions}",
                col.v, col.u
            )
            .unwrap();
            for (j, group) in col.groups.iter().enumerate() {
                let (max_v, max_u) = col.branch_limits(j, cap);
                writeln!(
                    details,
                    "  group {}  V={} U={} exclusive_max=({max_v},{max_u})",
                    group.name, group.v, group.u
                )
                .unwrap();
                for branch in &group.branches {
                    branch.write(&mut details, width, max_v, max_u);
                }
            }
        }
        out.push_str(&details);
        out
    }
}

fn degree_label(degree: Option<usize>) -> String {
    degree.map_or_else(|| String::from("-"), |d| format!("{d}"))
}

impl Column {
    fn lookup_degree(&self) -> usize {
        self.v.max(self.u + 1)
    }

    /// With all other groups folded to (v, u), a new exclusive branch must satisfy
    /// V + u <= cap, U + v <= cap and U + u + 1 <= cap. Other branches in this
    /// group take maxima with the new branch, so they consume no additional degree.
    fn branch_limits(&self, index: usize, cap: usize) -> (usize, usize) {
        let (mut v, mut u) = (0, 0);
        for (i, group) in self.groups.iter().enumerate() {
            if i != index {
                v = (v + group.u).max(group.v + u);
                u += group.u;
            }
        }
        (cap - u, cap - v.max(u + 1))
    }
}

impl Branch {
    fn write(&self, out: &mut String, width: usize, max_v: usize, max_u: usize) {
        let Self { flag, v, u, kind } = self;
        match kind {
            BranchKind::Single(entry) => {
                let line = entry.line(width);
                writeln!(out, "    {line} flag={flag} V={v} U={u}").unwrap();
            },
            BranchKind::Batch { name, n, d, entries } => {
                // Each additional unit fraction with a linear denominator increases both
                // degrees by one, with the flag paid only once for the entire batch.
                let spare = (max_v - v).min(max_u - u);
                let terms = entries.len();
                writeln!(
                    out,
                    "    batch {name}  terms={terms} flag={flag} N={n} D={d} V={v} U={u} spare={spare}"
                )
                .unwrap();
                let lines: Vec<_> = entries.iter().map(|entry| entry.line(width)).collect();
                for run in lines.chunk_by(|a, b| a == b) {
                    write!(out, "      {}", run[0]).unwrap();
                    if run.len() > 1 {
                        write!(out, " x{}", run.len()).unwrap();
                    }
                    out.push('\n');
                }
            },
        }
    }
}

impl Entry {
    fn line(&self, width: usize) -> String {
        let sign = match &self.multiplicity {
            Expr::Leaf(BaseLeaf::Constant(c)) if *c == Felt::ONE => '+',
            Expr::Leaf(BaseLeaf::Constant(c)) if *c == Felt::NEG_ONE => '-',
            _ => '*',
        };
        let mut line =
            format!("{sign} {}  mult={} fields=[", self.name, self.multiplicity.degree_multiple());
        let mut fields = coefficients(&self.message, width);
        let msg = self.message.degree_multiple();
        assert_eq!(fields.values().copied().max().unwrap_or(0), msg, "{}", self.name);
        let prefix = fields.remove(&width).unwrap_or(0);
        if let Some((&last, _)) = fields.last_key_value() {
            assert!(last < width, "unexpected challenge degree in {}", self.name);
            for i in 0..=last {
                if i != 0 {
                    line.push(',');
                }
                match fields.get(&i) {
                    Some(d) => write!(line, "{d}").unwrap(),
                    None => line.push('-'),
                }
            }
        }
        line.push(']');
        if prefix != 0 {
            write!(line, " prefix={prefix}").unwrap();
        }
        write!(line, " msg={msg}").unwrap();
        line
    }
}

/// Map each β exponent to the symbolic trace degree of its coefficient, before gating.
/// The bus prefix α + (bus + 1) β^width occupies one reserved slot. Visiting the actual
/// expression also covers sparse encodings, selector muxes and pre-encoded messages.
/// As with degree_multiple(), sums take maxima without attempting cancellation.
fn coefficients(expr: &ExprEF, width: usize) -> BTreeMap<usize, usize> {
    match expr {
        ExprEF::Leaf(ExtLeaf::ExtVariable(SymbolicVariableExt {
            entry: ExtEntry::Challenge,
            index,
            ..
        })) => {
            let slot = match index {
                0 => width,
                1 => 1,
                _ => panic!("unexpected lookup challenge {index}"),
            };
            BTreeMap::from([(slot, 0)])
        },
        ExprEF::Leaf(_) => BTreeMap::from([(0, expr.degree_multiple())]),
        ExprEF::Neg { x, .. } => coefficients(x, width),
        ExprEF::Add { x, y, .. } | ExprEF::Sub { x, y, .. } => {
            let mut fields = coefficients(x, width);
            for (i, d) in coefficients(y, width) {
                let slot = fields.entry(i).or_default();
                *slot = (*slot).max(d);
            }
            fields
        },
        ExprEF::Mul { x, y, .. } => {
            let mut fields = BTreeMap::<usize, usize>::new();
            let right = coefficients(y, width);
            for (i, a) in coefficients(x, width) {
                for (&j, &b) in &right {
                    let slot = fields.entry(i + j).or_default();
                    *slot = (*slot).max(a + b);
                }
            }
            fields
        },
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::super::{Column, Group};

    #[test]
    fn exclusive_branch_limits_include_independent_groups() {
        // Cross-multiplication gives V = max(2 + 2, 4 + 4) and U = 4 + 2.
        let column = Column {
            v: 8,
            u: 6,
            guard_degree: None,
            groups: vec![
                Group { name: "a", v: 2, u: 4, branches: vec![] },
                Group { name: "b", v: 4, u: 2, branches: vec![] },
            ],
        };
        // In a, the other numerator (4) limits U. In b, the other denominator (4)
        // multiplied by the auxiliary column limits U.
        assert_eq!(column.branch_limits(0, 9), (7, 5));
        assert_eq!(column.branch_limits(1, 9), (5, 4));
    }
}

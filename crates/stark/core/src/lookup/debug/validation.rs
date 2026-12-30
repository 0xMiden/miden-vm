//! Validate a lookup AIR and collect its symbolic degree breakdown in one walk.
//!
//! Check the column count, the scope of encoded insertions and the equivalence of cached
//! encodings at a randomly sampled row. Only the constraint-side encoding contributes to the
//! degree report. The random values never enter the report.

use alloc::vec::Vec;
use core::fmt;

use miden_crypto::{
    Felt,
    field::{BinomialExtensionField, PrimeCharacteristicRing},
};
use rand::RngExt;

use super::super::{
    Challenges, ColumnActivity, LookupAir, LookupBatch, LookupBuilder, LookupColumn, LookupGroup,
    LookupMessage,
};
use crate::air::{
    AirBuilder, PermutationAirBuilder,
    symbolic::{
        AirLayout, BaseEntry, BaseLeaf, ExtEntry, ExtLeaf, SymbolicAirBuilder, SymbolicExpr,
        SymbolicExpression, SymbolicExpressionExt, SymbolicVariable, SymbolicVariableExt,
    },
};

mod report;
pub use report::LookupDegreeReport;

type QuadFelt = BinomialExtensionField<Felt, 2>;
type Inner = SymbolicAirBuilder<Felt, QuadFelt>;
type Expr = SymbolicExpression<Felt>;
type ExprEF = SymbolicExpressionExt<Felt, QuadFelt>;

// VALIDATION ERROR
// ================================================================================================

/// First problem [`validate`] observed. See the module docstring for the per-check
/// semantics; each variant corresponds to one of the checks.
#[derive(Clone, Debug)]
pub enum ValidationError {
    /// [`LookupAir::column_shape`] disagreed with the number of `next_column` calls issued by
    /// `eval`.
    NumColumnsMismatch { declared: usize, observed: usize },
    /// A cached-encoding group's canonical and encoded closures produced different
    /// `(V, U)` pairs: the symbolic difference `V_c·U_e − V_e·U_c` evaluated to a
    /// non-zero `QuadFelt` at the sampled random row.
    EncodingMismatch {
        column_idx: usize,
        group_idx: usize,
        name: &'static str,
        diff: QuadFelt,
    },
    /// A simple-mode group called `insert_encoded`, which is only legal inside the
    /// `encoded` closure of `group_with_cached_encoding`.
    ScopeViolation {
        column_idx: usize,
        group_idx: usize,
        name: &'static str,
    },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NumColumnsMismatch { declared, observed } => {
                write!(f, "num_columns mismatch: declared {declared}, observed {observed}")
            },
            Self::EncodingMismatch { column_idx, group_idx, name, diff } => write!(
                f,
                "column[{column_idx}] group[{group_idx}] {name:?} cached-encoding mismatch: V_c·U_e − V_e·U_c = {diff:?}",
            ),
            Self::ScopeViolation { column_idx, group_idx, name } => write!(
                f,
                "column[{column_idx}] group[{group_idx}] {name:?} simple group called insert_encoded",
            ),
        }
    }
}

// LAYOUT
// ================================================================================================

/// Subset of the full `AirLayout` struct that [`validate`] actually consumes. Kept
/// local so callers don't need to thread prover-only fields (permutation width,
/// committed final count) through just to run the self-check.
#[derive(Clone, Copy, Debug)]
pub struct ValidateLayout {
    pub preprocessed_width: usize,
    pub trace_width: usize,
    pub num_public_values: usize,
    pub num_periodic_columns: usize,
    pub permutation_width: usize,
    pub num_permutation_challenges: usize,
    pub num_permutation_values: usize,
}

impl ValidateLayout {
    fn to_symbolic(self) -> AirLayout {
        AirLayout {
            preprocessed_width: self.preprocessed_width,
            main_width: self.trace_width,
            num_public_values: self.num_public_values,
            permutation_width: self.permutation_width,
            num_permutation_challenges: self.num_permutation_challenges,
            num_permutation_values: self.num_permutation_values,
            num_periodic_columns: self.num_periodic_columns,
        }
    }
}

// VALIDATE
// ================================================================================================

/// Run every AIR self-check in one walk.
///
/// Short-circuits on the first problem. See [`ValidationError`] for the variants.
pub fn validate<A>(air: &A, layout: ValidateLayout) -> Result<(), ValidationError>
where
    for<'ab, 'r> A: LookupAir<ValidationBuilder<'ab, 'r>>,
{
    walk(air, layout.to_symbolic()).map(|_| ())
}

fn walk<A>(air: &A, layout: AirLayout) -> Result<Vec<Column>, ValidationError>
where
    for<'ab, 'r> A: LookupAir<ValidationBuilder<'ab, 'r>>,
{
    let mut rng = rand::rng();
    // Sample a single random row valuation shared by the symbolic and concrete
    // sides. `alpha`/`beta` are instantiated twice: once as symbolic `Challenge`
    // leaves inside `SymbolicAirBuilder::permutation_randomness`, and once as
    // concrete `QuadFelt`s in `row_valuation`. The evaluator below maps
    // `ExtEntry::Challenge { index: 0/1 }` back to these concrete values.
    let current: Vec<Felt> = (0..layout.main_width).map(|_| rng.random()).collect();
    let next: Vec<Felt> = (0..layout.main_width).map(|_| rng.random()).collect();
    let preprocessed_current: Vec<Felt> =
        (0..layout.preprocessed_width).map(|_| rng.random()).collect();
    let preprocessed_next: Vec<Felt> =
        (0..layout.preprocessed_width).map(|_| rng.random()).collect();
    let periodic: Vec<Felt> = (0..layout.num_periodic_columns).map(|_| rng.random()).collect();
    let alpha = QuadFelt::new(rng.random());
    let beta = QuadFelt::new(rng.random());

    let mut sym = SymbolicAirBuilder::<Felt, QuadFelt>::new(layout);
    let row_valuation = RowValuation {
        current: &current,
        next: &next,
        preprocessed_current: &preprocessed_current,
        preprocessed_next: &preprocessed_next,
        periodic: &periodic,
        alpha,
        beta,
    };
    let mut builder = ValidationBuilder::new(&mut sym, air, row_valuation);
    air.eval(&mut builder);
    if let Some(err) = builder.error {
        return Err(err);
    }
    let declared = air.column_shape().len();
    let observed = builder.columns.len();
    if observed != declared {
        return Err(ValidationError::NumColumnsMismatch { declared, observed });
    }
    Ok(builder.columns)
}

// EXTENSION TRAIT
// ================================================================================================

/// Extension trait that adapts [`validate`] into a method on any qualifying
/// [`LookupAir`]. Call sites write `MyLookupAir.validate(layout)` instead of
/// `validate(&MyLookupAir, layout)`.
pub trait ValidateLookupAir {
    fn validate(&self, layout: ValidateLayout) -> Result<(), ValidationError>;
}

impl<A> ValidateLookupAir for A
where
    for<'ab, 'r> A: LookupAir<ValidationBuilder<'ab, 'r>>,
{
    fn validate(&self, layout: ValidateLayout) -> Result<(), ValidationError> {
        validate(self, layout)
    }
}

// ROW VALUATION
// ================================================================================================

/// Concrete valuation used to evaluate symbolic `(V, U)` trees when the walker
/// needs a numeric answer (cached-encoding equivalence).
#[derive(Clone, Copy)]
struct RowValuation<'r> {
    current: &'r [Felt],
    next: &'r [Felt],
    preprocessed_current: &'r [Felt],
    preprocessed_next: &'r [Felt],
    periodic: &'r [Felt],
    /// `Challenge[0]` in any `SymbolicExpressionExt` tree.
    alpha: QuadFelt,
    /// `Challenge[1]` in any `SymbolicExpressionExt` tree.
    beta: QuadFelt,
}

impl<'r> RowValuation<'r> {
    fn eval_base(&self, expr: &Expr) -> Felt {
        match expr {
            SymbolicExpr::Leaf(leaf) => self.eval_base_leaf(leaf),
            SymbolicExpr::Add { x, y, .. } => self.eval_base(x) + self.eval_base(y),
            SymbolicExpr::Sub { x, y, .. } => self.eval_base(x) - self.eval_base(y),
            SymbolicExpr::Neg { x, .. } => -self.eval_base(x),
            SymbolicExpr::Mul { x, y, .. } => self.eval_base(x) * self.eval_base(y),
        }
    }

    fn eval_base_leaf(&self, leaf: &BaseLeaf<Felt>) -> Felt {
        match leaf {
            BaseLeaf::Constant(c) => *c,
            BaseLeaf::Variable(SymbolicVariable { entry, index, .. }) => match entry {
                BaseEntry::Main { offset: 0 } => self.current[*index],
                BaseEntry::Main { offset: 1 } => self.next[*index],
                BaseEntry::Periodic => self.periodic[*index],
                BaseEntry::Preprocessed { offset: 0 } => self.preprocessed_current[*index],
                BaseEntry::Preprocessed { offset: 1 } => self.preprocessed_next[*index],
                BaseEntry::Main { offset } | BaseEntry::Preprocessed { offset } => {
                    panic!("unexpected {entry:?} offset {offset} in LookupAir::eval")
                },
                // LookupBuilder doesn't expose public values, and LookupAir::eval can't
                // construct these leaves.
                BaseEntry::Public => panic!("unexpected {entry:?} leaf in LookupAir::eval"),
            },
            // Selector leaves are only produced by `AirBuilder::is_first_row` / etc.,
            // which LookupBuilder does not expose.
            BaseLeaf::IsFirstRow | BaseLeaf::IsLastRow | BaseLeaf::IsTransition => {
                panic!("selector leaf {leaf:?} unexpected in LookupAir::eval")
            },
        }
    }

    fn eval_ext(&self, expr: &ExprEF) -> QuadFelt {
        match expr {
            SymbolicExpr::Leaf(leaf) => self.eval_ext_leaf(leaf),
            SymbolicExpr::Add { x, y, .. } => self.eval_ext(x) + self.eval_ext(y),
            SymbolicExpr::Sub { x, y, .. } => self.eval_ext(x) - self.eval_ext(y),
            SymbolicExpr::Neg { x, .. } => -self.eval_ext(x),
            SymbolicExpr::Mul { x, y, .. } => self.eval_ext(x) * self.eval_ext(y),
        }
    }

    fn eval_ext_leaf(&self, leaf: &ExtLeaf<Felt, QuadFelt>) -> QuadFelt {
        match leaf {
            ExtLeaf::Base(inner) => self.eval_base(inner).into(),
            ExtLeaf::ExtConstant(c) => *c,
            ExtLeaf::ExtVariable(SymbolicVariableExt { entry, index, .. }) => match entry {
                ExtEntry::Challenge => match *index {
                    0 => self.alpha,
                    1 => self.beta,
                    i => panic!("unexpected challenge index {i} in LookupAir::eval"),
                },
                // LookupBuilder doesn't expose permutation columns or permutation
                // values — the prover-side builder is the only one that touches them.
                ExtEntry::Permutation { .. } | ExtEntry::PermutationValue => {
                    panic!("unexpected {entry:?} leaf in LookupAir::eval")
                },
            },
        }
    }
}

// BUILDER
// ================================================================================================

/// The symbolic walker used by both validation and degree reports.
pub struct ValidationBuilder<'ab, 'r> {
    ab: &'ab mut Inner,
    sym_challenges: Challenges<ExprEF>,
    row_valuation: RowValuation<'r>,
    columns: Vec<Column>,
    error: Option<ValidationError>,
}

impl<'ab, 'r> ValidationBuilder<'ab, 'r> {
    fn new<A>(ab: &'ab mut Inner, air: &A, row_valuation: RowValuation<'r>) -> Self
    where
        A: LookupAir<Self>,
    {
        let (alpha, beta): (ExprEF, ExprEF) = {
            let r = ab.permutation_randomness();
            (r[0].into(), r[1].into())
        };
        let sym_challenges =
            Challenges::<ExprEF>::new(alpha, beta, air.max_message_width(), air.num_bus_ids());
        Self {
            ab,
            sym_challenges,
            row_valuation,
            columns: Vec::new(),
            error: None,
        }
    }
}

impl<'ab, 'r> LookupBuilder for ValidationBuilder<'ab, 'r> {
    type F = Felt;
    type Expr = Expr;
    type Var = SymbolicVariable<Felt>;

    type EF = QuadFelt;
    type ExprEF = ExprEF;
    type VarEF = SymbolicVariableExt<Felt, QuadFelt>;

    type PeriodicVar = SymbolicVariable<Felt>;

    type MainWindow = <Inner as AirBuilder>::MainWindow;
    type PreprocessedWindow = <Inner as AirBuilder>::PreprocessedWindow;

    type Column<'c>
        = ValidationColumn<'c, 'r>
    where
        Self: 'c;

    fn main(&self) -> Self::MainWindow {
        self.ab.main()
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        self.ab.preprocessed()
    }

    fn periodic_values(&self) -> &[Self::PeriodicVar] {
        self.ab.periodic_values()
    }

    fn next_column<'c, R>(
        &'c mut self,
        activity: ColumnActivity<Self::Expr>,
        f: impl FnOnce(&mut Self::Column<'c>) -> R,
    ) -> R {
        let mut col = ValidationColumn {
            challenges: &self.sym_challenges,
            row_valuation: self.row_valuation,
            u: ExprEF::ONE,
            v: ExprEF::ZERO,
            column_idx: self.columns.len(),
            groups: Vec::new(),
            error: None,
        };
        let result = f(&mut col);
        if self.error.is_none() {
            self.error = col.error;
        }
        // The guard multiplies the inactive selector by a degree-one fraction, including
        // the contribution inferred from the accumulator in column zero.
        let guard_degree = match activity {
            ColumnActivity::Always => None,
            ColumnActivity::When(active) => Some(active.degree_multiple() + 1),
        };
        self.columns.push(Column {
            v: col.v.degree_multiple(),
            u: col.u.degree_multiple(),
            guard_degree,
            groups: col.groups,
        });
        result
    }
}

// COLUMN
// ================================================================================================

struct Column {
    v: usize,
    u: usize,
    guard_degree: Option<usize>,
    groups: Vec<Group>,
}

struct Group {
    name: &'static str,
    v: usize,
    u: usize,
    branches: Vec<Branch>,
}

struct Branch {
    flag: usize,
    v: usize,
    u: usize,
    kind: BranchKind,
}

enum BranchKind {
    Single(Entry),
    Batch {
        name: &'static str,
        n: usize,
        d: usize,
        entries: Vec<Entry>,
    },
}

struct Entry {
    name: &'static str,
    multiplicity: Expr,
    message: ExprEF,
}

pub struct ValidationColumn<'c, 'r> {
    challenges: &'c Challenges<ExprEF>,
    row_valuation: RowValuation<'r>,
    u: ExprEF,
    v: ExprEF,
    column_idx: usize,
    groups: Vec<Group>,
    error: Option<ValidationError>,
}

impl ValidationColumn<'_, '_> {
    fn fold_group(&mut self, name: &'static str, group: ValidationGroup<'_>) {
        self.groups.push(Group {
            name,
            v: group.v.degree_multiple(),
            u: group.u.degree_multiple(),
            branches: group.branches,
        });
        self.v = self.v.clone() * group.u.clone() + group.v * self.u.clone();
        self.u *= group.u;
    }
}

/// Build a fresh group scoped to `challenges`. Taken as a free function (not a
/// method) so calling it doesn't borrow the containing `ValidationColumn` —
/// the caller can still mutate `self.error` while the group is alive.
fn fresh_group<'g>(
    challenges: &'g Challenges<ExprEF>,
    inside_encoded_closure: bool,
) -> ValidationGroup<'g> {
    ValidationGroup {
        challenges,
        u: ExprEF::ONE,
        v: ExprEF::ZERO,
        branches: Vec::new(),
        inside_encoded_closure,
        used_insert_encoded: false,
    }
}

impl<'c, 'r> LookupColumn for ValidationColumn<'c, 'r> {
    type Expr = Expr;
    type ExprEF = ExprEF;

    type Group<'g>
        = ValidationGroup<'g>
    where
        Self: 'g;

    fn group<'g>(&'g mut self, name: &'static str, f: impl FnOnce(&mut Self::Group<'g>)) {
        let group_idx = self.groups.len();

        let mut group = fresh_group(self.challenges, false);
        f(&mut group);

        if self.error.is_none() && group.used_insert_encoded {
            self.error = Some(ValidationError::ScopeViolation {
                column_idx: self.column_idx,
                group_idx,
                name,
            });
        }
        self.fold_group(name, group);
    }

    fn group_with_cached_encoding<'g>(
        &'g mut self,
        name: &'static str,
        canonical: impl FnOnce(&mut Self::Group<'g>),
        encoded: impl FnOnce(&mut Self::Group<'g>),
    ) {
        let group_idx = self.groups.len();

        let mut canon = fresh_group(self.challenges, false);
        canonical(&mut canon);

        let mut enc = fresh_group(self.challenges, true);
        encoded(&mut enc);

        // Cached-encoding equivalence: the two closures must agree on `(V, U)`
        // up to cross-multiplication, i.e. `V_c·U_e − V_e·U_c == 0`. We don't
        // rely on symbolic simplification to zero — we evaluate the difference
        // at the shared random row.
        if self.error.is_none() {
            let diff_expr = canon.v.clone() * enc.u.clone() - enc.v.clone() * canon.u;
            let diff = self.row_valuation.eval_ext(&diff_expr);
            if diff != QuadFelt::ZERO {
                self.error = Some(ValidationError::EncodingMismatch {
                    column_idx: self.column_idx,
                    group_idx,
                    name,
                    diff,
                });
            }
        }

        // Only the encoded closure runs on the constraint path.
        self.fold_group(name, enc);
    }
}

// GROUP
// ================================================================================================

pub struct ValidationGroup<'g> {
    challenges: &'g Challenges<ExprEF>,
    u: ExprEF,
    v: ExprEF,
    branches: Vec<Branch>,
    /// Set when this group was opened via the `encoded` closure of
    /// `group_with_cached_encoding`; toggles the legal use of `insert_encoded`.
    inside_encoded_closure: bool,
    /// `true` if `insert_encoded` was called outside its legal scope. The column
    /// inspects this flag at close time and raises `ScopeViolation` if the group
    /// was simple.
    used_insert_encoded: bool,
}

impl ValidationGroup<'_> {
    fn absorb(&mut self, flag: Expr, n: ExprEF, d: ExprEF, kind: BranchKind) {
        let flag_degree = flag.degree_multiple();
        let u = (d - ExprEF::ONE) * flag.clone();
        let v = n * flag;
        self.branches.push(Branch {
            flag: flag_degree,
            v: v.degree_multiple(),
            u: u.degree_multiple(),
            kind,
        });
        self.u += u;
        self.v += v;
    }

    fn single(&mut self, name: &'static str, flag: Expr, multiplicity: Expr, message: ExprEF) {
        let entry = Entry {
            name,
            multiplicity: multiplicity.clone(),
            message: message.clone(),
        };
        self.absorb(flag, multiplicity.into(), message, BranchKind::Single(entry));
    }
}

impl LookupGroup for ValidationGroup<'_> {
    type Expr = Expr;
    type ExprEF = ExprEF;

    type Batch<'b>
        = ValidationBatch<'b>
    where
        Self: 'b;

    fn insert<M>(
        &mut self,
        name: &'static str,
        flag: Expr,
        multiplicity: Expr,
        msg: impl FnOnce() -> M,
    ) where
        M: LookupMessage<Expr, ExprEF>,
    {
        self.single(name, flag, multiplicity, msg().encode(self.challenges));
    }

    fn batch<'b>(
        &'b mut self,
        name: &'static str,
        flag: Expr,
        build: impl FnOnce(&mut Self::Batch<'b>),
    ) {
        let mut batch = ValidationBatch {
            challenges: self.challenges,
            n: ExprEF::ZERO,
            d: ExprEF::ONE,
            entries: Vec::new(),
        };
        build(&mut batch);
        let ValidationBatch { n, d, entries, .. } = batch;
        let kind = BranchKind::Batch {
            name,
            n: n.degree_multiple(),
            d: d.degree_multiple(),
            entries,
        };
        self.absorb(flag, n, d, kind);
    }

    fn beta_powers(&self) -> &[ExprEF] {
        &self.challenges.beta_powers
    }

    fn bus_prefix(&self, bus_id: usize) -> ExprEF {
        self.challenges.bus_prefix[bus_id].clone()
    }

    fn insert_encoded(
        &mut self,
        name: &'static str,
        flag: Expr,
        multiplicity: Expr,
        encoded: impl FnOnce() -> ExprEF,
    ) {
        if !self.inside_encoded_closure {
            self.used_insert_encoded = true;
        }
        self.single(name, flag, multiplicity, encoded());
    }
}

// BATCH
// ================================================================================================

pub struct ValidationBatch<'b> {
    challenges: &'b Challenges<ExprEF>,
    n: ExprEF,
    d: ExprEF,
    entries: Vec<Entry>,
}

impl LookupBatch for ValidationBatch<'_> {
    type Expr = Expr;
    type ExprEF = ExprEF;

    fn insert<M>(&mut self, name: &'static str, multiplicity: Expr, msg: M)
    where
        M: LookupMessage<Expr, ExprEF>,
    {
        let message = msg.encode(self.challenges);
        self.insert_encoded(name, multiplicity, || message);
    }

    fn insert_encoded(
        &mut self,
        name: &'static str,
        multiplicity: Expr,
        encoded: impl FnOnce() -> ExprEF,
    ) {
        let message = encoded();
        self.entries.push(Entry {
            name,
            multiplicity: multiplicity.clone(),
            message: message.clone(),
        });
        self.n = self.n.clone() * message.clone() + self.d.clone() * multiplicity;
        self.d *= message;
    }
}

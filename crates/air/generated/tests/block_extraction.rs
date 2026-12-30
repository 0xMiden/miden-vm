//! Extracting a block from a lifted trace changes its last row's successor. Check that every
//! authored VM and precompile assertion has the same value for any admissible first row.
//!
//! Derive facts from local assertions separately at each boundary. Substitute the first-row
//! facts into the last row's successor reads, then check which reads can still reach an
//! assertion. This is conservative. An unrecognized cancellation fails the test.

use std::{borrow::Borrow, collections::HashMap};

use Value::*;
use miden_air_definitions::{
    precompiles::{
        ChipletAir,
        uint::{mul, store_mul},
    },
    vm::{AIRS, ChipletCols, MidenAir},
};
use miden_constraint_compiler::ir::{
    CapturedConstraints, Graph, Leaf, Node, NodeId, OpKind, capture, capture_into_with,
};
use miden_core::{
    Felt,
    field::{PrimeCharacteristicRing, QuadFelt},
};
use miden_stark::air::{
    AirBuilder, BaseAir, ExtensionBuilder, LiftedAir, PermutationAirBuilder, WindowAccess,
};

/// Only exact constants can be substituted across blocks. Knowing a value is nonzero
/// lets us cancel it in a product, including an unnormalized boundary selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    Unknown,
    Nonzero,
    Known(Felt),
}

const ZERO: Value = Known(Felt::ZERO);

impl Value {
    fn nonzero(self) -> bool {
        self != Unknown && self != ZERO
    }

    fn refine(&mut self, value: Value) {
        match (*self, value) {
            (_, Unknown) => (),
            (Unknown, v) => *self = v,
            (Nonzero, v) if v.nonzero() => *self = v,
            (v, Nonzero) if v.nonzero() => (),
            (a, b) => assert_eq!(a, b, "inconsistent boundary facts"),
        }
    }

    fn plus(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Known(a), Known(b)) => Known(a + b),
            (a, b) if a == ZERO => b,
            (a, b) if b == ZERO => a,
            _ => Unknown,
        }
    }

    fn neg(self) -> Self {
        match self {
            Known(x) => Known(-x),
            other => other,
        }
    }
}

fn evaluate(node: Node, values: &[Value]) -> Value {
    match node {
        Node::Leaf(Leaf::ExtBase(x)) => values[x.index()],
        Node::Leaf(_) => Unknown,
        Node::Op { x, y: None, .. } => values[x.index()].neg(),
        Node::Op { op, x, y: Some(y), .. } => match (op, values[x.index()], values[y.index()]) {
            (OpKind::Mul, a, b) if a == ZERO || b == ZERO => ZERO,
            (OpKind::Mul, Known(a), Known(b)) => Known(a * b),
            (OpKind::Mul, a, b) if a.nonzero() && b.nonzero() => Nonzero,
            (OpKind::Add, a, b) => a.plus(b),
            (OpKind::Sub, a, b) => a.plus(b.neg()),
            _ => Unknown,
        },
    }
}

// Propagate equalities in both directions. For example, the final HALT flag is a
// product equal to one. Each factor is nonzero, so each Boolean factor must be one.
fn propagate(node: Node, result: Value, values: &mut [Value]) {
    match node {
        Node::Leaf(Leaf::ExtBase(x)) => values[x.index()].refine(result),
        Node::Leaf(_) => (),
        Node::Op { x, y: None, .. } => values[x.index()].refine(result.neg()),
        Node::Op { op, x, y: Some(y), .. } => {
            let (a, b) = (values[x.index()], values[y.index()]);
            let (left, right) = match (op, result) {
                (OpKind::Mul, r) if r == ZERO && a.nonzero() => (Unknown, ZERO),
                (OpKind::Mul, r) if r == ZERO && b.nonzero() => (ZERO, Unknown),
                (OpKind::Mul, r) if r.nonzero() => (Nonzero, Nonzero),
                (OpKind::Sub, r) => (r.plus(b), a.plus(r.neg())),
                (OpKind::Add, r) => (r.plus(b.neg()), r.plus(a.neg())),
                _ => return,
            };
            values[x.index()].refine(left);
            values[y.index()].refine(right);
        },
    }
}

// Map a successor cell to the corresponding first-row cell.
fn current(leaf: Leaf) -> Option<Leaf> {
    match leaf {
        Leaf::Main { offset: 1, index } => Some(Leaf::Main { offset: 0, index }),
        Leaf::Aux { offset: 1, index } => Some(Leaf::Aux { offset: 0, index }),
        Leaf::Preprocessed { offset: 1, index } => Some(Leaf::Preprocessed { offset: 0, index }),
        _ => None,
    }
}

// Keep one unresolved input per node so failures identify both the assertion and a column.
fn successor_read(node: Node, reads: &[Option<Leaf>]) -> Option<Leaf> {
    match node {
        Node::Leaf(Leaf::ExtBase(x)) => reads[x.index()],
        Node::Leaf(leaf) => current(leaf).map(|_| leaf),
        Node::Op { x, y, .. } => reads[x.index()].or_else(|| y.and_then(|id| reads[id.index()])),
    }
}

fn successor_reads(graph: &Graph) -> Vec<Option<Leaf>> {
    let mut reads = Vec::with_capacity(graph.len());
    for (_, node) in graph.iter() {
        reads.push(successor_read(node, &reads));
    }
    reads
}

fn boundary(
    graph: &Graph,
    assertions: &[NodeId],
    reads: &[Option<Leaf>],
    periodic: &[Vec<Felt>],
    first: bool,
    assumptions: &[(Leaf, Value)],
) -> Vec<Value> {
    let mut values = vec![Unknown; graph.len()];
    for (id, node) in graph.iter() {
        let Node::Leaf(leaf) = node else { continue };
        // Boundary selectors are unnormalized. All trace heights are multiples of
        // every periodic column's period.
        values[id.index()] = match leaf {
            Leaf::IsFirst | Leaf::IsTransition if first => Nonzero,
            Leaf::IsLast if !first => Nonzero,
            Leaf::IsFirst | Leaf::IsLast | Leaf::IsTransition => ZERO,
            Leaf::BaseConst(c) | Leaf::ExtConst([c, 0]) => Known(Felt::from_u64(c)),
            Leaf::Periodic(i) => Known(if first {
                periodic[i][0]
            } else {
                *periodic[i].last().unwrap()
            }),
            _ => assumptions.iter().find(|(key, _)| *key == leaf).map_or(Unknown, |&(_, v)| v),
        };
    }
    // Never use an assertion that reads the successor as a premise, even indirectly.
    for root in assertions {
        if reads[root.index()].is_none() {
            values[root.index()].refine(ZERO);
        }
    }
    loop {
        let previous = values.clone();
        for (id, node) in graph.iter().filter(|(id, _)| reads[id.index()].is_none()) {
            let value = evaluate(node, &values);
            values[id.index()].refine(value);
            propagate(node, values[id.index()], &mut values);
        }
        if previous == values {
            return values;
        }
    }
}

fn unresolved(
    graph: &Graph,
    roots: &CapturedConstraints,
    periodic: &[Vec<Felt>],
    split: &[usize],
) -> Vec<(usize, Leaf)> {
    let assertions: Vec<_> = roots.base_roots.iter().chain(&roots.ext_roots).copied().collect();
    let mut reads = successor_reads(graph);
    let leaves: HashMap<_, _> = graph
        .iter()
        .filter_map(|(id, node)| match node {
            Node::Leaf(leaf) => Some((leaf, id)),
            _ => None,
        })
        .collect();
    let last = boundary(graph, &assertions, &reads, periodic, false, &[]);
    let mut cases = Vec::new();
    for mask in 0..1 << split.len() {
        let assumptions: Vec<_> = split
            .iter()
            .enumerate()
            .map(|(bit, &index)| {
                (
                    Leaf::Main { offset: 0, index },
                    if mask & (1 << bit) == 0 { ZERO } else { Nonzero },
                )
            })
            .collect();
        let first = boundary(graph, &assertions, &reads, periodic, true, &assumptions);
        let mut values = last.clone();
        for (id, node) in graph.iter().filter(|(id, _)| reads[id.index()].is_some()) {
            values[id.index()] = match node {
                Node::Op { .. } | Node::Leaf(Leaf::ExtBase(_)) => evaluate(node, &values),
                Node::Leaf(leaf) => {
                    current(leaf).and_then(|l| leaves.get(&l)).map_or(Unknown, |i| first[i.index()])
                },
            };
        }
        cases.push(values);
    }
    // A case-dependent constant still depends on the successor. Only discard a
    // subtree if it reduces to the same constant for every possible first row.
    for (id, node) in graph.iter() {
        let i = id.index();
        let fixed =
            matches!(cases[0][i], Known(_)) && cases.iter().all(|case| case[i] == cases[0][i]);
        reads[i] = if fixed { None } else { successor_read(node, &reads) };
    }
    roots
        .base_global_indices
        .iter()
        .chain(&roots.ext_global_indices)
        .zip(assertions)
        .filter_map(|(&i, root)| reads[root.index()].map(|cell| (i, cell)))
        .collect()
}

fn check(name: &str, air: &impl LiftedAir<Felt, QuadFelt>, split: &[usize]) {
    let (graph, roots) = capture(air);
    let hits = unresolved(&graph, &roots, &air.periodic_columns(), split);
    assert!(
        hits.is_empty(),
        "{name} last-row assertions may depend on the successor (global index, input): {hits:?}"
    );
}

#[test]
fn last_row_is_independent_of_the_successor() {
    for air in AIRS {
        if matches!(air, MidenAir::Chiplets) {
            // Split on zero/nonzero for the two controller flags. In each case the
            // first row is either non-Merkle or the start of a Merkle operation.
            let indices = (0..air.width()).collect::<Vec<_>>();
            let row: &ChipletCols<usize> = indices.as_slice().borrow();
            let ctrl = row.controller_cols();
            check("vm/Chiplets", &air, &[ctrl.s1, ctrl.s2]);
        } else {
            check(&format!("vm/{air:?}"), &air, &[]);
        }
    }
    for air in ChipletAir::all() {
        check(&format!("precompile/{air:?}"), &air, &[]);
    }
}

#[test]
fn selectors_only_protect_the_terms_they_multiply() {
    let mut graph = Graph::builder();
    let roots = capture_into_with(&MidenAir::And8Lookup, &mut graph, |b| {
        let next = b.main().next_slice()[0];
        b.when_first_row().assert_zero(next);
        b.when_transition().assert_zero(next);
        b.when_last_row().assert_zero(next);
        b.assert_zero(b.is_transition() * next + next);
        // The last-row selector need not equal one.
        b.assert_zero((b.is_last_row() - Felt::ONE) * next);
        let table = b.preprocessed().next_slice()[0];
        b.assert_zero(table);
    });
    let main = Leaf::Main { offset: 1, index: 0 };
    let table = Leaf::Preprocessed { offset: 1, index: 0 };
    assert_eq!(
        unresolved(&graph.freeze(), &roots, &[], &[]),
        [(2, main), (3, main), (4, main), (5, table)]
    );
}

#[test]
fn a_first_row_bit_can_differ_between_blocks() {
    let mut graph = Graph::builder();
    let roots = capture_into_with(&MidenAir::Core, &mut graph, |b| {
        let bit = b.main().current_slice()[0];
        let next = b.main().next_slice()[0];
        b.when_first_row().assert_bool(bit);
        b.assert_zero(next * (next - Felt::ONE));
        b.assert_eq(bit, next);
        let aux = b.permutation().next_slice()[0];
        b.assert_zero_ext(aux);
    });
    // In each case the bit is known, but only the Boolean check has the same
    // value in both cases. Neither successor equation can justify itself.
    assert_eq!(
        unresolved(&graph.freeze(), &roots, &[], &[0]),
        [(2, Leaf::Main { offset: 1, index: 0 }), (3, Leaf::Aux { offset: 1, index: 0 })]
    );
}

#[test]
fn a_possible_pole_cannot_justify_cancelling_a_denominator() {
    let mut graph = Graph::builder();
    let roots = capture_into_with(&MidenAir::Core, &mut graph, |b| {
        let aux = b.permutation();
        let fraction = aux.current_slice()[1];
        let next = aux.next_slice()[1];
        let challenge = b.permutation_randomness()[0];
        // A local equation constrains the fraction only when the challenge is nonzero.
        b.when_last_row().assert_zero_ext(challenge * fraction);
        b.assert_zero_ext((challenge + next) * fraction);
    });
    assert_eq!(
        unresolved(&graph.freeze(), &roots, &[], &[]),
        [(1, Leaf::Aux { offset: 1, index: 1 })]
    );
}

#[test]
fn inactive_fractions_are_pinned_independently_of_their_denominators() {
    // Derive zero from local constraints alone. Challenges and denominators stay unknown.
    fn assert_pins(
        air: &impl LiftedAir<Felt, QuadFelt>,
        columns: &[usize],
        assumptions: &[(Leaf, Value)],
    ) {
        let (graph, roots) = capture(air);
        let last = boundary(
            &graph,
            &roots.ext_roots,
            &successor_reads(&graph),
            &air.periodic_columns(),
            false,
            assumptions,
        );
        for &index in columns {
            let cell = Node::Leaf(Leaf::Aux { offset: 0, index });
            let (id, _) = graph.iter().find(|(_, node)| *node == cell).unwrap();
            assert_eq!(last[id.index()], ZERO, "missing last-row pin on aux[{index}]");
        }
    }
    assert_pins(&MidenAir::EidosCompression, &[9, 10, 15], &[]);
    assert_pins(&ChipletAir::EidosCompression, &[9, 10, 15], &[]);
    assert_pins(&ChipletAir::UintStoreMul, &[3, 4, 5, 6, 7, 8, 9, 10], &[]);
    assert_pins(&ChipletAir::EcGroupAdd, &[1, 2, 3, 4, 5, 6], &[]);

    // The last row can carry a real multiplication. On MUL padding the schedule still
    // selects the C-row provide in column 1, but its fraction must vanish even at a pole.
    let mul_act = Leaf::Main {
        offset: 0,
        index: store_mul::MUL_COL_OFFSET + mul::COL_ACT,
    };
    assert_pins(&ChipletAir::UintStoreMul, &[1], &[(mul_act, ZERO)]);
}

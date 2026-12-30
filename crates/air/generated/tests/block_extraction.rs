//! Terminal row dependencies for the repeated VM AIR relation.

use core::mem::offset_of;

use miden_air::vm::{AIRS, BaseAir, MidenAir};
use miden_air_definitions::vm::{ControllerCols, CoreCols, DecoderCols};
use miden_constraint_compiler::ir::{Leaf, Node, OpKind, capture};
use miden_core::{
    Felt,
    field::{BasedVectorSpace, PrimeCharacteristicRing, QuadFelt},
    operations::opcodes::HALT,
};
use miden_stark::lookup::LookupAccumulator;

#[test]
fn terminal_rows_are_independent_of_the_next_block() {
    for air in AIRS {
        let LookupAccumulator::Suffix { implicit: group, zero_last } = air.0.lookup_accumulator()
        else {
            panic!("{}: the joint balance requires a suffix accumulator", air.name());
        };
        let (graph, constraints) = capture(&air);
        let period = air.periodic_columns();
        let mut values: Vec<Dependence> = Vec::with_capacity(graph.len());
        for (_, node) in graph.iter() {
            let result = match node {
                Node::Leaf(Leaf::ExtBase(id)) => values[id.index()],
                Node::Leaf(leaf) => terminal_input(air, &period, leaf),
                Node::Op { op, x, y, .. } => {
                    let left = values[x.index()];
                    let right =
                        y.map(|id| values[id.index()]).unwrap_or(Dependence::fixed(QuadFelt::ZERO));
                    left.apply(op, right)
                },
            };
            values.push(result);
        }

        // The split implicit group emits a transition, then its last numerator and residual.
        if zero_last {
            let start = constraints.ext_roots.len() - (air.column_shape().len() + 2);
            let numerator = constraints.ext_roots[start + group + 1];
            assert_eq!(
                values[numerator.index()].constant,
                [Some(QuadFelt::ZERO); 2],
                "{}: active final numerator for group {group}",
                air.name(),
            );
        }

        for (root, index) in constraints
            .base_roots
            .iter()
            .zip(&constraints.base_global_indices)
            .chain(constraints.ext_roots.iter().zip(&constraints.ext_global_indices))
        {
            assert!(
                values[root.index()].agrees,
                "{}: constraint {index} depends on the next block",
                air.name()
            );
        }
    }
}

/// Compare two independently chosen successors. For Chiplets use a hash start
/// on the left and a Merkle start on the right. Agreement across the two
/// cases also rules out dependence on which kind of controller starts next.
#[derive(Clone, Copy)]
struct Dependence {
    constant: [Option<QuadFelt>; 2],
    agrees: bool,
}

impl Dependence {
    fn fixed(value: impl Into<QuadFelt>) -> Self {
        Self {
            constant: [Some(value.into()); 2],
            agrees: true,
        }
    }

    fn shared() -> Self {
        Self { constant: [None; 2], agrees: true }
    }

    fn apply(self, op: OpKind, right: Self) -> Self {
        let constant = core::array::from_fn(|i| {
            let (x, y) = (self.constant[i], right.constant[i]);
            if op == OpKind::Mul && (x == Some(QuadFelt::ZERO) || y == Some(QuadFelt::ZERO)) {
                return Some(QuadFelt::ZERO);
            }
            Some(match op {
                OpKind::Add => x? + y?,
                OpKind::Sub => x? - y?,
                OpKind::Mul => x? * y?,
                OpKind::Neg => -x?,
            })
        });
        // Different factors can make a product zero on the two sides.
        let agrees = match constant {
            [Some(x), Some(y)] => x == y,
            _ => self.agrees && right.agrees,
        };
        Self { constant, agrees }
    }
}

fn terminal_input(air: MidenAir, period: &[Vec<Felt>], leaf: Leaf) -> Dependence {
    let decoder = offset_of!(CoreCols<u8>, decoder);
    let op_bits = decoder + offset_of!(DecoderCols<u8>, op_bits);
    let extra = decoder + offset_of!(DecoderCols<u8>, extra);
    let marker = 1 + offset_of!(ControllerCols<u8>, merkle_or_padding);
    let merkle_start = 1 + offset_of!(ControllerCols<u8>, row_data) + 2;
    match leaf {
        Leaf::IsTransition => Dependence::fixed(QuadFelt::ZERO),
        // The boundary selectors may be unnormalized. They agree across successors.
        Leaf::IsFirst | Leaf::IsLast => Dependence::shared(),
        Leaf::BaseConst(x) => Dependence::fixed(Felt::from_u64(x)),
        Leaf::ExtConst(x) => {
            Dependence::fixed(QuadFelt::from_basis_coefficients_fn(|i| Felt::from_u64(x[i])))
        },
        Leaf::Periodic(i) => Dependence::fixed(*period[i].last().unwrap()),
        Leaf::Main { offset: 0, index } if air == MidenAir::CORE => {
            if (op_bits..op_bits + 7).contains(&index) {
                Dependence::fixed(QuadFelt::from_u8((HALT >> (index - op_bits)) & 1))
            } else if [
                extra,
                decoder + offset_of!(DecoderCols<u8>, in_span),
                decoder + offset_of!(DecoderCols<u8>, full_batch),
                decoder + offset_of!(DecoderCols<u8>, batch_size_code),
            ]
            .contains(&index)
            {
                Dependence::fixed(QuadFelt::ZERO)
            } else if index == extra + 1 {
                Dependence::fixed(QuadFelt::ONE)
            } else {
                Dependence::shared()
            }
        },
        Leaf::Main { offset: 0, index } if air == MidenAir::CHIPLETS && index < 5 => {
            Dependence::fixed(QuadFelt::ONE)
        },
        Leaf::Main { offset: 0, index } if air == MidenAir::CHIPLETS && index == marker => {
            Dependence::fixed(QuadFelt::ZERO)
        },

        Leaf::Main { offset: 1, index } if air == MidenAir::CHIPLETS => match index {
            0 => Dependence::fixed(QuadFelt::ZERO),
            1 => Dependence::fixed(QuadFelt::ONE),
            i if i == marker => Dependence {
                constant: [Some(QuadFelt::ZERO), Some(QuadFelt::ONE)],
                agrees: false,
            },
            i if i == merkle_start => Dependence {
                constant: [None, Some(QuadFelt::ONE)],
                agrees: false,
            },
            _ => Dependence { constant: [None; 2], agrees: false },
        },
        // The compression register follows the lookup columns and resets on a cycle start.
        Leaf::Aux { offset: 1, index }
            if air == MidenAir::EIDOS_COMPRESSION && index == air.column_shape().len() =>
        {
            Dependence::fixed(QuadFelt::ZERO)
        },
        Leaf::Main { offset, .. } | Leaf::Aux { offset, .. } if offset != 0 => {
            Dependence { constant: [None; 2], agrees: false }
        },
        _ => Dependence::shared(),
    }
}

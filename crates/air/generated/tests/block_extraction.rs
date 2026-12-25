//! Terminal row dependencies for the repeated VM AIR relation.

use core::mem::offset_of;

use miden_air::vm::{BaseAir, MidenAir};
use miden_air_definitions::vm::{ControllerCols, CoreCols, DecoderCols};
use miden_constraint_compiler::ir::{Leaf, Node, OpKind, capture};
use miden_core::{
    Felt,
    field::{BasedVectorSpace, PrimeCharacteristicRing, QuadFelt},
    operations::opcodes::HALT,
};

#[derive(Clone, Copy)]
struct Dependence {
    constant: Option<QuadFelt>,
    reads_successor: bool,
}

impl Dependence {
    fn constant(value: impl Into<QuadFelt>) -> Self {
        Self {
            constant: Some(value.into()),
            reads_successor: false,
        }
    }
}

#[test]
fn terminal_rows_have_only_the_expected_successor_dependencies() {
    for air in [
        MidenAir::CORE,
        MidenAir::CHIPLETS,
        MidenAir::EIDOS_COMPRESSION,
        MidenAir::AND8_LOOKUP,
    ] {
        let (graph, constraints) = capture(&air);
        let period = air.periodic_columns();
        let decoder = offset_of!(CoreCols<u8>, decoder);
        let op_bits = decoder + offset_of!(DecoderCols<u8>, op_bits);
        let extra = decoder + offset_of!(DecoderCols<u8>, extra);
        // The first controller is a hash start or a Merkle start. For a hash start
        // the Merkle marker is zero; on a Merkle start the start flag is one.
        let first_controller_cases: &[bool] = if air == MidenAir::CHIPLETS {
            &[false, true]
        } else {
            &[false]
        };
        for &merkle in first_controller_cases {
            let marker = 1 + offset_of!(ControllerCols<u8>, merkle_or_padding);
            let merkle_start = 1 + offset_of!(ControllerCols<u8>, row_data) + 2;
            let mut dependencies: Vec<Dependence> = Vec::with_capacity(graph.len());

            for (_, node) in graph.iter() {
                let result = match node {
                    Node::Leaf(leaf) => {
                        let constant = match leaf {
                            Leaf::IsFirst | Leaf::IsTransition => Some(QuadFelt::ZERO),
                            Leaf::IsLast => Some(QuadFelt::ONE),
                            Leaf::BaseConst(x) => Some(Felt::from_u64(x).into()),
                            Leaf::ExtConst(x) => {
                                Some(QuadFelt::from_basis_coefficients_fn(|i| Felt::from_u64(x[i])))
                            },
                            Leaf::Periodic(i) => Some((*period[i].last().unwrap()).into()),
                            Leaf::Main { offset: 0, index } if air == MidenAir::CORE => {
                                if (op_bits..op_bits + 7).contains(&index) {
                                    Some(QuadFelt::from_u8((HALT >> (index - op_bits)) & 1))
                                } else if [
                                    extra,
                                    decoder + offset_of!(DecoderCols<u8>, in_span),
                                    decoder + offset_of!(DecoderCols<u8>, full_batch),
                                    decoder + offset_of!(DecoderCols<u8>, batch_size_code),
                                ]
                                .contains(&index)
                                {
                                    Some(QuadFelt::ZERO)
                                } else if index == extra + 1 {
                                    Some(QuadFelt::ONE)
                                } else {
                                    None
                                }
                            },
                            Leaf::Main { offset: 0, index }
                                if air == MidenAir::CHIPLETS && index < 5 =>
                            {
                                Some(QuadFelt::ONE)
                            },
                            Leaf::Main { offset: 0, index }
                                if air == MidenAir::CHIPLETS && index == marker =>
                            {
                                Some(QuadFelt::ZERO)
                            },
                            Leaf::Main { offset: 1, index } if air == MidenAir::CHIPLETS => {
                                match index {
                                    0 => Some(QuadFelt::ZERO),
                                    1 => Some(QuadFelt::ONE),
                                    i if i == marker => Some(QuadFelt::from_bool(merkle)),
                                    i if i == merkle_start && merkle => Some(QuadFelt::ONE),
                                    _ => None,
                                }
                            },
                            // LogUp anchors its accumulator on every block's first row.
                            Leaf::Aux { offset: 1, index: 0 } => Some(QuadFelt::ZERO),
                            // The Eidos compression register also resets on every cycle's first
                            // row.
                            Leaf::Aux { offset: 1, index: 18 }
                                if air == MidenAir::EIDOS_COMPRESSION =>
                            {
                                Some(QuadFelt::ZERO)
                            },
                            _ => None,
                        };
                        if let Leaf::ExtBase(id) = leaf {
                            dependencies[id.index()]
                        } else if let Some(value) = constant {
                            Dependence::constant(value)
                        } else {
                            Dependence {
                                constant: None,
                                reads_successor: matches!(
                                    leaf,
                                    Leaf::Aux { offset: 1, .. } | Leaf::Main { offset: 1, .. }
                                ),
                            }
                        }
                    },
                    Node::Op { op, x, y, .. } => {
                        let left = dependencies[x.index()];
                        let right = y
                            .map(|y| dependencies[y.index()])
                            .unwrap_or(Dependence::constant(QuadFelt::ZERO));
                        if op == OpKind::Mul
                            && (left.constant == Some(QuadFelt::ZERO)
                                || right.constant == Some(QuadFelt::ZERO))
                        {
                            Dependence::constant(QuadFelt::ZERO)
                        } else if let (Some(x), Some(y)) = (left.constant, right.constant) {
                            Dependence::constant(match op {
                                OpKind::Add => x + y,
                                OpKind::Sub => x - y,
                                OpKind::Mul => x * y,
                                OpKind::Neg => -x,
                            })
                        } else {
                            Dependence {
                                constant: None,
                                reads_successor: left.reads_successor || right.reads_successor,
                            }
                        }
                    },
                };
                dependencies.push(result);
            }

            let dependent_base: Vec<_> = constraints
                .base_roots
                .iter()
                .zip(&constraints.base_global_indices)
                .filter_map(|(root, index)| {
                    dependencies[root.index()].reads_successor.then_some(*index)
                })
                .collect();
            let dependent_ext: Vec<_> = constraints
                .ext_roots
                .iter()
                .zip(&constraints.ext_global_indices)
                .filter_map(|(root, index)| {
                    dependencies[root.index()].reads_successor.then_some(*index)
                })
                .collect();
            assert!(dependent_base.is_empty(), "{}: base {dependent_base:?}", air.name());
            let expected = if air == MidenAir::EIDOS_COMPRESSION {
                &[177][..]
            } else {
                &[]
            };
            assert_eq!(dependent_ext, expected, "{}: extension {dependent_ext:?}", air.name());
        }
    }
}

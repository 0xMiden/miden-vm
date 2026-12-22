//! Inspect the masked VM quotient bounds without constructing a proof.
//! Run with `cargo run -p miden-air --example zk_degrees [-- QUERIES]`.
//! B/E identify zero-based base/extension indices. Parentheses give the global assertion index.
//! Each height shows the unrepeated bound and, if needed, the first encoding that fits
//! the coefficient budget under the graph-specific bound. The prover uses a conservative
//! degree envelope and can choose a larger encoding. Only a divisible constraint numerator has the
//! stated quotient bound. The graph walk bounds sums by their largest term, so a specific witness
//! can have lower degree.

use miden_air::vm::{BaseAir, config};
use miden_air_definitions::vm::{
    AIRS, MidenAir,
    trace::{MIN_TRACE_LEN, and8_lookup::AND8_LOOKUP_TRACE_HEIGHT},
};
use miden_constraint_compiler::ir::{Graph, Leaf, Node, OpKind, capture};
use miden_core::{
    Felt,
    field::{BasedVectorSpace, QuadFelt},
};
use p3_dft::{Radix2DFTSmallBatch, TwoAdicSubgroupDft};
use p3_field::TwoAdicField;

// A period-p column with interpolant f is evaluated as f(X^(m/p)).
fn fixed_degree(values: Vec<Felt>) -> usize {
    Radix2DFTSmallBatch::default()
        .idft(values)
        .iter()
        .rposition(|&v| v != Felt::ZERO)
        .unwrap_or(0)
}

fn masked_degrees(
    graph: &Graph,
    periodic: &[(usize, usize)],
    public: &[usize],
    n: usize,
    m: usize,
    h: usize,
) -> Vec<usize> {
    let r = m / n;
    let mut degrees: Vec<usize> = Vec::with_capacity(graph.len());
    for (_, node) in graph.iter() {
        let degree = match node {
            Node::Leaf(leaf) => match leaf {
                Leaf::Main { .. } | Leaf::Aux { .. } => m + h - 1,
                Leaf::Preprocessed { index, .. } => public[index] * r,
                Leaf::Periodic(i) => {
                    let (d, p) = periodic[i];
                    assert_eq!(n % p, 0);
                    d * (m / p)
                },
                Leaf::IsFirst | Leaf::IsLast => m - r,
                Leaf::IsTransition => r,
                Leaf::ExtBase(id) => degrees[id.index()],
                Leaf::BaseConst(_)
                | Leaf::ExtConst(_)
                | Leaf::Public(_)
                | Leaf::PermValue(_)
                | Leaf::Challenge(_) => 0,
            },
            Node::Op { op, x, y, .. } => {
                let a = degrees[x.index()];
                match op {
                    OpKind::Neg => a,
                    OpKind::Add | OpKind::Sub => a.max(degrees[y.unwrap().index()]),
                    OpKind::Mul => a.checked_add(degrees[y.unwrap().index()]).unwrap(),
                }
            },
        };
        degrees.push(degree);
    }
    degrees
}

fn main() {
    let pcs = config::zk_pcs_params();
    let queries = std::env::args()
        .nth(1)
        .map_or_else(|| pcs.num_queries(), |s| s.parse().expect("expected a query count"));
    assert!(queries > 0, "expected a positive query count");
    let extension = <QuadFelt as BasedVectorSpace<Felt>>::DIMENSION;
    let miden_stark::ProofMode::Blinded { extra_final_coefficients, .. } = pcs.mode() else {
        panic!("expected the blinded VM preset");
    };
    let extra = u64::from(extra_final_coefficients.get());
    let cap = 1u64 << pcs.log_final_degree();
    let h = miden_air::vm::PcsParams::new(
        pcs.log_blowup(),
        pcs.log_folding_arity(),
        pcs.log_final_degree(),
        queries,
    )
    .unwrap()
    .mask_coefficients(extension)
    .unwrap();
    // The additional quotient coset needs a root of twice the LDE order.
    let max_log = Felt::TWO_ADICITY - usize::from(pcs.log_blowup()) - 1;
    let chunk_counts =
        AIRS.map(|air| 1usize << miden_stark::log_quotient_degree::<Felt, QuadFelt, _>(&air));
    let chunks = *chunk_counts.iter().max().unwrap();
    println!(
        "queries={queries} extension={extension} h={h} chunks={chunks} cap={cap} extra={extra}"
    );
    println!(
        "n | m | numerator | quotient | extra coefficients above the global chunk budget | fits | binding roots"
    );
    for (air, native) in AIRS.into_iter().zip(chunk_counts) {
        let (graph, roots) = capture(&air);
        let periodic: Vec<_> = air
            .periodic_columns()
            .iter()
            .map(|v| (fixed_degree(v.clone()), v.len()))
            .collect();
        let mut public = Vec::new();
        if let Some(table) = air.preprocessed_trace() {
            for col in 0..table.width {
                public.push(fixed_degree(
                    table.values.iter().skip(col).step_by(table.width).copied().collect(),
                ));
            }
        }
        println!("\n{} (native chunks {native})", air.name());
        for log in MIN_TRACE_LEN.ilog2() as usize..=max_log {
            let n = 1usize << log;
            if air == MidenAir::And8Lookup && n != AND8_LOOKUP_TRACE_HEIGHT {
                continue;
            }
            // Show the original height, then the first encoding that fits the coefficient budget.
            for encoded in log..=max_log {
                let m = 1usize << encoded;
                let degrees = masked_degrees(&graph, &periodic, &public, n, m, h);
                let num = roots
                    .base_roots
                    .iter()
                    .chain(&roots.ext_roots)
                    .map(|id| degrees[id.index()])
                    .max()
                    .unwrap();
                let q = num.checked_sub(m).unwrap();
                let excess = (q + 1).saturating_sub(chunks * m);
                let room = (extra * m as u64 / cap) as usize;
                // Lower-degree AIRs must also fit their own full native interpolation grid.
                let fits = h.max(excess) <= room && q < 2 * native * m;
                if n == m || fits {
                    let mut ids = Vec::new();
                    for (kind, nodes, indices) in [
                        ("B", &roots.base_roots, &roots.base_global_indices),
                        ("E", &roots.ext_roots, &roots.ext_global_indices),
                    ] {
                        for (local, (id, global)) in nodes.iter().zip(indices).enumerate() {
                            if degrees[id.index()] == num {
                                ids.push(format!("{kind}{local}({global})"));
                            }
                        }
                    }
                    println!("{n} | {m} | {num} | {q} | {excess} | {fits} | {}", ids.join(" "));
                }
                if fits {
                    break;
                }
                assert!(encoded < max_log, "no feasible encoding");
            }
        }
    }
}

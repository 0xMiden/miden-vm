//! Behavioral oracles for the generated proof-order pass of both relations.
//!
//! `stage_proof_order_maps` derives commitment order and its inverse from encoded heights.

use miden_ace::{MAX_ORDER_AIRS, compiler::render_proof_order_maps};
use miden_air::vm::{AIRS, config};
use miden_core::{Felt, field::QuadFelt};
use miden_stark::{ShapeError, pcs::PcsParams, testing::blinded_commitment_order};
use miden_vm_stark::setup::config::eidos_config;

use super::{
    AND8_LOOKUP_LOG_HEIGHT, RECURSIVE_LOG_BLOWUPS,
    pvm_sigma_scatter::{heights_for_order as pvm_heights_for_order, structured_orders},
    vm_security_header,
    vm_sigma_scatter::{heights_for_order, permutations},
};
use crate::{
    helpers::{read_memory_felt, stark_constant},
    support::security::{LOG_LDE_SIZE_MAX, at_log_blowup},
};

/// Values parked under the pass so its stack-neutrality is observable.
const SENTINELS: [u64; 4] = [7_001, 7_002, 7_003, 7_004];
/// Word-aligned harness cell the sentinels are written back to.
const SENTINEL_PTR: u32 = 1_000;
/// Written immediately around the two maps and into any alignment padding between them.
const MAP_MEMORY_SENTINEL: u64 = 0xcafe_f00d;

/// Mixed heights with frequent ties; each generic configuration uses the required prefix.
const GENERIC_HEIGHTS: [u64; MAX_ORDER_AIRS] = [12, 8, 12, 6, 9, 6, 10, 9, 11, 7, 11, 8];

const LOAD_VM_SHAPE: &str = "
    use miden::core::stark::utils
    use miden::core::sys::vm
    begin
        exec.utils::load_proof_parameters
        exec.vm::load_proof_layout
        exec.vm::load_air_context
    end
";

#[test]
fn vm_commitment_order_matches_native_and_preserves_original_heights() {
    let check = |pcs: PcsParams, logs: [u8; 3], order: [u8; 4]| {
        let heights = [logs[0], logs[1], logs[2], AND8_LOOKUP_LOG_HEIGHT];
        let blinded = pcs.mode().is_blinded();
        let mut advice = vm_security_header(pcs, if blinded { 2 } else { 0 });
        advice.extend(logs.map(u64::from));
        let log_height = *heights.iter().max().unwrap();
        // A 32-bit host cannot represent the doubled domain at the field's upper limit.
        if blinded && u32::from(log_height + pcs.log_blowup()) + 1 < usize::BITS {
            let config = eidos_config(pcs, config::grinding(), config::RELATION_DIGEST);
            let native =
                blinded_commitment_order::<Felt, QuadFelt, _>(&config, &AIRS, heights.to_vec())
                    .unwrap();
            assert_eq!(native, order);
        }
        advice.push(12345);
        let (output, _) = build_test!(LOAD_VM_SHAPE, &SENTINELS, &advice)
            .execute_for_output()
            .unwrap_or_else(|err| panic!("VM shape {advice:?}: {err}"));
        assert_eq!(output.advice.stack(), [Felt::new_unchecked(12345)]);
        assert_eq!(output.stack.get_num_elements(4), SENTINELS.map(Felt::new_unchecked));
        let read = |name, i: usize| {
            read_memory_felt(&output, stark_constant(name) + i as u32).as_canonical_u64()
        };
        assert_eq!(read("LOG_TRACE_LENGTH_PTR", 0), u64::from(log_height));
        for (position, &air) in order.iter().enumerate() {
            assert_eq!(read("LOG_AIR_TRACE_LENGTHS_PTR", position), u64::from(heights[position]));
            assert_eq!(read("PROOF_ORDER_IDS_PTR", position), u64::from(air));
            assert_eq!(read("PROOF_ORDER_POSITIONS_PTR", usize::from(air)), position as u64);
        }
    };
    for b in RECURSIVE_LOG_BLOWUPS {
        let h = LOG_LDE_SIZE_MAX as u8 - b;
        let blinded = at_log_blowup(config::zk_pcs_params(), b);
        check(at_log_blowup(config::pcs_params(), b), [h, 8, 8], [1, 2, 3, 0]);
        check(blinded, [h - 1, 8, 8], [2, 1, 3, 0]);

        // The largest ordinary trace leaves no room to double the domain for blinding.
        let config = eidos_config(blinded, config::grinding(), config::RELATION_DIGEST);
        let heights = vec![h, 8, 8, AND8_LOOKUP_LOG_HEIGHT];
        assert!(matches!(
            blinded_commitment_order::<Felt, QuadFelt, _>(&config, &AIRS, heights),
            Err(ShapeError::BlindingCapacity)
        ));
        let mut advice = vm_security_header(blinded, 2);
        advice.extend([u64::from(h), 8, 8]);
        let test = build_test!(LOAD_VM_SHAPE, &[], &advice);
        expect_assert_error_code_from_msg!(test, "blinded capacity exceeds maximum");
    }
    check(config::zk_pcs_params(), [10, 8, 12], [2, 0, 1, 3]);
    check(config::zk_pcs_params(), [16; 3], [0, 1, 2, 3]);
    for (queries, logs, order) in [
        (7, [6, 11, 11], [0, 1, 2, 3]),
        (150, [6, 11, 11], [2, 0, 1, 3]),
        // At q=25, 256 rows fit the 4096-row encoding exactly (496 + 16 = 512).
        // Halving n or adding one query forces the next power of two.
        (25, [7, 8, 12], [1, 2, 0, 3]),
        (26, [7, 8, 12], [2, 0, 1, 3]),
    ] {
        let pcs = PcsParams::new(3, 2, 7, queries)
            .unwrap()
            .with_mode(config::zk_pcs_params().mode())
            .unwrap();
        check(pcs, logs, order);
    }
}

#[test]
fn vm_rejects_invalid_query_count() {
    // Reject q before using it to size any trace.
    for (q, message) in [
        (6, "query count below verifier minimum"),
        (151, "query count exceeds verifier limit"),
    ] {
        let advice = [3 | (q << 8), 0, 2, 19, 8, 8];
        let test = build_test!(LOAD_VM_SHAPE, &[], &advice);
        expect_assert_error_code_from_msg!(test, message);
    }
}

struct Relation {
    module: &'static str,
    num_airs: usize,
}

impl Relation {
    fn vm() -> Self {
        Self { module: "vm", num_airs: 4 }
    }

    fn pvm() -> Self {
        Self {
            module: "pvm",
            num_airs: miden_air::precompiles::NUM_CHIPLETS,
        }
    }

    /// Guards the live map extents and the unused cells between them.
    fn map_guard_addresses(&self) -> Vec<u32> {
        let positions = stark_constant("PROOF_ORDER_POSITIONS_PTR");
        let ids = stark_constant("PROOF_ORDER_IDS_PTR");
        let positions_end = positions + self.num_airs as u32;
        assert!(positions > 0, "{}: positions table cannot be guarded below zero", self.module);
        assert!(positions_end <= ids, "{}: pos_by_id overlaps id_by_pos", self.module);

        let mut guards = vec![positions - 1];
        guards.extend(positions_end..ids);
        guards.push(ids + self.num_airs as u32);
        guards
    }

    /// Passes four heights on the stack and other counts through memory, preserving sentinels.
    fn source(&self, heights: &[u64], prelude: &str, call: &str) -> String {
        let (import, inputs) = if let [h0, h1, h2, h3] = heights {
            ("", format!("push.{h3}.{h2}.{h1}.{h0}"))
        } else {
            let stores = heights
                .iter()
                .enumerate()
                .map(|(air, height)| {
                    let offset = if air == 0 { String::new() } else { format!(" add.{air}") };
                    format!("push.{height} push.LOG_AIR_TRACE_LENGTHS_PTR{offset} mem_store")
                })
                .collect::<Vec<_>>()
                .join("\n    ");
            ("use {LOG_AIR_TRACE_LENGTHS_PTR} from miden::core::stark::constants", stores)
        };
        let memory_guards = self
            .map_guard_addresses()
            .into_iter()
            .map(|addr| format!("    push.{MAP_MEMORY_SENTINEL} push.{addr} mem_store"))
            .collect::<Vec<_>>()
            .join("\n");
        format!(
            "{import}
{prelude}

begin
{memory_guards}
    push.{s3}.{s2}.{s1}.{s0}
    {inputs}
    {call}
    push.{SENTINEL_PTR} mem_storew_le dropw
end",
            s0 = SENTINELS[0],
            s1 = SENTINELS[1],
            s2 = SENTINELS[2],
            s3 = SENTINELS[3],
        )
    }

    fn check(&self, heights: &[u64]) {
        let prelude = format!("use miden::core::sys::{}::ood_frames", self.module);
        let source = self.source(heights, &prelude, "exec.ood_frames::stage_proof_order_maps");
        self.check_source(heights, source);
    }

    fn check_source(&self, heights: &[u64], source: String) {
        let test = build_test!(source.as_str(), &[]);
        let (output, _) = test.execute_for_output().unwrap_or_else(|err| {
            panic!("{}: the proof-order pass must execute for {heights:?}: {err}", self.module)
        });

        for (i, sentinel) in SENTINELS.iter().enumerate() {
            assert_eq!(
                read_memory_felt(&output, SENTINEL_PTR + i as u32),
                Felt::new_unchecked(*sentinel),
                "{}: the pass disturbed operand-stack slot {i} for heights {heights:?}",
                self.module
            );
        }

        for addr in self.map_guard_addresses() {
            assert_eq!(
                read_memory_felt(&output, addr),
                Felt::new_unchecked(MAP_MEMORY_SENTINEL),
                "{}: the pass wrote outside its maps at address {addr} for heights {heights:?}",
                self.module
            );
        }

        let mut order: Vec<usize> = (0..self.num_airs).collect();
        order.sort_by_key(|&air| (heights[air], air));

        let positions = stark_constant("PROOF_ORDER_POSITIONS_PTR");
        let ids = stark_constant("PROOF_ORDER_IDS_PTR");
        for (position, &air) in order.iter().enumerate() {
            assert_eq!(
                read_memory_felt(&output, positions + air as u32).as_canonical_u64(),
                position as u64,
                "{}: pos_by_id[{air}] is wrong for heights {heights:?}",
                self.module
            );
            assert_eq!(
                read_memory_felt(&output, ids + position as u32).as_canonical_u64(),
                air as u64,
                "{}: id_by_pos[{position}] is wrong for heights {heights:?}",
                self.module
            );
        }
    }
}

/// Covers the four-height stack input, memory inputs and scalar tails for all supported counts.
#[test]
fn generic_renderer_executes_every_supported_count() {
    for num_airs in 2..=MAX_ORDER_AIRS {
        let relation = Relation { module: "generated", num_airs };
        let heights = &GENERIC_HEIGHTS[..num_airs];
        let procedure = render_proof_order_maps(num_airs).expect("supported AIR count").replacen(
            "pub proc ",
            "proc ",
            1,
        );
        let prelude = format!(
            "use {{PROOF_ORDER_POSITIONS_PTR, PROOF_ORDER_IDS_PTR}} from miden::core::stark::constants\n{procedure}"
        );
        let source = relation.source(heights, &prelude, "exec.stage_proof_order_maps");
        relation.check_source(heights, source);
    }
}

/// Every one of the 24 VM orders, induced by distinct heights.
#[test]
fn vm_maps_match_the_stable_sort_for_every_order() {
    let relation = Relation::vm();
    for order in permutations(relation.num_airs) {
        relation.check(&heights_for_order(&order));
    }
}

/// Equal heights carry no proof-order freedom: the instance index breaks every tie, so the pass
/// must resolve ties to instance order and never treat two equal keys as swappable.
#[test]
fn vm_maps_resolve_ties_to_instance_order() {
    let relation = Relation::vm();
    for heights in [
        vec![18u64; 4],
        vec![9u64, 9, 21, 9],
        vec![12u64, 12, 10, 12],
        vec![6u64, 29, 6, 29],
    ] {
        relation.check(&heights);
    }
}

/// The PVM structured sample: identity, reversal, adjacent swaps, each chiplet at either end, and
/// scrambles that move the two composite chiplets past each other.
#[test]
fn pvm_maps_match_the_stable_sort_for_structured_orders() {
    let relation = Relation::pvm();
    for order in structured_orders() {
        relation.check(&pvm_heights_for_order(&order));
    }
}

#[test]
fn pvm_maps_resolve_ties_to_instance_order() {
    let relation = Relation::pvm();
    for heights in [
        vec![18u64; 12],
        vec![9u64, 9, 9, 9, 21, 21, 21, 9, 9, 21, 9, 21],
        vec![14u64, 12, 14, 12, 11, 11, 16, 16, 12, 14, 11, 16],
        vec![1u64, 29, 1, 29, 1, 29, 1, 29, 1, 29, 1, 29],
    ] {
        relation.check(&heights);
    }
}

/// Deterministic pseudo-random height vectors, ties included, so the generated PVM stack
/// choreography is driven by more than the structured sample. The Rust network itself is
/// validated exhaustively in `miden-ace`; this exercises the rendered MASM with the same
/// class of inputs.
#[test]
fn pvm_maps_match_the_stable_sort_for_seeded_random_heights() {
    let relation = Relation::pvm();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        6 + state % 24
    };
    for _ in 0..32 {
        let heights: Vec<u64> = (0..relation.num_airs).map(|_| next()).collect();
        relation.check(&heights);
    }
}

/// The generated pass must be branch-free: a fixed comparator network of `cswap`s, no loops and
/// no conditionals, so its cost and its control flow are independent of the proof order. Both the
/// four-input VM network and the twelve-input PVM network are Batcher's merge exchange, generated
/// by `miden-ace`.
#[test]
fn the_pass_is_a_fixed_comparator_network() {
    for (hook, comparators) in [
        (include_str!("../../asm/sys/vm/ood_frames.masm"), 5),
        (include_str!("../../asm/sys/pvm/ood_frames.masm"), 41),
    ] {
        let start = hook.find("pub proc stage_proof_order_maps").expect("the pass is generated");
        let body = &hook[start..];
        let body = &body[..body.find("\nend").expect("the pass ends")];
        let ops: Vec<_> = body
            .lines()
            .flat_map(|line| line.split('#').next().unwrap_or_default().split_whitespace())
            .collect();
        assert_eq!(
            ops.windows(2).filter(|pair| pair[0] == "u32lt" && pair[1] == "cswap").count(),
            comparators,
            "the pass must apply exactly the generated comparator network"
        );
        assert_eq!(
            ops.iter().filter(|&&op| op == "cswap").count(),
            comparators,
            "every cswap must belong to a generated compare-exchange"
        );
        for forbidden in ["while", "if.", "repeat", "adv_push"] {
            assert!(
                !ops.iter().any(|op| op.starts_with(forbidden)),
                "the pass must not contain an operation starting with `{forbidden}`"
            );
        }
    }
}

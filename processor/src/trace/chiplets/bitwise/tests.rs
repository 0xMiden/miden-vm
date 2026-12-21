use alloc::{vec, vec::Vec};
use core::borrow::Borrow;

use miden_air_definitions::vm::{
    BitwiseOpCols,
    trace::{
        and8_lookup::BYTE_LOOKUP_COUNT_LEN,
        chiplets::bitwise::{BITWISE_AND, BITWISE_XOR, OP_CYCLE_LEN, TRACE_WIDTH},
    },
};
use miden_core::{Felt, field::PrimeCharacteristicRing};

use super::{Bitwise, ChipletTraceFragment};

#[test]
fn bitwise_multiple() {
    let mut bitwise = Bitwise::default();
    assert_eq!(bitwise.trace_len(), 0);

    let a: [u32; 3] = rand::random();
    let b: [u32; 3] = rand::random();
    bitwise.u32and(a[0], b[0]);
    bitwise.u32xor(a[1], b[1]);
    bitwise.u32and(a[2], b[2]);
    assert_eq!(bitwise.trace_len(), 3 * OP_CYCLE_LEN);

    let (trace, and8_counts) = build_trace_with_counts(bitwise);
    assert_eq!(and8_counts.iter().sum::<u64>(), 12);
    check_bitwise_row(&trace, 0, BITWISE_AND, a[0], b[0], a[0] & b[0]);
    check_bitwise_row(&trace, OP_CYCLE_LEN, BITWISE_XOR, a[1], b[1], a[1] ^ b[1]);
    check_bitwise_row(&trace, 2 * OP_CYCLE_LEN, BITWISE_AND, a[2], b[2], a[2] & b[2]);
}

// HELPER FUNCTIONS
// ================================================================================================

fn build_trace_with_counts(bitwise: Bitwise) -> (Vec<Felt>, Vec<u64>) {
    let width = TRACE_WIDTH;
    let mut band = Felt::zero_vec(width * bitwise.trace_len());
    let mut fragment = ChipletTraceFragment::row_major(&mut band, width);
    let mut and8_counts = vec![0; BYTE_LOOKUP_COUNT_LEN];
    bitwise.fill_trace(&mut fragment, &mut and8_counts);

    (band, and8_counts)
}

fn check_bitwise_row(trace: &[Felt], row: usize, op: Felt, a: u32, b: u32, result: u32) {
    let start = row * TRACE_WIDTH;
    let cols: &BitwiseOpCols<Felt> = trace[start..start + TRACE_WIDTH].borrow();
    assert_eq!(cols.op_flag, op);

    let a_bytes = a.to_le_bytes();
    let b_bytes = b.to_le_bytes();
    assert_eq!(cols.a_bytes, a_bytes.map(Felt::from_u8));
    assert_eq!(cols.b_bytes, b_bytes.map(Felt::from_u8));
    assert_eq!(
        cols.and_bytes,
        core::array::from_fn(|idx| Felt::from_u8(a_bytes[idx] & b_bytes[idx]))
    );

    let and = u32_from_bytes(cols.and_bytes);
    let xor = Felt::from_u32(a) + Felt::from_u32(b) - and.double();
    let recomposed = and + op * (xor - and);
    assert_eq!(Felt::from_u32(result), recomposed);
}

fn u32_from_bytes(bytes: [Felt; 4]) -> Felt {
    let bytes = bytes
        .map(|byte| u8::try_from(byte.as_canonical_u64()).expect("test byte should fit in u8"));
    Felt::from_u32(u32::from_le_bytes(bytes))
}

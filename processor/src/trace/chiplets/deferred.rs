//! Deferred accumulator operations in reverse chronological order.

use alloc::vec::Vec;
use core::{borrow::BorrowMut, mem::size_of};

use miden_air_definitions::vm::DeferredCols;
use miden_core::{
    Felt, ONE, Word, ZERO,
    chiplets::hasher::{BLOCK_HI_RANGE, BLOCK_LO_RANGE, CV_RANGE, STATE_WIDTH},
    deferred::{DEFERRED_AND_INIT_CV, TRUE_DIGEST},
};

use super::{ChipletTraceFragment, Hasher, RangeChecker};
use crate::trace::{TraceGenerationError, trace_state::DeferredEvent, utils::split_u32_into_u16};

pub(super) const TRACE_WIDTH: usize = size_of::<DeferredCols<u8>>();

/// Events in execution order, each paired with the high and low limbs of its clock gap.
#[derive(Debug, Default)]
pub(crate) struct Deferred {
    rows: Vec<(DeferredEvent, [u16; 2])>,
    last_clk: u32,
}

impl Deferred {
    pub(super) fn trace_len(&self) -> usize {
        self.rows.len()
    }

    /// A clear restores the initial root.
    pub(crate) fn root(&self) -> Word {
        match self.rows.last() {
            Some((DeferredEvent::Log { root, .. }, _)) => *root,
            _ => TRUE_DIGEST,
        }
    }

    /// Records an event and registers each log directly with the packed Eidos compression table.
    pub(crate) fn record(
        &mut self,
        event: DeferredEvent,
        hasher: &mut Hasher,
    ) -> Result<(), TraceGenerationError> {
        let (DeferredEvent::Log { clk, .. } | DeferredEvent::Clear { clk }) = event;
        let gap = clk
            .as_u32()
            .checked_sub(self.last_clk)
            .and_then(|delta| delta.checked_sub(1))
            .ok_or(TraceGenerationError::InvalidReplay("unordered deferred clocks"))?;

        if let DeferredEvent::Log { statement, .. } = event {
            let mut state = [ZERO; STATE_WIDTH];
            state[BLOCK_LO_RANGE].copy_from_slice(self.root().as_elements());
            state[BLOCK_HI_RANGE].copy_from_slice(statement.as_elements());
            state[CV_RANGE].copy_from_slice(DEFERRED_AND_INIT_CV.as_elements());
            hasher.record_packed_compression(&state);
        }

        let (hi, lo) = split_u32_into_u16(gap.into());
        self.rows.push((event, [hi, lo]));
        self.last_clk = clk.as_u32();
        Ok(())
    }

    pub(super) fn append_range_checks(&self, range: &mut RangeChecker) {
        for (_, limbs) in &self.rows {
            range.add_range_checks(limbs);
        }
    }

    pub(super) fn fill_trace(self, trace: &mut ChipletTraceFragment) {
        debug_assert_eq!(self.trace_len(), trace.len(), "inconsistent trace lengths");
        debug_assert_eq!(trace.width(), TRACE_WIDTH, "inconsistent trace widths");

        for (row, (event, [hi, _])) in self.rows.into_iter().rev().enumerate() {
            let mut payload = [ZERO; TRACE_WIDTH];
            let cols: &mut DeferredCols<Felt> = payload.as_mut_slice().borrow_mut();
            cols.delta_hi = Felt::from_u16(hi);
            match event {
                DeferredEvent::Log { clk, statement, root } => {
                    cols.is_log = ONE;
                    cols.clk = clk.into();
                    cols.statement = statement.into_elements();
                    cols.root = root.into_elements();
                },
                DeferredEvent::Clear { clk } => {
                    cols.is_clear = ONE;
                    cols.clk = clk.into();
                },
            }
            trace.copy_rows_into(row, &payload);
        }
    }
}

#[test]
fn deferred_gap_crosses_the_u16_boundary() {
    use core::borrow::Borrow;

    // Sparse clocks yield gaps of 65535 and 65536 without building 131073 Core rows.
    let mut deferred = Deferred::default();
    let mut hasher = Hasher::default();
    for clk in [65536u32, 131073] {
        deferred.record(DeferredEvent::Clear { clk: clk.into() }, &mut hasher).unwrap();
    }
    let mut checks = RangeChecker::new();
    deferred.append_range_checks(&mut checks);
    assert_eq!(checks.count(0), 2);
    assert_eq!(checks.count(1), 1);
    assert_eq!(checks.count(u16::MAX), 1);

    let mut rows = [[ZERO; TRACE_WIDTH]; 2];
    deferred.fill_trace(&mut ChipletTraceFragment::row_major(rows.as_flattened_mut(), TRACE_WIDTH));
    for (row, hi) in rows.iter().zip([ONE, ZERO]) {
        let cols: &DeferredCols<Felt> = row.as_slice().borrow();
        assert_eq!(cols.delta_hi, hi);
    }
}

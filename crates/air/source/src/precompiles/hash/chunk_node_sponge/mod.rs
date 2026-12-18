//! Composite AIR sharing idle sponge cells with chunk and Keccak-node records.
//!
//! Each period reserves one slot for a Keccak-256 node and seven slots for chunks. A FIPS 202
//! invocation binds its input and output chunks to the claim on its first row. The output
//! columns check the bytes from the padded absorption block and any subsequent squeeze blocks.

pub mod fips202;

use alloc::{borrow::Cow, vec::Vec};

use miden_core::{Felt, field::QuadFelt, utils::RowMajorMatrix};
use miden_stark::{
    air::{BaseAir, LiftedAir, LiftedAirBuilder},
    lookup::{ConstraintLookupBuilder, LookupAir, LookupBuilder},
};
use miden_utils_sync::LazyLock;
use p3_field::Algebra;

use crate::precompiles::{
    hash::{
        chunk_node,
        keccak::{
            output,
            sponge::{self, sponge_program},
        },
    },
    logup::{NUM_LOGUP_VALUES, NUM_RANDOMNESS},
    relations::{MAX_MESSAGE_WIDTH, NUM_BUS_IDS},
};

/// First main-trace column of the sponge layout.
pub const SPONGE_COL_OFFSET: usize = 0;

pub const NUM_MAIN_COLS: usize = fips202::COL_OFFSET + fips202::NUM_MAIN_COLS;
pub const NUM_AUX_COLS: usize =
    chunk_node::NUM_AUX_COLS + sponge::NUM_AUX_COLS + output::NUM_AUX_COLS + fips202::NUM_AUX_COLS;

const fn column_shape() -> [usize; NUM_AUX_COLS] {
    let mut shape = [0usize; NUM_AUX_COLS];
    let groups: &[&[usize]] = &[
        &chunk_node::COLUMN_SHAPE,
        &sponge::COLUMN_SHAPE,
        &output::COLUMN_SHAPE,
        &fips202::COLUMN_SHAPE,
    ];
    let mut i = 0;
    let mut offset = 0;
    while i < groups.len() {
        let mut j = 0;
        while j < groups[i].len() {
            shape[offset] = groups[i][j];
            j += 1;
            offset += 1;
        }
        i += 1;
    }
    shape
}
const COLUMN_SHAPE: [usize; NUM_AUX_COLS] = column_shape();

#[derive(Debug, Default, Clone, Copy)]
pub struct ChunkNodeSpongeAir;

static PERIODIC_COLUMNS: LazyLock<Vec<Vec<Felt>>> = LazyLock::new(|| {
    let mut columns = Vec::from(sponge_program());
    columns.extend(chunk_node::periodic_columns());
    columns
});

impl BaseAir<Felt> for ChunkNodeSpongeAir {
    fn width(&self) -> usize {
        NUM_MAIN_COLS
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Felt>]> {
        Cow::Borrowed(PERIODIC_COLUMNS.as_slice())
    }
}

impl LiftedAir<Felt, QuadFelt> for ChunkNodeSpongeAir {
    type EvalData<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn max_periodic_length(&self) -> usize {
        sponge::SPONGE_PERIOD
    }

    fn num_randomness(&self) -> usize {
        NUM_RANDOMNESS
    }

    fn aux_width(&self) -> usize {
        NUM_AUX_COLS
    }

    fn num_aux_values(&self) -> usize {
        NUM_LOGUP_VALUES
    }

    fn build_aux_trace(
        &self,
        main: &RowMajorMatrix<Felt>,
        _air_inputs: &[Felt],
        _aux_inputs: &[Felt],
        challenges: &[QuadFelt],
    ) -> (RowMajorMatrix<QuadFelt>, Vec<QuadFelt>) {
        miden_stark::lookup::build_logup_aux_trace(&ChunkNodeSpongeAir, main, challenges)
    }

    fn eval<AB: LiftedAirBuilder<F = Felt>>(&self, builder: &mut AB, _data: &()) {
        chunk_node::eval_main(builder);
        sponge::eval_main_with_shared_capacity(builder, SPONGE_COL_OFFSET);
        output::eval_main(builder, fips202::OUTPUT_OFFSET, SPONGE_COL_OFFSET);
        fips202::eval_main(builder);

        let mut lb = ConstraintLookupBuilder::new(builder, self);
        <Self as LookupAir<_>>::eval(self, &mut lb);
        lb.finish();
    }
}

impl<LB> LookupAir<LB> for ChunkNodeSpongeAir
where
    LB: LookupBuilder<F = Felt>,
{
    fn column_shape(&self) -> &[usize] {
        &COLUMN_SHAPE
    }

    fn max_message_width(&self) -> usize {
        MAX_MESSAGE_WIDTH
    }

    fn num_bus_ids(&self) -> usize {
        NUM_BUS_IDS
    }

    fn eval(&self, builder: &mut LB) {
        chunk_node::eval_lookups(builder);
        sponge::eval_lookups(builder, SPONGE_COL_OFFSET);
        output::eval_lookups(builder, fips202::OUTPUT_OFFSET, SPONGE_COL_OFFSET);
        fips202::eval_lookups(builder);
    }
}

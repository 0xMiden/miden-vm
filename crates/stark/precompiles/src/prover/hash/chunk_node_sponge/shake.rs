//! SHAKE256 claim records and their placement in the shared chunk and sponge tables.

use alloc::vec::Vec;

use miden_air_definitions::precompiles::hash::chunk_node_sponge::shake as layout;
use miden_core::{
    Felt,
    deferred::{DataChunk, PrecompileError},
};
use miden_precompiles::{
    fips202::{decode_shake256, shake256, shake256_frame},
    n_chunks,
};

use crate::prover::{
    hash::{
        chunk::trace::ChunkRequires,
        keccak::{
            round::RoundRequires,
            sponge::trace::{Invocation, SpongeRequires, shake256_permutations},
        },
    },
    primitives::byte_pair_lut::{BytePairLutRequires, BytePairOp},
    relations::ProvideMult,
    transcript::eidos::{
        digest::EidosDigest,
        trace::{AbsorptionSpan, EidosRequires},
    },
};

#[derive(Debug)]
pub(crate) struct Shake256 {
    input: Vec<u8>,
    output_len: u32,
    chunks: Vec<DataChunk>,
    span: AbsorptionSpan,
    pub(crate) digest: EidosDigest,
    pub(crate) consumers: ProvideMult,
}

impl Shake256 {
    pub(crate) fn from_claim(
        input_len: u32,
        output_len: u32,
        chunks: &[DataChunk],
        eidos: &mut EidosRequires,
    ) -> Result<Self, PrecompileError> {
        let (input, expected) = decode_shake256(input_len, output_len, chunks)?;
        if shake256(&input, expected.len()) != expected {
            return Err(PrecompileError::AssertionFailed);
        }

        let absorption = eidos.require_absorption(
            shake256_frame(input_len, output_len),
            chunks.iter().map(|&[a, b, c, d, e, f, g, h]| ([a, b, c, d], [e, f, g, h])),
        );
        eidos.require_digest(absorption.digest);
        Ok(Self {
            input,
            output_len,
            chunks: chunks.to_vec(),
            span: absorption.span,
            digest: absorption.digest,
            consumers: 0,
        })
    }

    pub(crate) fn permutations(&self) -> usize {
        shake256_permutations(self.input.len() as u32, self.output_len) as usize
    }

    pub(crate) fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    pub(crate) fn allocate(
        self,
        chunk: &mut ChunkRequires,
        sponge: &mut SpongeRequires,
        round: &mut RoundRequires,
        bpl: &mut BytePairLutRequires,
    ) -> ShakeRow {
        let chunk_count =
            u32::try_from(self.chunks.len()).expect("chunk count fits in the address space");
        let chunk_head = chunk.append(self.chunks, self.span);
        let input_len = self.input.len() as u32;
        let sponge_head = sponge.require_shake(
            Invocation { input: self.input },
            chunk_head,
            self.output_len,
            round,
            bpl,
        );
        let mut cells = [Felt::ZERO; layout::NUM_MAIN_COLS];
        cells[layout::COL_ACTIVE] = Felt::ONE;
        cells[layout::COL_MULT] = Felt::from(self.consumers);
        cells[layout::COL_DIGEST..layout::COL_DIGEST + 4].copy_from_slice(&self.digest.as_array());
        for (len, rem_col) in
            [(input_len, layout::COL_INPUT_REM), (self.output_len, layout::COL_OUTPUT_REM)]
        {
            let count = n_chunks(len).get();
            let remainder = (len.saturating_sub(1) % 32) as u8;
            cells[rem_col] = Felt::from(remainder);
            bpl.require_range16((count - 1) as u16);
            bpl.require(BytePairOp::Xor, remainder, 31 - remainder);
        }
        ShakeRow {
            index: sponge_head.seq() as usize,
            chunk_head: chunk_head.seq(),
            chunk_count,
            eidos_head: self.span.head().as_u32(),
            cells,
        }
    }
}

pub(crate) struct ShakeRow {
    pub(crate) index: usize,
    pub(crate) chunk_head: u32,
    pub(crate) chunk_count: u32,
    pub(crate) eidos_head: u32,
    pub(crate) cells: [Felt; layout::NUM_MAIN_COLS],
}

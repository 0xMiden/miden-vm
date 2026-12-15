//! FIPS 202 claim records and their placement in the shared chunk and sponge tables.

use alloc::vec::Vec;

use miden_air_definitions::precompiles::hash::chunk_node_sponge::fips202 as layout;
use miden_core::{
    Felt,
    deferred::{DataChunk, PrecompileError},
};
use miden_precompiles::{fips202::Fips202Request, n_chunks};

use crate::prover::{
    hash::{
        chunk::trace::ChunkRequires,
        keccak::{
            round::RoundRequires,
            sponge::trace::{Invocation, SpongeRequires, fips202_permutations},
        },
    },
    primitives::byte_pair_lut::{BytePairLutRequires, BytePairOp},
    relations::ProvideMult,
    transcript::eidos::{
        digest::EidosDigest,
        trace::{AbsorptionSpan, EidosRequires},
    },
};

/// A verified payload awaiting its place on the chunk tape. The sponge absorbs the unpadded
/// input, while the Eidos commitment covers both padded segments.
#[derive(Debug)]
pub(crate) struct Fips202Claim {
    input: Vec<u8>,
    request: Fips202Request,
    chunks: Vec<DataChunk>,
    span: AbsorptionSpan,
    pub(crate) digest: EidosDigest,
    pub(crate) consumers: ProvideMult,
}

impl Fips202Claim {
    pub(crate) fn from_claim(
        request: Fips202Request,
        chunks: &[DataChunk],
        eidos: &mut EidosRequires,
    ) -> Result<Self, PrecompileError> {
        let input = request.verify(chunks)?;
        let absorption = eidos.require_absorption(
            request.frame(),
            chunks.iter().map(|&[a, b, c, d, e, f, g, h]| ([a, b, c, d], [e, f, g, h])),
        );
        eidos.require_digest(absorption.digest);
        Ok(Self {
            input,
            request,
            chunks: chunks.to_vec(),
            span: absorption.span,
            digest: absorption.digest,
            consumers: 0,
        })
    }

    pub(crate) fn permutations(&self) -> usize {
        fips202_permutations(self.request) as usize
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
    ) -> Fips202Row {
        let chunk_count =
            u32::try_from(self.chunks.len()).expect("chunk count fits in the address space");
        let chunk_head = chunk.append(self.chunks, self.span);
        let input_len = self.input.len() as u32;
        let sponge_head = sponge.require_fips202(
            Invocation { input: self.input },
            chunk_head,
            self.request,
            round,
            bpl,
        );
        let mut cells = [Felt::ZERO; layout::NUM_MAIN_COLS];
        cells[layout::COL_MULT] = Felt::from(self.consumers);
        cells[layout::COL_DIGEST..layout::COL_DIGEST + 4].copy_from_slice(&self.digest.as_array());
        // The AIR counts full chunks before the last one and the last byte's offset within
        // that chunk. An empty segment still occupies one chunk and uses offset zero.
        for (len, rem_col) in [
            (input_len, layout::COL_INPUT_REM),
            (self.request.output_len(), layout::COL_OUTPUT_REM),
        ] {
            let count = n_chunks(len).get();
            let remainder = (len.saturating_sub(1) % 32) as u8;
            cells[rem_col] = Felt::from(remainder);
            bpl.require_range16((count - 1) as u16);
            bpl.require(BytePairOp::Xor, remainder, 31 - remainder);
        }
        Fips202Row {
            index: sponge_head.seq() as usize,
            chunk_head: chunk_head.seq(),
            chunk_count,
            eidos_head: self.span.head().as_u32(),
            cells,
        }
    }
}

pub(crate) struct Fips202Row {
    pub(crate) index: usize,
    pub(crate) chunk_head: u32,
    pub(crate) chunk_count: u32,
    pub(crate) eidos_head: u32,
    pub(crate) cells: [Felt; layout::NUM_MAIN_COLS],
}

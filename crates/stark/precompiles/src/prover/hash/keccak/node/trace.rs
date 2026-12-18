//! Trace generation for Keccak-256 assertions.
//!
//! [`KeccakNodeRequires::require`] looks up each request by its Keccak-256 digest. Repeated
//! requests increase the existing row's consumer count. For a new digest, the sponge supplies
//! the input commitment and the starting indices of the chunk and sponge traces. Two further
//! Eidos compressions commit to the digest chunk and then to the assertion.

use alloc::{collections::BTreeMap, vec, vec::Vec};

use miden_core::{
    Felt,
    deferred::{Digest, Node},
    field::Field,
    utils::RowMajorMatrix,
};
use miden_precompiles::Keccak256Precompile;

use crate::prover::{
    hash::{
        chunk::trace::{ChunkRequires, ChunkSeqId},
        keccak::{
            digest::KeccakDigest,
            node::{MAX_SPONGE_PERMS, NUM_HASH, NUM_MAIN_COLS, SPONGE_RATE_BYTES},
            round::RoundRequires,
            sponge::trace::{
                Invocation as SpongeInvocation, SpongeRequires, SpongeSeqId, keccak_oracle,
            },
        },
    },
    primitives::byte_pair_lut::{BytePairLutRequires, BytePairOp},
    relations::ProvideMult,
    transcript::eidos::{
        digest::EidosDigest,
        trace::{AbsorptionId, EidosRequires},
    },
};

/// Inputs to one Keccak-256 node row. The sponge supplies the digest lanes and the
/// chunk trace supplies the Eidos commitment to the input.
#[derive(Debug, Clone)]
pub struct KeccakNodeInvocation {
    /// Message byte length.
    pub len_bytes: u32,
    /// The 4-lane Keccak-256 digest, laid out as
    /// `[lo_0, hi_0, lo_1, hi_1, lo_2, hi_2, lo_3, hi_3]` (lane `j` =
    /// `(d[2j], d[2j+1])` as u32 halves on Memory64).
    pub d: [u32; 8],
    /// The chunk chain's terminal Eidos digest, read from `EidosOut` at the chain end.
    pub h_input_chunks: [Felt; 4],
    /// First input chunk. [`ChunkSeqId::ptr`] converts its index to the first 64-bit lane.
    pub chunk_seq_id_head: ChunkSeqId,
    /// Eidos cycle at the head of the chunks-absorption chain.
    pub absorption_id_chunks: AbsorptionId,
    /// Eidos compression that hashes the digest as one chunk.
    pub absorption_id_digest_chunks: AbsorptionId,
    /// Eidos compression that binds both chunk digests to the assertion frame.
    pub absorption_id_keccak: AbsorptionId,
    /// First sponge row for this invocation.
    pub sponge_seq_id_head: SpongeSeqId,
    /// Number of uses of the truth binding for this assertion.
    pub out_mult: ProvideMult,
}

impl KeccakNodeInvocation {
    /// Includes the permutation that absorbs the padding, even for a block-aligned input.
    pub fn n_sponge_perms(&self) -> u64 {
        u64::from(self.len_bytes / SPONGE_RATE_BYTES) + 1
    }

    /// Chunks in this invocation's chain = `max(1, ceil(len_bytes / 32))`.
    /// Empty input still carries one canonical zero chunk so the
    /// `H_input_chunks` tail read at `absorption_id_chunks + n_chunks − 1`
    /// stays in range (= `absorption_id_chunks`).
    pub fn n_chunks(&self) -> u64 {
        u64::from(self.len_bytes).div_ceil(Node::PACKED_BYTES_PER_CHUNK as u64).max(1)
    }
}

/// Writes one row per distinct digest. Inactive rows have zero multiplicity and make
/// no lookups.
pub fn generate_trace(requires: KeccakNodeRequires) -> RowMajorMatrix<Felt> {
    let height = requires
        .trace_height()
        .expect("keccak-node trace height exceeds the host power-of-two range");
    let mut trace = Vec::with_capacity(height * NUM_MAIN_COLS);

    for rec in &requires.records {
        push_row(&mut trace, &rec.invocation);
    }
    trace.resize(height * NUM_MAIN_COLS, Felt::ZERO);

    RowMajorMatrix::new(trace, NUM_MAIN_COLS)
}

/// Generates a trace from explicit invocations for standalone keccak-node tests. The local AIR
/// constraints do not depend on which higher-level component supplied the digest bytes.
#[cfg(test)]
pub(crate) fn generate_trace_from_invocations(
    invocations: &[KeccakNodeInvocation],
) -> RowMajorMatrix<Felt> {
    let height = invocations.len().next_power_of_two().max(2);
    let mut trace = Vec::with_capacity(height * NUM_MAIN_COLS);

    for inv in invocations {
        push_row(&mut trace, inv);
    }

    trace.resize(height * NUM_MAIN_COLS, Felt::ZERO);
    RowMajorMatrix::new(trace, NUM_MAIN_COLS)
}

/// Appends one invocation's row, including its digest-chunk and assertion hashes.
fn push_row(trace: &mut Vec<Felt>, inv: &KeccakNodeInvocation) {
    let len_bytes = Felt::from(inv.len_bytes);
    let d_felts: [Felt; 8] = inv.d.map(Felt::from);
    let h_digest_chunks = Node::chunks(vec![d_felts])
        .expect("Keccak digest chunks are non-empty")
        .digest()
        .into_elements();
    let h_keccak = Keccak256Precompile::assert_node(
        inv.len_bytes,
        Digest::new(inv.h_input_chunks),
        Digest::new(h_digest_chunks),
    )
    .digest()
    .into_elements();

    trace.extend([
        Felt::ONE,
        Felt::from(inv.sponge_seq_id_head.seq()),
        Felt::new(inv.n_sponge_perms()).expect("n_sponge_perms fits"),
        Felt::from(inv.chunk_seq_id_head.seq()),
        Felt::new(inv.n_chunks()).expect("n_chunks fits"),
        Felt::from(inv.absorption_id_chunks.as_u32()),
        len_bytes,
        Felt::from(inv.absorption_id_digest_chunks.as_u32()),
        Felt::from(inv.absorption_id_keccak.as_u32()),
    ]);
    trace.extend(d_felts);
    trace.extend(inv.h_input_chunks);
    trace.extend(h_digest_chunks);
    trace.extend(h_keccak);
    trace.extend([Felt::from(inv.out_mult)]);
    let remainder = inv.len_bytes.saturating_sub(1) % 32;
    trace.push(Felt::from(remainder));
    trace.push(Felt::new(inv.n_chunks()).expect("n_chunks fits").inverse());
}

// REQUIRES ACCUMULATOR
// ================================================================================================

/// Keccak-256 digest, Eidos commitment to the assertion and row providing its truth binding.
#[derive(Debug, Clone)]
pub struct KeccakNodeOutput {
    pub keccak_digest: KeccakDigest,
    pub h_keccak: EidosDigest,
    pub node_row: u32,
}

#[derive(Debug, Clone)]
struct NodeRecord {
    invocation: KeccakNodeInvocation,
    h_keccak: EidosDigest,
}

/// Records one node and one sponge invocation per distinct Keccak-256 digest.
#[derive(Debug, Clone, Default)]
pub struct KeccakNodeRequires {
    records: Vec<NodeRecord>,
    by_keccak: BTreeMap<KeccakDigest, usize>,
    next_row: u32,
}

impl KeccakNodeRequires {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn trace_height(&self) -> Option<usize> {
        (self.total_rows() as usize)
            .checked_next_power_of_two()
            .map(|height| height.max(2))
    }

    /// Count additional uses of an already registered claim without repeating its hashing work.
    pub(crate) fn add_consumers(&mut self, row: u32, consumers: ProvideMult) {
        let invocation = &mut self.records[row as usize].invocation;
        invocation.out_mult = invocation
            .out_mult
            .checked_add(consumers)
            .expect("too many Keccak claim consumers");
    }

    /// Records a Keccak-256 assertion. For empty input the sponge absorbs only the padding,
    /// while the Eidos input commitment covers one zero chunk.
    pub fn require(
        &mut self,
        input: &[u8],
        sponge_req: &mut SpongeRequires,
        chunk_req: &mut ChunkRequires,
        round_req: &mut RoundRequires,
        bpl_req: &mut BytePairLutRequires,
        eidos: &mut EidosRequires,
    ) -> KeccakNodeOutput {
        let len_bytes = u32::try_from(input.len()).expect("len_bytes fits in u32");
        let keccak_digest = keccak_oracle(input);

        if let Some(&idx) = self.by_keccak.get(&keccak_digest) {
            let rec = &mut self.records[idx];
            rec.invocation.out_mult =
                rec.invocation.out_mult.checked_add(1).expect("too many Keccak claim consumers");
            return KeccakNodeOutput {
                keccak_digest,
                h_keccak: rec.h_keccak,
                node_row: idx as u32,
            };
        }

        let remainder = len_bytes.saturating_sub(1) % 32;
        bpl_req.require(BytePairOp::Xor, remainder as u8, (31 - remainder) as u8);

        let full_blocks = len_bytes / SPONGE_RATE_BYTES;
        assert!(
            full_blocks < MAX_SPONGE_PERMS,
            "a Keccak input must span at most {MAX_SPONGE_PERMS} sponge permutations"
        );
        let last_block_remainder = len_bytes % SPONGE_RATE_BYTES;
        bpl_req.require_range16(full_blocks as u16);
        bpl_req.require_range16(last_block_remainder as u16);
        bpl_req.require_range16((SPONGE_RATE_BYTES - 1 - last_block_remainder) as u16);

        let sponge_inv = SpongeInvocation { input: input.to_vec() };
        let sponge_out = sponge_req.require(&sponge_inv, chunk_req, round_req, bpl_req, eidos);
        debug_assert_eq!(sponge_out.keccak_digest, keccak_digest);

        // The node reads the digest at the final compression of the input chain.
        let h_input_chunks_digest = sponge_out.chunk_content_digest;
        let h_input_chunks: [Felt; NUM_HASH] = h_input_chunks_digest.as_array();
        let _ = eidos.require_digest(h_input_chunks_digest);

        // Hash the four Keccak-256 digest lanes as one chunk without allocating a chunk row.
        let d_felts = sponge_out.keccak_digest.to_felts();
        let digest_block_lo: [Felt; 4] = d_felts[0..4].try_into().expect("block-low slice");
        let digest_block_hi: [Felt; 4] = d_felts[4..8].try_into().expect("block-high slice");
        let digest_chunks_out = eidos.require_one_shot(
            miden_core::deferred::deferred_chunks_frame(1),
            digest_block_lo,
            digest_block_hi,
        );
        let h_digest_chunks = digest_chunks_out.digest;
        // Consume the terminal EidosOut value at absorption_id_digest_chunks.
        let _ = eidos.require_digest(h_digest_chunks);

        // H_keccak is the framed Eidos hash of H_input_chunks || H_digest_chunks under the
        // Keccak-assertion frame.
        let keccak_out = eidos.require_one_shot(
            Keccak256Precompile::assert_frame(len_bytes),
            h_input_chunks,
            h_digest_chunks.as_array(),
        );
        let h_keccak = keccak_out.digest;
        // Consume the terminal EidosOut value at absorption_id_keccak.
        let _ = eidos.require_digest(h_keccak);

        let invocation = KeccakNodeInvocation {
            len_bytes,
            d: sponge_out.keccak_digest.to_u32s(),
            h_input_chunks,
            chunk_seq_id_head: sponge_out.chunk_head,
            absorption_id_chunks: sponge_out.chunk_content_absorption_span.head(),
            absorption_id_digest_chunks: digest_chunks_out.head(),
            absorption_id_keccak: keccak_out.head(),
            sponge_seq_id_head: sponge_out.sponge_head,
            out_mult: 1,
        };

        let node_row = self.next_row;
        self.next_row += 1;
        let idx = self.records.len();
        self.records.push(NodeRecord { invocation, h_keccak });
        self.by_keccak.insert(keccak_digest, idx);

        KeccakNodeOutput { keccak_digest, h_keccak, node_row }
    }

    /// Total rows laid (= active rows in the keccak-node main trace).
    pub fn total_rows(&self) -> u32 {
        self.next_row
    }
}

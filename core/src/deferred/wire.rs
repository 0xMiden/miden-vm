//! Portable singleton deferred witnesses and their versioned encoding.
//!
//! The versioned encoding stores data chunks, joins, and ordered child-reference pairs. Wire
//! index zero is implicit TRUE; stored entries have indices starting at one. Canonical witnesses
//! reference earlier entries and end with the selected root. Decoding checks bounded transport
//! syntax; [`PrecompileWitness::prepare`] establishes graph integrity and admission.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    sync::Arc,
    vec::Vec,
};
use core::fmt;

use miden_crypto::hash::eidos::{EidosDomain, EidosFrame};

use super::{
    DEFERRED_AND_FRAME, DataChunk, DeferredError, DeferredState, Digest,
    MAX_DEFERRED_WIRE_ELEMENTS, Node, NodeType, PrecompileError, PrecompileLimits,
    PrecompileRegistry, PrecompileWork, TRUE_DIGEST,
};
use crate::{
    Felt, Word, ZERO,
    program::domain::DeferredChunksDomain,
    serde::{
        BudgetedReader, ByteReader, ByteWriter, Deserializable, DeserializationError, Serializable,
        SliceReader, validate_bounded_len,
    },
};

// CONSTANTS
// ================================================================================================

/// Reserved index for the always-known [`super::TRUE_DIGEST`] / [`super::Node::TRUE`] node.
const TRUE_INDEX: u32 = 0;

const MAX_WIRE_ENTRIES: usize = MAX_DEFERRED_WIRE_ELEMENTS / EidosFrame::FELT_LEN;

fn reserve_wire_elements(
    remaining_elements: &mut usize,
    requested_elements: usize,
) -> Result<(), DeserializationError> {
    *remaining_elements = remaining_elements.checked_sub(requested_elements).ok_or_else(|| {
        DeserializationError::InvalidValue(format!(
            "deferred wire exceeds the {MAX_DEFERRED_WIRE_ELEMENTS} element limit"
        ))
    })?;
    Ok(())
}

fn reserve_wire_payload(
    remaining_elements: &mut usize,
    payload_count: usize,
) -> Result<(), DeserializationError> {
    let payload_elements =
        payload_count.checked_mul(Node::DATA_CHUNK_FELT_LEN).ok_or_else(|| {
            DeserializationError::InvalidValue("deferred wire element count overflow".into())
        })?;
    reserve_wire_elements(remaining_elements, payload_elements)
}

// WIRE ENTRY
// ================================================================================================

/// One untrusted deferred DAG wire entry.
///
/// Wire index 0 is implicit TRUE. `entries[i]` has wire index `i + 1`. Preparation requires
/// structural children to reference `TRUE_INDEX` or an earlier entry. Pair-list pairs store
/// structural child references in payload order.
///
/// `Debug` shows frames, child references and data chunk counts. It omits the contents of
/// data chunks, which can include private hash inputs.
#[derive(Clone, PartialEq, Eq)]
pub enum WireEntry {
    /// Raw data payload interpreted by the frame's precompile.
    ///
    /// The payload requires at least one chunk. A frame's precompile may assign value semantics to
    /// a one-chunk payload, but the wire shape itself does not.
    Data {
        frame: EidosFrame,
        chunks: Vec<DataChunk>,
    },
    /// Two child references resolved against `TRUE_INDEX` or earlier wire indices.
    Join { frame: EidosFrame, lhs: u32, rhs: u32 },
    /// Raw structural child-reference pairs, with at least one pair.
    PairList {
        frame: EidosFrame,
        pairs: Vec<(u32, u32)>,
    },
}

impl fmt::Debug for WireEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Data { frame, chunks } => f
                .debug_struct("Data")
                .field("frame", frame)
                .field("chunks", &format_args!("[..; {}]", chunks.len()))
                .finish(),
            Self::Join { frame, lhs, rhs } => f
                .debug_struct("Join")
                .field("frame", frame)
                .field("lhs", lhs)
                .field("rhs", rhs)
                .finish(),
            Self::PairList { frame, pairs } => {
                f.debug_struct("PairList").field("frame", frame).field("pairs", pairs).finish()
            },
        }
    }
}

impl WireEntry {
    // An empty Data/PairList is transport-valid but rejected during preparation.
    fn min_serialized_size() -> usize {
        1 + Word::min_serialized_size() + usize::min_serialized_size()
    }
}

// PORTABLE WITNESS
// ================================================================================================

/// Bounded, untrusted portable entries for one deferred execution obligation.
///
/// Construction and decoding check transport syntax and allocation bounds. Call [`Self::prepare`]
/// before native or STARK-backed evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(feature = "arbitrary", test),
    miden_test_serialization_macros::serialization_test
)]
pub struct PrecompileWitness {
    entries: Vec<WireEntry>,
}

impl PrecompileWitness {
    /// Version of the standalone singleton witness encoding. Other versions are rejected.
    pub const WIRE_VERSION: u8 = 2;

    /// Creates bounded portable entries without hashing or validating their graph.
    pub fn from_entries(entries: Vec<WireEntry>) -> Result<Self, IntegrityError> {
        let wire = Self { entries };
        wire.validate_element_limit()?;
        Ok(wire)
    }

    /// Validates and admits this graph under `registry` and `verification_limits`.
    ///
    /// Consumes the entries, checks registry tags, payload shapes, backward references, and
    /// canonical child-first order, and rejects duplicate commitments and unreachable entries.
    /// Each node's declared work is charged before computing its commitment, which is hashed once.
    /// The final entry establishes the non-TRUE root exposed by [`PreparedWitness::root`]; callers
    /// must bind that root to the authenticated execution root before accepting the result as
    /// evidence for that execution.
    /// Preparation does not evaluate precompile semantics or establish assertion truth.
    ///
    /// Callers retaining the portable witness must clone it explicitly.
    pub fn prepare(
        self,
        registry: Arc<PrecompileRegistry>,
        verification_limits: &PrecompileLimits,
    ) -> Result<PreparedWitness, PreparationError> {
        if self.entries.is_empty() {
            return Err(IntegrityError::InvalidStructure.into());
        }
        let mut indices = BTreeMap::new();
        let mut nodes: Vec<PreparedNode> = Vec::with_capacity(self.entries.len());
        let mut work = PrecompileWork::default();
        indices.insert(TRUE_DIGEST, 0);

        for entry in self.entries {
            let child = |index: u32| match index {
                TRUE_INDEX => Ok(TRUE_DIGEST),
                index => nodes
                    .get(index as usize - 1)
                    .map(PreparedNode::digest)
                    .ok_or(IntegrityError::InvalidStructure),
            };
            let node = match entry {
                WireEntry::Data { frame, chunks } => {
                    if frame.domain() == DeferredChunksDomain::TAG {
                        if Node::chunks_frame_for_len(chunks.len())
                            .map_err(|_| IntegrityError::InvalidStructure)?
                            != frame
                        {
                            return Err(IntegrityError::InvalidStructure.into());
                        }
                        Node::chunks(chunks)
                    } else {
                        Node::try_data(frame, chunks)
                    }
                },
                WireEntry::Join { frame, lhs, rhs } => {
                    let (lhs, rhs) = (child(lhs)?, child(rhs)?);
                    if frame == DEFERRED_AND_FRAME {
                        Ok(Node::and(lhs, rhs))
                    } else {
                        Node::join(frame, lhs, rhs)
                    }
                },
                WireEntry::PairList { frame, pairs } => {
                    let pairs = pairs
                        .into_iter()
                        .map(|(lhs, rhs)| Ok((child(lhs)?, child(rhs)?)))
                        .collect::<Result<Vec<_>, IntegrityError>>()?;
                    Node::try_pair_list(frame, pairs)
                },
            }
            .map_err(|_| IntegrityError::InvalidStructure)?;

            registry.validate_node(&node)?;
            work.charge_node(&node, &registry, verification_limits)?;
            let prepared = PreparedNode::new(node);
            let digest = prepared.digest();
            if indices.insert(digest, nodes.len() + 1).is_some() {
                return Err(IntegrityError::InvalidStructure.into());
            }
            nodes.push(prepared);
        }

        Self::validate_canonical_order(&nodes, &indices)?;
        let root = nodes.last().expect("the witness is nonempty").digest();
        if root == TRUE_DIGEST {
            return Err(IntegrityError::InvalidStructure.into());
        }

        Ok(PreparedWitness { registry, nodes, root, work })
    }

    /// Returns the bounded, untrusted wire entries.
    ///
    /// Slice entry `entries[i]` has wire index `i + 1`. Wire index zero denotes implicit TRUE
    /// and has no entry in this slice.
    pub fn entries(&self) -> &[WireEntry] {
        &self.entries
    }

    fn validate_canonical_order(
        nodes: &[PreparedNode],
        indices: &BTreeMap<Digest, usize>,
    ) -> Result<(), IntegrityError> {
        // The same left-to-right DFS used by the exporter must emit exactly the supplied stream.
        // Backward references make this iterative traversal acyclic, including for shared graphs.
        // Wire index 0 denotes implicit TRUE; stored nodes have indices 1..=nodes.len().
        // Track visits by wire index, leaving seen[0] unused.
        let mut seen = alloc::vec![false; nodes.len() + 1];
        let mut pending = alloc::vec![(nodes.len(), false)];
        let mut next_index = 1;
        while let Some((index, emit)) = pending.pop() {
            if index == 0 {
                continue;
            }
            if emit {
                if index != next_index {
                    return Err(IntegrityError::InvalidStructure);
                }
                next_index += 1;
            } else if !core::mem::replace(&mut seen[index], true) {
                pending.push((index, true));
                pending.extend(
                    nodes[index - 1].node().children().rev().map(|child| (indices[&child], false)),
                );
            }
        }
        if next_index != nodes.len() + 1 {
            return Err(IntegrityError::InvalidStructure);
        }
        Ok(())
    }

    /// Exports and admits the graph reachable from `root` without serializing through bytes.
    pub(crate) fn from_state(
        state: &DeferredState,
        root: Digest,
        verification_limits: &PrecompileLimits,
    ) -> Result<Self, PrecompileError> {
        if root == TRUE_DIGEST {
            return Err(PrecompileError::InvalidNode);
        }
        let mut build = WireEncoder::default();
        build.visit_state_digest(state, root, verification_limits)?;
        Ok(Self { entries: build.entries })
    }

    fn validate_element_limit(&self) -> Result<(), IntegrityError> {
        let mut remaining_elements = MAX_DEFERRED_WIRE_ELEMENTS;
        for entry in &self.entries {
            let payload_count = match entry {
                WireEntry::Data { chunks, .. } => chunks.len(),
                WireEntry::Join { .. } => 1,
                WireEntry::PairList { pairs, .. } => pairs.len(),
            };
            let payload_elements = payload_count
                .checked_mul(Node::DATA_CHUNK_FELT_LEN)
                .and_then(|elements| EidosFrame::FELT_LEN.checked_add(elements))
                .ok_or(IntegrityError::InvalidStructure)?;
            remaining_elements = remaining_elements.checked_sub(payload_elements).ok_or(
                IntegrityError::DeferredStateTooLarge {
                    num_elements: payload_elements,
                    max: remaining_elements,
                },
            )?;
        }
        Ok(())
    }
}

// PREPARED WITNESS
// ================================================================================================

/// A hydrated node and the commitment computed during preparation.
///
/// Obtained from [`PreparedWitness::into_nodes`]. Fields and construction remain private so
/// consumers can inspect the checked definition without changing it or its commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedNode {
    node: Node,
    digest: Digest,
}

impl PreparedNode {
    pub(super) fn new(node: Node) -> Self {
        let digest = node.digest();
        Self { node, digest }
    }

    pub(super) fn into_parts(self) -> (Digest, Node) {
        (self.digest, self.node)
    }

    /// Returns the hydrated node.
    pub const fn node(&self) -> &Node {
        &self.node
    }

    /// Returns the node's checked commitment.
    pub const fn digest(&self) -> Digest {
        self.digest
    }
}

/// A structurally valid, admitted witness ready for native or recording evaluation.
///
/// Preparation establishes graph integrity, commitments, and declared work only. It does not
/// establish semantic validity or assertion truth.
#[derive(Debug, Clone)]
pub struct PreparedWitness {
    registry: Arc<PrecompileRegistry>,
    nodes: Vec<PreparedNode>,
    root: Digest,
    work: PrecompileWork,
}

impl PreparedWitness {
    /// Returns the root computed from the prepared graph.
    pub const fn root(&self) -> Digest {
        self.root
    }

    /// Returns the admitted verification workload summary.
    pub const fn work(&self) -> &PrecompileWork {
        &self.work
    }

    /// Consumes this witness and yields its checked nodes in canonical child-first order.
    ///
    /// The nodes establish structural validity and admission, not computational validity.
    pub fn into_nodes(self) -> impl ExactSizeIterator<Item = PreparedNode> {
        self.nodes.into_iter()
    }

    /// Consumes and evaluates this witness, succeeding only if its root resolves to
    /// [`TRUE_DIGEST`].
    pub fn evaluate(self) -> Result<(), PrecompileError> {
        let Self { registry, nodes, root: _, work: _ } = self;
        let mut evaluator = super::state::DeferredEvaluator::new(registry)?;
        let mut digests = Vec::with_capacity(nodes.len());
        for prepared in nodes {
            digests.push(evaluator.insert_node(prepared)?);
        }
        let root_digest = digests.pop().ok_or(PrecompileError::MissingNode)?;
        for digest in digests {
            evaluator.evaluate_digest(digest)?;
        }
        if evaluator.evaluate_digest(root_digest)? != TRUE_DIGEST {
            return Err(PrecompileError::AssertionFailed);
        }
        Ok(())
    }
}

/// Failure while turning bounded wire material into a prepared witness.
#[derive(Debug, Clone, thiserror::Error)]
pub enum PreparationError {
    #[error(transparent)]
    Integrity(#[from] IntegrityError),
    #[error(transparent)]
    Precompile(#[from] PrecompileError),
}

// INTEGRITY ERROR
// ================================================================================================

/// A portable graph cannot be represented within the structural and resource constraints.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IntegrityError {
    /// Invalid framework shape, child reference, duplicate, orphan, or canonical entry order.
    #[error("invalid or non-canonical precompile witness structure")]
    InvalidStructure,
    /// The portable entries exceed the hard wire-allocation ceiling.
    #[error("deferred insertion requires {num_elements} elements but only {max} remain")]
    DeferredStateTooLarge { num_elements: usize, max: usize },
}

// WIRE ENCODING
// ================================================================================================

/// Iterative exporter for the original, root-reachable execution graph.
#[derive(Default)]
struct WireEncoder {
    seen: BTreeSet<Digest>,
    by_digest: BTreeMap<Digest, u32>,
    entries: Vec<WireEntry>,
}

impl WireEncoder {
    fn visit_state_digest(
        &mut self,
        state: &DeferredState,
        digest: Digest,
        verification_limits: &PrecompileLimits,
    ) -> Result<(), PrecompileError> {
        let mut pending = Vec::new();
        let mut work = PrecompileWork::default();
        pending.push(WireEncodeStep::Visit(digest));

        while let Some(step) = pending.pop() {
            match step {
                WireEncodeStep::Visit(digest) => self.schedule_digest(
                    state,
                    digest,
                    &mut pending,
                    &mut work,
                    verification_limits,
                )?,
                WireEncodeStep::Emit(digest, node_type) => {
                    let entry = self.entry_for_digest(state, digest, node_type)?;
                    self.push_entry(digest, entry)?;
                },
            }
        }

        Ok(())
    }

    fn schedule_digest(
        &mut self,
        state: &DeferredState,
        digest: Digest,
        pending: &mut Vec<WireEncodeStep>,
        work: &mut PrecompileWork,
        verification_limits: &PrecompileLimits,
    ) -> Result<(), PrecompileError> {
        if digest == TRUE_DIGEST || self.seen.contains(&digest) {
            return Ok(());
        }

        let (node_type, node) = self.validated_node(state, digest)?;
        work.charge_node(node, state.registry(), verification_limits)?;
        if work.elements() > MAX_DEFERRED_WIRE_ELEMENTS as u64 {
            return Err(DeferredError::DeferredStateTooLarge {
                num_elements: usize::try_from(work.elements()).unwrap_or(usize::MAX),
                max: MAX_DEFERRED_WIRE_ELEMENTS,
            }
            .into());
        }
        self.seen.insert(digest);
        pending.push(WireEncodeStep::Emit(digest, node_type));

        match node_type {
            NodeType::Data => {},
            NodeType::Join => {
                let (lhs, rhs) = node.payload().as_join()?;
                pending.push(WireEncodeStep::Visit(rhs));
                pending.push(WireEncodeStep::Visit(lhs));
            },
            NodeType::PairList => {
                let pairs = node.payload().as_pair_list()?;
                for (lhs, rhs) in pairs.iter().rev() {
                    pending.push(WireEncodeStep::Visit(*rhs));
                    pending.push(WireEncodeStep::Visit(*lhs));
                }
            },
            NodeType::True => return Err(PrecompileError::InvalidNode),
        };

        Ok(())
    }

    fn entry_for_digest(
        &self,
        state: &DeferredState,
        digest: Digest,
        node_type: NodeType,
    ) -> Result<WireEntry, PrecompileError> {
        let node = state.get_node(&digest).ok_or(PrecompileError::MissingNode)?;

        Ok(match node_type {
            NodeType::Data => WireEntry::Data {
                frame: node.frame().ok_or(PrecompileError::InvalidNode)?,
                chunks: node.payload().as_data()?.to_vec(),
            },
            NodeType::Join => {
                let (lhs, rhs) = node.payload().as_join()?;
                let lhs = self.index_for(lhs)?;
                let rhs = self.index_for(rhs)?;
                WireEntry::Join {
                    frame: node.frame().ok_or(PrecompileError::InvalidNode)?,
                    lhs,
                    rhs,
                }
            },
            NodeType::PairList => {
                let pairs = node.payload().as_pair_list()?;
                let pairs = pairs
                    .iter()
                    .map(|(lhs, rhs)| Ok((self.index_for(*lhs)?, self.index_for(*rhs)?)))
                    .collect::<Result<Vec<_>, PrecompileError>>()?;
                WireEntry::PairList {
                    frame: node.frame().ok_or(PrecompileError::InvalidNode)?,
                    pairs,
                }
            },
            NodeType::True => return Err(PrecompileError::InvalidNode),
        })
    }

    fn validated_node<'a>(
        &self,
        state: &'a DeferredState,
        digest: Digest,
    ) -> Result<(NodeType, &'a Node), PrecompileError> {
        let node = state.get_node(&digest).ok_or(PrecompileError::MissingNode)?;
        let node_type = state.registry().validate_node(node)?;
        Ok((node_type, node))
    }

    fn index_for(&self, digest: Digest) -> Result<u32, PrecompileError> {
        if digest == TRUE_DIGEST {
            return Ok(TRUE_INDEX);
        }
        self.by_digest.get(&digest).copied().ok_or(PrecompileError::MissingNode)
    }

    fn push_entry(&mut self, digest: Digest, entry: WireEntry) -> Result<(), PrecompileError> {
        let next_index = self.entries.len().checked_add(1).ok_or(PrecompileError::InvalidNode)?;
        let next_index = u32::try_from(next_index).map_err(|_| PrecompileError::InvalidNode)?;
        self.entries.push(entry);
        self.by_digest.insert(digest, next_index);
        Ok(())
    }
}

enum WireEncodeStep {
    Visit(Digest),
    Emit(Digest, NodeType),
}

// SERIALIZATION
// ================================================================================================

impl Serializable for WireEntry {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        match self {
            Self::Data { frame, chunks } => {
                target.write_u8(0);
                frame.as_word().write_into(target);
                target.write_usize(chunks.len());
                for chunk in chunks {
                    for felt in chunk {
                        felt.write_into(target);
                    }
                }
            },
            Self::Join { frame, lhs, rhs } => {
                target.write_u8(1);
                frame.as_word().write_into(target);
                target.write_u32(*lhs);
                target.write_u32(*rhs);
            },
            Self::PairList { frame, pairs } => {
                target.write_u8(2);
                frame.as_word().write_into(target);
                target.write_usize(pairs.len());
                for (lhs, rhs) in pairs {
                    target.write_u32(*lhs);
                    target.write_u32(*rhs);
                }
            },
        }
    }
}

struct WirePair((u32, u32));

impl Deserializable for WirePair {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        Ok(Self((source.read_u32()?, source.read_u32()?)))
    }

    fn min_serialized_size() -> usize {
        u32::min_serialized_size() * 2
    }
}

struct WireDataChunk(DataChunk);

impl Deserializable for WireDataChunk {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let mut chunk = [ZERO; Node::DATA_CHUNK_FELT_LEN];
        for felt in &mut chunk {
            *felt = Felt::read_from(source)?;
        }
        Ok(Self(chunk))
    }

    fn min_serialized_size() -> usize {
        Node::DATA_CHUNK_FELT_LEN * Felt::min_serialized_size()
    }
}

impl Serializable for PrecompileWitness {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_u8(Self::WIRE_VERSION);
        target.write_usize(self.entries.len());
        for entry in &self.entries {
            entry.write_into(target);
        }
    }
}

impl Deserializable for PrecompileWitness {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let version = source.read_u8()?;
        if version != Self::WIRE_VERSION {
            return Err(DeserializationError::InvalidValue(format!(
                "unsupported precompile witness version {version} (expected {})",
                Self::WIRE_VERSION
            )));
        }
        let entry_count =
            read_len(source, "precompile witness entry", WireEntry::min_serialized_size())?;
        if entry_count > MAX_WIRE_ENTRIES {
            return Err(DeserializationError::InvalidValue(format!(
                "precompile witness contains {entry_count} entries, maximum is {MAX_WIRE_ENTRIES}"
            )));
        }

        let mut remaining_elements = MAX_DEFERRED_WIRE_ELEMENTS;
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            entries.push(read_wire_entry(source, &mut remaining_elements)?);
        }
        Ok(Self { entries })
    }

    fn read_from_bytes(bytes: &[u8]) -> Result<Self, DeserializationError> {
        let mut reader = BudgetedReader::new(SliceReader::new(bytes), bytes.len());
        let wire = Self::read_from(&mut reader)?;
        if reader.has_more_bytes() {
            return Err(DeserializationError::InvalidValue(
                "trailing bytes after deferred witness".into(),
            ));
        }
        Ok(wire)
    }

    fn min_serialized_size() -> usize {
        1 + usize::min_serialized_size()
    }
}

/// Retain the existing vint64 decoder and allocation checks, requiring its shortest encoding.
fn read_len<R: ByteReader>(
    source: &mut R,
    label: &str,
    min_element_size: usize,
) -> Result<usize, DeserializationError> {
    let encoded_len = source.peek_u8()?.trailing_zeros() as usize + 1;
    let len = source.read_usize()?;
    // The usize Serializable implementation computes the exact vint64 width without allocating.
    if encoded_len != len.get_size_hint() {
        return Err(DeserializationError::InvalidValue(format!("noncanonical {label} length")));
    }
    validate_bounded_len(source, label, len, min_element_size)?;
    Ok(len)
}

fn read_wire_entry<R: ByteReader>(
    source: &mut R,
    remaining_elements: &mut usize,
) -> Result<WireEntry, DeserializationError> {
    let discriminant = source.read_u8()?;
    match discriminant {
        0 => {
            reserve_wire_elements(remaining_elements, EidosFrame::FELT_LEN)?;
            let frame = read_frame(source)?;
            let chunk_count = read_len(source, "data chunk", WireDataChunk::min_serialized_size())?;
            reserve_wire_payload(remaining_elements, chunk_count)?;
            let chunks = source
                .read_many_iter::<WireDataChunk>(chunk_count)?
                .map(|chunk| chunk.map(|chunk| chunk.0))
                .collect::<Result<_, _>>()?;
            Ok(WireEntry::Data { frame, chunks })
        },
        1 => {
            reserve_wire_elements(
                remaining_elements,
                EidosFrame::FELT_LEN + Node::DATA_CHUNK_FELT_LEN,
            )?;
            let frame = read_frame(source)?;
            let lhs = source.read_u32()?;
            let rhs = source.read_u32()?;
            Ok(WireEntry::Join { frame, lhs, rhs })
        },
        2 => {
            reserve_wire_elements(remaining_elements, EidosFrame::FELT_LEN)?;
            let frame = read_frame(source)?;
            let pair_count = read_len(source, "child pair", WirePair::min_serialized_size())?;
            reserve_wire_payload(remaining_elements, pair_count)?;
            let pairs = source
                .read_many_iter::<WirePair>(pair_count)?
                .map(|pair| pair.map(|pair| pair.0))
                .collect::<Result<_, _>>()?;
            Ok(WireEntry::PairList { frame, pairs })
        },
        other => Err(DeserializationError::InvalidValue(format!(
            "invalid deferred wire entry discriminant: {other}"
        ))),
    }
}

fn read_frame<R: ByteReader>(source: &mut R) -> Result<EidosFrame, DeserializationError> {
    EidosFrame::from_word(Word::read_from(source)?)
        .ok_or_else(|| DeserializationError::InvalidValue("invalid deferred Eidos frame".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deferred::{
        PrecompileLimitError, deferred_chunks_frame, precompile::test_precompile_domain_tag,
    };

    fn felts(seed: u64) -> DataChunk {
        core::array::from_fn(|i| Felt::new_unchecked(seed + i as u64))
    }

    fn frame(seed: u8) -> EidosFrame {
        EidosFrame::new(test_precompile_domain_tag(seed), [u32::from(seed), 0, 0])
    }

    fn encoded_entries(entries: &[WireEntry]) -> Vec<u8> {
        let mut bytes = alloc::vec![PrecompileWitness::WIRE_VERSION];
        bytes.write_usize(entries.len());
        for entry in entries {
            entry.write_into(&mut bytes);
        }
        bytes
    }

    fn framework_limits() -> PrecompileLimits {
        PrecompileLimits::new(MAX_DEFERRED_WIRE_ELEMENTS as u64)
    }

    fn prepare_framework(witness: PrecompileWitness) -> Result<PreparedWitness, PreparationError> {
        witness.prepare(Arc::new(PrecompileRegistry::new()), &framework_limits())
    }

    #[test]
    fn portable_structure_is_independent_of_operation_support() {
        let entries = alloc::vec![
            WireEntry::Data {
                frame: frame(1),
                chunks: alloc::vec![felts(10)]
            },
            WireEntry::Data {
                frame: frame(2),
                chunks: alloc::vec![felts(20), felts(30)]
            },
            WireEntry::Join { frame: frame(3), lhs: 1, rhs: 1 },
            WireEntry::PairList {
                frame: frame(4),
                pairs: alloc::vec![(1, 2), (3, 3)]
            },
        ];
        let witness = PrecompileWitness::from_entries(entries).unwrap();
        let left = Node::value(frame(1), felts(10)).unwrap().digest();
        let right = Node::try_data(frame(2), alloc::vec![felts(20), felts(30)]).unwrap().digest();
        let claim = Node::join(frame(3), left, left).unwrap().digest();
        let expected = Node::try_pair_list(frame(4), alloc::vec![(left, right), (claim, claim)])
            .unwrap()
            .digest();
        assert_ne!(expected, TRUE_DIGEST);
        assert_eq!(PrecompileWitness::read_from_bytes(&witness.to_bytes()).unwrap(), witness);
        assert!(matches!(
            prepare_framework(witness),
            Err(PreparationError::Precompile(PrecompileError::InvalidNode))
        ));
    }

    #[test]
    fn portable_decode_defers_graph_validation_until_preparation() {
        let leaf = || WireEntry::Data {
            frame: deferred_chunks_frame(1),
            chunks: alloc::vec![felts(10)],
        };
        let other = || WireEntry::Data {
            frame: deferred_chunks_frame(1),
            chunks: alloc::vec![felts(20)],
        };
        let malformed_and = EidosFrame::new(DEFERRED_AND_FRAME.domain(), [1, 0, 0]);
        let graph_invalid = [
            Vec::new(),
            alloc::vec![WireEntry::Data {
                frame: deferred_chunks_frame(1),
                chunks: Vec::new()
            }],
            alloc::vec![WireEntry::PairList { frame: frame(1), pairs: Vec::new() }],
            alloc::vec![WireEntry::Data {
                frame: DEFERRED_AND_FRAME,
                chunks: alloc::vec![felts(10)]
            }],
            alloc::vec![WireEntry::Data {
                frame: deferred_chunks_frame(2),
                chunks: alloc::vec![felts(10)]
            }],
            alloc::vec![WireEntry::Join {
                frame: deferred_chunks_frame(1),
                lhs: 0,
                rhs: 0
            }],
            alloc::vec![WireEntry::Join { frame: malformed_and, lhs: 0, rhs: 0 }],
            alloc::vec![WireEntry::Join {
                frame: DEFERRED_AND_FRAME,
                lhs: 0,
                rhs: 1
            }],
            alloc::vec![
                leaf(),
                leaf(),
                WireEntry::Join {
                    frame: DEFERRED_AND_FRAME,
                    lhs: 1,
                    rhs: 2
                }
            ],
            alloc::vec![leaf(), other()],
            alloc::vec![
                leaf(),
                other(),
                WireEntry::Join {
                    frame: DEFERRED_AND_FRAME,
                    lhs: 2,
                    rhs: 1
                }
            ],
            alloc::vec![
                WireEntry::Join {
                    frame: DEFERRED_AND_FRAME,
                    lhs: 0,
                    rhs: 2
                },
                WireEntry::Join {
                    frame: DEFERRED_AND_FRAME,
                    lhs: 0,
                    rhs: 0
                },
            ],
            alloc::vec![WireEntry::PairList {
                frame: frame(1),
                pairs: alloc::vec![(0, 1)]
            }],
        ];
        for entries in graph_invalid {
            let bytes = encoded_entries(&entries);
            let witness = PrecompileWitness::from_entries(entries).unwrap();
            assert_eq!(PrecompileWitness::read_from_bytes(&bytes).unwrap(), witness);
            assert!(matches!(
                prepare_framework(witness),
                Err(PreparationError::Integrity(IntegrityError::InvalidStructure))
            ));
        }
    }

    #[test]
    fn export_omits_unreachable_state_and_retains_logged_true() {
        let mut empty = DeferredState::default();
        let value = empty.register(Node::chunks(alloc::vec![felts(10)]).unwrap()).unwrap();
        // Borrowed export is structural and works even when the selected node is not a statement.
        let witness = empty.witness_for(value, &framework_limits()).unwrap();
        assert_eq!(
            witness
                .prepare(Arc::new(PrecompileRegistry::new()), &framework_limits())
                .unwrap()
                .root(),
            value
        );
        assert!(matches!(
            empty.witness_for(value, &PrecompileLimits::new(0)),
            Err(PrecompileError::Limit(PrecompileLimitError::Elements { max: 0, .. }))
        ));
        assert_eq!(empty.root(), TRUE_DIGEST);
        assert!(empty.get_node(&value).is_some());
        for root in [TRUE_DIGEST, Word::new([Felt::from_u32(99); 4])] {
            assert!(empty.witness_for(root, &framework_limits()).is_err());
        }
        assert!(empty.into_witness(&framework_limits()).unwrap().is_none());
        let mut state = DeferredState::default();
        state.register(Node::chunks(alloc::vec![felts(10)]).unwrap()).unwrap();
        state.log_statement(TRUE_DIGEST).unwrap();
        let root = state.root();
        let expected_elements = Node::and(TRUE_DIGEST, TRUE_DIGEST).felt_len() as u64;
        let verification_limits = PrecompileLimits::new(expected_elements);
        let registry = Arc::new(PrecompileRegistry::new());
        let witness = state.clone().into_witness(&verification_limits).unwrap().unwrap();
        assert_eq!(
            witness.entries(),
            &[WireEntry::Join {
                frame: DEFERRED_AND_FRAME,
                lhs: 0,
                rhs: 0
            }]
        );
        let prepared = witness
            .prepare(registry, &verification_limits)
            .expect("exported work must prepare under the same verification policy");
        assert_eq!(prepared.root(), root);
        assert_eq!(prepared.work().nodes(), 1);
        assert_eq!(prepared.work().elements(), expected_elements);
        prepared.evaluate().expect("prepared evaluation is semantic only");

        let too_small = verification_limits.with_max_elements(expected_elements - 1);
        assert!(matches!(
            state.into_witness(&too_small),
            Err(PrecompileError::Limit(PrecompileLimitError::Elements {
                actual,
                max,
            })) if actual == expected_elements && max == expected_elements - 1
        ));
    }

    #[test]
    fn debug_omits_single_chunk_data_from_bytes() {
        let node = Node::chunks_from_bytes(&[0xa5; 32]);
        let packed = Felt::from_u32(0xa5a5_a5a5);
        for output in [format!("{node:?}"), format!("{node:#?}")] {
            assert!(output.contains("[..; 1]"), "{output}");
            assert!(!output.contains(&format!("{packed:?}")), "{output}");
        }
    }

    #[test]
    fn debug_omits_data_in_nodes_and_both_witness_forms() {
        let secret = felts(0x5ec2_e700_0000_0000);
        let data = Node::chunks(alloc::vec![secret, secret]).unwrap();
        let mut state = DeferredState::default();
        let root = state.register(data.clone()).unwrap();
        let portable = state.witness_for(root, &framework_limits()).unwrap();
        let prepared = prepare_framework(portable.clone()).unwrap();

        for output in [
            format!("{data:?}"),
            format!("{data:#?}"),
            format!("{portable:?}"),
            format!("{portable:#?}"),
            format!("{prepared:?}"),
            format!("{prepared:#?}"),
        ] {
            assert!(output.contains("[..; 2]"), "{output}");
            assert!(secret.iter().all(|felt| !output.contains(&format!("{felt:?}"))), "{output}");
        }
    }

    #[test]
    fn debug_keeps_child_digests_in_order() {
        let forward = felts(10);
        let [a, b, c, d, e, f, g, h] = forward;
        let lhs = Word::new([a, b, c, d]);
        let rhs = Word::new([e, f, g, h]);
        let reverse = [e, f, g, h, a, b, c, d];

        let join = Node::join(frame(2), lhs, rhs).unwrap();
        let join_output = format!("{join:?}");
        assert!(join_output.contains(&format!("Join({forward:?})")), "{join_output}");

        let pairs = Node::try_pair_list(frame(3), [(lhs, rhs), (rhs, lhs)]).unwrap();
        let pairs_output = format!("{pairs:?}");
        let expected = [forward, reverse];
        assert!(pairs_output.contains(&format!("PairList({expected:?})")), "{pairs_output}");
    }

    #[test]
    fn debug_keeps_frames_and_child_references() {
        let portable = PrecompileWitness::from_entries(alloc::vec![
            WireEntry::Data {
                frame: frame(1),
                chunks: alloc::vec![felts(10)]
            },
            WireEntry::Join { frame: frame(2), lhs: 1, rhs: 0 },
            WireEntry::PairList {
                frame: frame(3),
                pairs: alloc::vec![(1, 2)]
            },
        ])
        .unwrap();
        let output = format!("{portable:?}");
        for shown in [
            format!("Data {{ frame: {:?}, chunks: [..; 1] }}", frame(1)),
            format!("Join {{ frame: {:?}, lhs: 1, rhs: 0 }}", frame(2)),
            format!("PairList {{ frame: {:?}, pairs: [(1, 2)] }}", frame(3)),
        ] {
            assert!(output.contains(&shown), "{output}");
        }
    }

    #[test]
    fn deep_shared_graph_exports_and_decodes_without_expansion() {
        let mut state = DeferredState::default();
        let mut statement = TRUE_DIGEST;
        for _ in 0..4_096 {
            statement = state.register(Node::and(statement, statement)).unwrap();
        }
        state.log_statement(statement).unwrap();
        let root = state.root();
        let witness = state.into_witness(&framework_limits()).unwrap().unwrap();
        assert_eq!(witness.entries().len(), 4_097);
        assert_eq!(PrecompileWitness::from_entries(witness.entries().to_vec()).unwrap(), witness);
        assert_eq!(PrecompileWitness::read_from_bytes(&witness.to_bytes()).unwrap(), witness);
        assert_eq!(prepare_framework(witness).unwrap().root(), root);
    }

    #[test]
    fn standalone_witness_rejects_legacy_tag_encoding_before_body() {
        // Version-1 singleton Join with Tag::AND = [1, 0, 0, 0] and two TRUE children.
        const LEGACY_WITNESS: &[u8] = &[
            1, 3, 1, // Version, one entry (vint64), Join discriminant.
            1, 0, 0, 0, 0, 0, 0, 0, // Tag id.
            0, 0, 0, 0, 0, 0, 0, 0, // Tag arg0.
            0, 0, 0, 0, 0, 0, 0, 0, // Tag arg1.
            0, 0, 0, 0, 0, 0, 0, 0, // Tag arg2.
            0, 0, 0, 0, 0, 0, 0, 0, // Two u32 child indices.
        ];
        let mut reader = SliceReader::new(LEGACY_WITNESS);
        assert_eq!(
            PrecompileWitness::read_from(&mut reader),
            Err(DeserializationError::InvalidValue(
                "unsupported precompile witness version 1 (expected 2)".into()
            ))
        );
        assert_eq!(reader.read_slice(LEGACY_WITNESS.len() - 1).unwrap(), &LEGACY_WITNESS[1..]);
    }

    #[test]
    fn standalone_witness_rejects_unsupported_versions_and_trailing_bytes() {
        let witness = PrecompileWitness::from_entries(alloc::vec![WireEntry::Join {
            frame: DEFERRED_AND_FRAME,
            lhs: 0,
            rhs: 0
        }])
        .unwrap();
        let bytes = witness.to_bytes();
        assert_eq!(bytes[0], 2);
        for version in [0, 1, PrecompileWitness::WIRE_VERSION + 1] {
            let mut unsupported = bytes.clone();
            unsupported[0] = version;
            assert_eq!(
                PrecompileWitness::read_from_bytes(&unsupported),
                Err(DeserializationError::InvalidValue(format!(
                    "unsupported precompile witness version {version} (expected 2)"
                )))
            );
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(PrecompileWitness::read_from_bytes(&trailing).is_err());
    }

    #[test]
    fn decoder_rejects_malformed_frame_words_for_every_entry_shape() {
        let entries = [
            WireEntry::Data {
                frame: frame(1),
                chunks: alloc::vec![felts(10)],
            },
            WireEntry::Join { frame: frame(1), lhs: 0, rhs: 0 },
            WireEntry::PairList {
                frame: frame(1),
                pairs: alloc::vec![(0, 0)],
            },
        ];
        let mut invalid_frames = alloc::vec![Word::default()];
        for index in 0..EidosFrame::FELT_LEN {
            let mut elements = frame(1).as_word().into_elements();
            elements[index] = Felt::new_unchecked(u32::MAX as u64 + 1);
            invalid_frames.push(Word::new(elements));
        }
        for entry in entries {
            let bytes = encoded_entries(&[entry]);
            for invalid_frame in &invalid_frames {
                let mut malformed = bytes.clone();
                // Version, singleton entry count, and variant precede the frame word.
                malformed[3..3 + Word::min_serialized_size()]
                    .copy_from_slice(&invalid_frame.to_bytes());
                assert_eq!(
                    PrecompileWitness::read_from_bytes(&malformed),
                    Err(DeserializationError::InvalidValue("invalid deferred Eidos frame".into()))
                );
            }
        }
    }

    #[test]
    fn decoder_rejects_overlong_entry_and_payload_lengths() {
        let entries = [
            WireEntry::Data {
                frame: deferred_chunks_frame(1),
                chunks: alloc::vec![felts(10)],
            },
            WireEntry::PairList {
                frame: frame(1),
                pairs: alloc::vec![(0, 0)],
            },
        ];
        for entry in entries {
            let witness = PrecompileWitness::from_entries(alloc::vec![entry]).unwrap();
            let bytes = witness.to_bytes();
            // Version + entry count + variant precede the frame and payload count.
            for offset in [1, 3 + Word::min_serialized_size()] {
                assert_eq!(bytes[offset], 3, "one uses the one-byte vint64 encoding");
                let mut noncanonical = bytes[..offset].to_vec();
                noncanonical.extend_from_slice(&[6, 0]);
                noncanonical.extend_from_slice(&bytes[offset + 1..]);
                assert!(PrecompileWitness::read_from_bytes(&noncanonical).is_err());
            }
        }
    }

    #[test]
    fn singleton_vector_decodes_with_exact_byte_budget() {
        let witness = PrecompileWitness::from_entries(alloc::vec![WireEntry::Join {
            frame: DEFERRED_AND_FRAME,
            lhs: 0,
            rhs: 0
        }])
        .unwrap();
        assert_eq!(PrecompileWitness::min_serialized_size(), 2);
        assert!(PrecompileWitness::min_serialized_size() <= witness.to_bytes().len());
        let witnesses = alloc::vec![witness.clone(), witness];
        let bytes = witnesses.to_bytes();
        assert_eq!(
            Vec::<PrecompileWitness>::read_from_bytes_with_budget(&bytes, bytes.len()).unwrap(),
            witnesses
        );
    }

    #[test]
    fn wire_element_budget_accepts_exact_limit_and_rejects_one_more() {
        let mut remaining = MAX_DEFERRED_WIRE_ELEMENTS;
        reserve_wire_elements(&mut remaining, MAX_DEFERRED_WIRE_ELEMENTS).unwrap();
        assert_eq!(remaining, 0);
        assert!(reserve_wire_elements(&mut remaining, 1).is_err());
        let mut overflow_budget = MAX_DEFERRED_WIRE_ELEMENTS;
        assert!(reserve_wire_payload(&mut overflow_budget, usize::MAX).is_err());
    }

    #[test]
    fn in_memory_entries_enforce_the_wire_element_limit() {
        let join = WireEntry::Join {
            frame: DEFERRED_AND_FRAME,
            lhs: 0,
            rhs: 0,
        };
        let mut entries = alloc::vec![join; MAX_DEFERRED_WIRE_ELEMENTS / (EidosFrame::FELT_LEN + Node::DATA_CHUNK_FELT_LEN)];
        // Budget validation runs before hashing, so a repeated-entry allocation cannot bypass it.
        entries.push(WireEntry::Data {
            frame: deferred_chunks_frame(1),
            chunks: alloc::vec![felts(10)],
        });
        assert!(matches!(
            PrecompileWitness::from_entries(entries),
            Err(IntegrityError::DeferredStateTooLarge { .. })
        ));
    }

    #[test]
    fn decoder_rejects_oversized_and_truncated_lengths_before_payload_allocation() {
        for count in [MAX_WIRE_ENTRIES, MAX_WIRE_ENTRIES + 1, usize::MAX] {
            let mut bytes = alloc::vec![PrecompileWitness::WIRE_VERSION];
            bytes.write_usize(count);
            assert!(PrecompileWitness::read_from_bytes(&bytes).is_err());
        }
        for discriminant in [0, 2] {
            let mut bytes = alloc::vec![PrecompileWitness::WIRE_VERSION];
            bytes.write_usize(1);
            bytes.write_u8(discriminant);
            frame(1).as_word().write_into(&mut bytes);
            bytes.write_usize(usize::MAX);
            assert!(PrecompileWitness::read_from_bytes(&bytes).is_err());
        }
    }
}

// ARBITRARY (proptest)
// ================================================================================================

#[cfg(any(test, feature = "arbitrary"))]
mod wire_arbitrary {
    use alloc::vec::Vec;

    use miden_crypto::hash::eidos::{EidosDomain, EidosFrame};
    use proptest::prelude::*;

    use super::{PrecompileWitness, WireEntry};
    use crate::program::domain::{
        CurvePrecompileDomain, Keccak256PrecompileDomain, Sha256PrecompileDomain,
        Sha512PrecompileDomain, Uint256PrecompileDomain,
    };

    impl Arbitrary for PrecompileWitness {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            // Sound by construction: entry i (wire index i + 1) references earlier wire indices
            // such that every entry's flattened child list is ASCENDING and every entry is
            // reachable from the root (the LAST entry, which must be reference-bearing). Under
            // those two rules validate_structure's DFS emits entries in wire order, digests stay
            // unique (generated frames, differing fold structures), and the element limit holds. A
            // Data entry is allowed only at position 0 (it has no children, so it would orphan
            // its predecessors elsewhere); entry 1 references it. Five shapes are generated: the
            // linear Join chain (0, prev), the branching Join (prev - 1, prev) whose two
            // distinct children make the witness a non-linear DAG, the multi-pair PairList
            // [(0, prev), (prev, prev)], the single-pair PairList [(0, prev)], and the
            // position-0 Data entry. from_entries rejects the all-TRUE root, hence the witness
            // always has at least one reference-bearing entry.
            (1usize..=4)
                .prop_flat_map(|len| {
                    (
                        proptest::collection::vec(
                            (
                                prop_oneof![
                                    Just(Keccak256PrecompileDomain::TAG),
                                    Just(Uint256PrecompileDomain::TAG),
                                    Just(CurvePrecompileDomain::TAG),
                                    Just(Sha256PrecompileDomain::TAG),
                                    Just(Sha512PrecompileDomain::TAG),
                                ],
                                any::<[u32; 3]>(),
                            )
                                .prop_map(|(domain, params)| EidosFrame::new(domain, params)),
                            len,
                        ),
                        proptest::collection::vec(0u8..5, len),
                        proptest::collection::vec(
                            proptest::collection::vec(any::<crate::Felt>(), 8),
                            1..=3,
                        ),
                    )
                })
                .prop_map(|(frames, kinds, data_chunks)| {
                    // data_chunks is the (1..=3)-chunk payload of a position-0 Data entry; it is
                    // deliberately NOT zipped per entry so its length cannot truncate generation.
                    //
                    // Precompile domains accept every portable wire shape; the frame
                    // constructor guarantees canonical u32 parameters.
                    let n = frames.len();
                    let mut entries = Vec::with_capacity(n);
                    for (i, (frame, kind)) in frames.into_iter().zip(kinds).enumerate() {
                        if i == 0 && kind == 4 && n >= 2 {
                            let chunks = data_chunks
                                .iter()
                                .map(|chunk| chunk.clone().try_into().expect("8 felts per chunk"))
                                .collect();
                            entries.push(WireEntry::Data { frame, chunks });
                            continue;
                        }
                        let prev = i as u32; // the previous entry's wire index (TRUE for i = 0)
                        match kind % 4 {
                            0 => entries.push(WireEntry::Join { frame, lhs: 0, rhs: prev }),
                            // branching: two distinct earlier references (entries i - 2 and i - 1)
                            1 if i >= 2 => {
                                entries.push(WireEntry::Join { frame, lhs: prev - 1, rhs: prev });
                            },
                            1 => entries.push(WireEntry::Join { frame, lhs: 0, rhs: prev }),
                            // multi-pair: flattened children [0, prev, prev, prev] ascending
                            2 => entries.push(WireEntry::PairList {
                                frame,
                                pairs: alloc::vec![(0, prev), (prev, prev)],
                            }),
                            _ => {
                                entries.push(WireEntry::PairList {
                                    frame,
                                    pairs: alloc::vec![(0, prev)],
                                });
                            },
                        }
                    }
                    PrecompileWitness::from_entries(entries)
                        .expect("a mixed-kind witness DAG is canonical")
                })
                .boxed()
        }
    }
}

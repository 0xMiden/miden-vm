use alloc::sync::Arc;
use core::assert_matches;

use super::*;
use crate::{
    Felt, ONE, Word,
    advice::AdviceMap,
    mast::{
        BasicBlockNode, BasicBlockNodeBuilder, CallNodeBuilder, DynNodeBuilder,
        ExecutableMastForest, ExternalNodeBuilder, JoinNodeBuilder, LoopNodeBuilder,
        MastForestMergeSource, OpBatch, SparseMastForest, SparseMastForestBuilder, VisitKind,
        node::MastNodeExt,
    },
    operations::Operation,
    utils::Idx,
};

fn block_foo() -> BasicBlockNodeBuilder {
    BasicBlockNodeBuilder::new(vec![Operation::Mul, Operation::Add])
}

fn block_bar() -> BasicBlockNodeBuilder {
    BasicBlockNodeBuilder::new(vec![Operation::And, Operation::Eq])
}

fn block_qux() -> BasicBlockNodeBuilder {
    BasicBlockNodeBuilder::new(vec![Operation::Swap, Operation::Push(ONE), Operation::Eq])
}

fn first_error_code(block: &BasicBlockNode) -> Felt {
    let op = block
        .op_batches()
        .iter()
        .flat_map(OpBatch::raw_ops)
        .next()
        .expect("expected a basic block operation");

    match op {
        Operation::Assert(code) | Operation::U32assert2(code) | Operation::MpVerify(code) => *code,
        other => panic!("expected error-code-bearing operation, got {other:?}"),
    }
}

/// Asserts that the given forest contains exactly one node with the given digest.
///
/// Returns a Result which can be unwrapped in the calling test function to assert. This way, if
/// this assertion fails it'll be clear which exact call failed.
fn assert_contains_node_once(forest: &MastForest, digest: Word) -> Result<(), &str> {
    if forest.nodes.iter().filter(|node| node.digest() == digest).count() != 1 {
        return Err("node digest contained more than once in the forest");
    }

    Ok(())
}

/// Asserts that every root of an original forest has an id to which it is mapped and that this
/// mapped root is in the set of roots in the merged forest.
///
/// Returns a Result which can be unwrapped in the calling test function to assert. This way, if
/// this assertion fails it'll be clear which exact call failed.
fn assert_root_mapping(
    root_map: &MastForestRootMap,
    original_roots: Vec<&[MastNodeId]>,
    merged_roots: &[MastNodeId],
) -> Result<(), &'static str> {
    for (forest_idx, original_root) in original_roots.into_iter().enumerate() {
        for root in original_root {
            let mapped_root = root_map.map_root(forest_idx, root).unwrap();
            if !merged_roots.contains(&mapped_root) {
                return Err("merged root does not contain mapped root");
            }
        }
    }

    Ok(())
}

/// Asserts that all children of nodes in the given forest have an id that is less than the parent's
/// ID.
#[track_caller]
fn assert_child_id_lt_parent_id(forest: &MastForest) {
    for (mast_node_id, node) in forest.nodes().iter().enumerate() {
        node.for_each_child(|child_id| {
            if child_id.to_usize() >= mast_node_id {
                panic!("child id {} is not < parent id {}", child_id.to_usize(), mast_node_id);
            }
        });
    }
}

#[test]
fn mast_forest_merge_preserves_dyn_callness_and_digest() {
    let mut forest = MastForest::new();

    let dynexec_id = DynNodeBuilder::new_dyn().add_to_forest(&mut forest).unwrap();
    let dyncall_id = DynNodeBuilder::new_dyncall().add_to_forest(&mut forest).unwrap();
    forest.make_root(dynexec_id);
    forest.make_root(dyncall_id);

    let dynexec_digest = forest[dynexec_id].digest();
    let dyncall_digest = forest[dyncall_id].digest();

    let (merged, root_maps) = MastForest::merge([&forest]).unwrap();

    let merged_dynexec_id = root_maps.map_root(0, &dynexec_id).unwrap();
    let merged_dyncall_id = root_maps.map_root(0, &dyncall_id).unwrap();

    assert_ne!(
        merged_dynexec_id, merged_dyncall_id,
        "dynexec and dyncall nodes should not be deduplicated"
    );

    let merged_dynexec = merged[merged_dynexec_id].unwrap_dyn();
    let merged_dyncall = merged[merged_dyncall_id].unwrap_dyn();

    assert!(!merged_dynexec.is_dyncall(), "dynexec node should remain dynexec after merge");
    assert!(merged_dyncall.is_dyncall(), "dyncall node should remain dyncall after merge");
    assert_eq!(merged_dynexec.digest(), dynexec_digest, "dynexec digest should be preserved");
    assert_eq!(merged_dyncall.digest(), dyncall_digest, "dyncall digest should be preserved");
}

#[test]
fn mast_forest_merge_preserves_padded_basic_block_batches() {
    let mut forest = MastForest::new();

    let operations = vec![Operation::Add, Operation::Push(Felt::new_unchecked(100))];
    let block_id = BasicBlockNodeBuilder::new(operations.clone())
        .add_to_forest(&mut forest)
        .unwrap();
    forest.make_root(block_id);

    let original_block = forest[block_id].unwrap_basic_block();
    assert!(
        original_block.operations().count() > original_block.raw_operations().count(),
        "test input must create padded operations"
    );
    let original_batches = original_block.op_batches().to_vec();

    let (merged, root_maps) = MastForest::merge([&forest]).unwrap();

    let merged_block_id = root_maps.map_root(0, &block_id).unwrap();
    let merged_block = merged[merged_block_id].unwrap_basic_block();
    assert_eq!(
        merged_block.raw_operations().copied().collect::<Vec<_>>(),
        operations,
        "merge must not treat padded operations as raw operations"
    );
    assert_eq!(
        merged_block.op_batches(),
        original_batches,
        "merge must preserve the original batch layout"
    );
}

#[test]
fn mast_node_partial_eq_is_structural_for_same_digest_blocks() {
    let mut forest = MastForest::new();

    let block_a = BasicBlockNodeBuilder::new(vec![Operation::Assert(Felt::from_u32(1))])
        .add_to_forest(&mut forest)
        .unwrap();
    let block_b = BasicBlockNodeBuilder::new(vec![Operation::Assert(Felt::from_u32(2))])
        .add_to_forest(&mut forest)
        .unwrap();

    assert_eq!(forest[block_a].digest(), forest[block_b].digest());
    assert_ne!(
        &forest[block_a], &forest[block_b],
        "MastNode equality must compare structural node contents, not only digests"
    );
}

/// Tests that Call(bar) still correctly calls the remapped bar block.
///
/// [Block(foo), Call(foo)]
/// +
/// [Block(bar), Call(bar)]
/// =
/// [Block(foo), Block(bar), Call(foo), Call(bar)]
#[test]
fn mast_forest_merge_remap() {
    let mut forest_a = MastForest::new();
    let id_foo = block_foo().add_to_forest(&mut forest_a).unwrap();
    let id_call_a = CallNodeBuilder::new(id_foo).add_to_forest(&mut forest_a).unwrap();
    forest_a.make_root(id_call_a);

    let mut forest_b = MastForest::new();
    let id_bar = block_bar().add_to_forest(&mut forest_b).unwrap();
    let id_call_b = CallNodeBuilder::new(id_bar).add_to_forest(&mut forest_b).unwrap();
    forest_b.make_root(id_call_b);

    let (merged, root_maps) = MastForest::merge([&forest_a, &forest_b]).unwrap();

    assert_eq!(merged.nodes().len(), 4);

    let expected_foo_block = block_foo().build().unwrap();
    assert_matches!(&merged.nodes()[0], MastNode::Block(merged_block)
        if merged_block == &expected_foo_block);

    let expected_bar_block = block_bar().build().unwrap();
    assert_matches!(&merged.nodes()[1], MastNode::Block(merged_block)
        if merged_block == &expected_bar_block);

    let mapped_call_a = root_maps.map_root(0, &id_call_a).unwrap();
    let mapped_call_b = root_maps.map_root(1, &id_call_b).unwrap();

    assert_matches!(&merged[mapped_call_a], MastNode::Call(call_node)
        if 0u32 == u32::from(call_node.callee()));
    assert_matches!(&merged[mapped_call_b], MastNode::Call(call_node)
        if 1u32 == u32::from(call_node.callee()));

    assert_child_id_lt_parent_id(&merged);
    merged.validate_dense_node_order().unwrap();

    assert_child_id_lt_parent_id(&merged);
}

/// Tests that Forest_A + Forest_A = Forest_A (i.e. duplicates are removed).
#[test]
fn mast_forest_merge_duplicate() {
    let mut forest_a = MastForest::new();

    let bar_block_id = block_bar().add_to_forest(&mut forest_a).unwrap();
    let bar_block = forest_a.get_node_by_id(bar_block_id).unwrap().unwrap_basic_block();
    let id_external = ExternalNodeBuilder::new(bar_block.digest())
        .add_to_forest(&mut forest_a)
        .unwrap();
    let id_foo = block_foo().add_to_forest(&mut forest_a).unwrap();
    let id_call = CallNodeBuilder::new(id_foo).add_to_forest(&mut forest_a).unwrap();
    let id_loop = LoopNodeBuilder::new(id_external).add_to_forest(&mut forest_a).unwrap();
    forest_a.make_root(id_call);
    forest_a.make_root(id_loop);

    let (merged, root_maps) = MastForest::merge([&forest_a, &forest_a]).unwrap();

    for merged_root in merged.procedure_digests() {
        forest_a.procedure_digests().find(|root| root == &merged_root).unwrap();
    }

    // Both maps should map the roots to the same target id.
    for original_root in forest_a.procedure_roots() {
        assert_eq!(&root_maps.map_root(0, original_root), &root_maps.map_root(1, original_root));
    }

    for merged_node in merged.nodes().iter().map(MastNode::digest) {
        forest_a.nodes.iter().find(|node| node.digest() == merged_node).unwrap();
    }

    assert_child_id_lt_parent_id(&merged);
}

/// Tests that External(foo) is replaced by Block(foo) whether it is in forest A or B, and the
/// duplicate Call is removed.
///
/// [External(foo), Call(foo)]
/// +
/// [Block(foo), Call(foo)]
/// =
/// [Block(foo), Call(foo)]
/// +
/// [External(foo), Call(foo)]
/// =
/// [Block(foo), Call(foo)]
#[test]
fn mast_forest_merge_replace_external() {
    let mut forest_a = MastForest::new();
    let foo_block_a = block_foo().build().unwrap();
    let id_foo_a = ExternalNodeBuilder::new(foo_block_a.digest())
        .add_to_forest(&mut forest_a)
        .unwrap();
    let id_call_a = CallNodeBuilder::new(id_foo_a).add_to_forest(&mut forest_a).unwrap();
    forest_a.make_root(id_call_a);

    let mut forest_b = MastForest::new();
    let id_foo_b = block_foo().add_to_forest(&mut forest_b).unwrap();
    let id_call_b = CallNodeBuilder::new(id_foo_b).add_to_forest(&mut forest_b).unwrap();
    forest_b.make_root(id_call_b);

    let (merged_ab, root_maps_ab) = MastForest::merge([&forest_a, &forest_b]).unwrap();
    let (merged_ba, root_maps_ba) = MastForest::merge([&forest_b, &forest_a]).unwrap();

    for (merged, root_map) in [(merged_ab, root_maps_ab), (merged_ba, root_maps_ba)] {
        assert_eq!(merged.nodes().len(), 2);

        let expected_foo_block = block_foo().build().unwrap();
        assert_matches!(&merged.nodes()[0], MastNode::Block(merged_block)
            if merged_block == &expected_foo_block);

        assert_matches!(&merged.nodes()[1], MastNode::Call(call_node) if 0u32 == u32::from(call_node.callee()));
        // The only root node should be the call node.
        assert_eq!(merged.roots.len(), 1);
        assert_eq!(root_map.map_root(0, &id_call_a).unwrap().to_usize(), 1);
        assert_eq!(root_map.map_root(1, &id_call_b).unwrap().to_usize(), 1);
        assert_child_id_lt_parent_id(&merged);
    }
}

/// Test that roots are preserved and deduplicated if appropriate.
///
/// Nodes: [Block(foo), Call(foo)]
/// Roots: [Call(foo)]
/// +
/// Nodes: [Block(foo), Block(bar), Call(foo)]
/// Roots: [Block(bar), Call(foo)]
/// =
/// Nodes: [Block(foo), Block(bar), Call(foo)]
/// Roots: [Block(bar), Call(foo)]
#[test]
fn mast_forest_merge_roots() {
    let mut forest_a = MastForest::new();
    let id_foo_a = block_foo().add_to_forest(&mut forest_a).unwrap();
    let call_a = CallNodeBuilder::new(id_foo_a).add_to_forest(&mut forest_a).unwrap();
    forest_a.make_root(call_a);

    let mut forest_b = MastForest::new();
    let id_foo_b = block_foo().add_to_forest(&mut forest_b).unwrap();
    let id_bar_b = block_bar().add_to_forest(&mut forest_b).unwrap();
    let call_b = CallNodeBuilder::new(id_foo_b).add_to_forest(&mut forest_b).unwrap();
    forest_b.make_root(id_bar_b);
    forest_b.make_root(call_b);

    let root_digest_call_a = forest_a.get_node_by_id(call_a).unwrap().digest();
    let root_digest_bar_b = forest_b.get_node_by_id(id_bar_b).unwrap().digest();
    let root_digest_call_b = forest_b.get_node_by_id(call_b).unwrap().digest();

    let (merged, root_maps) = MastForest::merge([&forest_a, &forest_b]).unwrap();

    // Asserts (together with the other assertions) that the duplicate Call(foo) roots have been
    // deduplicated.
    assert_eq!(merged.procedure_roots().len(), 2);

    // Assert that all root digests from A an B are still roots in the merged forest.
    let root_digests = merged.procedure_digests().collect::<Vec<_>>();
    assert!(root_digests.contains(&root_digest_call_a));
    assert!(root_digests.contains(&root_digest_bar_b));
    assert!(root_digests.contains(&root_digest_call_b));

    assert_root_mapping(&root_maps, vec![&forest_a.roots, &forest_b.roots], &merged.roots).unwrap();

    assert_child_id_lt_parent_id(&merged);
}

/// Test that multiple trees can be merged when the same merger is reused.
///
/// Nodes: [Block(foo), Call(foo)]
/// Roots: [Call(foo)]
/// +
/// Nodes: [Block(foo), Block(bar), Call(foo)]
/// Roots: [Block(bar), Call(foo)]
/// +
/// Nodes: [Block(foo), Block(qux), Call(foo)]
/// Roots: [Block(qux), Call(foo)]
/// =
/// Nodes: [Block(foo), Block(bar), Block(qux), Call(foo)]
/// Roots: [Block(bar), Block(qux), Call(foo)]
#[test]
fn mast_forest_merge_multiple() {
    let mut forest_a = MastForest::new();
    let id_foo_a = block_foo().add_to_forest(&mut forest_a).unwrap();
    let call_a = CallNodeBuilder::new(id_foo_a).add_to_forest(&mut forest_a).unwrap();
    forest_a.make_root(call_a);

    let mut forest_b = MastForest::new();
    let id_foo_b = block_foo().add_to_forest(&mut forest_b).unwrap();
    let id_bar_b = block_bar().add_to_forest(&mut forest_b).unwrap();
    let call_b = CallNodeBuilder::new(id_foo_b).add_to_forest(&mut forest_b).unwrap();
    forest_b.make_root(id_bar_b);
    forest_b.make_root(call_b);

    let mut forest_c = MastForest::new();
    let id_foo_c = block_foo().add_to_forest(&mut forest_c).unwrap();
    let id_qux_c = block_qux().add_to_forest(&mut forest_c).unwrap();
    let call_c = CallNodeBuilder::new(id_foo_c).add_to_forest(&mut forest_c).unwrap();
    forest_c.make_root(id_qux_c);
    forest_c.make_root(call_c);

    let (merged, root_maps) = MastForest::merge([&forest_a, &forest_b, &forest_c]).unwrap();

    let block_foo_digest = forest_b.get_node_by_id(id_foo_b).unwrap().digest();
    let block_bar_digest = forest_b.get_node_by_id(id_bar_b).unwrap().digest();
    let call_foo_digest = forest_b.get_node_by_id(call_b).unwrap().digest();
    let block_qux_digest = forest_c.get_node_by_id(id_qux_c).unwrap().digest();

    assert_eq!(merged.procedure_roots().len(), 3);

    let root_digests = merged.procedure_digests().collect::<Vec<_>>();
    assert!(root_digests.contains(&call_foo_digest));
    assert!(root_digests.contains(&block_bar_digest));
    assert!(root_digests.contains(&block_qux_digest));

    assert_contains_node_once(&merged, block_foo_digest).unwrap();
    assert_contains_node_once(&merged, block_bar_digest).unwrap();
    assert_contains_node_once(&merged, block_qux_digest).unwrap();
    assert_contains_node_once(&merged, call_foo_digest).unwrap();

    assert_root_mapping(
        &root_maps,
        vec![&forest_a.roots, &forest_b.roots, &forest_c.roots],
        &merged.roots,
    )
    .unwrap();

    assert_child_id_lt_parent_id(&merged);
}

/// Tests that dependencies between External nodes are correctly resolved.
///
/// [External(foo), Call(0) = qux]
/// +
/// [External(qux), Call(0), Block(foo)]
/// =
/// [External(qux), Call(0), Block(foo)]
/// +
/// [External(foo), Call(0) = qux]
/// =
/// [Block(foo), Call(0), Call(1)]
#[test]
fn mast_forest_merge_external_dependencies() {
    let mut forest_a = MastForest::new();
    let id_foo_a = ExternalNodeBuilder::new(block_qux().build().unwrap().digest())
        .add_to_forest(&mut forest_a)
        .unwrap();
    let id_call_a = CallNodeBuilder::new(id_foo_a).add_to_forest(&mut forest_a).unwrap();
    forest_a.make_root(id_call_a);

    let mut forest_b = MastForest::new();
    let id_ext_b = ExternalNodeBuilder::new(forest_a[id_call_a].digest())
        .add_to_forest(&mut forest_b)
        .unwrap();
    let id_call_b = CallNodeBuilder::new(id_ext_b).add_to_forest(&mut forest_b).unwrap();
    let id_qux_b = block_qux().add_to_forest(&mut forest_b).unwrap();
    forest_b.make_root(id_call_b);
    forest_b.make_root(id_qux_b);

    for (merged, _) in [
        MastForest::merge([&forest_a, &forest_b]).unwrap(),
        MastForest::merge([&forest_b, &forest_a]).unwrap(),
    ]
    .into_iter()
    {
        let digests = merged.nodes().iter().map(MastNodeExt::digest).collect::<Vec<_>>();
        assert_eq!(merged.nodes().len(), 3);
        assert!(digests.contains(&forest_b[id_ext_b].digest()));
        assert!(digests.contains(&forest_b[id_call_b].digest()));
        assert!(digests.contains(&forest_a[id_foo_a].digest()));
        assert!(digests.contains(&forest_a[id_call_a].digest()));
        assert!(digests.contains(&forest_b[id_qux_b].digest()));
        assert_eq!(merged.nodes().iter().filter(|node| node.is_external()).count(), 0);

        assert_child_id_lt_parent_id(&merged);
    }
}

/// Tests that forest advice maps are merged correctly.
#[test]
fn mast_forest_merge_advice_maps_merged() {
    let mut forest_a = MastForest::new();
    let id_foo = block_foo().add_to_forest(&mut forest_a).unwrap();
    let id_call_a = CallNodeBuilder::new(id_foo).add_to_forest(&mut forest_a).unwrap();
    forest_a.make_root(id_call_a);
    let key_a = Word::new([
        Felt::new_unchecked(1),
        Felt::new_unchecked(2),
        Felt::new_unchecked(3),
        Felt::new_unchecked(4),
    ]);
    let value_a = vec![ONE, ONE];
    forest_a = forest_a.with_advice_map(AdviceMap::from_iter([(key_a, value_a.clone())]));

    let mut forest_b = MastForest::new();
    let id_bar = block_bar().add_to_forest(&mut forest_b).unwrap();
    let id_call_b = CallNodeBuilder::new(id_bar).add_to_forest(&mut forest_b).unwrap();
    forest_b.make_root(id_call_b);
    let key_b = Word::new([
        Felt::new_unchecked(1),
        Felt::new_unchecked(3),
        Felt::new_unchecked(2),
        Felt::new_unchecked(1),
    ]);
    let value_b = vec![Felt::new_unchecked(2), Felt::new_unchecked(2)];
    forest_b = forest_b.with_advice_map(AdviceMap::from_iter([(key_b, value_b.clone())]));

    let (merged, _root_maps) = MastForest::merge([&forest_a, &forest_b]).unwrap();

    let merged_advice_map = merged.advice_map();
    assert_eq!(merged_advice_map.len(), 2);
    assert_eq!(merged_advice_map.get(&key_a).unwrap().as_ref(), value_a);
    assert_eq!(merged_advice_map.get(&key_b).unwrap().as_ref(), value_b);
}

/// Tests that an error is returned when advice maps have a key collision.
#[test]
fn mast_forest_merge_advice_maps_collision() {
    let mut forest_a = MastForest::new();
    let id_foo = block_foo().add_to_forest(&mut forest_a).unwrap();
    let id_call_a = CallNodeBuilder::new(id_foo).add_to_forest(&mut forest_a).unwrap();
    forest_a.make_root(id_call_a);
    let key_a = Word::new([
        Felt::new_unchecked(1),
        Felt::new_unchecked(2),
        Felt::new_unchecked(3),
        Felt::new_unchecked(4),
    ]);
    let value_a = vec![ONE, ONE];
    forest_a = forest_a.with_advice_map(AdviceMap::from_iter([(key_a, value_a)]));

    let mut forest_b = MastForest::new();
    let id_bar = block_bar().add_to_forest(&mut forest_b).unwrap();
    let id_call_b = CallNodeBuilder::new(id_bar).add_to_forest(&mut forest_b).unwrap();
    forest_b.make_root(id_call_b);
    // The key collides with key_a in the forest_a.
    let key_b = key_a;
    let value_b = vec![Felt::new_unchecked(2), Felt::new_unchecked(2)];
    forest_b = forest_b.with_advice_map(AdviceMap::from_iter([(key_b, value_b)]));

    let err = MastForest::merge([&forest_a, &forest_b]).unwrap_err();
    assert_matches!(err, MastForestError::AdviceMapKeyCollisionOnMerge(_));
}

#[test]
fn mast_forest_merge_deduplicates_error_code_bearing_basic_blocks_by_digest() {
    let mut forest = MastForest::new();
    let block_a = BasicBlockNodeBuilder::new(vec![Operation::Assert(Felt::from_u32(1))])
        .add_to_forest(&mut forest)
        .unwrap();
    let block_b = BasicBlockNodeBuilder::new(vec![Operation::Assert(Felt::from_u32(2))])
        .add_to_forest(&mut forest)
        .unwrap();
    forest.make_root(block_a);
    forest.make_root(block_b);

    assert_eq!(forest[block_a].digest(), forest[block_b].digest());

    let (merged, root_map) = MastForest::merge([&forest]).unwrap();
    let new_a = root_map.map_root(0, &block_a).unwrap();
    let new_b = root_map.map_root(0, &block_b).unwrap();

    assert_eq!(
        new_a, new_b,
        "same-digest blocks with different runtime error codes must collapse to one node",
    );
    assert_eq!(merged.procedure_roots(), &[new_a]);
    assert_eq!(first_error_code(merged[new_a].unwrap_basic_block()), Felt::from_u32(1));
}

#[test]
fn mast_forest_merge_deduplicates_control_nodes_by_digest() {
    let mut forest = MastForest::new();
    let block_a = BasicBlockNodeBuilder::new(vec![Operation::Assert(Felt::from_u32(1))])
        .add_to_forest(&mut forest)
        .unwrap();
    let call_a = CallNodeBuilder::new(block_a).add_to_forest(&mut forest).unwrap();

    let block_b = BasicBlockNodeBuilder::new(vec![Operation::Assert(Felt::from_u32(2))])
        .add_to_forest(&mut forest)
        .unwrap();
    let call_b = CallNodeBuilder::new(block_b).add_to_forest(&mut forest).unwrap();

    forest.make_root(call_a);
    forest.make_root(call_b);

    assert_eq!(forest[call_a].digest(), forest[call_b].digest());

    let (merged, root_map) = MastForest::merge([&forest]).unwrap();
    let new_call_a = root_map.map_root(0, &call_a).unwrap();
    let new_call_b = root_map.map_root(0, &call_b).unwrap();

    assert_eq!(
        new_call_a, new_call_b,
        "same-digest control nodes must collapse to one node even when children differ by runtime error code",
    );
    assert_eq!(merged.procedure_roots(), &[new_call_a]);

    let new_block = merged[new_call_a].unwrap_call().callee();
    assert_eq!(first_error_code(merged[new_block].unwrap_basic_block()), Felt::from_u32(1));
}

#[test]
fn sparse_merge_remaps_children_and_preserves_opaque_entries() {
    let mut source = MastForest::new();
    let left = block_foo().add_to_forest(&mut source).unwrap();
    let right = block_bar().add_to_forest(&mut source).unwrap();
    let join = JoinNodeBuilder::new([left, right]).add_to_forest(&mut source).unwrap();
    source.make_root(join);

    let mut sparse_builder = SparseMastForestBuilder::new(Arc::new(source));
    sparse_builder.record_visit(left, VisitKind::FullVisit);
    sparse_builder.record_visit(right, VisitKind::DigestOnly);
    sparse_builder.record_visit(join, VisitKind::FullVisit);
    let sparse = sparse_builder.finalize();

    let mut dense = MastForest::new();
    let dense_root = block_qux().add_to_forest(&mut dense).unwrap();
    dense.make_root(dense_root);

    let sources = [MastForestMergeSource::from(&dense), MastForestMergeSource::from(&sparse)];
    let (merged, mappings) = SparseMastForest::merge(sources).unwrap();

    let mapped_left = mappings.map_node(1, &left).unwrap();
    let mapped_right = mappings.map_node(1, &right).unwrap();
    let mapped_join = mappings.map_node(1, &join).unwrap();
    let merged_join = merged.get_node_by_id(mapped_join).unwrap().unwrap_join();
    assert_eq!([merged_join.first(), merged_join.second()], [mapped_left, mapped_right]);
    assert!(merged.get_node_by_id(mapped_right).is_none());
    assert_eq!(merged.get_digest_by_id(mapped_right), sparse.get_digest_by_id(right));
    assert_eq!(mappings.map_root(1, &join), Some(mapped_join));
    assert_eq!(mappings.map_root(0, &dense_root), mappings.map_node(0, &dense_root));
}

#[test]
fn sparse_merge_resolves_external_nodes_from_another_sparse_forest() {
    let mut concrete_source = MastForest::new();
    let concrete = block_foo().add_to_forest(&mut concrete_source).unwrap();
    concrete_source.make_root(concrete);
    let mut concrete_builder = SparseMastForestBuilder::new(Arc::new(concrete_source));
    concrete_builder.record_visit(concrete, VisitKind::FullVisit);
    let concrete_sparse = concrete_builder.finalize();

    let mut external_source = MastForest::new();
    let external = ExternalNodeBuilder::new(concrete_sparse.get_digest_by_id(concrete).unwrap())
        .add_to_forest(&mut external_source)
        .unwrap();
    external_source.make_root(external);
    let mut external_builder = SparseMastForestBuilder::new(Arc::new(external_source));
    external_builder.record_visit(external, VisitKind::FullVisit);
    let external_sparse = external_builder.finalize();

    let sources = [
        MastForestMergeSource::from(&external_sparse),
        MastForestMergeSource::from(&concrete_sparse),
    ];
    let (merged, mappings) = SparseMastForest::merge(sources).unwrap();
    let mapped_external = mappings.map_root(0, &external).unwrap();
    let mapped_concrete = mappings.map_root(1, &concrete).unwrap();

    assert_eq!(mapped_external, mapped_concrete);
    assert!(!merged.get_node_by_id(mapped_external).unwrap().is_external());
    assert_eq!(merged.nodes().len(), 1);
}

#[test]
fn dense_merge_accepts_a_fully_available_sparse_forest() {
    let mut source = MastForest::new();
    let block = block_foo().add_to_forest(&mut source).unwrap();
    let call = CallNodeBuilder::new(block).add_to_forest(&mut source).unwrap();
    source.make_root(call);
    let mut sparse_builder = SparseMastForestBuilder::new(Arc::new(source));
    sparse_builder.record_visit(block, VisitKind::FullVisit);
    sparse_builder.record_visit(call, VisitKind::FullVisit);
    let sparse = sparse_builder.finalize();

    let (merged, mappings) = MastForest::merge([MastForestMergeSource::from(&sparse)]).unwrap();
    let mapped_call = mappings.map_root(0, &call).unwrap();
    let mapped_block = mappings.map_node(0, &block).unwrap();
    assert_eq!(merged[mapped_call].unwrap_call().callee(), mapped_block);
}

#[test]
fn dense_mixed_merge_prunes_unreachable_nodes_like_dense_only_merge() {
    let mut source = MastForest::new();
    let root = block_foo().add_to_forest(&mut source).unwrap();
    let orphan = block_bar().add_to_forest(&mut source).unwrap();
    source.make_root(root);
    let empty = SparseMastForest::from_procedure_roots(&source, &[]).unwrap();
    let (expected, _) = MastForest::merge([&source]).unwrap();
    let dense = MastForestMergeSource::from(&source);
    let sparse = MastForestMergeSource::from(&empty);

    for (source_index, sources) in [(0, [dense, sparse]), (1, [sparse, dense])] {
        let (merged, mappings) = MastForest::merge(sources).unwrap();
        assert_eq!(merged, expected);
        assert!(mappings.map_root(source_index, &root).is_some());
        assert_eq!(mappings.map_node(source_index, &orphan), None);
    }
}

#[test]
fn dense_mixed_merge_discards_unreachable_full_and_opaque_sparse_entries() {
    let mut source = MastForest::new();
    let root = block_foo().add_to_forest(&mut source).unwrap();
    let opaque = block_bar().add_to_forest(&mut source).unwrap();
    let orphan = block_qux().add_to_forest(&mut source).unwrap();
    source.make_root(root);
    let mut builder = SparseMastForestBuilder::new(Arc::new(source));
    builder.record_visit(root, VisitKind::FullVisit);
    builder.record_visit(opaque, VisitKind::DigestOnly);
    builder.record_visit(orphan, VisitKind::FullVisit);
    let sparse = builder.finalize();

    let (dense, mappings) = MastForest::merge([&sparse]).unwrap();
    assert_eq!(dense.num_nodes(), 1);
    assert!(mappings.map_root(0, &root).is_some());
    assert_eq!(mappings.map_node(0, &opaque), None);
    assert_eq!(mappings.map_node(0, &orphan), None);

    let (merged_sparse, mappings) = SparseMastForest::merge([&sparse]).unwrap();
    assert_eq!(merged_sparse.nodes().len(), 2);
    assert_eq!(merged_sparse.digest_entries().len(), 1);
    assert!(mappings.map_node(0, &opaque).is_some());
    assert!(mappings.map_node(0, &orphan).is_some());
}

#[test]
fn dense_mixed_merge_keeps_unexported_external_replacements() {
    let mut implementation = MastForest::new();
    let block = block_foo().add_to_forest(&mut implementation).unwrap();
    let mut source = MastForest::new();
    let root = ExternalNodeBuilder::new(implementation[block].digest())
        .add_to_forest(&mut source)
        .unwrap();
    source.make_root(root);
    let sparse = SparseMastForest::from_procedure_roots(&source, &[root]).unwrap();
    let sources = [
        MastForestMergeSource::from(&sparse),
        MastForestMergeSource::from(&implementation),
    ];

    let (merged, mappings) = MastForest::merge(sources).unwrap();
    let merged_root = mappings.map_root(0, &root).unwrap();
    assert_eq!(Some(merged_root), mappings.map_node(1, &block));
    assert_eq!(merged[merged_root], implementation[block]);
    assert_eq!(merged.num_nodes(), 1);
}

#[test]
fn dense_merge_rejects_an_opaque_sparse_entry() {
    let mut source = MastForest::new();
    let block = block_foo().add_to_forest(&mut source).unwrap();
    source.make_root(block);
    let mut sparse_builder = SparseMastForestBuilder::new(Arc::new(source));
    sparse_builder.record_visit(block, VisitKind::DigestOnly);
    let sparse = sparse_builder.finalize();

    let error = MastForest::merge([MastForestMergeSource::from(&sparse)]).unwrap_err();
    assert_eq!(error, MastForestError::MissingNodeOnDenseMerge(block));
}

#[test]
fn sparse_merge_deduplicates_same_digest_error_code_variants_and_resolves_external() {
    let mut first = MastForest::new();
    let first_root = BasicBlockNodeBuilder::new(vec![Operation::Assert(Felt::from_u32(1))])
        .add_to_forest(&mut first)
        .unwrap();
    first.make_root(first_root);

    let mut second = MastForest::new();
    let second_root = BasicBlockNodeBuilder::new(vec![Operation::Assert(Felt::from_u32(2))])
        .add_to_forest(&mut second)
        .unwrap();
    second.make_root(second_root);
    let shared_digest = first[first_root].digest();
    assert_eq!(shared_digest, second[second_root].digest());

    let mut external_source = MastForest::new();
    let external = ExternalNodeBuilder::new(shared_digest)
        .add_to_forest(&mut external_source)
        .unwrap();
    external_source.make_root(external);
    let mut external_builder = SparseMastForestBuilder::new(Arc::new(external_source));
    external_builder.record_visit(external, VisitKind::FullVisit);
    let external_sparse = external_builder.finalize();

    let sources = [
        MastForestMergeSource::from(&first),
        MastForestMergeSource::from(&second),
        MastForestMergeSource::from(&external_sparse),
    ];
    let (merged, mappings) = SparseMastForest::merge(sources).unwrap();
    let mapped_first = mappings.map_root(0, &first_root).unwrap();
    let mapped_second = mappings.map_root(1, &second_root).unwrap();
    let mapped_external = mappings.map_root(2, &external).unwrap();

    assert_eq!(mapped_first, mapped_second);
    assert_eq!(mapped_first, mapped_external);
    assert_eq!(merged.procedure_roots(), &[mapped_first]);
    assert_eq!(
        first_error_code(merged.get_node_by_id(mapped_first).unwrap().unwrap_basic_block()),
        Felt::from_u32(1),
    );
}

#[test]
fn sparse_merge_rejects_a_root_without_node_data_or_digest() {
    let mut source = MastForest::new();
    let root = block_foo().add_to_forest(&mut source).unwrap();
    source.make_root(root);
    let sparse = SparseMastForestBuilder::new(Arc::new(source)).finalize();

    let error = SparseMastForest::merge([MastForestMergeSource::from(&sparse)]).unwrap_err();
    assert_eq!(error, MastForestError::MissingRootOnMerge(root));
}

#[test]
fn sparse_merge_deduplicates_blocks_with_the_same_digest() {
    let mut add_forest = MastForest::new();
    let add = BasicBlockNodeBuilder::new(vec![Operation::Add])
        .add_to_forest(&mut add_forest)
        .unwrap();
    add_forest.make_root(add);

    let mut add_noop_forest = MastForest::new();
    let add_noop = BasicBlockNodeBuilder::new(vec![Operation::Add, Operation::Noop])
        .add_to_forest(&mut add_noop_forest)
        .unwrap();
    add_noop_forest.make_root(add_noop);
    assert_eq!(add_forest[add].digest(), add_noop_forest[add_noop].digest());

    let empty_sparse = SparseMastForestBuilder::new(Arc::new(MastForest::new())).finalize();
    let sources = [
        MastForestMergeSource::from(&add_forest),
        MastForestMergeSource::from(&add_noop_forest),
        MastForestMergeSource::from(&empty_sparse),
    ];
    let (merged, mappings) = SparseMastForest::merge(sources).unwrap();
    let mapped_add = mappings.map_root(0, &add).unwrap();
    let mapped_add_noop = mappings.map_root(1, &add_noop).unwrap();

    assert_eq!(mapped_add, mapped_add_noop);
    assert_eq!(merged.procedure_roots(), &[mapped_add]);
    assert_eq!(merged.get_node_by_id(mapped_add), add_forest.get_node_by_id(add));
}

#[test]
fn mixed_merge_uses_an_explicit_stack_for_deep_external_replacements() {
    const DEPTH: usize = 16_384;

    let mut replacement = MastForest::new();
    let mut replacement_root = block_foo().add_to_forest(&mut replacement).unwrap();
    for _ in 0..DEPTH {
        replacement_root =
            CallNodeBuilder::new(replacement_root).add_to_forest(&mut replacement).unwrap();
    }
    replacement.make_root(replacement_root);

    let mut external_source = MastForest::new();
    let external = ExternalNodeBuilder::new(replacement[replacement_root].digest())
        .add_to_forest(&mut external_source)
        .unwrap();
    external_source.make_root(external);
    let mut external_builder = SparseMastForestBuilder::new(Arc::new(external_source));
    external_builder.record_visit(external, VisitKind::FullVisit);
    let external_sparse = external_builder.finalize();

    let sources = [
        MastForestMergeSource::from(&external_sparse),
        MastForestMergeSource::from(&replacement),
    ];
    let (merged, mappings) = SparseMastForest::merge(sources).unwrap();

    assert_eq!(mappings.map_root(0, &external), mappings.map_root(1, &replacement_root));
    assert_eq!(merged.nodes().len(), DEPTH + 1);
}

#[test]
fn mixed_merge_upgrades_digest_only_entries_when_full_data_is_available() {
    let mut source = MastForest::new();
    let root = block_foo().add_to_forest(&mut source).unwrap();
    source.make_root(root);
    let source = Arc::new(source);
    let mut sparse_builder = SparseMastForestBuilder::new(source.clone());
    sparse_builder.record_visit(root, VisitKind::DigestOnly);
    let sparse = sparse_builder.finalize();

    let sparse_sources = [
        MastForestMergeSource::from(&sparse),
        MastForestMergeSource::from(source.as_ref()),
    ];
    let (sparse_merged, sparse_mappings) = SparseMastForest::merge(sparse_sources).unwrap();
    assert_eq!(sparse_mappings.map_root(0, &root), sparse_mappings.map_root(1, &root));
    assert_eq!(sparse_merged.nodes().len(), 1);
    assert!(sparse_merged.digest_entries().is_empty());

    let dense_sources = [
        MastForestMergeSource::from(&sparse),
        MastForestMergeSource::from(source.as_ref()),
    ];
    let (dense_merged, dense_mappings) = MastForest::merge(dense_sources).unwrap();
    assert_eq!(dense_mappings.map_root(0, &root), dense_mappings.map_root(1, &root));
    assert_eq!(dense_merged.num_nodes(), 1);
}

#[test]
fn mixed_merge_recovers_digest_only_entries_from_stored_externals() {
    let mut external_source = MastForest::new();
    let root = ExternalNodeBuilder::new(Word::default())
        .add_to_forest(&mut external_source)
        .unwrap();
    external_source.make_root(root);
    let external_source = Arc::new(external_source);
    let mut builder = SparseMastForestBuilder::new(Arc::clone(&external_source));
    builder.record_visit(root, VisitKind::DigestOnly);
    let opaque = builder.finalize();
    let full_sparse = SparseMastForest::from_procedure_roots(&external_source, &[root]).unwrap();

    for full in [
        MastForestMergeSource::from(external_source.as_ref()),
        MastForestMergeSource::from(&full_sparse),
    ] {
        let opaque = MastForestMergeSource::from(&opaque);
        for sources in [[opaque, full], [full, opaque]] {
            let (sparse, mappings) = SparseMastForest::merge(sources).unwrap();
            let merged_root = mappings.map_root(0, &root).unwrap();
            assert_eq!(Some(merged_root), mappings.map_root(1, &root));
            assert!(sparse.get_node_by_id(merged_root).unwrap().is_external());
            assert_eq!(sparse.nodes().len(), 1);
            assert!(sparse.digest_entries().is_empty());

            let (dense, mappings) = MastForest::merge(sources).unwrap();
            let merged_root = mappings.map_root(0, &root).unwrap();
            assert_eq!(Some(merged_root), mappings.map_root(1, &root));
            assert!(dense[merged_root].is_external());
            assert_eq!(dense.num_nodes(), 1);
        }
    }
}

#[test]
fn mixed_merge_prefers_implementations_over_stored_externals_for_digest_only_entries() {
    let mut implementation = MastForest::new();
    let root = block_foo().add_to_forest(&mut implementation).unwrap();
    implementation.make_root(root);
    let mut external = MastForest::new();
    let external_root = ExternalNodeBuilder::new(implementation[root].digest())
        .add_to_forest(&mut external)
        .unwrap();
    external.make_root(external_root);
    assert_eq!(root, external_root);
    let mut builder = SparseMastForestBuilder::new(Arc::new(external.clone()));
    builder.record_visit(external_root, VisitKind::DigestOnly);
    let opaque = builder.finalize();
    let sources = [
        MastForestMergeSource::from(&opaque),
        MastForestMergeSource::from(&external),
        MastForestMergeSource::from(&implementation),
    ];

    for sources in [sources, [sources[2], sources[1], sources[0]]] {
        let (sparse, mappings) = SparseMastForest::merge(sources).unwrap();
        let merged_root = mappings.map_root(0, &root).unwrap();
        assert_eq!(Some(merged_root), mappings.map_root(1, &root));
        assert_eq!(Some(merged_root), mappings.map_root(2, &root));
        assert!(!sparse.get_node_by_id(merged_root).unwrap().is_external());
        assert_eq!(sparse.nodes().len(), 1);
        assert!(sparse.digest_entries().is_empty());

        let (dense, _) = MastForest::merge(sources).unwrap();
        assert_eq!(dense.nodes(), implementation.nodes());
    }
}

#[test]
fn sparse_merge_interns_many_colliding_roots_without_scanning_collision_buckets() {
    let mut source = MastForest::new();
    let add = BasicBlockNodeBuilder::new(vec![Operation::Add])
        .add_to_forest(&mut source)
        .unwrap();
    let add_noop = BasicBlockNodeBuilder::new(vec![Operation::Add, Operation::Noop])
        .add_to_forest(&mut source)
        .unwrap();
    assert_eq!(source[add].digest(), source[add_noop].digest());

    let mut level = vec![add, add_noop];
    while level.len() < 10_000 {
        let mut next = Vec::with_capacity(level.len() * 2);
        for node_id in level {
            next.push(JoinNodeBuilder::new([node_id, add]).add_to_forest(&mut source).unwrap());
            next.push(
                JoinNodeBuilder::new([node_id, add_noop]).add_to_forest(&mut source).unwrap(),
            );
        }
        level = next;
    }
    for root in level.into_iter().take(10_000) {
        source.make_root(root);
    }

    let empty_sparse = SparseMastForestBuilder::new(Arc::new(MastForest::new())).finalize();
    let sources =
        [MastForestMergeSource::from(&source), MastForestMergeSource::from(&empty_sparse)];
    let (merged, _) = SparseMastForest::merge(sources).unwrap();

    assert_eq!(merged.procedure_roots().len(), 1);
}

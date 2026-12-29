---
title: "Deferred state semantics and API contract"
sidebar_position: 2
---

# Deferred state semantics and API contract

`DeferredState` exists during execution to evaluate a deferred DAG and maintain its root commitment.
Successful execution consumes it and exports the root-reachable graph as one portable
`PrecompileWitness`, or `None` when the root is `TRUE_DIGEST`. A witness contains graph entries and
one root, with no evaluator or evaluation cache. Structural validity alone does not establish the
truth of its assertions.

The execution state is:

```rust
pub struct DeferredState {
    evaluator: DeferredEvaluator,
    root: Digest,
    execution_work: PrecompileWork,
    execution_limits: PrecompileLimits,
}

struct DeferredEvaluator {
    registry: Arc<PrecompileRegistry>,
    nodes: BTreeMap<Digest, Node>,
    evals: BTreeMap<Digest, Digest>,
}
```

`DeferredEvaluator` contains only graph storage and semantic evaluation. `DeferredState` adds the
rolling root and execution admission.

## Vocabulary

- **Registered** means a digest has an entry in the evaluator's node store. Registration can happen
  through `DeferredState::register`, evaluation storing canonical/helper nodes, or statement
  logging storing framework `AND` nodes.
- **Evaluated** means a registered input digest has been semantically reduced to a canonical node
  under the installed `PrecompileRegistry`. The canonical node is also stored in `nodes` so it can
  be referenced by downstream nodes.
- **Logged** or **root-reachable** means a registered digest contributes to `DeferredState.root`.
  Only the root-reachable closure is exported by `into_witness`; registered/evaluated orphans are
  dropped.

## Registration and execution admission

`nodes` is the evaluator's durable node store.

- `TRUE_DIGEST` is always present and maps to `Node::TRUE`.
- Every non-TRUE node is keyed by `node.digest()`.
- Structural nodes may reference only children already present in `nodes`, except for the implicit
  `TRUE_DIGEST`:
  - `Join` has two child digests.
  - `PairList` has one or more pairs of child digests.
- Re-registering identical content reuses storage and successful evaluation results.
- Reusing an existing digest for different content is rejected as a conflicting node.

`DeferredState::register` shape-checks a guest node, charges every attempt against
`execution_work` and `execution_limits`, then hashes, stores, and evaluates it. Duplicate and failed
attempts are charged even when storage or successful evaluation can be reused. Registry bootstrap
nodes and helpers created internally during semantic evaluation bypass execution admission.
`extend_precompiles(precompiles)` preserves the existing evaluator, root, and execution work.

The precompile's `decode` result is the framework shape gate:

- `NodeType::Data` authorizes a non-empty data payload. For memory-backed registration, the host
  reads exactly the stack-supplied `n_chunks`.
- `NodeType::Join` authorizes exactly one 8-felt payload block, interpreted as two child digests.
- `NodeType::PairList` authorizes a non-empty list of `lhs_digest || rhs_digest` chunks.

After shape validation, the precompile's required `validate_payload` method checks any fixed or
parameter-dependent number of chunks or pairs. Rejection occurs before the node is inserted or
charged against the budget. Checks on referenced child values belong in evaluation.

Memory-backed registration applies the separate hard `MAX_DEFERRED_WIRE_ELEMENTS` ceiling before
reading a large guest payload. Exact execution admission still occurs once through
`DeferredState::register`, after payload-dependent work can be classified.

## Evaluation

Evaluation requires the input digest to be present in `nodes`; evaluation state alone never creates
durable DAG membership. A call to `evaluate_digest(digest)` returns the digest of the canonical
node. This is a semantic operation: it may compute the result or use internal memoization, but
callers do not observe that distinction. Callers that need canonical node contents can compose
`evaluate_digest` with `get_node`.

Framework nodes evaluate as follows:

```text
Node::TRUE => Node::TRUE
Node::AND(lhs, rhs) =>
  require evaluate_digest(lhs) == TRUE_DIGEST
  require evaluate_digest(rhs) == TRUE_DIGEST
  Node::TRUE
```

Precompile-owned nodes are evaluated by `PrecompileRegistry::evaluate`, which dispatches to the
owning `Precompile` with a `DeferredContext`. Canonical nodes newly produced during evaluation are
validated before they become registered nodes.

`DeferredContext` gives precompile implementations the same semantic split:

- `get_node(digest)` queries the registered/original node by digest without evaluating it.
- `evaluate_digest(digest)` evaluates a registered child digest to its canonical digest.
- `evaluate_digest_pair(lhs, rhs)` evaluates two registered child digests to canonical digests.
- `ensure_equal(lhs, rhs)` evaluates two children and requires their canonical digests to match.
- `register(node)` inserts a freshly minted helper node and returns its original digest.

## Root and portable export

`root` starts at `TRUE_DIGEST`. Each logging attempt charges its plain framework `AND` node before
hashing the new commitment. `log_statement(stmt_digest)` then evaluates the current root and
statement, requires both to evaluate to `Node::TRUE`, and advances the root.
`log_verified_statement` checks the proposed new root before semantic evaluation:

```text
next_root = digest(Node::and(previous_root, stmt_digest))
```

Logging `TRUE` still records this AND node. `into_witness(verification_limits)` consumes the
execution state and traverses only its unique root-reachable closure in canonical child-first
order. It accounts every explicit exported node against the verification policy while traversing;
an execution admitted under a different execution policy can therefore fail export. Index zero is
implicit TRUE; data entries carry literal chunks, joins carry two backward child indices, and pair
lists carry ordered pairs of backward child indices. A nonempty witness opens the digest of its
last entry.

`DeferredState::clear_deferred(expected_previous_root)` resets the accumulator to `TRUE_DIGEST`
only if it matches the supplied root; a mismatch returns an error without mutation. Registered
nodes, evaluation caches, the registry, and consumed execution work are preserved. Export includes
only the new root's reachable closure, or returns `None` if the root remains `TRUE_DIGEST`.

The VM instruction additionally requires root context and reads the expected root from the stack:
`[ROOT, ...] -> [ROOT, ...]`. **Clearing is unsafe:** neither the native method nor the instruction
verifies the removed obligation. See the
[kernel-epilogue safety contract](../stack/precompiles.md#clearing-the-accumulator-in-a-kernel-epilogue).

In-memory construction and standalone decoding enforce canonical transport syntax and allocation
bounds only; standalone decoding also rejects trailing bytes. They do not hash commitments or
validate graph topology. This changes the decoding contract: callers that previously treated
successful decoding as graph validation must call `prepare`, bind its reconstructed root to the
authenticated execution root, and evaluate or prove the prepared computation. Only
`PreparedWitness` establishes graph integrity and admission. Completed execution outputs carry the
portable representation and release the runtime state.

## Witness preparation and admission

`PrecompileWitness::prepare(self, registry, verification_limits)` independently reconstructs the
same per-node verification work while consuming bounded wire entries and moving their payloads into
checked nodes. It validates registry tags, payload shapes, and backward references, charges each
explicit node before hashing it, and stops at the first exceeded limit. Explicit bootstrap or
helper nodes are ordinary witness nodes and are counted. A final traversal checks canonical order
and reachability without hashing again. Duplicate commitments, orphaned entries, and a
`TRUE_DIGEST` final root are rejected.

A successful `PreparedWitness` contains the reconstructed commitments and root, the complete
`PrecompileWork`, and a graph admitted under the supplied per-witness policy. It does not establish
computational validity or assertion truth. `root()` and `work()` expose the root and admitted work;
`into_nodes(self)` consumes the witness and yields opaque `PreparedNode` values in canonical
child-first order. Their `node()` and `digest()` accessors are read-only; construction and fields
remain private.

`PreparedWitness::evaluate(self)` consumes the prepared value and succeeds only when native semantic
evaluation resolves its root to `TRUE_DIGEST`. Callers retaining either witness representation must
clone it explicitly. For example:

```rust,ignore
let prepared = witness.clone().prepare(registry, &limits)?;
let root = prepared.root();
let work = prepared.work().clone();
prepared.evaluate()?;
// `witness` remains available because this caller explicitly cloned it.
```

`PrecompileLimits` and `PrecompileWork` are shared by execution and verification, but their scopes
are deliberately different. Execution accounts guest attempts over time; verification accounts
the final unique root-reachable graph. Their totals are not expected to match. Framework nodes
consume structural elements but no precompile work class. A precompile-owned node requires a
configured `WorkLimit` for the class it declares. Distinct hash claims charge their declared input
bytes even when they share a payload. Every declared MSM term is charged, including zero scalars
and repeated canonical bases, so admission covers either lowering path.

The standard registry exposes `default_execution_precompile_limits()` and
`default_verification_precompile_limits()`. They use the same private construction today but remain
separate policies and configuration surfaces. `ExecutionOptions` configures both execution and
export policy independently; prover and verifier callers configure verification policy with
`with_verification_precompile_limits`. The default structural allowance is 1,048,576 elements, with
the following work-class bounds in each policy:

| Work class | Maximum count | Maximum item size | Maximum total size |
| --- | ---: | ---: | ---: |
| Hash | 256 | 128 KiB | 256 KiB |
| Uint | 4,096 | 1 | 4,096 |
| Non-MSM curve | 512 | 1 | 512 |
| MSM | 64 | 32 terms | 256 terms |

Hash limits combine all hash algorithms in the class, including hashes used inside signature
verification. Counts independently bound empty and short hashes. MSM totals include zero scalars
and repeated bases: 64 four-term MSMs exhaust the total allowance, while 64 thirty-two-term MSMs
do not fit. These are configurable admission policies, not hard supported-input ceilings of a
precompile or its selected proving relation. Their structural default is specified independently
of the transport ceiling even though the two currently have equal values.

These defaults target headroom for 16 secp256k1 ECDSA verifications and application hashes sharing
the per-witness hash allowance. Estimates for the earlier Keccak/secp256k1 proving configuration
informed the hash and MSM allowances; they do not establish the memory needs of every supported
algorithm or guarantee that maximal admitted work fits the memory budget. Actual peak-memory
measurements and broader workload calibration remain follow-up work; the defaults do not establish
that 128 maximal inputs are practical.

`MAX_DEFERRED_WIRE_ELEMENTS` remains a separate hard transport/allocation ceiling. The proving
Session accepts only `PreparedWitness` values and never reapplies logical-work admission. The
batch-wide peak-memory policy bounds trace generation and STARK proving after Session construction.

## Proof obligations and composition

`Prover::prove` proves the VM first. A `TRUE_DIGEST` root yields `PrecompileStatus::Empty`; any other
root yields `PrecompileStatus::Deferred` carrying its portable singleton witness. Execution-witness
construction and decoding require `None` exactly for a TRUE VM root, or one witness for a non-TRUE
VM root. Decoding does not reconstruct the witness root; preparation computes it, and proving or
verification checks it against the execution root. `Prover::prove_full` proves both stages, using
a one-element precompile batch.

For delegated proving, decode the transported proof and pass its witnesses by value to
`Prover::prove_precompiles(Vec<PrecompileWitness>)`. Before preparation, reject empty batches, more
than `MAX_PRECOMPILE_ROOTS` witnesses, and a mismatched expected-root count when roots are supplied.
The first loop consumes and prepares every input independently, including repetitions, and checks
its expected execution root where supplied. No proving Session exists until every input passes.

The second loop consumes each `PreparedWitness` into a private `WitnessImporter`. Import evaluates
operations while recording them into its Session; it does not run native evaluation first. It
checks canonical arithmetic values, curve membership, operand compatibility, assertion truth,
supported MSM operands, and recorded commitments. A root must have a transcript eval row; a bare
external Keccak assertion cannot serve as the final root.

Import consumes the importer and returns it only on success. A semantic failure drops the partial
Session and all its caches, with no rollback or resumable state. `SessionInputError` retains indexed
`Preparation` and `RootMismatch` errors and `Invalid`/`Commitment` errors with `WitnessLocation`:
witness numbers are zero-based and entry numbers are one-based. The importer owns checked node
definitions and translated Session values keyed by commitment, compares complete definitions before
reuse, and never borrows raw witnesses or rechecks admission limits. Session construction and
mutation remain private; there is no public prepared-batch proving entrypoint.

The batch preserves exact root order and multiplicity: `[A, B, A]` proves `AND(AND(A, B), A)`.
Repeated operands and root occurrences count as separate binding uses, even when their computation
is shared. Structural chunk references and point-at-infinity markers do not consume assertion
bindings. Witnesses are never merged; batching belongs entirely to proving.

The resulting `PrecompileProof` carries the ordered roots. Their left reduction, beginning with the
first root, is the statement verified by the aggregate precompile STARK. For one execution proof,
coverage is membership of its single VM-authenticated root in that sequence. Verification is
stateless and does not consume occurrences across calls, so one aggregate proof can complete each
compatible deferred proof independently; sequence order and duplicates still determine the STARK
statement.

`VmProof` and `PrecompileProof` are unvalidated transport records with public fields. `StarkProof`
retains private fields and its existing constructor and accessor interface. `ExecutionProof` is the
canonical binary transport. Its constructor, Serde representation, and `complete` method may
represent inconsistent artifacts. None of these operations establishes validity.

`Verifier::verify_precompile` validates the precompile proof shape, expected root membership,
ordered aggregate folding, and the precompile STARK. It can validate a precompile artifact against
an expected outstanding root and returns its authenticated security parameters. `Verifier::verify`
checks the proof's compatibility declaration and execution lifecycle before it verifies the VM
STARK. For deferred proofs, it first authenticates the VM proof and required security level, then
explicitly clones the borrowed portable witness for consuming preparation. It checks the prepared
root against the VM-authenticated root before native evaluation. It reuses `verify_precompile` for
complete proofs. A successful deferred verification returns the authenticated VM security parameters
and outstanding root. A successful complete verification
has no outstanding obligation and, when it includes a precompile proof, also returns the PVM
security parameters.


## Transport and limits

`ExecutionProof::to_bytes` is infallible. `ExecutionProof::read_from_bytes` checks canonical syntax,
rejects trailing bytes, and does not need a registry. The proof stores the transport format and the
compatible VM and PVM verifier root histories. Native verification requires a shared VM root and a
shared PVM root with the verifier's private support policy. Transport preserves the portable
witness without validating consistency between proof artifacts.

`ExecutionProof` and `PrecompileWitness` use encoding version 2. `ExecutionWitness` uses version 3.
Each fragment starts with a hasher controller row count and reconstructs block addresses
and MAST hash requests as it visits nodes. It rebuilds local block and overflow stacks.
Only pops that reach into earlier fragments need recorded entries.

Core replay computes the Eidos chaining values for `compress` and `log_deferred` and forwards
them to the hasher chiplet. For Merkle operations the witness stores the paths in execution
order and the new roots needed by `mrupdate` in each fragment. The hasher checks both the
original and updated roots as it builds the trace.

Fragments collect range checks, AND and XOR operands, and kernel procedure accesses. Replay
reconstructs AEAD XOF requests and forwards each keystream to the memory chiplet.
For memory accesses the witness stores only the element and word values that the core
needs to replay in parallel.
Replay reconstructs writes and derives each access's address, context and clock. The memory
chiplet processes the fragments in order, checks read values against preceding writes and
recovers ACE inputs and circuits at each invocation clock. For AEAD streams it reads the
plaintext at that clock and writes the ciphertext before processing later accesses.
Each canonical decoder accepts only its supported version and rejects other versions before
decoding their payloads. Previous encodings and conversion between formats are not supported.

Canonical binary decoders enforce fixed hard ceilings before allocating declared collections:
`MAX_STARK_PROOF_BYTES` per inner STARK, `MAX_PRECOMPILE_ROOTS = 128` per ordered root list, and
`MAX_DEFERRED_WIRE_ELEMENTS` for each portable witness. The same 128-root ceiling applies to proving
requests and verification of in-memory proofs. This lowers the previous ceiling of 4,096 roots:
existing format-2 proofs with 129–4,096 roots are now rejected, although the encoding version and
valid byte layouts are unchanged.

Logical element and operation limits apply independently to every witness, including repetitions.
Computation sharing does not discount admission. A batch may exceed these totals collectively;
there is no aggregate element/hash-work preflight. Grouping valid witnesses does not make an input
invalid. `PrecompileProvingError::BatchTooLarge { witnesses, max }` reports the upfront count failure,
replacing the former `SessionInputError::Limit` path. Per-witness work-limit errors remain under
`SessionInputError::Preparation`.

The same memory budget bounds conservative reservations taken before allocation. Each witness
reserves its retained prepared graph and preparation scratch from its wire shape before preparation,
so repeated witnesses are charged again. Session creation reserves its eager tables. Each newly
recorded node reserves its records, scaled by declared hash bytes or MSM terms, and each aggregate
fold reserves its own records. Nodes shared with an earlier witness reuse their records and reserve
nothing. Reservations are retained until import finishes. A preparation reservation for one witness
precedes that witness's preparation, admission, and root-binding checks, and those of later
witnesses. Every preparation and root-binding check precedes Session reservations.

After every input has been evaluated and recorded, the prover estimates the completed Session's
peak proving memory, including aggregation overhead. It checks this estimate before allocating
chiplet traces or starting the STARK pipeline. The trace estimate does not add the import
reservations. `MemoryBudgetExceeded` and `MemoryEstimateOverflow` are outer capacity errors, not
failures attributed to a witness. An early rejection reports the running reservation, a lower bound
on the batch requirement. The caller can choose a smaller batch or larger memory budget. Backend
trace-height/estimate overflow remains a capacity failure, separate from witness admission.
These are library safety and admission bounds, not whole-envelope, file, network, or ingestion policy.

Generic serialization traits are representation formats. Generic Serde
deserialization is not guaranteed to apply the canonical decoder's early allocation bounds and must
not be treated as a hardened untrusted-input decoder.

The canonical representational minima are 2 bytes for `StarkProof`, 34 bytes for `VmProof`, and 3
bytes for `PrecompileProof`, because an empty-root record remains transportable until verification.
The shortest canonical singleton `PrecompileProof` is 35 bytes; a vector of two such records has a
71-byte shortest encoding.

Recursive VM verification packages the unchanged proof stream under
`proof_request_key(verifier_root, claim_commitment)`. The consumer derives the same key from the
claim commitment and `vm::verify_proof` procedure root, fetches the stream with
`adv.push_mapval`, and then invokes `vm::verify_proof`. Claim and kernel preimages remain
separately content-addressed; no proof values are copied into claim memory. Recursive verification
authenticates and returns the VM root but does not settle precompile work.

# Miden VM STARK backend

This crate implements the VM relation: STARK proving and verification, concrete setup and
configuration, security reporting, and recursive verifier inputs. Native verification is
available without default features. `std` enables shared preprocessing and circuit caches; `prover`
enables proving, and `concurrent` enables parallel computation.

Execution and trace construction live in `miden-processor`. Both packages use the completed
`miden_air_definitions::vm::VmTrace`; this backend has no normal dependency on processor.
`miden-prover` and `miden-verifier` entrypoints coordinate execution proofs, precompile obligations,
and application acceptance policy.

## Trace construction and budgets

Low-level processor callers supply a budget before trace construction:

```rust,ignore
let budget = miden_vm_stark::memory::canonical_budget(max_prover_memory_bytes);
let trace = vm_witness.build_trace(&budget)?;
let hash_lde_blocks = false;
let proof = miden_vm_stark::prover::prove(trace, hash_function, hash_lde_blocks)?;
```

Set `hash_lde_blocks` to `true` to hash completed blocks during the final trace LDE when the
commitment scheme supports it.

For a custom protocol, call `prover::validate_params(&protocol, hash_function)` and use the
returned PCS settings with `memory::memory_model` to derive the trace budget. Pass the same
protocol to `prover::prove_with_parameters(trace, hash_function, &protocol, strategy)`.
Use `ProvingStrategy::Eager` or `ProvingStrategy::HashLdeBlocks` for ordinary proofs and
`ProvingStrategy::Blinded(&mut rng)` for blinded proofs.

`memory::default_budget()` uses a 64 GiB limit. The supplied value carries a shared
`miden_stark::memory::ProverMemoryModel` and the caller's byte limit. Processor applies an early
chiplet cap, a raw fragment-buffer check, and a budget check on the final padded heights.
The model estimates dominant VM proving allocations, including preprocessing and hash scratch.
It does not bound total process memory, concurrent proofs, or cached preprocessed bundles for other configurations.

Use `miden_vm_stark::debug::check_constraints(&trace)` to evaluate production constraints over a
completed trace. `VmTrace` provides trace inspection and buffer access.

Authored constraints and statement semantics live in `miden_air_definitions::vm`. The backend
consumes native evaluators and embedded ACE instructions from `miden-air` without compiling AIRs
at runtime.

`miden_air::vm::config` defines PCS presets and pins the relation digest, circuit digest, and
preprocessed commitments.
`setup::config::eidos_config` supplies the VM transcript domain. Generated security geometry and
constants live in `miden_air::vm::security`; this backend's `security` module constructs the
VM-specific inputs to the shared estimator. Generic configuration factories and security estimators
live in `miden_stark::{config,security}`.

## Native blinded proofs

`Prover::prove_zk` accepts a caller-owned cryptographic RNG with Eidos, Keccak
or Blake3. Deferred precompile witnesses remain public and their obligations
remain outstanding. The hiding argument below covers Eidos. For each hash,
both layouts use the same And8 setup root and query its leaves directly.
Recursive advice uses tag 0 for ordinary Eidos proofs and tag 2 for blinded
Eidos proofs with an empty deferred root. The recursive verifier authenticates
the salts and quotient mask. It returns the maximum log trace height and the
layout tag in separate fields of the security descriptor. Both recursive
estimators use the tag to account for the larger FRI remainder and the
additional DEEP mask term.

### Restricting the lifted relation to original blocks

Ordinary and blinded proofs share the [liftability assumption](../core/README.md#liftable-air-assumption).
For the VM, we justify it by restricting a lifted assignment to original-height blocks.
Let `L` be the largest trace height after any repetition for blinding. An AIR
at original height `n` uses selectors at `X^(L/n)` and rotates by the global
`L`-row generator. Public tables, periodic columns and first/last row constraints
repeat with period `n`. Every block uses the same public inputs and auxiliary
scalar claims. An interior transition is unchanged when a block is extracted.
At its final row the successor changes from the next block's first row to the
same block's first row.

- Core ends in HALT with the operation-batch flags inactive. Chiplets ends in
  padding with its controller marker zero and starts with a controller start row.
  These boundary constraints eliminate the main successor dependencies at the
  wrap. And8 reads the current row of the fixed table.
- Every block starts the cyclic LogUp accumulator at zero. Changing to the
  block's own first row therefore preserves the last recurrence and its claimed
  normalized sum. The external reduction multiplies each claim by that AIR's
  original height, so it applies to the selected blocks with the same claims.
- EidosCompression has whole compression cycles in each block. The footer cycle
  advance is transition-gated, and the fingerprint register reads a zero
  successor at every cycle start. The remaining successor read is the missing
  rotation result in the last narrow lookup pair. Both slots of that pair have
  zero multiplicity on the final footer. Its entire column constraint there is
  `d0 * d1 * aux = 0`. Since the main commitment precedes the lookup challenges,
  each denominator on the lifted terminal edge is affine and monic in lookup
  alpha for fixed lookup beta and trace. Except for a zero denominator on that
  edge, the constraint forces `aux = 0`. Then the constraint holds after replacing
  the successor, including if the new denominator vanishes. Across the lifted
  Eidos trace the exceptional event is bounded by two possible alpha roots per
  block boundary under the challenger sampling bound. This is a lookup soundness
  event.

The [AIR dependency test](../../air/generated/tests/block_extraction.rs)
specializes the terminal constraints using the boundary conditions above and
identifies the Eidos lookup pair that needs this cancellation.

### Encoder sizing

An AIR of height `n` repeats its rows `r` times to reach `m = n*r`. The
subsequent lift to `L` multiplies degrees by `L/m`. Repetition gives the
encoder room for the masks, while lifting preserves the relative degree.
The committed LDE has `8m` points before lifting.

Let `D` be the AIR's ordinary quotient chunk count. The compiler checks that
counting transition selectors as degree one raises the maximum constraint
degree by at most one. Each ordinary factor has degree at most `m+h-1`,
and each transition contributes `r`. Since `r <= m+h-1`, the quotient has
degree below `Dm + delta`, where `delta = (D+1)(h-1) + r + 1`. The prover
chooses the smallest power-of-two repetition with `h <= m/8` and
`delta <= m`. AIRs using all global chunks also require `delta <= m/8`.
For smaller AIRs the unused chunks absorb the overflow.

The recursive VM can recover the common capacity directly from the original heights.
Let `N` be their maximum. And8 gives `N >= 65536`, and each original height `n >= 64`.
For up to 150 queries, `h <= 306`. With `D <= 8`, trying `m = N` gives
`delta <= 2746 + N/64 <= N/8` and `h <= N/8`. Thus every AIR has a feasible
padded height at or below `N`. The tallest AIR starts at `N`, so the maximum of
the minimal padded heights is exactly `N`.

Both verifiers derive commitment order by increasing `m`, breaking ties by AIR
index. With 29 queries and original log heights `[10, 8, 12, 16]`, the encoded
log heights are `[13, 13, 12, 16]`. The native and recursive verifiers absorb
`[4, 10, 8, 12, 16]` in both layouts. For the blinded proof they derive the
commitment order `[2, 0, 1, 3]` from those heights and the protocol parameters.

Selectors still use the original heights. The recursive verifier caches the
lifted point and inverse generator for each log height, then reads them in
AIR index order. In this example, Core and Chiplets share encoded log height
13 but read selector inputs at log heights 10 and 8 respectively.

The blinded VM transcript binds 16 extra coefficients at the ordinary cap of 128
and a salt width of four base-field elements per private leaf.
The verifier derives the ordinary terminal length from the public height and
folding schedule. A final fold down to 64 coefficients halves the extra count
to eight. The resulting 72 or 144 coefficients fill 18 or 36 Eidos blocks.
The independent DEEP mask fills the resulting capacity. With a rate of `9/64`,
29 queries and 17 bits of grinding, the conjectured query term is about 97.7 bits.
Other terms can lower the overall estimate.

Each AIR uses its ordinary `Dm` quotient grid and a power-of-two subset of
one additional coset large enough to recover the overflow. Lower-degree AIRs
read these samples from their committed LDE. At full blowup the prover uses
two short transforms. For `k` samples at `c H_k`, it reduces each private column
modulo `X^k - c^k` and `X^k - (ω_m c)^k`. This gives exactly the current and
successor rows in `2k` scratch rows. A successor is always one native trace row
ahead, even when the samples are far apart.

Let `G = g^(Dm)`. The ordinary grid determines `R = Q mod (X^(Dm) - G)`.
On the extra coset `X^(Dm) = -G`, so `(R - Q)/(2G)` determines the high
coefficients. The prover and verifier derive the same grid from the AIR degree
and original height. They reject heights that cannot fit the masks and grid.
The compiler checks the degree contract ahead of time.

The prover lifts each native coefficient at index `i` directly to `iL/m`,
retaining the original challenge weights. It checks the aggregate degree
before computing the chunk residues and sampling correlated masks.

A low-degree interpolant alone cannot establish divisibility of the constraint
numerator. Before returning a blinded proof, the prover runs the native verifier
locally. This checks the quotient identity at the transcript's random
out-of-domain point. It provides probabilistic rejection of invalid witnesses
without evaluating every constraint on every original trace row.

### Proven soundness estimates for blinded proofs

The [native estimator](../core/src/security.rs) grades both decoding regimes and takes
the stronger complete bound. Let `H` be the lifted trace height, `N = 8H` the LDE size
and `K = 9H/8` the initial coefficient count implied by the FRI remainder length.
Opening each column at two points gives an expanded rate `r = (K + 2)/N`.

- Unique decoding uses agreement `(1 + r)/2`.
- List decoding uses agreement `(1 + 1/(2m)) sqrt(r)` for each candidate
  `3 <= m <= min(1000, H/2)`, following [Haböck, Theorem 8](https://eprint.iacr.org/2022/1216.pdf#page=18).

Both regimes charge the query round `-log2(agreement)` bits per query plus query grinding.

The list size `(m + 1/2)/sqrt(r)` is bounded above by its ordinary counterpart
`(m + 1/2) sqrt(8)`. Likewise, Plonky3's exceptional-line count for batching and folding
is proportional to `N²/(K - 1)` at fixed `m`. Using `H` in place of `K` gives an upper
bound at each fold because full folds divide both dimensions by the same arity.
The independent challenge in `mask + scale * DEEP` adds one to the batching degree.

For constraint degree `d` and `c` quotient chunks, the out-of-domain identity has degree
at most `max(d(K + 1) + H - 1, cH + K + 1)`. The selectors and vanishing polynomial
still use the physical trace height. The recursive estimator allows `d = 9` and `c = 8`
and rounds conservatively to whole bits. At height `2^16` the blinded preset gives
58 proven bits under the same hash and Fiat-Shamir assumptions as ordinary proofs.

### Transcript hiding under the accepted Eidos model

The hiding claim is relative to the public proof shape and the normalized
LogUp sum disclosed for each AIR. The simulator receives these sums for the
sampled lookup challenges. They can reveal information about the witness.
Fiat–Shamir derives the challenges after the blinded main trace commitment
and auxiliary grinding, so fresh masks and salts can change the challenges
even for the same trace.

An observable proving failure can also leak information. If the challenges
make an active lookup denominator zero (a LogUp pole), the prover panics
while constructing the auxiliary trace. Which messages are active and what
they encode can depend on the witness. The transcript hiding argument does
not cover this failure channel.

For 29 queries, forming quotient values requires masked witness rows at each
query and its successor and at `z, zω, zω²`. That is at most 58 base points and
three quadratic points per native base-field column, hence at most 64 base-field
conditions. The prover uses `h = 2 * queries + 3 * extension_degree = 64`.
The mask vanishing factor is
nonzero at those points after projection to each native domain. Interpolation
over distinct base points and quadratic minimal polynomials gives jointly
uniform mask evaluations, with repeated or conjugate points sharing conditions.
[VM budget policy](src/setup.rs)

In the hiding-commitment hybrid, these masked witness values determine the
quotient at both OOD points and all queried rows. The correlated chunk masks
make the opened chunk values uniform subject to quotient reconstruction. At a
reconstruction node the matching chunk equals the quotient and the other chunks
vary freely. To recover the two base-field limbs of the quotient at an OOD
point, evaluate it there and at its conjugate using the same AIR challenges.
Conjugating the masked trace limb evaluations supplies the extra inputs. Each
independent chunk mask has at most 33 conditions per base-field limb from the
29 query points and the two quadratic OOD points.

The independent full-capacity DEEP mask `R` makes the polynomial
`S = R + γd` given to FRI uniform, where `d` is the DEEP composition. The
simulator samples `S`, runs FRI and grinding, and extends its earlier trace
and quotient samples at the resulting query indices. At those indices it
opens `R(x) = S(x) - γd(x)`.

The accepted Eidos model uses one shared family of programmable ideal
512-bit permutations indexed by the full message block, with forward and
inverse access. Merkle hashing, Fiat–Shamir, and raw Eidos and XOF calls
share this family and retain Eidos's output folding and masking. Public
setup uses the same modeled primitive.

For each private tree in each proof, the prover draws a fresh secret 256-bit
ChaCha12 key from the caller's securely seeded private CSPRNG. Each chunk of
the physical salt matrix uses its chunk index as the stream ID under that key.
The prover accepts 64-bit words below the Goldilocks prime and redraws rejected
words from the same stream. The hiding argument first replaces the caller's
output with independent random bits, then replaces the ChaCha12 streams with
independent random bytes. In this last hybrid, rejection sampling gives each
leaf four independent uniform Goldilocks elements. Opening selected leaves
reveals their salts in both the real proof and the hybrid.

The private leaf hash absorbs these four elements in a dedicated, zero-padded
final block. The simulator samples private leaf digests first and uses the
resulting roots in the actual transcript and grinding schedule. On opening a
leaf, it computes the chaining value from the simulated row and programs that
input to a uniformly sampled permutation output with the preselected digest.
[Eidos leaf hashing](../../crypto/src/hash/eidos/lmcs.rs)

For `M` salted leaves and a classical budget of `Q` other primitive calls,
the error from simulating salted commitments in this hybrid is at most
`(M*Q + binom(M, 2)) / p^4`, where `p = 2^64 - 2^32 + 1` is the Goldilocks
prime. The first term covers calls using a still-hidden salt block at any
chaining value. The second covers duplicate salts. Count both honest and
adversarial calls, including all attempted grinding lanes. There are three
salted trees with `8L` leaves each. The extra coset requires a root of order `16L`, so
`L <= 2^28` and `M <= 3 * 2^31`. At
`Q = 2^64`, the salt term is approximately `2^-159.4`. For the implemented
prover, add the caller CSPRNG's distinguishing advantage and the advantage of
distinguishing ChaCha12 streams from independent random bytes across all tree
keys, stream IDs, and output bytes used in the proofs under consideration.
[Domain ceiling](../core/src/shape.rs)

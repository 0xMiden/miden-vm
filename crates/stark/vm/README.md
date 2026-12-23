# Miden VM STARK backend

This crate implements the VM relation: STARK proving and verification, concrete setup and
configuration, security reporting, and recursive verifier inputs. Native verification is
available without default features. `std` enables shared setup and circuit caches; `prover`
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

`memory::default_budget()` uses a 64 GiB limit. The supplied value carries a shared
`miden_stark::memory::ProverMemoryModel` and the caller's byte limit. Processor applies an early
chiplet cap, a raw fragment-buffer check, and a budget check on the final padded heights.
The model estimates dominant VM proving allocations, including preprocessing and hash scratch.
It does not bound total process memory, concurrent proofs, or cached setups for other configurations.

Use `miden_vm_stark::debug::check_constraints(&trace)` to evaluate production constraints over a
completed trace. `VmTrace` provides trace inspection and buffer access.

Authored constraints and statement semantics live in `miden_air_definitions::vm`. The backend
consumes native evaluators and embedded ACE instructions from `miden-air` without compiling AIRs
at runtime.

`miden_air::vm::config` defines PCS presets and accepted relation, circuit, and setup digests;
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
Eidos proofs with an empty deferred root. The recursive verifier authenticates the salts
and quotient mask and returns the verified layout alongside the log height in the
eighth felt of the security descriptor. Both recursive estimators use the layout to
account for the larger FRI remainder and the extra DEEP batching challenge.

### Joint LogUp balance

Each AIR contributes a signed lookup total. The verifier needs their sum plus the public
boundary correction `c` to vanish. Both proof layouts check this equation in the quotient.

For a block of height `n`, write `t(j)` for row `j`'s contribution at regular lookup challenges.
The first auxiliary column stores the inclusive suffix sum `B`. Its last value is `t(n-1)`.
On each earlier row, `B(j) - B(j+1) = t(j)`. Summing over the block cancels the interior
values, leaving the subtotal in `B(0)`. This puts every subtotal at the same point, even
when the heights differ.

Let `L` be the largest encoded height and `m_i` the encoded height of AIR `i`. Each lifting map
`X -> X^(L/m_i)` fixes the first row at `X = 1`. Masks vanish there. Consequently, the joint
balance is the remainder when the prover divides

```text
c + sum_i B_i(X^(L/m_i))
```

by `X - 1`, where `B_i` denotes the committed accumulator polynomial. The four local quotients
use powers of `beta` from zero through three, leaving `beta^4` for the joint quotient.
The verifier checks the aggregate after multiplying by `z^L - 1`. The joint contribution is

```text
beta^4 * (z^L - 1) / (z - 1) * (c + sum_i B_i(z^(L/m_i))).
```

All four evaluations come from the existing auxiliary openings. The verifier never receives
the individual subtotals at `X = 1`.

The extraction argument starts from decoded trace polynomials satisfying the individual
constraints. To see how the joint term fits the usual composition check, fix the trace
polynomials and lookup challenges before sampling the two folding challenges. Reduce
the aggregate numerator modulo `X^L - 1`, treating `alpha` and `beta` as indeterminates.
The local constraints have distinct pairs of exponents, and only the joint term has
`beta` exponent four. Thus an identity in both challenges forces every remainder to
vanish. In particular, cancelling the common factor `(X^L - 1)/(X - 1)` gives the
first-row equation. The protocol samples the challenges and checks at one OOD point,
so extraction relies on the usual batching, opening and OOD soundness guarantees.

### Restricting the lifted relation to original blocks

Ordinary and blinded proofs share the [liftability assumption](../core/README.md#liftable-air-assumption).
Extract the **first** original-height block of each table. This preserves the joint balance
because the blocks contain the cells checked together at `X = 1`. The argument does not require
different blocks of a short table to have equal subtotals.

For an original height `n`, the AIR uses selectors at `X^(L/n)` and rotates by the common
`L`-row generator. Public tables, periodic columns and boundary selectors repeat with period
`n`, so interior constraints are unchanged. On the final row the successor becomes the first
row of the extracted block. The following facts justify that substitution.

- Core forces HALT on the last row. Its Boolean opcode bits and prefix checks select
  opcode 124. HALT is a control-flow operation outside SPAN and RESPAN, so `in_span`
  and both batch fields vanish.
- Chiplets sets all five selectors to one on the last row. The controller is inactive
  there and its `s0` is one, forcing `merkle_or_padding` to zero. On the first row the
  controller is active with `s0 = 1`. Its other two selector bits either both vanish
  (hash) or force a Merkle start. Both starts give the same terminal equations.
- And8 uses only the current row outside the accumulator recurrence.
- A suffix accumulator closes locally on the last row. If its implicit group has packed
  fraction `V/U` and the other fractions sum to `S`, the general last-row check is
  `U * (B - S) = V`. Core and Eidos choose groups that are inactive on that row and check
  `V = 0` and `B = S` separately. This keeps the selector-weighted equations within the
  degree bounds and still accounts for the other groups.
- Eidos blocks contain whole compression cycles. The cycle advance is transition-gated
  and the fingerprint register resets to zero on each header. The final narrow lookup
  pair includes a rotation reconstructed from the successor. Both multiplicities vanish
  on the footer, so its numerator vanishes there. Making this pair implicit removes its
  denominator from the last-row equation. The substitution therefore requires no division.

The [AIR dependency test](../../air/generated/tests/block_extraction.rs) checks the
terminal equations with independently chosen successors under these boundary conditions.

To recover the centered form of the same lookup equations, let `s = B(0)/n` and set
`A(j) = B(0) - B(j) - j*s` on the retained block. The native height is nonzero in
the field. Then `A(0) = 0` and `A(j+1) - A(j) + s = B(j) - B(j+1)` on interior rows.
At wraparound, `A(0) - A(n-1) + s = B(n-1)` because `n*s = B(0)`. These equalities
also hold after multiplication by the packed denominator. The means are private to
the extracted witness.

Chiplets and Eidos also move the implicit fraction from group zero to a group `k`.
To recover the group-zero packing, let `t` be the centered step above, `f_0` the fraction
stored in slot `k`, and `R` the sum of the other explicit fractions. Store `t - f_0 - R`
in slot `k`. This is the residual already checked for group `k`, and the group-zero
residual becomes `f_0`. Both cleared equations therefore hold without division.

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

The public statement and proof shape remain visible. At an evaluation point `x` outside
the trace domain, the joint quotient uses the public correction and the masked accumulator
values at the same projected points as the local constraints. Its divisor `x - 1` is
nonzero. Hence the joint term adds no witness evaluations to the simulation below.

An observable proving failure can leak information. If the challenges make an active
lookup denominator zero (a LogUp pole), the prover panics while constructing the auxiliary
trace. Which messages are active and what they encode can depend on the witness. The
transcript hiding argument does not cover this failure channel.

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

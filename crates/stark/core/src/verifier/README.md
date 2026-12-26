# Lifted STARK Verifier

End-to-end verification for the lifted STARK protocol using LMCS
commitments and the lifted FRI PCS. Supports multiple traces of different
power-of-two heights of at least 2 rows via virtual lifting.

Protocol-level overview lives in `miden-stark/README.md`.

## Entry Points

| Item | Purpose |
|------|---------|
| `VerifierInstance::verify` | Verify in-memory proof data and return the transcript digest and `VerifierParams` |
| `VerifierInstance::verify_encoded` | Decode a Miden proof with the statement's AIR count and verify it under the same limits |
| `VerifierParams` | Authenticated protocol settings and log₂ of the largest encoded height for security reporting |
| `Statement` | A `MultiAir` plus the per-proof inputs (`air_inputs`, optional `aux_inputs`) |
| `MultiAir` | Trusted statement definition: AIR instances, cross-AIR assertions, and a Fiat-Shamir `observe` hook |
| `StarkProofData` | Untrusted protocol, original log heights and raw transcript data |

```text
let verifier = VerifierInstance::new(config, &statement, preprocessed_commitment)?;
let (digest, verified) = verifier.verify(&proof, &limits)?;
```

For a serialized Miden proof, inspect the header to select trusted setup before decoding
the transcript. Only use the returned parameters for reporting once verification succeeds.

```text
let header = ProofHeader::read(bytes)?;
let commitment = trusted_commitment(header.params().log_blowup)?;
let verifier = VerifierInstance::new(config, &statement, Some(commitment))?;
let (digest, verified) = verifier.verify_encoded(header, &limits)?;
```

The `statement` carries its `MultiAir` (the AIRs and the cross-AIR assertions
from `eval_external`) plus the statement-owned `air_inputs` and (if any)
`aux_inputs`. Prover and verifier must use the same statement. Both rely on the
[liftability assumption](../../README.md#liftable-air-assumption), including for
a single AIR when blinding requires repetition. AIR authors must justify this property
for their constraints and public auxiliary claims.

Supply `VerifierLimits::Exact(params)` to pin one protocol, `VerifierLimits::Recursive`
to enforce recursive geometry, or `VerifierLimits::Native(bounds)` for explicit bounds.
The relation adapter selects the backend and trusted setup. For variable protocols the
application must also evaluate security using `verified.protocol()` and
`verified.log_capacity()`. Structured replay through
`StarkProof::from_data(&verifier, &proof, &limits)` checks the same bounds and returns
a parsed proof and transcript digest. Only full verification returns `VerifierParams`.

## Fiat-Shamir / statement binding

Seed the challenger with the application domain and ordered AIR relation. Observe the optional
trusted setup root, then geometry including the AIR count and masking parameters.
`Statement::observe` delegates public inputs to `MultiAir::observe` and appends the original
log heights in instance order. Each grinding step binds its difficulty and witness, including
both zeros when disabled. Before query grinding, bind the folding schedule declaration and
any unused entries. See the [transcript order](../../README.md#transcript-and-grinding).

## Transcript boundaries

`verify` rejects trailing transcript data (`TranscriptError::TrailingData`). If you
bundle extra data in the same transcript, you must manage boundaries yourself.

## Protocol flow

0. Validate the original heights against the AIRs. Derive the encoded heights and private commitment order from the validated heights, AIRs and PCS parameters.
1. Observe the optional setup root and geometry, then call `Statement::observe` for the public inputs and original heights.
2. Receive main trace commitment.
3. Check the grinding witness, then sample aux randomness.
4. Receive aux trace commitment and per-AIR auxiliary values in proof order.
5. Check the grinding witness, then sample constraint folding challenge `alpha` and cross-trace accumulator `beta`.
6. Receive quotient commitment.
7. Check the grinding witness, sample a nonzero OOD point `z` outside the trace and LDE domains, and derive `z_next`.
8. Verify PCS openings at `[z, z_next]` for the optional preprocessed tree, main, aux, and quotient. The DEEP mask in a blinded proof opens only at queries.
9. For each trace instance j, set `y_j = z^{r_j}` and evaluate folded constraints at `y_j`.
10. Accumulate across traces with `beta`.
11. Call `statement.eval_external(...)` once with the global view (challenges, all aux values and the validated `TraceShape` in instance order) and check each returned EF value is zero.
12. Reconstruct `Q(z)` from the opened quotient chunks.
13. Check quotient identity: `accumulated == Q(z) * (z^N - 1)`.
14. Reject trailing data and return the transcript digest and authenticated parameters.

## Mathematical background

This section assumes familiarity with STARK verifiers and explains how
*lifting* lets us verify mixed-height traces using a single uniform
opening point and a single quotient identity. The derivation below uses ordinary
proofs, where all domain sizes are powers of two.

In a blinded proof, `N` is the largest encoded height. For an AIR with original
height `n_j` and encoded height `m_j`, public columns and selectors still use
`z^(N/n_j)`. The private polynomial already includes repetition and masking,
so the PCS opens it at `z^(N/m_j)` and its native successor. The [prover's
derivation](../prover/README.md#mathematical-background) explains why both
projections give the same vanishing factor and how the correlated chunk
masks preserve the quotient identity.

### Domains and cosets

Let:

- $N = 2^n$ be the **maximum** trace height across all traces.
- $D = 2^d$ be the **constraint degree** (quotient-domain blowup).
- $B = 2^b$ be the **PCS/FRI blowup**, with $D \le B$.
- $g$ be the canonical multiplicative shift for the largest LDE domain.

Define subgroups:

$$
H = \langle \omega_H \rangle,\ |H| = N
\qquad
J = \langle \omega_J \rangle,\ |J| = N\,D
\qquad
K = \langle \omega_K \rangle,\ |K| = N\,B
$$

and shifted cosets $gH, gJ, gK$.

### What "lifted traces" mean to the verifier

Suppose instance $j$ has trace height

$$
n_j = N / r_j
\qquad\text{with } r_j = 2^{\ell_j}.
$$

Let $t_j(X)$ be the degree-$<n_j$ interpolant of the trace column (over $H^{r_j}$),
and define the lifted polynomial

$$
t_j^*(X) := t_j(X^{r_j}).
$$

Key facts:

1. $\deg(t_j^*) < N$, so it fits the max-degree regime.
2. For any point $x$, $t_j^*(x) = t_j(x^{r_j})$.
3. Choosing the commitment coset shift as $g^{r_j}$ makes the evaluation domains
   line up: $(gK)^{r_j} = g^{r_j} K^{r_j}$.

#### Uniform-height view

Conceptually, each short trace is "stretched" to height $N$ by repeating it $r_j$
times. From the verifier's perspective every trace behaves like a single
height-$N$ object:

- there is one global out-of-domain point $z$,
- one global "next-row" multiplier $\omega_H$ (the generator of the max trace domain),
- and each trace instance uses a different *projection* of that point.

### How openings at $[z,\ z\cdot\omega_H]$ give per-trace local/next pairs

The verifier samples a single $z$ outside both the max trace domain $H$ and the max
LDE coset $gK$, and sets:

$$
z_{\mathrm{next}} = z \cdot \omega_H.
$$

For instance $j$, define the **virtual** evaluation point

$$
y_j := \pi_{r_j}(z) = z^{r_j}.
$$

Then:

$$
t_j^*(z) = t_j(z^{r_j}) = t_j(y_j),
$$

and for the next-row point:

$$
t_j^*(z_{\mathrm{next}})
  = t_j\big((z\cdot\omega_H)^{r_j}\big)
  = t_j\big(z^{r_j}\cdot\omega_H^{r_j}\big)
  = t_j\big(y_j\cdot\omega_{H^{r_j}}\big).
$$

Since $\omega_{H^{r_j}} = \omega_H^{r_j}$ is the generator of the smaller trace domain,
the pair opened at $[z,z_{\mathrm{next}}]$ is exactly the local/next pair needed
to evaluate AIR transition constraints for that trace.

This is why verifier code computes `y_j = z^{r_j}` and evaluates selectors/periodics
at $y_j$, while requesting PCS openings only at the global points
$[z,z_{\mathrm{next}}]$.

### Constraint folding at the lifted OOD point

For each instance $j$, the verifier:

1. Interprets the opened main/aux values as $(T_j(y_j),\ T_j(y_j\cdot\omega_{H^{r_j}}))$.

2. Computes row selectors at $y_j$ using:

$$
Z_{H^{r_j}}(y_j) = y_j^{n_j} - 1,
$$

and the unnormalized selector formulas (matching `LiftedDomain::selectors_at`):

$$
\mathrm{is\_first}(y) = \frac{Z_{H^{r_j}}(y)}{y-1},
\quad
\mathrm{is\_last}(y) = \frac{Z_{H^{r_j}}(y)}{y-\omega_{H^{r_j}}^{-1}},
\quad
\mathrm{is\_transition}(y) = y-\omega_{H^{r_j}}^{-1}.
$$

3. Evaluates periodic columns at $y_j$ (each period-$p$ column is evaluated at
   $y_j^{n_j/p}$).

4. Folds constraints with challenge $\alpha$ using Horner accumulation:

$$
\mathrm{folded}_j
  = (((c_0\cdot\alpha + c_1)\cdot\alpha + c_2)\cdots)\cdot\alpha + c_k.
$$

5. Accumulates across instances using challenge $\beta$:

$$
\mathrm{acc} \leftarrow \mathrm{acc}\cdot\beta + \mathrm{folded}_j.
$$

Because lifting is composition by $X^{r_j}$, "evaluate then lift" matches
"lift then evaluate": $N_j^*(z) = N_j(z^{r_j})$. The verifier's accumulation
matches the prover's accumulation at the max point $z$.

### Quotient reconstruction at $z$

The prover commits to a single quotient object representing $Q$ on the max quotient
domain $gJ$, sent as $D$ "chunk" polynomials $q_0,\dots,q_{D-1}$ of degree $<N$.

At verification time we open each $q_t$ at $z$ and reconstruct $Q(z)$ via the
barycentric formula in `reconstruct_quotient`:

- Let $\omega_S := \omega_J^N$ be the $D$-th root of unity.
- Let $u := (z/g)^N$.
- Define weights

$$
  w_t := \frac{\omega_S^t}{u - \omega_S^t}.
$$

Then:

$$
Q(z) = \frac{\sum_{t=0}^{D-1} w_t\,q_t(z)}{\sum_{t=0}^{D-1} w_t}.
$$

### The quotient identity

After accumulating all folded constraint evaluations, the verifier checks:

$$
\mathrm{acc} = Q(z)\cdot Z_H(z),
\qquad
Z_H(z) = z^N - 1.
$$

This is the lifted analogue of the classic STARK quotient identity. It works for
mixed-height traces because each instance's constraints were evaluated at its projected
point $y_j = z^{r_j}$.

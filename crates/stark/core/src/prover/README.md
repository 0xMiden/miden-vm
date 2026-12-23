# Lifted STARK Prover

End-to-end proving for the lifted STARK protocol using LMCS commitments
and the lifted FRI PCS. Supports multiple traces of different power-of-two
heights of at least 2 rows via virtual lifting.

Protocol-level overview lives in the [crate README](../../README.md).

## Entry Points

| Item | Purpose |
|------|---------|
| `prove` | Prove one or more AIR instances |
| `prove_zk` | Blind private columns with fresh caller-supplied randomness |
| `ProverStatement` | Validated proving input: a `Statement` plus per-AIR main witness traces in instance order |
| `Statement` | A `MultiAir` plus the per-proof inputs (`air_inputs`, optional `aux_inputs`) |
| `MultiAir` | Trusted statement definition: AIR instances, cross-AIR assertions, and a Fiat-Shamir `observe` hook |

```text
prove(&config, witness, setup, challenger)
prove_zk(&config, witness, setup, challenger, &mut rng)
```

A `MultiAir` impl exposes its AIRs via `type Air` + `fn airs() -> &[Self::Air]`
and optionally overrides `max_aux_inputs()`, `eval_external(...)`, `first_row_balance()`, and
`observe(challenger, ...)` (defaults: zero `aux_inputs` budget, no cross-AIR assertions,
and framed observation of the total public-input count, flattened `air_inputs`, `max_aux_inputs()`,
`aux_inputs.len()`, then `aux_inputs`). The `observe` and `eval_external` hooks receive the original
row counts in instance order. If the relation declares a first-row balance,
`Statement::new` records its correction function. The prover and verifier later evaluate
it on the lookup challenges and `aux_inputs`. Each AIR builds its auxiliary trace via
`LiftedAir::build_aux_trace_with_preprocessed`. The default delegates to
`build_aux_trace` for AIRs that do not use the cached preprocessed trace.

A `Statement` wraps a `MultiAir` with per-AIR `air_inputs` and optional `aux_inputs`.
`Statement::new` accepts `(AIR instance index, public inputs)` entries, validates each
entry against its AIR, and permits omission only for AIRs with no public inputs.
A `ProverStatement` wraps a `Statement`
with `traces()` (per-AIR main witness traces in instance order); `ProverStatement::new`
validates the trace shape. The same `MultiAir` drives both proving and
verification — the verifier takes the `Statement`, the prover the `ProverStatement`.

Both entry points consume the witness and return a `StarkOutput` (proof and
digest) together with the public `Statement`. This crate does not prescribe
the *initial* challenger state used for Fiat-Shamir.

## Fiat-Shamir / transcript binding

The caller must bind the PCS geometry, grinding schedule and AIR configurations into the
challenger before calling `prove` or `prove_zk`. For Miden configurations, use
`protocol_challenger(&config)` to bind the geometry and schedule. Both entry points absorb the
optional trusted setup root first. `Statement::observe` delegates the public inputs to
`MultiAir::observe` and appends the AIR count and original log heights in instance order.

The verifier derives the private commitment order and maximum encoded height
from the AIRs, original heights and PCS parameters in both layouts. Public
tables stay in their original height order. See the [module docs](mod.rs)
for the caller's contract.

## Protocol flow

0. Validate trace dimensions against the AIR definitions and check the optional setup.
1. Absorb the setup root if present and call `Statement::observe` to bind the inputs and shape.
2. Commit main trace LDE on nested coset (bit-reversed), observe commitment.
3. Grind, sample aux randomness, build aux traces from the original rows, check external assertions in instance order, commit aux LDE and send public aux values in commitment order.
4. Grind, then sample constraint folding challenge `alpha` and cross-trace accumulator `beta`.
5. Build periodic LDEs for periodic columns on each evaluation grid.
6. Compute each AIR's quotient on its native quotient coset, recovering any masked tail from extra samples.
7. Combine the lifted per-AIR quotients with the optional first-row quotient and check the aggregate degree bound.
8. Commit quotient chunks and, in blinded mode, the query-only DEEP mask.
9. Grind, then sample a nonzero OOD point `z` outside the trace subgroup and LDE coset, derive `z_next`.
10. Open via PCS at `[z, z_next]` for the optional setup, main, aux, and quotient trees.
11. For a blinded proof, replay verification locally before returning it. Sparse interpolation alone cannot establish divisibility by the vanishing polynomial.

## Mathematical background

This section assumes familiarity with classic STARKs and focuses on what
changes with **lifting** — how the prover avoids work on the largest
("lifted") domains. We first describe ordinary proofs,
where the trace heights and domain sizes are powers of two.

### Domains and cosets

Let:

- $N$ be the **maximum** trace height across all AIRs in the proof; $n_j$ is AIR
  $j$'s trace height and $r_j = N / n_j$.
- $D_j$ be AIR $j$'s **quotient degree factor**, derived from its
  constraint-degree bound; its native quotient evaluation domain has size
  $n_j D_j$. Let $D_{\max} = \max_j D_j$.
- $B$ be the **PCS/FRI blowup** used for commitment domains, with
  $D_{\max} \le B$.
- $g$ be the canonical LDE shift for size $NB$. For a field of two-adicity
  $s$, this is `F::GENERATOR` raised to $2^s/(NB)$.

Define two-adic subgroups:

$$
H = \langle \omega_H \rangle,\ |H| = N
\qquad
J = \langle \omega_J \rangle,\ |J| = N\,D_{\max}
\qquad
K = \langle \omega_K \rangle,\ |K| = N\,B
$$

with the usual relationships:

$$
\omega_H = \omega_J^{D_{\max}} = \omega_K^B
\qquad
H = J^{D_{\max}} = K^B
\qquad
J = K^{B/D_{\max}}.
$$

We work over shifted cosets $gH, gJ, gK$. The **global quotient coset** is
$gJ$ of size $N D_{\max}$.

### Mixed heights via lifting

Trace $T_j$ has height $n_j = N / r_j$ with $r_j$ a power of two.

Intuitively, **lifting** makes $T_j$ look like a height-$N$ trace by stacking $r_j$
copies of it. Algebraically, if $t_j(X)$ is the degree-$<n_j$ interpolant over $H^{r_j}$,
the *lifted* polynomial is

$$
t_j^*(X) = t_j(X^{r_j}),
$$

which has degree $< N$.

The key map is the projection

$$
\pi_{r}(X) = X^{r}.
$$

It maps max-size domains onto smaller ones:

$$
\pi_{r_j}(H) = H^{r_j} \quad\text{and}\quad \pi_{r_j}(gK) = (gK)^{r_j} = g^{r_j} K^{r_j}.
$$

#### Commitment domains: nested cosets without extra LDE work

For each trace $T_j$, the prover commits to its LDE evaluations on the **nested**
coset $(gK)^{r_j}$ (size $n_j B$), not on the full $gK$ (size $N B$).

Concretely, `commit_traces` chooses the per-trace coset shift

$$
\text{shift}_j = g^{r_j},
$$

so that evaluating on $\text{shift}_j \cdot K^{r_j}$ matches the image of $gK$
under $X \mapsto X^{r_j}$. This is the core "no work on the lifted domain" win:
the LDE of a short trace has only $n_j B$ rows.

#### Trace commitments in blinded proofs

For each AIR, let $n$ be the original height, $m$ its encoded height and $L$
the largest encoded height. Ordinary proofs use $m=n$ and $L=N$. In a blinded
proof, the prover interpolates each private column $T$ and commits to

$$
T(X^{m/n}) + (X^m - 1) \rho(X).
$$

The first term repeats the rows. The mask vanishes on those rows. Main and
auxiliary columns use the same encoder with fresh masks. When `salt_width`
is nonzero, each private tree also uses independent leaf salts. Public
auxiliary claims remain visible.

The lift from $m$ to $L$ replaces $X$ by $X^{L/m}$. Selectors, periodic
columns and preprocessed values use the original height, so at a native
point $x$ they use $y=x^{m/n}$. This gives the same vanishing denominator
$y^n-1=x^m-1$. Rotating $x$ by one native row rotates $y$ by one original
row. See [the VM sizing example](../../../vm/README.md#encoder-sizing) for
how the prover chooses $m$.

### Quotient-domain constraint evaluation

As in a classic STARK, constraints produce a numerator polynomial divisible by the
trace vanishing polynomial. The twist is **where** we evaluate it.

For an ordinary proof with quotient degree factor $D_j$, the quotient $Q_j$ has
degree bound $n_j D_j$, so it suffices to evaluate it on a coset of
size $n_j D_j$ rather than on the full commitment coset of size $n_j B$.

Implementation-wise:

- The committed trace LDEs are stored on $gK$ (or its nested coset for short
  traces) in **bit-reversed** row order.
- The native quotient coset of size $n_j D_j$ is the first $n_j D_j$ points of
  the per-trace LDE coset under this ordering.
- We obtain a zero-copy natural-order view of trace values on that coset by
  truncating and bit-reversing. This is what
  `Committed::evals_on_quotient_domain` encodes.

#### Quotient recovery in blinded proofs

For quotient degree factor $D$, the first $Dm$ bit-reversed LDE rows give
the native quotient grid. Let $G$ be the grid shift raised to $Dm$.
Interpolation gives $R = Q \bmod (X^{Dm} - G)$. A masked quotient can have
a short tail $T$ with

$$
Q = R + (X^{Dm} - G)T.
$$

On the odd half of the doubled grid, $X^{Dm}=-G$, so $T=(R-Q)/(2G)$ there.
Choose a coset $cH_k$ in that half with $k>\deg T$. Interpolate the extra
$k$ samples of $Q$ and reduce $R$ modulo $X^k-c^k$ to recover $T$ in
coefficient form. Each successor uses the native row generator, even when
the samples are sparse. If the committed grid has no spare rows, two short
FFTs provide the current and successor rows.

### Folding per-AIR quotients

For AIR $j$, let $D_j$ be the quotient degree factor required by its
constraints. The expensive part of proving is evaluating constraints across a
domain. We avoid the global $gJ$ entirely: each AIR is divided locally on its
native coset, and the per-AIR quotients are then folded in coefficient form.

This is the implementation form of the older "lift numerators, divide once on
$gJ$" identity. The two views agree because, with $Y = X^{r_j}$,

$$
Z_{H^{r_j}}(X^{r_j}) = X^N - 1 = Z_H(X),
$$

so if a numerator factors as $N_j(Y) = Z_{H^{r_j}}(Y)\,Q_j(Y)$ on the small
domain, then on the global domain

$$
\frac{N_j(X^{r_j})}{Z_H(X)} = Q_j(X^{r_j}).
$$

Lifting the small quotient $Q_j$ by $X \mapsto X^{r_j}$ produces exactly what
the lifted numerator would have produced after a global division by $Z_H$. So
we may divide AIR-by-AIR on the small domain and fold afterwards.

Write $gJ_j$ for AIR $j$'s native quotient coset of size $n_j D_j$, with
shift $g^{r_j}$. The procedure for each AIR is:

1. Evaluate the $\alpha$-folded constraint numerator on $gJ_j$. The prover
   precomputes the powers of $\alpha$ in AIR emission order and batches base
   and extension constraints separately. This gives the verifier's Horner sum.

2. Divide by $Z_{H^{r_j}}(X) = X^{n_j} - 1$ on $gJ_j$ to obtain $Q_j$ on $gJ_j$.

3. Interpolate $Q_j$ on that coset. In blinded mode, use the encoded height
   $m_j$ in place of $n_j$, $L$ in place of $N$, and recover the tail as above.

4. For $a$ AIRs in commitment order, add coefficient $i$ of $Q_j$ at index
   $i r_j$ with weight $\beta^{a-1-j}$. The local quotients contribute

$$
Q_{\mathrm{local}}(X) = \sum_{j=0}^{a-1} \beta^{a-1-j} Q_j(X^{r_j}).
$$

For example, if $r_j=4$, the term $cX^3$ contributes
$\beta^{a-1-j} c X^{12}$. This works even when $D_j<D_{\max}$, so the
prover can skip extending each quotient to a denser grid. It checks the
aggregate degree after all contributions have been added.

When the relation declares a first-row balance with correction $c$, let $B_j$ be AIR $j$'s
first committed auxiliary column, including its mask in blinded proofs.
Every lifting map sends $1$ to $1$, so the joint balance is exactly the
remainder of $c+\sum_j B_j(X^{r_j})$ upon division by $X-1$. The prover
checks that this remainder vanishes and folds the quotient with its own
power of $\beta$.

$$
Q(X) = Q_{\mathrm{local}}(X)
     + \beta^a \frac{c+\sum_j B_j(X^{r_j})}{X-1}.
$$

The quotient builder reads the coefficients during trace commitment, before the LDE
reuses their storage. It checks the remainder of the sum before applying the folding
weight. For relations without a first-row constraint, $Q=Q_{\mathrm{local}}$.

### Vanishing division (periodicity trick)

On $gJ_j$ (size $n_j D_j$), the AIR's local vanishing polynomial

$$
Z_{H^{r_j}}(X) = X^{n_j} - 1
$$

takes only $D_j$ distinct values, since for $x = g^{r_j}\,\omega^i$ with $\omega$
of order $n_j D_j$:

$$
x^{n_j} = g^{n_j r_j}\,\omega_S^i
\qquad\text{where } \omega_S := \omega^{n_j} \text{ has order } D_j.
$$

So division by $Z_{H^{r_j}}$ on $gJ_j$ batch-inverts those $D_j$ values once and
indexes them by $i \bmod D_j$.

### Quotient commitment

After all AIRs are folded in we have the coefficients of $Q$.
We commit to LDE evaluations of the $D_{\max}$ degree-$<N$ chunks
$q_0,\dots,q_{D_{\max}-1}$ on $gK$.

The decomposition: $gJ$ splits into $D_{\max}$ disjoint $H$-cosets,

$$
gJ = \bigsqcup_{t=0}^{D_{\max}-1} g\,\omega_J^t\,H,
$$

and $q_t$ is the unique degree-$<N$ polynomial agreeing with $Q$ on
$g\,\omega_J^t\,H$.

Let $D=D_{\max}$ and $a_t=(g\,\omega_J^t)^N$. Each point on coset $t$
satisfies $X^N=a_t$. Splitting $Q$ into blocks $B_j$ of $N$ coefficients
therefore gives

$$
Q(X) = \sum_{j=0}^{D-1} X^{jN} B_j(X), \qquad
q_t(X) = Q(X) \bmod (X^N-a_t) = \sum_{j=0}^{D-1} a_t^j B_j(X).
$$

For each coefficient index within a block, a length-$D$ coset DFT evaluates
the sum at all $a_t$. Transposing gives one column per chunk. The prover
flattens extension coefficients into base-field coordinates and evaluates
the chunks on $gK$ in bit-reversed order.

#### Correlated masks in blinded proofs

Replace $N$ by $L$ in the decomposition above. Write the aggregate quotient
as $Q=R+(X^{DL}-g^{DL})T$, with $\deg R<DL$. The same DFT gives the
residues $q_t$ of $R$. The prover adds $(X^L-a_t)M_t(X)$ to each residue,
preserving its values on the corresponding coset.

To see why these masks must be correlated, let $w_t$ be the reciprocal of
$\prod_{s\ne t}(a_t-a_s)$. The Lagrange basis polynomial for node $a_t$ is
$w_t(Y^D-g^{DL})/(Y-a_t)$. At $Y=X^L$, its denominator cancels the factor
in the mask. The masks together contribute

$$
(X^{DL}-g^{DL})\sum_t w_t M_t(X).
$$

The prover samples the other masks and solves for $M_0$ so that the sum
equals $T$. Thus the verifier reconstructs $Q(z)$ from the masked chunks
even off the cosets.

The PCS uses the high coefficients of the private traces and chunks to
correct the openings at $z$ and $z\omega_H$ (with $|H|=L$). A separate
random polynomial masks the DEEP composition before FRI. It is committed
with the chunks and opened only at query positions.

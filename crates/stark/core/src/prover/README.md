# Lifted STARK Prover

End-to-end proving for the lifted STARK protocol using LMCS commitments
and the lifted FRI PCS. Supports multiple traces of different power-of-two
heights of at least 2 rows via virtual lifting.

Protocol-level overview lives in `miden-stark/README.md`.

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
and optionally overrides `max_aux_inputs()`, `eval_external(...)`, and
`observe(challenger, ...)` (defaults: zero `aux_inputs` budget, no cross-AIR assertions,
and framed observation of the total public-input count, flattened `air_inputs`, `max_aux_inputs()`,
`aux_inputs.len()`, then `aux_inputs`; the protocol observes instance count and
`log_heights` after that hook). Each AIR builds its auxiliary trace via
`LiftedAir::build_aux_trace_with_preprocessed`. The default delegates to
`build_aux_trace` for AIRs that do not use the cached preprocessed trace.

A `Statement` wraps a `MultiAir` with per-AIR `air_inputs` and optional `aux_inputs`.
`Statement::new` accepts `(AIR instance index, public inputs)` entries, validates each
entry against its AIR, and permits omission only for AIRs with no public inputs.
A `ProverStatement` wraps a `Statement`
with `traces()` (per-AIR main witness traces in instance order); `ProverStatement::new`
validates the trace shape. The same `MultiAir` drives both proving and
verification — the verifier takes the `Statement`, the prover the `ProverStatement`.

## Transcript and proof shape

Seed the challenger with the protocol parameters, grinding schedule and AIR configuration.
The prover grinds before sampling auxiliary randomness, the composition challenges and the OOD point.
Both entry points observe the optional public setup, statement inputs and original
heights. The blinded transcript also binds the layout, maximum encoded height
and private commitment order before the first private root. The verifier
derives these values independently from the AIRs, original heights and PCS
parameters. Public tables stay in their original height order.

## Trace commitments

For each AIR, let `n` be the original height, `m` its encoded height and `L`
the largest encoded height. Ordinary proofs use `m = n`. In a blinded proof,
the prover interpolates each private column `T` and commits to

```text
T(X^(m/n)) + (X^m - 1) rho(X).
```

The first term repeats the rows. The mask vanishes on those rows. The prover
builds auxiliary traces from the original witness after sampling the lookup
challenges. It uses the same encoder for main and auxiliary columns. Each
blinded private tree also has independent leaf salts.

## Quotient recovery

For quotient degree factor `D`, the first `Dm` bit-reversed LDE rows give the
native quotient grid. Interpolation gives `R = Q mod (X^(Dm) - G)`, where
`G` is the grid shift raised to `Dm`. For ordinary traces this determines `Q`.

Blinded traces can have a short tail `T` with `Q = R + (X^(Dm) - G)T`.
On the odd half of the doubled grid, `X^(Dm) = -G`. Interpolate the extra
`k` samples and reduce `R` modulo `X^k - c^k` to recover `T = (R - Q)/(2G)`
on that coset. Each successor uses the native row generator, even when the
samples are sparse. If the committed grid has no spare rows, two short FFTs
provide the current and successor rows. See the [VM sizing example](../../../vm/README.md#encoder-sizing).

## Aggregation and openings

Lifting a native quotient replaces `X` by `X^(L/m)`. The prover accumulates
coefficient `i` at index `iL/m`, weighted by the AIR's power of the batching
challenge. It checks the aggregate degree and computes chunk residues on the
reconstruction cosets. In blinded mode the chunk masks are correlated so
the weighted recombination still gives the aggregate quotient.

The PCS opens the traces and chunks at the OOD point and its successor.
A separate random polynomial masks the blinded DEEP composition before FRI.
The prover verifies each blinded proof locally before returning it because
sparse interpolation alone cannot establish divisibility by the vanishing
polynomial. Public auxiliary claims remain visible.

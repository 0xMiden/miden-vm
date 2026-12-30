---
title: "LogUp: Multivariate Lookups with Logarithmic Derivatives"
sidebar_position: 3
---

# LogUp: multivariate lookups with logarithmic derivatives

[LogUp](https://eprint.iacr.org/2022/1530.pdf) proves multiset equality through logarithmic
derivatives. Given a column $a$ of lookup requests and a table column $b$ with multiplicities $m$,
the basic identity is:

$$
\sum_{i=0}^{l-1} \frac{1}{(\alpha - a_i)} =
\sum_{i=0}^{n-1} \frac{m_i}{(\alpha - b_i)}
$$

In the above:
- $l$ is the number of values in $a$, which must be smaller than the size of the field. The Miden
  base field has modulus $p = 2^{64} - 2^{32} + 1$, so $l < p$.
- $n$ is the number of values in $b$, which must also satisfy $n < p$.
- $m_i$ is the multiplicity of $b_i$, which is expected to match the number of times $b_i$ occurs
  in $a$.
- $\alpha$ is a random value sent to the prover after it commits to the execution trace.

The equality of these rational sums implies equality of the encoded multisets except with the
standard challenge-collision and zero-denominator probability.

## Usage in Miden VM

Miden VM uses LogUp for both [virtual tables](./index.md#virtual-tables-in-miden-vm) and
[communication buses](./index.md#communication-buses-in-miden-vm). The diagrams below illustrate
the basic request-and-table construction, where component $X$ requests values supplied by table
$T$.

![logup_component_x](../../img/design/lookups/logup_component.png)

![logup_table_t](../../img/design/lookups/logup_table.png)

### Typed message encoding

Every interaction has a `BusId` and payload values assigned to fixed positions within a width-$W$
message. After the prover commits to the main traces, the verifier samples extension-field
challenges $\alpha$ and $\beta$. For zero-based bus identifier $b$, let $v_j$ be the value in
payload position $j$, or zero when that position is unused. The denominator is

$$
d(b, v) = \underbrace{\alpha + (b + 1)\beta^W}_{\mathtt{bus\_prefix}[b]}
    + \sum_{j=0}^{W-1} \beta^j v_j.
$$

The bus prefix domain-separates message types, while each message schema assigns its fields to
fixed payload positions. Contributions with the same encoded denominator balance when their
signed multiplicities sum to zero, except with the standard challenge-collision probability.

### Signed interactions

An interaction with signed multiplicity $m$ contributes $m/d$ to the LogUp sum. The native VM
execution proof assigns positive multiplicities to providers and virtual-table insertions, and
negative multiplicities to consumers and virtual-table removals. A table row may use a larger
multiplicity to provide the same encoded value several times.

The aggregate precompile proof fixes polarity per relation schema. Many arithmetic and storage
relations use positive consumers and negative providers, while Eidos owner/controller relations
use the native VM orientation. Globally negating every endpoint of any one relation is equivalent;
what matters is that its providers and consumers use opposite signs consistently.

For row $r$, let

$$
t(r) = \sum_j \frac{m_j(r)}{d_j(r)}
$$

be the sum of all interactions emitted on that row.

### Constraints

The lookup builder packs interactions into groups. For group $k$, let $N_k/D_k$ be the
sum of its signed fractions. Column 0 holds the accumulator. Each group except one has a
column $f_k$ constrained on every row by

$$
D_k f_k - N_k = 0.
$$

The accumulator recurrence determines the remaining group's contribution. If group $h$ is
implicit, write $s(r)=\sum_{k\ne h} f_k(r)$ for the sum of the explicit fractions on row $r$.
When the denominators are nonzero, the row total is $t(r) = s(r) + N_h(r)/D_h(r)$.

### Native VM execution proof

The Core, Chiplets, Eidos compression, and `And8` AIRs each accumulate from the last row
back to the first. For a trace of height $n$, the suffix sum satisfies

$$
B(n-1)=t(n-1), \qquad B(r)=t(r)+B(r+1) \quad (0\le r<n-1).
$$

On a transition row the AIR enforces $D_h(B(r)-B(r+1)-s(r))=N_h$. On the last row it
enforces $D_h(B(n-1)-s(n-1))=N_h$. In Core and Eidos, the implicit group is inactive on
the last row. These AIRs check $N_h=0$ and $B(n-1)=s(n-1)$ separately to keep the degree
within their respective bounds. Other groups can still contribute on that row.

The first cell $B_i(0)$ of each AIR $i$ holds its total. All first rows correspond to
$X=1$ after lifting, so a single constraint in the quotient checks

$$
\sum_i B_i(0) + c_{\mathrm{boundary}} = 0.
$$

Here $c_{\mathrm{boundary}}$ is the signed contribution of the program hash, deferred
roots, and kernel procedure digests at the sampled challenges. The verifier uses the
existing auxiliary openings to check the quotient. The proof contains no per-AIR means.

### Aggregate precompile proof

Each precompile AIR reports its mean $\sigma'=\frac{1}{n}\sum_r t(r)$ and starts its
accumulator at $a(0)=0$.

#### Normalized cyclic closure

On every row, including the last-to-first transition, the AIR enforces
$D_h(a(r+1)-a(r)-s(r)+\sigma')=N_h$, with row indices taken modulo $n$. For nonzero
denominators this gives

$$
a((r + 1) \bmod n) = a(r) + t(r) - \sigma'.
$$

Summing around the cycle cancels the accumulator differences, so the verifier recovers
each total by multiplying the reported mean by the corresponding trace height. It checks
the balance outside the quotient, adding the fixed boundary contribution once.

$$
\sum_i n_i\sigma'_i + c_{\mathrm{boundary}} = 0.
$$

### Extending the construction to multiple components

The same bus may receive interactions from multiple components. Each interaction contributes its
own signed fraction to $t(r)$:

> $$
> t(r) = \frac{m}{d_T} - \frac{1}{d_X} - \frac{1}{d_Y}.
> $$

The lookup layout splits or packs these terms across auxiliary columns so that every
cross-multiplied constraint remains within the AIR's declared degree bound.

### Extending the construction with flags

Boolean flags determine whether an interaction is present. If $f_x$ and $f_y$ select requests from
$X$ and $Y$, their row contribution is

> $$
> t(r) = \frac{m}{d_T} - \frac{f_x}{d_X} - \frac{f_y}{d_Y}.
> $$

The selector degree contributes to the cross-multiplied constraint degree and therefore affects how
many interactions can share an auxiliary column.

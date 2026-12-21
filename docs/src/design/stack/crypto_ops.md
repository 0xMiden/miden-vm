---
title: "Cryptographic Operations"
sidebar_position: 8
---

# Cryptographic operations
In this section we describe the AIR constraints for Miden VM cryptographic operations.

Cryptographic operations in Miden VM are supported by the hash, memory, bitwise, and ACE chiplets.
The Core AIR removes each typed request from the relevant [LogUp](../lookups/logup.md) relation
with negative multiplicity; the AIR or component responsible for that relation adds the matching
response with positive multiplicity.

Hasher interactions use typed, domain-separated LogUp messages. For message kind $k$, controller
address $a$, node index $n$, and payload $p$, write

$$
H_k(a,n,p) = P_k + a + \beta n + \sum_{i=0}^{|p|-1}\beta^{i+2}p_i,
$$

where $P_k$ is the fixed bus prefix for that semantic message kind. The separate prefixes
domain-separate equal payloads except with the standard random-encoding collision probability.

## COMPRESS

The `COMPRESS` operation applies one Eidos compression to the top 12 stack elements, arranged as
`[BLOCK_LO, BLOCK_HI, CV]`. The 8-element message block is preserved and the 4-element chaining
value is replaced with the updated chaining value:

```text
Before: [BLOCK_LO, BLOCK_HI, CV,  ...]
After:  [BLOCK_LO, BLOCK_HI, CV', ...]
```

The prover supplies the hasher-controller row address in helper register $h_0$. The controller row
commits the input state and returned chaining value to one physical 32-row block in the standalone
Eidos compression AIR. The decoder removes both typed messages from the chiplet bus.

For `COMPRESS`, define the input and output values as follows:

$$
v_{input} = H_{linear\_init}(h_0, 0, [s_0,\ldots,s_{11}])
$$

$$
v_{output} = H_{return}(h_0, 0, [s'_8,\ldots,s'_{11}])
$$

The one-row controller overlays its input and output at the same address; the compression AIR
enforces the 32-row computation behind that controller row.

The Core row removes both messages with multiplicity $-1$. Matching positive messages from the
hasher controller bind the input state and returned chaining value to a valid Eidos compression.

The effect of this operation on the rest of the stack is:
* **No change** in positions $0$ through $7$ and from position $12$ onward.

## MPVERIFY
The `MPVERIFY` operation verifies that a Merkle path from the specified node resolves to the specified root. This operation can be used to prove that the prover knows a path in the specified Merkle tree which starts with the specified node.

Prior to the operation, the stack is expected to be arranged as follows (from the top):
- Value of the node, 4 elements ($V$ in the below image)
- Depth of the path, 1 element ($d$ in the below image)
- Index of the node, 1 element ($i$ in the below image)
- Root of the tree, 4 elements ($R$ in the below image)

The Merkle path itself is expected to be provided by the prover non-deterministically (via the advice provider). If the prover is not able to provide the required path, the operation fails. Otherwise, the state of the stack does not change. The diagram below illustrates this graphically.

![mpverify](../../img/design/stack/crypto_ops/MPVERIFY.png)

In the above, $r$ (located in helper register $h_0$) is the row address from the hash chiplet set by
the prover non-deterministically. Helper register $h_1$ contains the first Merkle direction bit,
denoted $b$ below.

For the `MPVERIFY` operation, we define input and output values as follows:

$$
v_{input} = H_{merkle\_verify}(h_0, s_5, [b,s_0,\ldots,s_3])
$$

$$
v_{output} = H_{return}(h_0 + s_4 - 1, 0, [s_6,\ldots,s_9])
$$

The input carries the leaf node and its Merkle index; the output carries the resulting root.

The Core row removes both messages with multiplicity $-1$. Matching controller messages enforce
that the input and output rows are present and exactly $d - 1$ rows apart, where $d$ is the depth
of the node. Each Merkle level contributes one controller row; that row overlays its input and
output messages.

The effect of this operation on the rest of the stack is:
* **No change** starting from position $0$.

## MRUPDATE
The `MRUPDATE` operation computes a new root of a Merkle tree where a node at the specified position is updated to the specified value.

The stack is expected to be arranged as follows (from the top):
- old value of the node, 4 element ($V$ in the below image)
- depth of the node, 1 element ($d$ in the below image)
- index of the node, 1 element ($i$ in the below image)
- current root of the tree, 4 elements ($R$ in the below image)
- new value of the node, 4 element ($NV$ in the below image)

The Merkle path for the node is expected to be provided by the prover non-deterministically (via merkle sets). At the end of the operation, the old node value is replaced with the new root value computed based on the provided path. Everything else on the stack remains the same. The diagram below illustrates this graphically.

![mrupdate](../../img/design/stack/crypto_ops/MRUPDATE.png)

In the above, $r$ (located in helper register $h_0$) is the row address from the hash chiplet set by
the prover non-deterministically. Helper register $h_1$ contains the first Merkle direction bit,
denoted $b$ below.

For the `MRUPDATE` operation, we define input and output values as follows:

$$
v_{inputold} = H_{merkle\_old}(h_0, s_5, [b,s_0,\ldots,s_3])
$$

$$
v_{outputold} = H_{return}(h_0 + s_4 - 1, 0, [s_6,\ldots,s_9])
$$

$$
v_{inputnew} = H_{merkle\_new}(h_0 + s_4, s_5, [b,s_{10},\ldots,s_{13}])
$$

$$
v_{outputnew} = H_{return}(h_0 + 2 \cdot s_4 - 1, 0, [s'_0,\ldots,s'_3])
$$

In the above, the first two expressions correspond to inputs and outputs for verifying the Merkle path between the old node value and the old tree root, while the last two expressions correspond to inputs and outputs for verifying the Merkle path between the new node value and the new tree root. The hash chiplet ensures the same set of sibling nodes are used in both of these computations.

The Core row removes all four messages with multiplicity $-1$. Matching controller messages
enforce that the input and output rows for both node/root combinations are present. The old-path
output is $d - 1$ rows after the old-path input, the new-path input starts immediately after that
at offset $d$, and the new-path output is $2 \cdot d - 1$ rows after the initial old-path input.
This also ensures that the old computation is immediately followed by the new computation.

The effect of this operation on the rest of the stack is:
* **No change** for positions starting from $4$.

## Merkle range checks

`MPVERIFY` and `MRUPDATE` request 16-bit range checks for $d$ and
$1024(d - 1)$. Together, the checks accept exactly $1 \le d \le 64$.

The path bits must also describe the canonical integer represented by the node-index field
element. At each controller row, the hash controller enforces

$$
i_k = 2i_{k+1} + b_k
$$

where $b_k$ is a boolean direction bit. This is a field equality modulo
$Q = 2^{64} - 2^{32} + 1$. By itself, it does not distinguish an integer
index from that index plus $Q$.

The stack/hasher lookup addresses bind the computation to exactly $d$ levels, and the controller
ends with $i_d = 0$. To prevent a wrapped 64-bit bit string from representing the same field
element, `CoreAir` uses the six decoder helpers

```text
[addr, b, y0, y1, y2, y3]
```

on each `MPVERIFY` and `MRUPDATE` row. Here $b$ is the first direction bit and

$$
y = y_0 + 2^{16}y_1 + 2^{32}y_2 + 2^{48}y_3.
$$

For the stack node index $n$, Core enforces $b$ to be boolean and constrains

$$
n + b + 2y = Q - 1.
$$

The typed Merkle-init request carries $b$. Its matching controller response derives the first bit
as $i_0 - 2i_1$, so the lookup binds the Core helper to the actual path direction. The `RangeCheck`
bus checks all four limbs and also checks $2y_3$. The limb checks give $y_j < 2^{16}$, and the
additional check gives $y_3 < 2^{15}$, hence $0 \le y < 2^{63}$. Together with the equation and the
controller binding of $b$, this rules out the non-canonical depth-64 alias.

All seven Merkle range requests are emitted from existing Core lookup columns:

- the stack-overflow column checks $y_0$, $y_1$, and $y_2$ for both operations;
- for `MPVERIFY`, the chiplet-request column checks $y_3$, while the
  block-stack/range column checks $d$, $1024(d - 1)$, and $2y_3$;
- for `MRUPDATE`, the block-stack/range column checks $d$, $1024(d - 1)$, $y_3$, and
  $2y_3$.

The execution tracer replays the corresponding requests into the fixed And8 range-table
multiplicities. No canonical-index witness is stored in the native hash controller.

## CRYPTOSTREAM

`CRYPTOSTREAM` encrypts two words from memory using one Eidos XOF counter block. Its stack
transition is

```text
Before: [K_CTR(4), counter, src,   dst,    remaining, ...]
After:  [K_CTR(4), counter+1, src+8, dst+16, remaining-1, ...]
```

The Eidos compression input is `[counter, 0, 0, 0, 0, 0, 0, 0, K_CTR]`. The raw XOF result supplies sixteen
u32 keystream lanes. Each of the eight plaintext field elements is unpacked into low and high u32
limbs, XORed with the corresponding lanes byte by byte, and written as two field elements. This is
why eight input elements advance `dst` by sixteen elements.

The AIR binds three parts of the operation through typed LogUp relations:

- the core row supplies the clock-tagged Eidos XOF input consumed by the compression trace;
- two 8-row AEAD-stream trace entries prove the two four-element source reads and four
  two-element destination writes;
- the And8 lookup table proves every byte-level XOR used to form the expanded ciphertext limbs.

The core constraints preserve `K_CTR` and stack positions $8$ through $15$, increment the counter
and pointers by their fixed amounts, and decrement `remaining`. Address validation requires
word-aligned, non-overlapping source and destination blocks.

## FRIE2F4
The `FRIE2F4` operation performs one factor-4 FRI layer fold over the quadratic extension field. It also checks consistency with the previous folded layer and writes the loop state consumed by the next FRI layer.

The stack for the operation is expected to be arranged as follows:
- The first $8$ stack elements contain $4$ opened leaf values to be folded. Each value is represented by two field elements. The leaf values are stored in bit-reversed order: $q_0 = (v_0, v_1)$, $q_2 = (v_2, v_3)$, $q_1 = (v_4, v_5)$, $q_3 = (v_6, v_7)$.
- The next element $f\_pos$ is the query position in the folded domain. It can be computed as $pos \mod n$, where $pos$ is the position in the source domain, and $n$ is size of the folded domain.
- The next element is the natural coset index $\lfloor \frac{pos}{n} \rfloor$. Since the size of the source domain is always $4$ times bigger than the size of the folded domain, possible coset values are $0$, $1$, $2$, and $3$.
- The next element $poe$ is a power of the current source-domain generator used to compute the domain point $x$.
- The next two elements contain the result of the previous layer folding - a single element in the extension field denoted as $pe = (pe_0, pe_1)$.
- The next two elements specify a random verifier challenge $\alpha$ for the current layer defined as $\alpha = (a_0, a_1)$.
- The last element on the top of the stack ($cptr$) is expected to be a memory address of the layer currently being folded.

The diagram below illustrates stack transition for `FRIE2F4` operation.

![frie2f4](../../img/design/stack/crypto_ops/FRIE2F4.png)

At the high-level, the operation does the following:
- Computes the domain value $x$ based on values of $poe$ and the coset index.
- Using $x$ and $\alpha$, folds the query values $q_0, ..., q_3$ into a single value $r$.
- Compares the previously folded value $pe$ to the leaf value selected by the coset index.
- Computes the new value of $poe$ as $poe' = poe^4$ (this is done in two steps to keep the constraint degree low).
- Increments the layer address pointer by $8$.
- Shifts the stack by $1$ to the left. This moves an element from the stack overflow table into the last position on the stack top.

To keep the constraint degree low, the operation uses all $6$ helper registers and the first $8$ next-state stack elements as degree-reduction intermediates. Callers should treat those $8$ output elements as scratch.

> TODO: add detailed constraint descriptions. See discussion [here](https://github.com/0xMiden/miden-vm/issues/567#issuecomment-1398088792).

The effect on the rest of the stack is:
* **Left shift** starting from position $16$.

## HORNERBASE

The `HORNERBASE` operation performs $8$ steps of the Horner method for evaluating a polynomial with coefficients over the base field at a point in the quadratic extension field. More precisely, it performs the following updates to the accumulator on the stack:
$$
\begin{align*}
\mathsf{tmp0}    &= ((\mathsf{acc} \cdot \alpha + c_0) \cdot \alpha) + c_1 \\
\mathsf{tmp1}    &= ((((\mathsf{tmp0} \cdot \alpha) + c_2) \cdot \alpha + c_3) \cdot \alpha) + c_4 \\
\mathsf{acc}^{'} &= ((((\mathsf{tmp1} \cdot \alpha + c_5) \cdot \alpha + c_6) \cdot \alpha) + c_7)
\end{align*}
$$

where $c_i$ are the coefficients of the polynomial, $\alpha$ the evaluation point, $\mathsf{acc}$ the current accumulator value, $\mathsf{acc}^{'}$ the updated accumulator value, and $\mathsf{tmp0}$, $\mathsf{tmp1}$ are helper variables used for constraint degree reduction.

The stack for the operation is expected to be arranged as follows:
- The first $8$ stack elements (positions 0-7) are the $8$ base field elements representing the current 8-element batch of coefficients for the polynomial being evaluated, arranged as $[c_0, c_1, c_2, c_3, c_4, c_5, c_6, c_7]$ where $c_0$ is at position 0 (top of stack). Here $c_0$ is the highest-degree coefficient ($\alpha^7$ term) and $c_7$ is the constant term.
- The next $5$ stack elements are irrelevant for the operation and unaffected by it.
- The next stack element contains the word-aligned address `alpha_ptr` pointing to the word $[\alpha_0, \alpha_1, 0, 0]$, which contains the evaluation point $\alpha = (\alpha_0, \alpha_1)$.
- The next $2$ stack elements contain the value of the current accumulator $\textsf{acc} = (\textsf{acc}_0, \textsf{acc}_1)$.

Execution fails if either padding element is nonzero; the AIR enforces the same requirement.

The diagram below illustrates the stack transition for `HORNERBASE`.

![horner_eval_base](../../img/design/stack/crypto_ops/HORNERBASE.png)

After calling the operation:
- Helper registers contain $[\alpha_0, \alpha_1, \mathsf{tmp1}_0, \mathsf{tmp1}_1, \mathsf{tmp0}_0, \mathsf{tmp0}_1]$.
- Stack elements $14$ and $15$ contain the updated accumulator $\mathsf{acc}^{'}$.

More specifically, the stack transition for this operation must satisfy the following constraints.
Here $\alpha = (\alpha_0, \alpha_1)$ is an element of $\mathbb{F}_{p^2}$ with $u^2 = 7$.
We write $c_0 = (c_{0,0}, c_{0,1})$, $c_1 = (c_{1,0}, c_{1,1})$, $c_2 = (c_{2,0}, c_{2,1})$, and $c_3 = (c_{3,0}, c_{3,1})$ for the extension-field coefficients.

$$
\begin{align*}
    \alpha^2 &= (\alpha^2_0, \alpha^2_1) = (\alpha_0^2 + 7 \alpha_1^2, 2 \alpha_0 \alpha_1) \\
    \alpha^3 &= (\alpha^3_0, \alpha^3_1) = (\alpha_0^3 + 21 \alpha_0 \alpha_1^2, 3 \alpha_0^2 \alpha_1 + 7 \alpha_1^3) \\
    \mathsf{tmp0}_0 &= \mathsf{acc}_0 \cdot \alpha^2_0 + \mathsf{acc}_1 \cdot (7 \alpha^2_1) + c_0 \alpha_0 + c_1 \\
    \mathsf{tmp0}_1 &= \mathsf{acc}_0 \cdot \alpha^2_1 + \mathsf{acc}_1 \cdot \alpha^2_0 + c_0 \alpha_1 \\
    \\
    \mathsf{tmp1}_0 &= \mathsf{tmp0}_0 \cdot \alpha^3_0 + \mathsf{tmp0}_1 \cdot (7 \alpha^3_1)
        + c_2 \alpha^2_0 + c_3 \alpha_0 + c_4 \\
    \mathsf{tmp1}_1 &= \mathsf{tmp0}_0 \cdot \alpha^3_1 + \mathsf{tmp0}_1 \cdot \alpha^3_0
        + c_2 \alpha^2_1 + c_3 \alpha_1 \\
    \\
    \mathsf{acc}_0^{'} &= \mathsf{tmp1}_0 \cdot \alpha^3_0 + \mathsf{tmp1}_1 \cdot (7 \alpha^3_1)
        + c_5 \alpha^2_0 + c_6 \alpha_0 + c_7 \\
    \mathsf{acc}_1^{'} &= \mathsf{tmp1}_0 \cdot \alpha^3_1 + \mathsf{tmp1}_1 \cdot \alpha^3_0
        + c_5 \alpha^2_1 + c_6 \alpha_1
\end{align*}
$$

`HORNERBASE` removes one typed `MemoryReadWord` message with payload
`[ctx, s13, clk, h0, h1, 0, 0]`. Matching it against the memory-chiplet response also constrains
the unused half of the word to zero:

$$
M_{read\_word}(ctx,s_{13},clk,[h_0,h_1,0,0]).
$$

The effect on the rest of the stack is:
* **No change.**

## HORNEREXT
The `HORNEREXT` operation performs $4$ steps of the Horner method for evaluating a polynomial with coefficients over the quadratic extension field at a point in the quadratic extension field. More precisely, it performs the following update to the accumulator on the stack
    $$\mathsf{tmp} = (\mathsf{acc} \cdot \alpha + c_3) \cdot \alpha + c_2$$
$$\mathsf{acc}^{'} = (\mathsf{tmp} \cdot \alpha + c_1) \cdot \alpha + c_0$$

where $c_i$ are the coefficients of the polynomial, $\alpha$ the evaluation point, $\mathsf{acc}$ the current accumulator value, $\mathsf{acc}^{'}$ the updated accumulator value, and $\mathsf{tmp}$ is a helper variable used for constraint degree reduction.

The stack for the operation is expected to be arranged as follows:
- The first $8$ stack elements contain $8$ base field elements that make up the current 4-element batch of coefficients, in the quadratic extension field, for the polynomial being evaluated. We interpret these coefficients as $c_0 = (s_0, s_1)$, $c_1 = (s_2, s_3)$, $c_2 = (s_4, s_5)$, and $c_3 = (s_6, s_7)$.
- The next $5$ stack elements are irrelevant for the operation and unaffected by it.
- The next stack element contains the word-aligned address `alpha_ptr` pointing to the word $[\alpha_0, \alpha_1, 0, 0]$, which contains the evaluation point $\alpha = (\alpha_0, \alpha_1)$.
- The next $2$ stack elements contain the value of the current accumulator $\textsf{acc} = (\textsf{acc}_0, \textsf{acc}_1)$.

Execution fails if either padding element is nonzero; the AIR enforces the same requirement.

The diagram below illustrates the stack transition for `HORNEREXT`.

![horner_eval_ext](../../img/design/stack/crypto_ops/HORNEREXT.png)

After calling the operation:
- Helper registers $h_0$ and $h_1$ contain $(\alpha_0, \alpha_1)$, $h_2$ and $h_3$ are unused, and $h_4$ and $h_5$ contain the intermediate extension-field value $\mathsf{tmp}$.
- Stack elements $14$ and $15$ contain the updated accumulator $\mathsf{acc}^{'}$.

More specifically, the stack transition for this operation must satisfy the following constraints.
Here $\alpha = (\alpha_0, \alpha_1)$ is an element of $\mathbb{F}_{p^2}$ with $u^2 = 7$.

$$
\begin{align*}
\alpha^2 &= (\alpha^2_0, \alpha^2_1) = (\alpha_0^2 + 7 \alpha_1^2, 2 \alpha_0 \alpha_1) \\
\mathsf{tmp}_0 &= \mathsf{acc}_0 \cdot \alpha^2_0 + \mathsf{acc}_1 \cdot (7 \alpha^2_1)
    + c_{0,0} \alpha_0 + 7 c_{0,1} \alpha_1 + c_{1,0} \\
\mathsf{tmp}_1 &= \mathsf{acc}_0 \cdot \alpha^2_1 + \mathsf{acc}_1 \cdot \alpha^2_0
    + c_{0,0} \alpha_1 + c_{0,1} \alpha_0 + c_{1,1} \\
\\
\mathsf{acc}_0^{'} &= \mathsf{tmp}_0 \cdot \alpha^2_0 + \mathsf{tmp}_1 \cdot (7 \alpha^2_1)
    + c_{2,0} \alpha_0 + 7 c_{2,1} \alpha_1 + c_{3,0} \\
\mathsf{acc}_1^{'} &= \mathsf{tmp}_0 \cdot \alpha^2_1 + \mathsf{tmp}_1 \cdot \alpha^2_0
    + c_{2,0} \alpha_1 + c_{2,1} \alpha_0 + c_{3,1}
\end{align*}
$$

The effect on the rest of the stack is:
* **No change.**

`HORNEREXT` removes the same typed `MemoryReadWord` message, which also constrains the unused half
of the word to zero:

$$
M_{read\_word}(ctx,s_{13},clk,[h_0,h_1,0,0]).
$$

## EVALCIRCUIT

The `EVALCIRCUIT` operation evaluates an arithmetic circuit, given its circuit description and a set of input values, using the [ACE](../chiplets/ace.md) chiplet and asserts that the evaluation is equal to zero.

The stack is expected to be arranged as follows (from the top):
- A pointer to the circuit description with the [expected](../chiplets/ace.md#memory-layout) layout by the ACE chiplet.
- The number of quadratic extension field elements that are read during the `READ` [phase](../chiplets/ace.md#circuit-evaluation) of circuit evaluation.
- The number of base field elements representing the encodings of instructions that make up the circuit being evaluated during the `EVAL` [phase](../chiplets/ace.md#circuit-evaluation) of circuit evaluation.

The diagram below illustrates this graphically.

![evalcircuit](../../img/design/stack/crypto_ops/EVALCIRCUIT.png)

Calling the operation has no effect on the stack or on helper registers. Instead, it removes one
typed `AceInit` message with multiplicity $-1$:

$$
v_{ace} = P_{ace\_init} + clk + \beta ctx + \beta^2 ptr
+ \beta^3 n_{read} + \beta^4 n_{eval}.
$$

where:
- $ctx$ is the memory context from which the operation was initiated,
- $clk$ is the clock cycle at which the operation was initiated,
- $ptr$, $n_{read}$ and $n_{eval}$ are as above.

The ACE chiplet adds the matching message with multiplicity $+1$.

## Precompile accumulator

The deferred chiplet records every log and clear in reverse execution order. Both operations
share one `DeferredOp` request and response of the form `(clk, is_clear, operand, root)`.
Core reads the operand and resulting root from the current and next stack rows. On these
opcodes, $1 - b_6$ gives the clear flag. Neither instruction uses helper registers.

The chiplet selects the operand with `statement + is_clear * (root' - statement)`.
Because rows run in reverse order, the next row's `root'` holds the accumulator immediately
before this operation.

### LOG_DEFERRED

The statement digest `STMNT` on top of the stack must be registered and evaluate to `TRUE`.
The processor folds it into the current accumulator and records the resulting AND node.
The opcode replaces the top word with the new root and preserves the rest of the stack.

```text
[STMNT, ...] -> [ROOT_NEW, ...]
```

Core requests `(clk, 0, STMNT, ROOT_NEW)`.
The chiplet answers with `(clk, 0, statement, root)` and sends one packed compression
request directly to the Eidos AIR over `HasherCompressionLink`. The request contains the
previous root and statement as the block, the fixed deferred AND chaining word, and the
resulting root as the output.

$$
root = \operatorname{EidosCompress}(\mathsf{DEFERRED\_AND\_INIT\_CV}, root' \parallel statement).
$$

Identical inputs share an Eidos compression block with the corresponding multiplicity.

### CLEAR_DEFERRED

The opcode requires root context ($ctx = 0$) and the current accumulator on top of the stack.
It resets the accumulator and the top stack word to `TRUE_DIGEST` (the zero word).

```text
[ROOT, ...] -> [TRUE_DIGEST, ...]
```

Core requests `(clk, 1, ROOT, ROOT_NEW)`.
The chiplet answers with `(clk, 1, root', root)`, binding the supplied operand to the accumulator
immediately before the clear and the returned word to the result. The chiplet enforces
$root = 0$ on both clear and padding rows. Clearing requires no compression.

**Unsafe operation.** A trusted kernel epilogue must recursively verify the exact root before
clearing it. See the [safety contract](./precompiles.md#clearing-the-accumulator-in-a-kernel-epilogue).

### Deferred-root state

The deferred section follows Kernel ROM in the shared Chiplets trace. After the five-bit
`11111` prefix each row holds `is_log`, `is_clear`, `clk`, `delta_hi`, `root[4]` and
`statement[4]`. The flags are binary and mutually exclusive. Both are zero in padding,
which continues to the end of the trace.

For example, logging $A$, clearing its root $R_A$, and then logging $B$ produces these rows.

| Row | Operation | Clock | Root | Statement |
| --- | --- | --- | --- | --- |
| 0 | Log | 42 | $H(0,B)$ | $B$ |
| 1 | Clear | 30 | $0$ | $0$ |
| 2 | Log | 10 | $R_A = H(0,A)$ | $A$ |
| 3 | Padding | 0 | $0$ | $0$ |

Each active row range-checks both $delta_{hi}$ and
$clk - clk' - 1 - 2^{16} delta_{hi}$ as unsigned 16-bit values. The operation bus binds
each operation clock to a unique Core row. Since Core clocks are bounded, these checks enforce
strictly decreasing clocks between operations. The oldest operation uses the same gap check
against the first padding row. Trace generation sets that row’s clock to zero. The AIR only
requires the resulting gap to fit in 32 bits.

The first padding row supplies the initial zero root. On entry into the `11111` section,
the AIR binds the next row's root to the four Chiplets public values. In an empty section
this is the zero root of the sentinel. The transcript continues to absorb the claim hash
and final root. The verifier needs no operation count or external deferred lookup terms.

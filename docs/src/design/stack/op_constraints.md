---
title: "Stack Operation Constraints"
sidebar_position: 2
---

# Stack operation constraints

In addition to the constraints described in the previous section, we need to impose constraints to check that each VM operation is executed correctly.

For this purpose the VM exposes a set of operation-specific flags. These flags are set to $1$ when a given operation is executed, and to $0$ otherwise. The naming convention for these flags is $f_{opname}$. For example, $f_{dup}$ would be set to $1$ when `DUP` operation is executed, and to $0$ otherwise. Operation flags are discussed in detail in the section [below](#operation-flags).

To describe how operation-specific constraints work, let's use an example with `DUP` operation. This  operation pushes a copy of the top stack item onto the stack. The constraints we need to impose for this operation are as follows:

$$
f_{dup} \cdot (s'_0 - s_0) = 0 
f_{dup} \cdot (s'_{i+1} - s_i) = 0 \ \text{ for } i \in [0, 15)
$$

The first constraint enforces that the top stack item in the next row is the same as the top stack item in the current row. The second constraint enforces that all stack items (starting from item $0$) are shifted to the right by $1$. We also need to impose all the constraints discussed in the previous section, be we omit them here.

Let's write similar constraints for `DUP1` operation, which pushes a copy of the second stack item onto the stack:

$$
f_{dup1} \cdot (s'_0 - s_1) = 0 
f_{dup1} \cdot (s'_{i+1} - s_i) = 0 \ \text{ for } i \in [0, 15)
$$

It is easy to notice that while the first constraint changed, the second constraint remained the same - i.e., we are still just shifting the stack to the right.

In fact, for most operations it makes sense to make a distinction between constraints unique to the operation vs. more general constraints which enforce correct behavior for the stack items not affected by the operation. In the subsequent sections we describe in detail only the former constraints, and provide high-level descriptions of the more general constraints. Specifically, we indicate how the operation affects the rest of the stack (e.g., shifts right starting from position $0$).

## Operation flags
As mentioned above, operation flags are used as selectors to enforce operation-specific constraints. That is, they turn on relevant constraints for a given operation. The VM defines operation flags over all 7-bit opcodes (with some combinations not valid due to the need for degree reduction of some op flags), though several opcodes are currently unused.

Operation flags are mutually exclusive. That is, if one flag is set to $1$, all other flags are set to $0$. Also, one of the flags is always guaranteed to be set to $1$.

To compute values of operation flags we use _op bits_ registers located in the [decoder](../decoder/index.md#decoder-trace). These registers contain binary representations of operation codes (opcodes). Each opcode consists of $7$ bits, and thus, there are $7$ _op bits_ registers. We denote these registers as $b_0, ..., b_6$. The values are computed by multiplying the op bit registers in various combinations. Notice that binary encoding down below is showed in big-endian order, so the flag bits correspond to the reverse order of the _op bits_ registers, from $b_6$ to $b_0$.

For example, the value of the flag for `NOOP`, which is encoded as `0000000`, is computed as follows:

$$
f_{noop} = (1 - b_6) \cdot (1 - b_5) \cdot (1 - b_4) \cdot (1 - b_3) \cdot (1 - b_2) \cdot (1 - b_1) \cdot (1 - b_0)
$$

While the value of the `DROP` operation, which is encoded as `0101001` is computed as follows:

$$
f_{drop} = (1 - b_6) \cdot b_5 \cdot (1 - b_4) \cdot b_3 \cdot (1 - b_2) \cdot (1 - b_1) \cdot b_0
$$

As can be seen from above, the degree for both of these flags is $7$. Since degree of constraints in Miden VM can go up to $9$, this means that operation-specific constraints cannot exceed degree $2$. However, there are some operations which require constraints of higher degree (e.g., $3$ or even $5$). To support such constraints, we adopt the following scheme.

We organize the opcode slots into $4$ groups as shown below and also introduce two extra registers $e_0$ and $e_1$ for degree reduction:

| $b_6$ | $b_5$ | $b_4$ | $b_3$ | $b_2$ | $b_1$ | $b_0$ | $e_0$ | $e_1$ | # of slots | degree |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :------: | :----: |
|   0   |   x   |   x   |   x   |   x   |   x   |   x   |   0   |   0   |    64    |   7    |
|   1   |   0   |   0   |   x   |   x   |   x   |   -   |   0   |   0   |    8     |   6    |
|   1   |   0   |   1   |   x   |   x   |   x   |   x   |   1   |   0   |    16    |   5    |
|   1   |   1   |   x   |   x   |   x   |   -   |   -   |   0   |   1   |    8     |   4    |

In the above:
* Operation flags for operations in the first group (with prefix `0`), are computed using all $7$ op bits, and thus their degree is $7$.
* Operation flags for operations in the second group (with prefix `100`), are computed using only the first $6$ op bits, and thus their degree is $6$.
* Operation flags for opcode slots in the third group (with prefix `101`), are computed using all $7$ op bits. We use the extra register $e_0$ (which is set to $b_6 \cdot (1-b_5) \cdot b_4$) to reduce the degree by $2$. Thus, the degree of op flags in this group is $5$. This group has $16$ slots, but slot $95$ is unused.
* Operation flags for operations in the fourth group (with prefix `11`), are computed using only the first $5$ op bits. We use the extra register $e_1$ (which is set to $b_6 \cdot b_5$) to reduce the degree by $1$. Thus, the degree of op flags in this group is $4$.

The decoder shares one $b_0$ constraint across the three upper groups:

$$
(b_6 - e_0 + e_0 \cdot b_3 \cdot b_2 \cdot b_1) \cdot b_0 = 0 \text{ | degree} = 5
$$

For prefixes `100` and `11`, $b_6 - e_0 = 1$, so $b_0$ must be zero. For prefix `101`, $e_0 = 1$,
and the second term rejects opcode $95$. The two terms select disjoint opcode groups.

How operations are distributed between these $4$ groups is described in the sections below.

### No stack shift operations
This group contains $32$ opcode slots whose AIR route does not shift the stack (this is almost all such operations). Since the op flag degree for these slots is $7$, constraints selected by them cannot exceed degree $2$.

| Operation | Opcode value | Binary encoding |        Operation group        | Flag degree |
|-----------|:------------:|:---------------:|:-----------------------------:|:-----------:|
| `NOOP`    |     $0$      |   `000_0000`    | [System ops](./system_ops.md) |     $7$     |
| `EQZ`     |     $1$      |   `000_0001`    |  [Field ops](./field_ops.md)  |     $7$     |
| `NEG`     |     $2$      |   `000_0010`    |  [Field ops](./field_ops.md)  |     $7$     |
| `INV`     |     $3$      |   `000_0011`    |  [Field ops](./field_ops.md)  |     $7$     |
| `INCR`    |     $4$      |   `000_0100`    |  [Field ops](./field_ops.md)  |     $7$     |
| `NOT`     |     $5$      |   `000_0101`    |  [Field ops](./field_ops.md)  |     $7$     |
| `CLEARDEFERRED` | $6$    |   `000_0110`    | [Crypto ops](./crypto_ops.md#clear_deferred) | $7$ |
| `MLOAD`   |     $7$      |   `000_0111`    |    [I/O ops](./io_ops.md)     |     $7$     |
| `SWAP`    |     $8$      |   `000_1000`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `CALLER`  |     $9$      |   `000_1001`    | [System ops](./system_ops.md) |     $7$     |
| `MOVUP2`  |     $10$     |   `000_1010`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `MOVDN2`  |     $11$     |   `000_1011`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `MOVUP3`  |     $12$     |   `000_1100`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `MOVDN3`  |     $13$     |   `000_1101`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `ADVPOPW` |     $14$     |   `000_1110`    |    [I/O ops](./io_ops.md)     |     $7$     |
| `EXPACC`  |     $15$     |   `000_1111`    |  [Field ops](./field_ops.md)  |     $7$     |
| `MOVUP4`  |     $16$     |   `001_0000`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `MOVDN4`  |     $17$     |   `001_0001`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `MOVUP5`  |     $18$     |   `001_0010`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `MOVDN5`  |     $19$     |   `001_0011`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `MOVUP6`  |     $20$     |   `001_0100`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `MOVDN6`  |     $21$     |   `001_0101`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `MOVUP7`  |     $22$     |   `001_0110`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `MOVDN7`  |     $23$     |   `001_0111`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `SWAPW`   |     $24$     |   `001_1000`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `EXT2MUL` |     $25$     |   `001_1001`    |  [Field ops](./field_ops.md)  |     $7$     |
| `MOVUP8`  |     $26$     |   `001_1010`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `MOVDN8`  |     $27$     |   `001_1011`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `SWAPW2`  |     $28$     |   `001_1100`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `SWAPW3`  |     $29$     |   `001_1101`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `SWAPDW`  |     $30$     |   `001_1110`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `EMIT`    |     $31$     |   `001_1111`    | [System ops](./system_ops.md) |     $7$     |

`CLEARDEFERRED` reads the active accumulator from the top stack word `ROOT`, preserves the
entire operand stack, asserts root context, and clears exactly that root. See its
[constraints and unsafe-use contract](./crypto_ops.md#clear_deferred).

### Left stack shift operations
This group contains $16$ operations which shift the stack to the left (i.e., remove an item from the stack). Most of left-shift operations are contained in this group. Since the op flag degree for these operations is $7$, constraints for these operations cannot exceed degree $2$.

| Operation   | Opcode value | Binary encoding |        Operation group        | Flag degree |
| ----------- | :----------: | :-------------: | :---------------------------: | :---------: |
| `ASSERT`    |     $32$     |   `010_0000`    | [System ops](./system_ops.md) |     $7$     |
| `EQ`        |     $33$     |   `010_0001`    |  [Field ops](./field_ops.md)  |     $7$     |
| `ADD`       |     $34$     |   `010_0010`    |  [Field ops](./field_ops.md)  |     $7$     |
| `MUL`       |     $35$     |   `010_0011`    |  [Field ops](./field_ops.md)  |     $7$     |
| `AND`       |     $36$     |   `010_0100`    |  [Field ops](./field_ops.md)  |     $7$     |
| `OR`        |     $37$     |   `010_0101`    |  [Field ops](./field_ops.md)  |     $7$     |
| `U32AND`    |     $38$     |   `010_0110`    |    [u32 ops](./u32_ops.md)    |     $7$     |
| `U32XOR`    |     $39$     |   `010_0111`    |    [u32 ops](./u32_ops.md)    |     $7$     |
| `FRIE2F4`   |     $40$     |   `010_1000`    | [Crypto ops](./crypto_ops.md) |     $7$     |
| `DROP`      |     $41$     |   `010_1001`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `CSWAP`     |     $42$     |   `010_1010`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `CSWAPW`    |     $43$     |   `010_1011`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `MLOADW`    |     $44$     |   `010_1100`    |    [I/O ops](./io_ops.md)     |     $7$     |
| `MSTORE`    |     $45$     |   `010_1101`    |    [I/O ops](./io_ops.md)     |     $7$     |
| `MSTOREW`   |     $46$     |   `010_1110`    |    [I/O ops](./io_ops.md)     |     $7$     |
| `<unused>`  |     $47$     |   `010_1111`    |                               |     $7$     |

### Right stack shift operations
This group contains $16$ operations which shift the stack to the right (i.e., push a new item onto the stack). Most of right-shift operations are contained in this group. Since the op flag degree for these operations is $7$, constraints for these operations cannot exceed degree $2$.

| Operation | Opcode value | Binary encoding |        Operation group        | Flag degree |
| --------- | :----------: | :-------------: | :---------------------------: | :---------: |
| `PAD`     |     $48$     |   `011_0000`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `DUP`     |     $49$     |   `011_0001`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `DUP1`    |     $50$     |   `011_0010`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `DUP2`    |     $51$     |   `011_0011`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `DUP3`    |     $52$     |   `011_0100`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `DUP4`    |     $53$     |   `011_0101`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `DUP5`    |     $54$     |   `011_0110`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `DUP6`    |     $55$     |   `011_0111`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `DUP7`    |     $56$     |   `011_1000`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `DUP9`    |     $57$     |   `011_1001`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `DUP11`   |     $58$     |   `011_1010`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `DUP13`   |     $59$     |   `011_1011`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `DUP15`   |     $60$     |   `011_1100`    |  [Stack ops](./stack_ops.md)  |     $7$     |
| `ADVPOP`  |     $61$     |   `011_1101`    |    [I/O ops](./io_ops.md)     |     $7$     |
| `SDEPTH`  |     $62$     |   `011_1110`    |    [I/O ops](./io_ops.md)     |     $7$     |
| `CLK`     |     $63$     |   `011_1111`    | [System ops](./system_ops.md) |     $7$     |

### u32 operations
The eight operations with prefix `100` share four [range checks](./u32_ops.md#range-checks).
The decoder already identifies prefixes `101` and `11` with flags $e_0$ and $e_1$. Subtracting
these flags from $b_6$ gives a linear selector for the remaining prefix `100`.

$$
f_{u32rc} = b_6 - e_0 - e_1,\qquad
f_{ternary} = f_{u32rc} b_3 b_2,\qquad
f_{arith} = f_{u32rc}(1-b_3) + f_{ternary}
$$

The two degree-3 selectors enable the third operand checks and the four derived low-limb
checks, respectively. A ternary row with a stack overflow pop has three requests in column 3.
The gate has degree 5, the three denominators contribute 3 and the auxiliary column contributes 1,
keeping the maximum degree at 9.

| Operation    | Opcode value | Binary encoding |     Operation group     | Flag degree |
| ------------ | :----------: | :-------------: | :---------------------: | :---------: |
| `U32ADD`     |     $64$     |   `100_0000`    | [u32 ops](./u32_ops.md) |     $6$     |
| `U32SUB`     |     $66$     |   `100_0010`    | [u32 ops](./u32_ops.md) |     $6$     |
| `U32MUL`     |     $68$     |   `100_0100`    | [u32 ops](./u32_ops.md) |     $6$     |
| `U32DIV`     |     $70$     |   `100_0110`    | [u32 ops](./u32_ops.md) |     $6$     |
| `U32SPLIT`   |     $72$     |   `100_1000`    | [u32 ops](./u32_ops.md) |     $6$     |
| `U32ASSERT2` |     $74$     |   `100_1010`    | [u32 ops](./u32_ops.md) |     $6$     |
| `U32ADD3`    |     $76$     |   `100_1100`    | [u32 ops](./u32_ops.md) |     $6$     |
| `U32MADD`    |     $78$     |   `100_1110`    | [u32 ops](./u32_ops.md) |     $6$     |

The last bit is unused for these operations. The shared $b_0$ constraint above fixes it to zero for
prefix `100`.

Putting these operations into a group with flag degree $6$ is important for two other reasons:
* Constraints for the `U32SPLIT` operation have degree $3$. Thus, the degree of the op flag for this operation cannot exceed $6$.
* Operations `U32ADD3` and `U32MADD` shift the stack left. Thus, having these two operations in this
  group and putting them under the common prefix `10011` allows us to include them in the
  degree-$5$ aggregate left-shift flag.

### High-degree operations
This group contains operations which require constraints with degree up to $3$. All $7$ operation bits are used for these flags. The extra $e_0$ column is used for degree reduction of the three high-degree bits.

| Operation     | Opcode value | Binary encoding | Operation group                            | Flag degree |
|---------------|:------------:|:---------------:|:------------------------------------------:|:-----------:|
| `COMPRESS`    | $80$         | `101_0000`      | [Crypto ops](./crypto_ops.md)              | $5$         |
| `MPVERIFY`    | $81$         | `101_0001`      | [Crypto ops](./crypto_ops.md)              | $5$         |
| `PIPE`        | $82$         | `101_0010`      | [I/O ops](./io_ops.md)                     | $5$         |
| `MSTREAM`     | $83$         | `101_0011`      | [I/O ops](./io_ops.md)                     | $5$         |
| `SPLIT`       | $84$         | `101_0100`      | [Flow control ops](../decoder/index.md)    | $5$         |
| `LOOP`        | $85$         | `101_0101`      | [Flow control ops](../decoder/index.md)    | $5$         |
| `SPAN`        | $86$         | `101_0110`      | [Flow control ops](../decoder/index.md)    | $5$         |
| `JOIN`        | $87$         | `101_0111`      | [Flow control ops](../decoder/index.md)    | $5$         |
| `DYN`         | $88$         | `101_1000`      | [Flow control ops](../decoder/index.md)    | $5$         |
| `HORNERBASE`  | $89$         | `101_1001`      | [Crypto ops](./crypto_ops.md)              | $5$         |
| `HORNEREXT`   | $90$         | `101_1010`      | [Crypto ops](./crypto_ops.md)              | $5$         |
| `PUSH`        | $91$         | `101_1011`      | [I/O ops](./io_ops.md)                     | $5$         |
| `DYNCALL`     | $92$         | `101_1100`      | [Flow control ops](../decoder/index.md)    | $5$         |
| `EVALCIRCUIT` | $93$         | `101_1101`      | [Crypto ops](./crypto_ops.md)              | $5$         |
| `LOGDEFERRED` | $94$         | `101_1110`      | [Crypto ops](./crypto_ops.md#log_deferred) | $5$         |
| `<unused>`    | $95$         | `101_1111`      |                                            | $5$         |

Note that the `SPLIT` and `LOOP` operations share the common prefix `101010` and can be detected together with a flag of degree $4$ (using $e_0$ for degree reduction). Only `SPLIT` shifts the stack to the left, however: `LOOP` is do-while and reads no stack input — see [LOOP block decoding](../decoder/index.md#loop-block-decoding).


The defining constraint for $e_0$ is:

$$
e_0 - b_6 \cdot (1 - b_5) \cdot b_4 = 0 \text{ | degree} = 3
$$

The final slot in this group (`101_1111`, opcode $95$) is unused and is rejected by the shared
$b_0$ constraint above.

### Very high-degree operations
This group contains operations which require constraints with degree up to $5$.

| Operation      | Opcode value | Binary encoding | Operation group                         | Flag degree |
|----------------|:------------:|:---------------:|:---------------------------------------:|:-----------:|
| `MRUPDATE`     | $96$         | `110_0000`      | [Crypto ops](./crypto_ops.md)           | $4$         |
| `CRYPTOSTREAM` | $100$        | `110_0100`      | [Crypto ops](./crypto_ops.md)           | $4$         |
| `SYSCALL`      | $104$        | `110_1000`      | [Flow control ops](../decoder/index.md) | $4$         |
| `CALL`         | $108$        | `110_1100`      | [Flow control ops](../decoder/index.md) | $4$         |
| `END`          | $112$        | `111_0000`      | [Flow control ops](../decoder/index.md) | $4$         |
| `REPEAT`       | $116$        | `111_0100`      | [Flow control ops](../decoder/index.md) | $4$         |
| `RESPAN`       | $120$        | `111_1000`      | [Flow control ops](../decoder/index.md) | $4$         |
| `HALT`         | $124$        | `111_1100`      | [Flow control ops](../decoder/index.md) | $4$         |

The last two bits are unused for these operations. The shared constraint fixes $b_0$; $b_1$ is
fixed by:

$$
e_1 \cdot b_1 = 0 \text{ | degree} = 2
$$

The defining constraint for $e_1$ is:

$$
e_1 - b_6 \cdot b_5 = 0 \text{ | degree} = 2
$$

## Composite flags
Using the operation flags defined above, we can compute several composite flags which are used by various constraints in the VM.

### Shift right flag

The right-shift flag is the low-degree aggregate used by the stack-depth and overflow-table
constraints for operations that shift the stack right by one element. It is computed as follows:

$$
f_{shr} = (1 - b_6) \cdot b_5 \cdot b_4 + f_{u32split} + f_{push} \text{ | degree} = 6
$$

In the above, $(1 - b_6) \cdot b_5 \cdot b_4$ evaluates to $1$ for all
[right stack shift](#right-stack-shift-operations) operations described previously. This works
because all these operations have a common prefix `011`. We also add operations outside that group
which have the same net depth effect and overflow behavior: `PUSH` and `U32SPLIT`. This aggregate
is a lower-degree expression than the per-position right-shift selectors; `U32SPLIT`, for example,
overwrites $s_0$ while still increasing stack depth by one. The overflow lookup uses the
linear prefix selector for `U32SPLIT`, reducing the degree of its right-shift flag to 5.

### Shift left flag

The left-shift flag is the low-degree aggregate used by the stack-depth and overflow-table
constraints for ordinary one-element left shifts. To simplify its description, we first compute
the following intermediate variable:

A flag which is set to $1$ when $f_{u32add3} = 1$ or $f_{u32madd} = 1$:

$$
f_{add3\_madd} = b_6 \cdot (1 - b_5) \cdot (1 - b_4) \cdot b_3 \cdot b_2 \text{ | degree} = 5
$$

For the overflow lookup the equivalent $f_{ternary}$ selector has degree 3. The stack-depth
constraints use the following aggregate flag.

$$
f_{shl} = (1 - b_6) \cdot b_5 \cdot (1 - b_4) + f_{add3\_madd} + f_{split} + f_{repeat} + f_{end} \cdot h_5 + f_{dyn} \text{ | degree} = 5
$$

In the above:
* $(1 - b_6) \cdot b_5 \cdot (1 - b_4)$ evaluates to $1$ for all [left stack shift](#left-stack-shift-operations) operations described previously. This works because all these operations have a common prefix `010`.
* $f_{split}$ is the SPLIT op flag. 
* $h_5$ is the helper register in the decoder which is set to $1$ when we are exiting a `LOOP` block, and to $0$ otherwise. Because the loop body is always entered, $h_5$ coincides with "the ending node is a *loop*".
* $f_{dyn}$ covers `DYN`, which consumes the memory address of its target hash from the stack.

This selector deliberately excludes `DYNCALL`. Although `DYNCALL` also has a net one-element pop,
call entry resets the ordinary stack-depth and overflow-pointer columns, while the caller's
post-shift depth and overflow address are recorded in decoder helper columns and the overflow-table
removal is constrained separately. DYNCALL is added explicitly to the local selector which fills
$s'_{15}$ from overflow, or sets it to zero when overflow is empty. As with $f_{shr}$, $f_{shl}$ is
not a per-position selector; specialized operations such as `FRIE2F4` constrain their visible
stack positions separately.

### Control flow flag
The control flow flag $f_{ctrl}$ is set to $1$ when a control flow operation is being executed by the VM, and to $0$ otherwise. Naively, this flag can be computed as follows:

$$
f_{ctrl} = f_{join} + f_{split} + f_{loop} + f_{repeat} + f_{span} + f_{respan} + f_{call} + f_{syscall} + f_{end} + f_{halt} \text{ | degree} = 6
$$

However, this can be computed more efficiently via the common operation prefixes for the two groups of control flow operations as follows.

$$
f_{span,join,split,loop} = e_0 \cdot (1 - b_3) \cdot b_2 \text{ | degree} = 3
$$

$$
f_{end,repeat,respan,halt} = e_1 \cdot b_4  \text{ | degree} = 2
$$

$$
f_{ctrl} = f_{span,join,split,loop} + f_{end,repeat,respan,halt} + f_{dyn} + f_{call} + f_{syscall} \text{ | degree} = 5
$$

### Immediate value flag

The immediate value flag $f_{imm}$ is set to 1 when an operation has an immediate value, and 0 otherwise:

$$
f_{imm} = f_{push} \text{ | degree} = 5
$$

Note that the `ASSERT`, `MPVERIFY` and other operations have immediate values too. However, these immediate values are not included in the MAST digest, and hence are not considered for the $f_{imm}$ flag.

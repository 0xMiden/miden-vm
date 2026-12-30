---
title: "u32 Operations"
sidebar_position: 5
---

# u32 Operations
In this section we describe semantics and AIR constraints of operations over u32 values (i.e., 32-bit unsigned integers) as they are implemented in Miden VM. Unless stated otherwise, $s_0$ denotes the top of the stack, $s_1$ the next element, $s_2$ the third element, and so on.

### Range checks
The processor and the AIR require every input and output of `U32ADD`, `U32ADD3`, `U32SUB`,
`U32MUL`, `U32MADD` and `U32DIV` to fit in a u32. For each word $x$, the prover supplies its
high 16-bit limb $h$. The AIR looks up both $h$ and $x - 2^{16} h$ in the
[16-bit range table](../range.md). If both lookups succeed, $x$ is at most $2^{32}-1$.

The four helpers $(h_0,h_1,h_2,h_3)$ hold the high limbs of $(s_0,s_1,s'_0,s'_1)$ in stack
order. The AIR packs the requests into existing Core LogUp columns on the operation's row.

| Column | Requests |
| --- | --- |
| 0 | The four high limbs |
| 2 | The four low limbs derived from the stack |
| 3 | Both limbs of $s_2$ on `U32ADD3` and `U32MADD`, or both limbs of the remainder bound on `U32DIV` |

For the two three-input operations, $h_5$ holds the high limb of $s_2$. Column 3 also handles
the stack overflow pop when the stack depth exceeds 16. The fixed table counts repeated limbs
with their full multiplicity. No additional execution or chiplet rows are needed.

`U32SPLIT` and `U32ASSERT2` supply all four limbs directly in $h_0$ through $h_3$ and use
only the four range checks in column 0. `U32SPLIT` accepts any field element as input.

### Checking element validity
Another primitive which is required by most of the operations described below is checking whether four 16-bit values form a valid field element. Assume $t_0$, $t_1$, $t_2$, and $t_3$ are known to be 16-bit values, and we want to verify that $2^{48} \cdot t_3 + 2^{32} \cdot t_2 + 2^{16} \cdot t_1 + t_0$ is a valid field element.

For simplicity, let's denote:

$$
v_{hi} = 2^{16} \cdot t_3 + t_2 
v_{lo} = 2^{16} \cdot t_1 + t_0
$$

We can then impose the following constraint to verify element validity:

> $$
> \left(1 - m \cdot (2^{32} - 1 - v_{hi})\right) \cdot v_{lo} = 0 \text{ | degree} = 3
> $$

Where $m$ is a value set non-deterministically by the prover.

The above constraint should hold only if either of the following hold:

* $v_{lo} = 0$
* $v_{hi} \ne 2^{32} - 1$

To satisfy the latter equation, the prover needs to set $m = (2^{32} - 1 - v_{hi})^{-1}$, which is possible only when $v_{hi} \ne 2^{32} - 1$.

This constraint is sufficient because modulus $2^{64} - 2^{32} + 1$ in binary representation is 32 ones, followed by 31 zeros, followed by a single one:

$$
1111111111111111111111111111111100000000000000000000000000000001
$$

This implies that the largest possible 64-bit value encoding a valid field element would be 32 ones, followed by 32 zeros:

$$
1111111111111111111111111111111100000000000000000000000000000000
$$

Thus, for a 64-bit value to encode a valid field element, either the lower 32 bits must be all zeros, or the upper 32 bits must not be all ones (which is $2^{32} - 1$).

## U32SPLIT
Assume $s_0$ is the element at the top of the stack. The `U32SPLIT` operation computes $(b,c) \leftarrow s_0$, where $b$ contains the lower 32 bits of $s_0$, and $c$ contains the upper 32 bits of $s_0$. The output stack is `[b, c, ...]` with $b$ (low limb) on top. The diagram below illustrates this graphically.

![u32split](../../img/design/stack/u32_operations/U32SPLIT.png)

To facilitate this operation, the prover sets values in $h_0, ..., h_3$ to 16-bit limbs of $s_0$ with $h_0$ being the least significant limb. Thus, stack transition for this operation must satisfy the following constraints:

$$
s_0 = s'_0 + 2^{32} s'_1 \text{ | degree} = 1
$$

$$
s_{0}' = 2^{16} \cdot h_1 + h_0 \text{ | degree} = 1
$$

$$
s_{1}' = 2^{16} \cdot h_3 + h_2 \text{ | degree} = 1
$$

In addition to the above constraints, we also need to verify that values in $h_0, ..., h_3$ are smaller than $2^{16}$, which we can do using 16-bit range checks as described [previously](#range-checks). Also, we need to make sure that values in $h_0, ..., h_3$, when combined, form a valid field element, which we can do by putting a nondeterministic value $m$ into helper register $h_4$ and using the technique described [here](#checking-element-validity).

The effect of this operation on the rest of the stack is:
* **Right shift** starting from position $1$.

## U32ASSERT2
Assume $s_0$ (top) and $s_1$ (next) are the elements at the top of the stack. The `U32ASSERT2` verifies that both $s_0$ and $s_1$ are smaller than $2^{32}$. The diagram below illustrates this graphically.

![u32assert2](../../img/design/stack/u32_operations/U32ASSERT2.png)

To facilitate this operation, the prover sets values in $h_2$ and $h_3$ to low and high 16-bit limbs of $s_0$, and values in $h_0$ and $h_1$ to low and high 16-bit limbs of $s_1$. Thus, stack transition for this operation must satisfy the following constraints:

$$
s_0' = 2^{16} \cdot h_3 + h_2 \text{ | degree} = 1
$$

$$
s_1' = 2^{16} \cdot h_1 + h_0 \text{ | degree} = 1
$$

In addition to the above constraints, we also need to verify that values in $h_0, ..., h_3$ are smaller than $2^{16}$, which we can do using 16-bit range checks as described [previously](#range-checks).

The effect of this operation on the rest of the stack is:
* **No change** starting from position $0$ - i.e., the state of the stack does not change.

## U32ADD
`U32ADD` adds two u32 inputs and returns the low word $s'_0$ and carry bit $s'_1$.

![u32add](../../img/design/stack/u32_operations/U32ADD.png)

$$
s_0+s_1 = s'_0 + 2^{32} s'_1,\qquad h_3 = 0
$$

Setting the high limb of the carry to zero keeps the right side below $2^{48}$, so the
equation holds over the integers. The carry is at most 1.

The effect of this operation on the rest of the stack is:
* **No change** starting from position $2$.

## U32ADD3
`U32ADD3` adds three u32 inputs and returns the low word $s'_0$ and carry $s'_1$.

![u32add3](../../img/design/stack/u32_operations/U32ADD3.png)

$$
s_0+s_1+s_2 = s'_0 + 2^{32} s'_1,\qquad h_3 = 0
$$

Setting the high limb of the carry to zero keeps the right side below $2^{48}$, so the
equation holds over the integers. The carry is at most 2.

The effect of this operation on the rest of the stack is:
* **Left shift** starting from position $3$.

## U32SUB
`U32SUB` subtracts $s_0$ from $s_1$ and returns the borrow bit $s'_0$ and the difference
$s'_1$ modulo $2^{32}$.

![u32sub](../../img/design/stack/u32_operations/U32SUB.png)

$$
s_1 = s_0 + s'_1 - 2^{32} s'_0,\qquad s'_0 (s'_0-1)=0
$$

The effect of this operation on the rest of the stack is:
* **No change** starting from position $2$.

## U32MUL
`U32MUL` multiplies two u32 inputs and returns the low word $s'_0$ and high word $s'_1$.

![u32mul](../../img/design/stack/u32_operations/U32MUL.png)

$$
s_0 \cdot s_1 = s'_0 + 2^{32} s'_1
$$

The [element validity check](#checking-element-validity) uses $h_4$ as the inverse witness
for the two output words.

The effect of this operation on the rest of the stack is:
* **No change** starting from position $2$.

## U32MADD
`U32MADD` multiplies $s_0$ by $s_1$, adds $s_2$ and returns the low word $s'_0$ and high word $s'_1$.

![u32madd](../../img/design/stack/u32_operations/U32MADD.png)

$$
s_0 \cdot s_1 + s_2 = s'_0 + 2^{32} s'_1
$$

The [element validity check](#checking-element-validity) uses $h_4$ as the inverse witness
for the two output words. The largest result is $(2^{32}-1)^2+(2^{32}-1)=p-1$.

The effect of this operation on the rest of the stack is:
* **Left shift** starting from position $3$.

## U32DIV
`U32DIV` divides $s_1$ by $s_0$ and returns the remainder $s'_0$ and quotient $s'_1$.

![u32div](../../img/design/stack/u32_operations/U32DIV.png)

$$
s_1 = s_0 \cdot s'_1 + s'_0,\qquad s_0 - s'_0 - 1 = 2^{16} h_5 + h_4
$$

The two 16-bit limbs $h_4$ and $h_5$ bound the difference $s_0 - s'_0 - 1$ to a u32.
This proves $s'_0 < s_0$ and excludes division by zero. With all four stack words bounded,
the product plus the remainder is at most $p-1$, so the division identity cannot wrap.

The effect of this operation on the rest of the stack is:
* **No change** starting from position $2$.

## U32AND
Assume $s_0$ and $s_1$ are the values at the top of the stack. The `U32AND` operation computes $c \leftarrow (s_0 \land s_1)$, where $c$ is the result of performing a bitwise AND on $s_0$ and $s_1$. The diagram below illustrates this graphically.

![u32and](../../img/design/stack/u32_operations/U32AND.png)

The operation removes one typed `Bitwise` message from the
[LogUp relation](../lookups/logup.md), with multiplicity $-1$:

$$
[0,s_0,s_1,s'_0].
$$

The leading $0$ selects AND. The bitwise chiplet adds the matching message with multiplicity $+1$.

The bitwise lookup requires both inputs to fit in a u32.

The effect of this operation on the rest of the stack is:
* **Left shift** starting from position $2$.

## U32XOR
Assume $s_0$ and $s_1$ are the values at the top of the stack. The `U32XOR` operation computes $c \leftarrow (s_0 \oplus s_1)$, where $c$ is the result of performing a bitwise XOR on $s_0$ and $s_1$. The diagram below illustrates this graphically.

![u32xor](../../img/design/stack/u32_operations/U32XOR.png)

The operation removes one typed `Bitwise` message from the LogUp relation, with multiplicity $-1$:

> $$
> [1,s_0,s_1,s'_0].
> $$

The leading $1$ selects XOR. The bitwise chiplet adds the matching message with multiplicity $+1$.

The bitwise lookup requires both inputs to fit in a u32.

The effect of this operation on the rest of the stack is:
* **Left shift** starting from position $2$.

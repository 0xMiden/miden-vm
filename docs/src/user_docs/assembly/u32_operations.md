---
title: "u32 Operations"
sidebar_position: 6
---

## u32 operations
Miden assembly provides a set of instructions which can perform operations on regular two-complement 32-bit integers. These instructions are described in the tables below.

For instructions where one or more operands can be provided as immediate parameters (e.g., `u32wrapping_add` and `u32wrapping_add.b`), we provide stack transition diagrams only for the non-immediate version. For the immediate version, it can be assumed that the operand with the specified name is not present on the stack.

In all the table below, the number of cycles it takes for the VM to execute each instruction is listed beneath the instruction.

### Notes on Undefined Behavior

The [arithmetic instructions](#arithmetic-operations) require every operand to be in
$[0, 2^{32}-1]$. Both the processor and the proof constraints enforce this requirement.
For example, `u32wrapping_add` wraps the sum, but fails if either input exceeds `u32::MAX`.

Some other instructions specify undefined behavior for certain inputs. Only use those
instructions within their documented bounds. An executor may trap on an invalid value even
when the proof constraints do not enforce the same condition.

### Conversions and tests

| Instruction                                    | Stack_input | Stack_output  | Notes                                                                                                                          |
| ---------------------------------------------- | ----------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| u32test <br /> - *(5 cycles)*                    | [a, ...]    | [b, a, ...]   | $b \leftarrow \begin{cases} 1, & \text{if}\ a < 2^{32} \\ 0, & \text{otherwise}\ \end{cases}$                                  |
| u32testw <br /> - *(23 cycles)*                  | [A, ...]    | [b, A, ...]   | $b \leftarrow \begin{cases} 1, & \text{if}\ \forall\ i \in \{0, 1, 2, 3\}\ a_i < 2^{32} \\ 0, & \text{otherwise}\ \end{cases}$ |
| u32assert <br /> - *(3 cycles)* | [a, ...]    | [a, ...]      | Fails if $a \ge 2^{32}$                                                                                                        |
| u32assert2 <br /> - *(1 cycle)*                 | [b, a,...]  | [b, a,...]    | Fails if $a \ge 2^{32}$ or $b \ge 2^{32}$                                                                                      |
| u32assertw <br /> - *(6 cycles)*                 | [A, ...]    | [A, ...]      | Fails if $\exists\ i \in \{0, 1, 2, 3\} : a_i \ge 2^{32}$                                                                    |
| u32cast <br /> - *(2 cycles)*                    | [a, ...]    | [b, ...]      | $b \leftarrow a \mod 2^{32}$                                                                                                   |
| u32split <br /> - *(1 cycle)*                    | [a, ...]    | [b, c, ...]   | $b \leftarrow a \mod 2^{32}$, $c \leftarrow \lfloor{a / 2^{32}}\rfloor$                                                        |

The instructions `u32assert`, `u32assert2` and `u32assertw` can also be parametrized with an error message which can be specified either directly or via a [named constant](./code_organization.md#constants). For example:
```
u32assert.err="Division by zero"
u32assert.err=MY_CONSTANT
```
The message is hashed and turned into a field element. If the error code is omitted, the default value of $0$ is assumed.

### Operand errors

Use `.err` after the instruction and any immediate to explain why an operand must fit in a u32.
The message can be a string literal or a named string constant.

```masm
dup u32lt.256.err="shift amount must be a u32"
assert.err="shift amount must be below 256"
```

Here, an input of `4294967296` fails the operand check and reports the offending value. An input
of `256` passes that check and fails the assertion. Division by zero also keeps its own error.

The suffix applies to operand checks performed by `U32ADD`, `U32ADD3`, `U32SUB`, `U32MUL`,
`U32MADD` and `U32DIV` in the instruction's expansion. It adds no checks or cycles. An immediate
shift by zero, for example, still compiles to a no-op. Each annotated operation stores an
eight-byte error code alongside its opcode. The code survives removal of debug information,
while the message text requires the corresponding debug information. The code does not affect
the procedure digest. Unannotated operations retain their original encoding and diagnostics.

### Arithmetic operations

| Instruction                                                                               | Stack_input    | Stack_output  | Notes                                                                                                                                                                                  |
| ----------------------------------------------------------------------------------------- | -------------- | ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| u32widening_add <br /> - *(1 cycle)* <br /> u32widening_add.*b* <br /> - *(2-3 cycles)*           | [b, a, ...]    | [c, d, ...]   | $c \leftarrow (a + b) \mod 2^{32}$ <br /> $d \leftarrow \begin{cases} 1, & \text{if}\ (a + b) \ge 2^{32} \\ 0, & \text{otherwise}\ \end{cases}$ <br /> Together, $[c, d]$ forms the 64-bit sum with $c$ as the low limb. <br /> Fails if $max(a, b) \ge 2^{32}$ |
| u32overflowing_add <br /> - *(2 cycles)* <br /> u32overflowing_add.*b* <br /> - *(3-4 cycles)*   | [b, a, ...]    | [d, c, ...]   | $c \leftarrow (a + b) \mod 2^{32}$ <br /> $d \leftarrow \begin{cases} 1, & \text{if}\ (a + b) \ge 2^{32} \\ 0, & \text{otherwise}\ \end{cases}$ <br /> Output order is $[d, c]$ (carry on top). Together, $[c, d]$ forms the 64-bit sum with $c$ as the low limb. <br /> Fails if $max(a, b) \ge 2^{32}$ |
| u32wrapping_add <br /> - *(3 cycles)* <br /> u32wrapping_add.*b* <br /> - *(4-5 cycles)*        | [b, a, ...]    | [c, ...]      | $c \leftarrow (a + b) \mod 2^{32}$ <br /> Fails if $max(a, b) \ge 2^{32}$                                                                                                            |
| u32widening_add3 <br /> - *(1 cycle)*                                                    | [c, b, a, ...] | [d, e, ...]   | $d \leftarrow (a + b + c) \mod 2^{32}$, <br /> $e \leftarrow \lfloor (a + b + c) / 2^{32}\rfloor$ <br /> Together, $[d, e]$ forms the 64-bit sum with $d$ as the low limb. <br /> Fails if $max(a, b, c) \ge 2^{32}$ <br />                                       |
| u32overflowing_add3 <br /> - *(2 cycles)*                                                    | [c, b, a, ...] | [e, d, ...]   | $d \leftarrow (a + b + c) \mod 2^{32}$, <br /> $e \leftarrow \lfloor (a + b + c) / 2^{32}\rfloor$ <br /> Output order is $[e, d]$ (carry on top). Together, $[d, e]$ forms the 64-bit sum with $d$ as the low limb. <br /> Fails if $max(a, b, c) \ge 2^{32}$ <br />                                       |
| u32wrapping_add3 <br /> - *(3 cycles)*                                                      | [c, b, a, ...] | [d, ...]      | $d \leftarrow (a + b + c) \mod 2^{32}$, <br /> Fails if $max(a, b, c) \ge 2^{32}$ <br />                                                                                               |
| u32overflowing_sub <br /> - *(1 cycle)* <br /> u32overflowing_sub.*b* <br /> - *(2-3 cycles)*   | [b, a, ...]    | [d, c, ...]   | $c \leftarrow (a - b) \mod 2^{32}$ <br /> $d \leftarrow \begin{cases} 1, & \text{if}\ a < b \\ 0, & \text{otherwise}\ \end{cases}$ <br /> Fails if $max(a, b) \ge 2^{32}$              |
| u32wrapping_sub <br /> - *(2 cycles)* <br /> u32wrapping_sub.*b* <br /> - *(3-4 cycles)*        | [b, a, ...]    | [c, ...]      | $c \leftarrow (a - b) \mod 2^{32}$ <br /> Fails if $max(a, b) \ge 2^{32}$                                                                                                            |
| u32widening_mul <br /> - *(1 cycle)* <br /> u32widening_mul.*b* <br /> - *(2-3 cycles)*         | [b, a, ...]    | [c, d, ...]   | $c \leftarrow (a \cdot b) \mod 2^{32}$ <br /> $d \leftarrow \lfloor(a \cdot b) / 2^{32}\rfloor$ <br /> Fails if $max(a, b) \ge 2^{32}$                                                 |
| u32wrapping_mul <br /> - *(2 cycles)* <br /> u32wrapping_mul.*b* <br /> - *(3-4 cycles)*        | [b, a, ...]    | [c, ...]      | $c \leftarrow (a \cdot b) \mod 2^{32}$ <br /> Fails if $max(a, b) \ge 2^{32}$                                                                                                        |
| u32widening_madd <br /> - *(1 cycle)*                                                      | [b, a, c, ...] | [d, e, ...]   | $d \leftarrow (a \cdot b + c) \mod 2^{32}$ <br /> $e \leftarrow \lfloor(a \cdot b + c) / 2^{32}\rfloor$ <br /> Fails if $max(a, b, c) \ge 2^{32}$                                      |
| u32wrapping_madd <br /> - *(3 cycles)*                                                      | [b, a, c, ...] | [d, ...]      | $d \leftarrow (a \cdot b + c) \mod 2^{32}$ <br /> Fails if $max(a, b, c) \ge 2^{32}$                                                                                                 |
| u32div <br /> - *(2 cycles)* <br /> u32div.*b* <br /> - *(3-4 cycles)*      | [b, a, ...]    | [c, ...]      | $c \leftarrow \lfloor a / b\rfloor$ <br /> Fails if $b = 0$ or $max(a, b) \ge 2^{32}$                                                                                       |
| u32mod <br /> - *(3 cycles)* <br /> u32mod.*b* <br /> - *(4-5 cycles)*      | [b, a, ...]    | [c, ...]      | $c \leftarrow a \mod b$ <br /> Fails if $b = 0$ or $max(a, b) \ge 2^{32}$                                                                                                 |
| u32divmod <br /> - *(1 cycle)* <br /> u32divmod.*b* <br /> - *(2-3 cycles)* | [b, a, ...]    | [d, c, ...]   | $c \leftarrow \lfloor a / b\rfloor$ <br /> $d \leftarrow a \mod b$ <br /> Fails if $b = 0$ or $max(a, b) \ge 2^{32}$                                                        |

### Bitwise operations

| Instruction                                                                           | Stack_input    | Stack_output  | Notes                                                                                                                          |
| ------------------------------------------------------------------------------------- | -------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| u32and <br /> - *(1 cycle)* <br /> u32and.*b* <br /> - *(2 cycles)*                 | [b, a, ...]    | [c, ...]      | Computes $c$ as a bitwise `AND` of binary representations of $a$ and $b$. <br /> Fails if $max(a,b) \ge 2^{32}$                  |
| u32or <br /> - *(6 cycles)* <br /> u32or.*b* <br /> - *(7 cycles)*                  | [b, a, ...]    | [c, ...]      | Computes $c$ as a bitwise `OR` of binary representations of $a$ and $b$. <br /> Fails if $max(a,b) \ge 2^{32}$                  |
| u32xor <br /> - *(1 cycle)* <br /> u32xor.*b* <br /> - *(2 cycles)*                 | [b, a, ...]    | [c, ...]      | Computes $c$ as a bitwise `XOR` of binary representations of $a$ and $b$. <br /> Fails if $max(a,b) \ge 2^{32}$                  |
| u32not <br /> - *(5 cycles)* <br /> u32not.*a* <br /> - *(6 cycles)*                | [a, ...]       | [b, ...]      | Computes $b$ as a bitwise `NOT` of binary representation of $a$. <br /> Fails if $a \ge 2^{32}$                                  |
| u32shl <br /> - *(19 cycles)* <br /> u32shl.*b* <br /> - *(4 cycles)*   | [b, a, ...]    | [c, ...]      | $c \leftarrow (a \cdot 2^b) \mod 2^{32}$ <br /> Undefined if $a \ge 2^{32}$ or $b > 31$                                          |
| u32shr <br /> - *(20 cycles)* <br /> u32shr.*b* <br /> - *(5 cycles)*   | [b, a, ...]    | [c, ...]      | $c \leftarrow \lfloor a/2^b \rfloor$ <br /> Undefined if $a \ge 2^{32}$ or $b > 31$                                              |
| u32rotl <br /> - *(18 cycles)* <br /> u32rotl.*b* <br /> - *(3 cycles)* | [b, a, ...]    | [c, ...]      | Computes $c$ by rotating a 32-bit representation of $a$ to the left by $b$ bits. <br /> Undefined if $a \ge 2^{32}$ or $b > 31$  |
| u32rotr <br /> - *(22 cycles)* <br /> u32rotr.*b* <br /> - *(3 cycles)* | [b, a, ...]    | [c, ...]      | Computes $c$ by rotating a 32-bit representation of $a$ to the right by $b$ bits. <br /> Undefined if $a \ge 2^{32}$ or $b > 31$ |
| u32popcnt <br /> - *(32 cycles)*                                              | [a, ...]       | [b, ...]      | Computes $b$ by counting the number of set bits in $a$ (hamming weight of $a$). <br /> Undefined if $a \ge 2^{32}$               |
| u32clz <br /> - *(48 cycles)*                                                     | [a, ...]    | [b, ...]      | Computes $b$ as a number of leading zeros of $a$. <br /> Undefined if $a \ge 2^{32}$               |
| u32ctz <br /> - *(34 cycles)*                                                     | [a, ...]    | [b, ...]      | Computes $b$ as a number of trailing zeros of $a$. <br /> Undefined if $a \ge 2^{32}$               |
| u32clo <br /> - *(40 cycles)*                                                     | [a, ...]    | [b, ...]      | Computes $b$ as a number of leading ones of $a$. <br /> Undefined if $a \ge 2^{32}$               |
| u32cto <br /> - *(33 cycles)*                                                     | [a, ...]    | [b, ...]      | Computes $b$ as a number of trailing ones of $a$. <br /> Undefined if $a \ge 2^{32}$               |


### Comparison operations

| Instruction                                                                      | Stack_input  | Stack_output    | Notes                                                                                                                                                                                                                  |
| -------------------------------------------------------------------------------- | ------------ | --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| u32lt <br /> - *(3 cycles)* <br /> u32lt.*b* <br /> - *(4 cycles)*           | [b, a, ...]  | [c, ...]        | $c \leftarrow \begin{cases} 1, & \text{if}\ a < b \\ 0, & \text{otherwise}\ \end{cases}$ <br /> Undefined if $max(a, b) \ge 2^{32}$                                                                                      |
| u32lte <br /> - *(5 cycles)* <br /> u32lte.*b* <br /> - *(6 cycles)*         | [b, a, ...]  | [c, ...]        | $c \leftarrow \begin{cases} 1, & \text{if}\ a \le b \\ 0, & \text{otherwise}\ \end{cases}$ <br /> Undefined if $max(a, b) \ge 2^{32}$                                                                                    |
| u32gt <br /> - *(4 cycles)* <br /> u32gt.*b* <br /> - *(5 cycles)*           | [b, a, ...]  | [c, ...]        | $c \leftarrow \begin{cases} 1, & \text{if}\ a > b \\ 0, & \text{otherwise}\ \end{cases}$ <br /> Undefined if $max(a, b) \ge 2^{32}$                                                                                      |
| u32gte <br /> - *(4 cycles)* <br /> u32gte.*b* <br /> - *(5 cycles)*         | [b, a, ...]  | [c, ...]        | $c \leftarrow \begin{cases} 1, & \text{if}\ a \ge b \\ 0, & \text{otherwise}\ \end{cases}$ <br /> Undefined if $max(a, b) \ge 2^{32}$                                                                                    |
| u32min <br /> - *(8 cycles)* <br /> u32min.*b* <br /> - *(9 cycles)*         | [b, a, ...]  | [c, ...]        | $c \leftarrow \begin{cases} a, & \text{if}\ a < b \\ b, & \text{otherwise}\ \end{cases}$ <br /> Undefined if $max(a, b) \ge 2^{32}$                                                                                      |
| u32max <br /> - *(7 cycles)* <br /> u32max.*b* <br /> - *(9 cycles if b = 1; 8 otherwise)*        | [b, a, ...]  | [c, ...]        | $c \leftarrow \begin{cases} a, & \text{if}\ a > b \\ b, & \text{otherwise}\ \end{cases}$ <br /> Undefined if $max(a, b) \ge 2^{32}$                                                                                      |

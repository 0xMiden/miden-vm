---
title: "Hash Chiplet"
sidebar_position: 2
---

# Hash chiplet

The Miden VM hasher uses Eidos framing and Eidos compression. Its protocol is split across four
AIRs:

- `CoreAir` issues native operations such as `compress` and `log_deferred`;
- `ChipletsAir` routes the controller, deferred chiplet and AEAD stream requests to Eidos;
- `EidosCompressionAir` proves the 32-row compression computation;
- `And8LookupAir` supplies the fixed byte table used by Eidos compression XORs and rotations.

This keeps control-flow, Merkle, and sequential-hash semantics in the controller while isolating
the wide compression computation. The [deferred chiplet](../stack/crypto_ops.md#deferred-root-state) issues packed compression
requests directly. Identical packed inputs from either source share one physical Eidos cycle
whose multiplicity counts all requests.

## Supported operations

The controller handles native `COMPRESS` requests, MAST and Merkle two-to-one hashes,
sequential hashing over 8-felt blocks, Merkle path verification, and Merkle root updates.

Two chiplets send requests directly to `EidosCompressionAir`. The deferred chiplet uses packed
compression for `LOG_DEFERRED`. The AEAD chiplet uses XOF mode and clock-tagged input and output
relations for `CRYPTOSTREAM`.

## Chiplet selector prefix

Each chiplet row starts with a selector prefix. Its payload follows the prefix in the same
24-column trace. Column indices below are zero-based and inclusive.

| Region          | Prefix    | Payload columns |
|-----------------|-----------|-----------------|
| Hash controller | `0`       | 1–23            |
| AEAD stream     | `100`     | 3–22            |
| Bitwise         | `101`     | 3–15            |
| Memory          | `110`     | 3–19            |
| ACE             | `1110`    | 4–19            |
| Kernel ROM      | `11110`   | 5–9             |
| Deferred log    | `1111110` | 7–16            |
| Deferred clear  | `1111101` | 7–12            |
| Padding         | `1111100` | —               |

The producer packs the sections in this order. It pads the controller to an 8-row boundary so
AEAD entries start on phase zero. The AIR permits AEAD and bitwise rows to alternate within
prefix `10` at complete AEAD cycle boundaries.

## Single-row controller

Each controller compression occupies one row. The 23-column controller payload contains
the internal row-kind selectors, compression data, and operation metadata.

```text
| cs0 cs1 cs2 | state[12] | row_data[4] | op_final | mrupdate_id | merkle_or_padding | addr |
```

`merkle_or_padding` marks Merkle and controller padding rows. `addr` is the controller row address.
It starts at one and increments through controller padding.

The overlay depends on row kind:

- hash rows store `block[8] || cv_in[4]` in `state` and `cv_out[4]` in `row_data`;
- Merkle rows store `block[8] || cv_out[4]` in `state` and
  `[node_index, node_index_next, is_start, level]` in `row_data`, where `level` is zero on the
  path's first row and increases by one on each continuation row.

Merkle compression always uses the fixed domain-zero two-to-one chaining value, so it does not
need a committed `cv_in` column.

The internal selectors have the following valid encodings:

| `(cs0, cs1, cs2)` | Row kind                 |
|-------------------|--------------------------|
| `(1, 0, 0)`       | Hash start               |
| `(0, 0, 0)`       | Hash continuation        |
| `(1, 0, 1)`       | Merkle path verification |
| `(1, 1, 0)`       | Merkle update, old path  |
| `(1, 1, 1)`       | Merkle update, new path  |
| `(0, 1, 0)`       | Controller padding       |

The remaining selector patterns are invalid.

## Controller invariants

The controller AIR enforces:

- a valid row kind and stable padding once padding begins;
- `op_final` booleanity and valid start/continuation sequencing;
- chaining-value continuity between consecutive blocks of one sequential hash;
- Merkle index decomposition and direction-bit booleanity;
- a Merkle path level that starts at zero and increments by one on each continuation row;
- continuity of the shifted Merkle index across non-final controller rows;
- routing the current Merkle digest into the correct half of the next block;
- termination of a Merkle path at index zero;
- one `mrupdate_id` shared by the old and new legs of an update, with distinct IDs for distinct
  updates.

For the first row of a Merkle path, the controller derives the direction bit as
`node_index - 2 * node_index_next` and includes it in the typed Merkle-init message. The matching
Core-side request includes stack helper `b`, so the lookup binds `b` to the controller-derived bit.
`CoreAir` enforces the canonical-index equation and emits its range checks; the controller does not
store a canonical-index witness. See
[Merkle range checks](../stack/crypto_ops.md#merkle-range-checks).

Only controller rows expose ordinary hasher semantics to the decoder and stack. The wide AIR is an
internal computation provider connected by lookup arguments.

## Eidos compression AIR

The MVM's `EidosCompressionAir` uses 104 main columns and 19 auxiliary columns. Each physical
compression occupies one 32-row block:

| Rows  | Role                                                                                                               |
|-------|--------------------------------------------------------------------------------------------------------------------|
| 0–27  | Seven Eidos compression rounds, represented as 28 fused G-function rows                                            |
| 28–31 | Footer rows assembling the message, input chaining value, output chaining value, XOF lanes, and external relations |

Periodic selectors identify the G-function phase, diagonal steps, and each footer row. The fused
rows prove u32 additions, XOR witnesses, and rotations. Their `c` inputs are reconstructed from
the output words and constrained carries, then anchored to the initial state or preceding fused
row. Consistency checks bind the rounds to the message schedule and initial chaining value.
Footer rows reconstruct the original block and chaining word, perform feed-forward XOR, enforce
canonical field encodings, and expose the result.

The compression AIR has two external interfaces:

- **Compression** matches one packed compression message on footer row 3, weighted by the
  combined multiplicity of controller and deferred requests.
- **AEAD XOF** consumes one clock-tagged AEAD input on footer row 3 and emits low/high raw-XOF
  output pairs across the four footer rows.

Padding blocks have zero compression multiplicity and cannot masquerade as AEAD cycles.

## Physical-cycle binding

Every 32-row block carries a canonical `compression_cycle_id`:

- the first physical block has ID zero;
- the ID is constant throughout the block;
- it increments exactly once between blocks, including padding blocks.

The ID occupies one shared main column throughout the block.

The footer-3 compression-link relation binds the cycle's complete `(block, cv_in, cv_out)` tuple
to the controller.

## Byte lookups and the And8 AIR

The Eidos compression AIR represents its u32 logic with byte-level lookup messages:

- ordinary bytewise AND witnesses, encoded on the canonical XOR relation as
  `x = a + b - 2*(a & b)`;
- physical weighted byte contributions for rotate-right-by-12 and rotate-right-by-7, normalized
  in lookup messages by a scale that depends only on byte position;
- range checks for packed u32 limbs.

`And8LookupAir` owns the fixed 256×256 byte table and balances those requests. The same table also
supports the bytewise XORs in the AEAD stream trace. Its fixed columns are
`[a, b, x, W12(x), W7(x)]`, where `x = a xor b`. Three non-wrapping rotation positions reuse the
canonical XOR relation after static position normalization; five dedicated relations handle the
remaining positions. Together with range check, the seven typed table interactions occupy four
auxiliary columns with shape `[1, 2, 2, 2]`. Pairing preserves the distinct bus and byte-position
tags and keeps the closing constraints at degree three.

Here `W12(x) = floor(x / 16) + 2^28 * (x mod 16)` and
`W7(x) = floor(x / 128) + 2^25 * (x mod 128)`. For byte positions zero through three, the lookup
normalizer divides a physical rotation contribution by `(2^20, 2, 2^4, 1)`, respectively. These
position-only scales keep the message field affine.

## Lookup buses {#lookup-buses}

The hasher participates in four classes of lookup relations.

### Chiplets bus

Typed hasher messages connect controller rows to the decoder and stack. They cover full Eidos
compression inputs, next-block sequential absorptions, Merkle leaf inputs, completed hash digests,
and updated chaining values from raw compression.

### Compression link

The shared `v_wiring` column links each non-padding controller row and each deferred log row to
`EidosCompressionAir`. A hash row contributes `[block(8), cv_in(4), cv_out(4)]`. A Merkle row
uses the fixed Eidos two-to-one chaining value. A deferred log uses the previous root and statement
as its block and `DEFERRED_AND_INIT_CV` as its chaining value. Footer row 3 of the matching
physical compression receives the tuple with its provider multiplicity.

### Eidos byte and range buses

Typed byte-table and range-check relations prove the compression's XOR, rotation, and range
witnesses.

### Merkle sibling table {#sibling-table-constraints}

During `MRUPDATE`, old-path rows insert sibling entries and new-path rows remove them. Entries are
keyed by path level, `mrupdate_id`, node index, sibling word, and branch side, so both legs of an
update must use the same sibling at each level. Including the level prevents sibling permutations
after the shifted node index reaches zero, when all remaining rows have the same node index and
direction bit.

## Four-AIR topology

The MVM instance order is protocol-pinned as:

```text
[Core, Chiplets, EidosCompression, And8Lookup]
```

Proof commitments are sorted by trace height, with instance order as the tie-breaker. The recursive
verifier evaluates one order-invariant generated constraint circuit: it scatters each AIR's
proof-ordered data to that AIR's canonical circuit address on ingest and stages
proof-order-derived fold coefficients, while the circuit topology and instruction stream remain
fixed.

## Implementation map

- `crates/air/source/src/vm/constraints/chiplets/selectors.rs`
  Top-level chiplet selector prefixes, ordering, and precomputed `ChipletSelectors`.
- `crates/air/source/src/vm/constraints/chiplets/hasher_control/`
  Single-row controller lifecycle, sequential-hash continuity, Merkle index shifting, and digest
  routing.
- `crates/air/source/src/vm/constraints/chiplets/hasher_control/flags.rs`
  Named row-kind flags derived from the controller-internal selectors.
- `crates/air/source/src/shared/eidos/`
  Common 32-row layout, schedule, selectors, equations, narrow lookup encoding, and trace writer.
- `crates/air/source/src/vm/constraints/eidos_compression/`
  VM bus mappings, controller/AEAD footer constraints, and mode-aware trace helpers.
- `crates/air/source/src/vm/constraints/and8_lookup/`
  Fixed byte-table AIR used by Eidos compression and AEAD stream XORs.
- `crates/air/source/src/vm/constraints/lookup/buses/chiplet_requests.rs`
  Decoder/stack requests for native hashing, Merkle operations, canonical-index range checks, AEAD
  stream, and deferred operations.
- `crates/air/source/src/vm/constraints/lookup/buses/chiplet_responses.rs`
  Controller, bytewise, memory, ACE, kernel ROM and deferred provider messages.
- `crates/air/source/src/vm/constraints/lookup/buses/wiring.rs`
  Controller and deferred compression links to Eidos and AEAD XOF output wiring.
- `processor/src/trace/chiplets/deferred.rs`
  Reverse chronological trace generation and direct packed requests for deferred logs.
- `processor/src/trace/chiplets/hasher/`
  Controller trace generation, request deduplication, canonical physical IDs, and 32-row block
  materialization.

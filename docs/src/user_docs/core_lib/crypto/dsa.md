---
title: "Digital Signatures"
sidebar_position: 1
---

# Digital signatures

Namespace `miden::core::crypto::dsa` contains core-library signature procedures.

## Eidos Falcon512

Module `miden::core::crypto::dsa::falcon512_eidos` contains procedures for verifying
Eidos Falcon512 signatures. These signatures differ from standard Falcon signatures in that
instead of using the `SHAKE256` hash function in the hash-to-point algorithm, they use Eidos.
This makes the signature more efficient to verify in the Miden VM.

The module exposes the following procedures:

| Procedure | Description |
| --------- | ----------- |
| `verify` | Verifies a signature against a public-key commitment and a message word. Signature advice supplies the expanded key, shifted signature polynomial, claimed product, and nonce.<br /><br />It checks the public-key commitment, a probabilistic polynomial-product identity, and the signature norm bound.<br /><br />Stack inputs: `[PK, MSG, ...]`<br />Advice stack inputs: `[SIGNATURE]`<br />Outputs: `[...]`<br /><br />`PK` is the Eidos Falcon public-key commitment returned by `PublicKey::to_commitment()`, and `MSG` is the message word. |

## ML-DSA

The modules `ml_dsa_44`, `ml_dsa_65` and `ml_dsa_87` verify FIPS 204 signatures over a
message word with empty context. The signed message is the concatenation of the four field
elements in word order, each encoded as eight little-endian bytes. The standard specifies
the signature encoding and verification algorithm. <https://csrc.nist.gov/pubs/fips/204/final>

Rust wallets with access to system randomness can generate a key with
`miden_crypto::dsa::ml_dsa::SigningKey::<MlDsa44>::new()` and sign a word with `sign(message)`.
In browser and `no_std` builds, supply a cryptographic RNG through `with_rng` and
`sign_with_rng`. A wallet that uses another signing provider can supply the raw FIPS 204
public-key and signature encodings for the same parameter set.

At key registration, the issuer calls `miden_core_lib::dsa::ml_dsa::PreparedPublicKey::new`
with the parameter set and the public-key bytes from `public_key().to_bytes()`, then
registers the resulting key's `to_commitment()`. The commitment binds the expanded coefficient
rows and the public-key hash `tr = SHAKE256(pk, 64)`. The VM authenticates the advice against
this commitment. It relies on the issuer to prepare the rows and `tr` from the intended public key.

For either entry point, place `[PK_COMM, MSG, ...]` on the operand stack and use
`PreparedPublicKey::encode_signature` with the message word and `signature.to_bytes()` to
prepare the advice. The verifier checks the response, the hints and the commitment challenge.
Its bounded sampler rejects a challenge that exhausts the 272-byte SHAKE256 prefix.

| Procedure | Output | Hash obligations |
|-----------|--------|------------------|
| `verify` | `[...]` | Appends the signature's hash-claim root to the current deferred root. |
| `verify_with_root` | `[ROOT, ...]` | Returns the hash-claim root for the caller to log or compose. |

The root joins three SHAKE256 claims in order. They compute the message digest from
`tr || 0x00 || 0x00 || MSG`, expand the signature's challenge seed for sampling, and hash the
message digest together with the encoded high parts of the commitment. Anyone who receives
the raw deferred witness can read `tr` and the signed message. Native verification of a
deferred proof evaluates these claims and reports the outstanding root. Generating a complete
proof requires a precompile STARK with SHAKE256 support.

The VM checks the polynomial row identities at an extension-field point derived from the
Eidos transcript. For one fixed false identity and one transcript, modeling the digest
elements as independent and uniform, the false identity passes with probability below
`2^-118.4` for each parameter set. Its degree is below `3 * 256`, and any one point has
probability below `2^-127.99`. An end-to-end security estimate must also account for the
number of transcripts tried, hash binding, and the security of the VM proof and hash settlement.

## Ed25519 SHA512

Module `miden::core::crypto::dsa::eddsa_25519_sha512` verifies ordinary Ed25519 signatures. It proves
`SHA-512(R || A || M)` and the exact signature equation, including canonical point encodings,
`s < l`, and rejection of small-order public keys and signature points. It does not implement
Ed25519ph or Ed25519ctx.

| Procedure | Stack inputs | Description |
|-----------|--------------|-------------|
| `verify` | `[PK_COMM, MSG_WORD, ...]` | Verifies the 32 little-endian bytes of `MSG_WORD`. |
| `verify_bytes` | `[PK_COMM, MSG_PTR, MSG_LEN_BYTES, SCRATCH_PTR, ...]` | Verifies an arbitrary-length message in memory, using caller-provided scratch. |

Both procedures consume advice `[A[8] || R[8] || S[8]]`, with each element containing four bytes of
the RFC 8032 encoding as a little-endian `u32`. `PK_COMM` is the Eidos commitment to the eight
compressed-public-key limbs, matching `miden-crypto::PublicKey::to_commitment`. Helpers in
`miden-core-lib::dsa::eddsa_25519_sha512` construct the commitment and advice. The signature is an
uncommitted witness; callers needing to bind a particular signature must commit to its encoding.
Successful verification consumes the inputs and pushes no result; invalid input traps.

These signature verification requirements match `miden-crypto::PublicKey::verify`.

For `verify_bytes`, both pointers must be word-aligned. Pack message bytes four per felt as
little-endian `u32` values, with zero unused bytes and felts through the final 32-byte chunk. Scratch
requires `16 + 8*max(1,ceil(MSG_LEN_BYTES/32))` felts and is overwritten. The complete padded message
and scratch ranges must be disjoint and lie below the verifier's local frame; parent-frame locals
are supported. `MSG_LEN_BYTES + 64` must fit the configured `max_hash_len_bytes` execution limit.

## ECDSA secp256k1 Keccak256

Module `miden::core::crypto::dsa::ecdsa_k256_keccak` verifies secp256k1 ECDSA relations for messages hashed with Keccak256. Its `verify` procedures consume an uncommitted signature witness from advice. Its `recover` procedures instead bind a memory-backed native EVM recovery witness and return the recovered affine public key. All procedures intentionally accept high-s signatures.

The module exposes the following procedures:

| Procedure | Description |
|-----------|-------------|
| verify | Proves the existence of a secp256k1 ECDSA-valid `(r, s)` witness for a public key commitment and the original message. The public key and signature scalars are provided via advice; `QX/QY` are bound to `PK_COMM`, while `r/s` are not bound to a public signature encoding.<br /><br />**Stack inputs:** `[PK_COMM, MSG_WORD, ...]`<br />**Advice stack inputs:** `[QX[8], QY[8], SIG_R[8], SIG_S[8], ...]`<br />**Outputs:** `[...]`<br /><br />Where `PK_COMM` is the Eidos hash commitment of the native affine public key coordinates `QX[8] || QY[8]` as little-endian u32 limb field elements, and `MSG_WORD` is the 32-byte message as a word. Compressed SEC1 public-key encodings are not accepted. The procedure traps if any limb is malformed, any scalar is non-canonical, the public key is invalid/off-curve, the public key does not hash to `PK_COMM`, or the signature equation fails. Both low-s and high-s witnesses are accepted. |
| verify_bytes | Proves the existence of a secp256k1 ECDSA-valid `(r, s)` witness for a variable-length message stored as bytes in memory. Keccak256 is evaluated inside the verifier, so callers do not handle or encode the intermediate digest.<br /><br />**Stack inputs:** `[PK_COMM, MSG_PTR, MSG_LEN_BYTES, ...]`<br />**Advice stack inputs:** `[QX[8], QY[8], SIG_R[8], SIG_S[8], ...]`<br />**Outputs:** `[...]`<br /><br />`MSG_PTR` must be word-aligned and point to message bytes packed into little-endian u32 field elements. `MSG_LEN_BYTES` selects the exact byte range to hash; unused bytes in the final u32 and remaining felts in the final 32-byte chunk must be zero.<br /><br />**Invocation:** `exec`.<br /><br />Before signature checks, execution traps if `MSG_PTR` is unaligned, `MSG_LEN_BYTES` exceeds the configured `max_hash_len_bytes` limit, a message-memory felt is not a valid u32, or final-chunk padding is nonzero. The same public-key commitment, scalar validation, and low-s behavior as `verify` apply. |
| recover | Recovers the affine secp256k1 public key for a native EVM recovery witness over a word message.<br /><br />**Stack inputs:** `[MSG_WORD, SIG_PTR, ...]`<br />**Outputs:** `[QX_LE_U32[8], QY_LE_U32[8], ...]`<br /><br />`SIG_PTR` must be word-aligned and point to caller-owned memory containing `R_LE_U32[8] || S_LE_U32[8] || V`, where `V` is exactly 27 or 28. That memory must remain unchanged until the procedure returns. The procedure hashes `MSG_WORD` exactly as `verify` does. It traps on malformed limbs, zero or non-canonical scalars, another value of `V`, an invalid recovery point, or inconsistent recovery advice. |
| recover_bytes | Recovers the affine secp256k1 public key for a native EVM recovery witness over a variable-length message in memory.<br /><br />**Stack inputs:** `[MSG_PTR, MSG_LEN_BYTES, SIG_PTR, ...]`<br />**Outputs:** `[QX_LE_U32[8], QY_LE_U32[8], ...]`<br /><br />The message layout and validation are identical to `verify_bytes`; the recovery-witness layout and failure behavior are identical to `recover`. |

### Data Encoding

This module uses the following conventions for data representation:

- Verification advice is encoded as `QX[8] || QY[8] || SIG_R[8] || SIG_S[8]`, where each coordinate or scalar is eight little-endian `u32` limbs represented as field elements. The advice helpers in `miden-core-lib::dsa::ecdsa_k256_keccak` produce this uncommitted verification witness; they do not encode recovery memory.
- A **native EVM recovery witness** is encoded in word-aligned memory as `R_LE_U32[8] || S_LE_U32[8] || V`, where each limb is one field element and `V` is one field element equal to 27 or 28.
- `MSG_WORD` is a single word representing the 32-byte message. The verifier splits it into eight little-endian `u32` limbs before applying Keccak256.
- Memory-backed messages are packed four bytes per field element as little-endian `u32` values. `MSG_LEN_BYTES` determines the exact message length independently of the zero-padded memory representation.
- External EVM wire signatures use fixed-width big-endian `r` and `s` byte strings. Callers must decode the wire recovery byte according to its protocol and convert the signature into the native witness above with `V` equal to 27 or 28.
- Low-s canonicality and exact signature binding are separate properties. `recover` binds the exact in-memory `(r, s, v)` while accepting both low-s and high-s. A caller that requires a canonical transaction signature must enforce that policy separately.
- A successfully recovered key is not automatically trusted. Callers must compare `QX_LE_U32 || QY_LE_U32`, or its native commitment, with authenticated contract state.
- Equivalent low-s and high-s encodings mean raw signature bytes are not a replay identifier. Use a signed message/application nonce or a digest-derived identity for replay protection.

## ECDSA P-256 SHA256

Module `miden::core::crypto::dsa::ecdsa_p256_sha256` verifies P-256 (secp256r1) ECDSA signatures over messages hashed with SHA-256 and recovers P-256 public keys. It follows the `ecdsa_k256_keccak` ABI: the `verify` procedures consume an uncommitted signature witness from advice, and the `recover` procedures bind a memory-backed native recovery witness and return the recovered affine public key. Acceptance matches FIPS 186-5 and EIP-7951 ECDSA verification of the prehash `SHA-256(message)`, so high-s signatures are accepted.

| Procedure | Stack inputs | Description |
|-----------|--------------|-------------|
| `verify` | `[PK_COMM, MSG_WORD, ...]` | Verifies a signature over the 32 little-endian bytes of `MSG_WORD`. Advice: `[QX[8], QY[8], SIG_R[8], SIG_S[8], ...]`. Outputs: `[...]`. |
| `verify_bytes` | `[PK_COMM, MSG_PTR, MSG_LEN_BYTES, ...]` | Verifies a signature over a variable-length message in memory. Advice and outputs as for `verify`. |
| `recover` | `[MSG_WORD, SIG_PTR, ...]` | Recovers the public key for the native recovery witness at `SIG_PTR` over `MSG_WORD`. Outputs: `[QX_LE_U32[8], QY_LE_U32[8], ...]`. |
| `recover_bytes` | `[MSG_PTR, MSG_LEN_BYTES, SIG_PTR, ...]` | Recovers the public key for a variable-length message in memory. Outputs as for `recover`. |

### Data Encoding

- Coordinates and scalars are eight little-endian `u32` limbs, one limb per field element. `PK_COMM` is `Eidos::hash_elements(QX[8] || QY[8])` over those limbs. Compressed SEC1 public keys are not accepted. Helpers in `miden-core-lib::dsa::ecdsa_p256_sha256` build the commitment and the verification advice from RustCrypto `p256` keys and signatures; they do not encode recovery memory.
- The message scalar `z` is the SHA-256 digest read as a big-endian integer and reduced modulo `n`. `MSG_WORD` is hashed as its 32 little-endian bytes. Memory-backed messages are packed four bytes per field element as little-endian `u32` values at a word-aligned `MSG_PTR`, with zero unused bytes and felts in the final 32-byte chunk; `MSG_LEN_BYTES` must fit the configured `max_hash_len_bytes` execution limit.
- The **native recovery witness** is `R_LE_U32[8] || S_LE_U32[8] || V` in word-aligned, caller-owned memory that must remain unchanged until the procedure returns. `V` is 0 or 1, the y-parity of the recovery point `R`. The x-reduced recovery IDs 2 and 3 are rejected; an honest signature needs one with probability about `2^-130`.
- Verification traps unless `0 < r < n`, `0 < s < n`, `QX, QY < p` form a point on the curve (so `(0, 0)` is rejected), and `R' = (z/s)·G + (r/s)·Q` is not the identity with `x(R') mod n == r`. Recovery additionally requires `x(R') == r` exactly and `y(R')` to have parity `V`.
- A recovered key is not automatically trusted. Callers must authenticate it, for example by compressing it as SEC1 (`0x02 | (y & 1)` followed by big-endian `x`) and comparing it with an authenticated key.
- Low-s is not enforced: `(r, s)` with `V` and `(r, n - s)` with `1 - V` recover the same key, so raw signature bytes are not a replay identifier.

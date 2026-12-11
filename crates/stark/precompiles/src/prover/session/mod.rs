//! Orchestration facade over the twelve-chiplet stack: the Keccak
//! transcript, the uint store and its arithmetic relations, and the EC
//! layer (group table + point store + group-law add).
//!
//! [`Session`] owns the per-chiplet `*Requires` accumulators and lends
//! them to the recording layers that do the wiring — the six-`&mut`
//! [`KeccakNodeRequires::require`] call, the eval layer's node entries
//! (which drive their own framed Eidos absorptions and the
//! [`UintRequire`](crate::prover::uint::UintRequire) relation recording) — and
//! owns the dependency-ordered trace-gen sweep (eval before its
//! Eidos / BPL demand; round before BPL (round drives its per-row
//! `BytePairLut` byte-check demand directly); the arithmetic ops' store
//! demand before the store; BPL last, since every chiplet feeds it).
//! Callers [`keccak`](Session::keccak) inputs into
//! [`Truthy`] claim handles, fold them into the transcript with
//! [`assert_and`](Session::assert_and), and
//! [`finish`](Session::finish) the chosen root into a [`SessionTraces`]
//! bundle.
//!
//! **The public surface is DAG-aware only**: what a runner populating the
//! statement from serialized deferred precompile calls needs — `keccak`,
//! the [`UintNode`] value ops (`uint_leaf`, `uint_add` / `uint_sub` /
//! `uint_mul`, the `uint_is` predicate), and the `Truthy`
//! folds. Each value op lays one eval uint-op node over its
//! children's hashes with the relation op recorded underneath; results
//! intern with canonical `(value, modulus)` dedup, so equal values share
//! a ptr — the `uint_is` completeness contract — and nodes intern by
//! `(op, child hashes)` in the eval layer, mirroring keccak interning.
//! Result pointers stay in binding and relation messages rather than operation frames.
//!
//! This produces traces only. Assembling the AIRs and provers and calling
//! `prove_multi` (or a bus-balance check) is the caller's job — that's
//! generic STARK usage, not chiplet wiring.

use alloc::{vec, vec::Vec};

#[cfg(debug_assertions)]
use miden_core::utils::Matrix;
use miden_core::{
    Felt,
    deferred::{DataChunk, PrecompileError},
    utils::RowMajorMatrix,
};

pub use crate::prover::transcript::eval::trace::{EcNode, Truthy, UintNode};
use crate::prover::{
    ec::{
        EcStores,
        add::trace::generate_trace as ec_add_trace,
        msm::{
            require,
            trace::{EcExprPtr, EcMsmRequires, generate_trace as msm_trace},
        },
        point_store_groups::trace::generate_trace as ec_store_trace,
        trace::EcGroupPtr,
    },
    hash::{
        chunk::trace::ChunkRequires,
        chunk_node_sponge::{
            shake::Shake256,
            trace::{generate_trace as chunk_node_sponge_trace, required_periods},
        },
        keccak::{
            digest::KeccakDigest,
            node::trace::KeccakNodeRequires,
            round::{RoundRequires, generate_trace as round_trace},
            sponge::{SPONGE_PERIOD, trace::SpongeRequires},
        },
        sha256::{
            compression::Sha256CompressionRequires, io::Sha256IoRequires,
            trace::generate_trace as sha256_trace,
        },
        sha512::{
            compression::Sha512CompressionRequires, io::Sha512IoRequires,
            trace::generate_trace as sha512_trace,
        },
    },
    math::{U256, from_limbs32, to_limbs32},
    primitives::byte_pair_lut::{BytePairLutRequires, generate_trace as bpl_trace},
    transcript::{
        eidos::{
            EidosDigest,
            trace::{EidosRequires, generate_trace_with_byte_lookups as eidos_compression_trace},
        },
        eval::trace::{TranscriptEvalRequires, generate_trace as eval_trace},
        nodes::UintOpId,
    },
    uint::{
        UintStores, add::trace::generate_trace as uint_add_trace,
        store_mul::trace::generate_trace as uint_trace, trace::UintPtr,
    },
};

mod fixed;
mod prove;
#[cfg(test)]
mod uint_value_admission;
#[cfg(test)]
pub(crate) use fixed::{fixed_ecgroup_msgs, fixed_uintval_msgs};
#[cfg(test)]
pub(crate) mod statements;
pub mod strategies;
#[cfg(test)]
pub use miden_air::precompiles::ChipletAir;
pub(crate) use miden_air::precompiles::NUM_CHIPLETS;

/// Stateful builder over the full chiplet stack.
///
/// Holds the per-chiplet `*Requires` accumulators privately and threads
/// them internally, so a caller only ever sees the DAG-level methods and
/// the final [`finish`](Self::finish).
#[derive(Debug)]
pub struct Session {
    eidos: EidosRequires,
    chunk: ChunkRequires,
    round: RoundRequires,
    bpl: BytePairLutRequires,
    sponge: SpongeRequires,
    node: KeccakNodeRequires,
    shake: Vec<Shake256>,
    sha512_compression: Sha512CompressionRequires,
    sha512_io: Sha512IoRequires,
    sha256_compression: Sha256CompressionRequires,
    sha256_io: Sha256IoRequires,
    eval: TranscriptEvalRequires,
    uint: UintStores,
    ec: EcStores,
    msm: EcMsmRequires,
}

impl Session {
    pub fn new() -> Self {
        let mut session = Self {
            eidos: EidosRequires::new(),
            chunk: ChunkRequires::new(),
            round: RoundRequires::new(),
            bpl: BytePairLutRequires::new(),
            sponge: SpongeRequires::new(),
            node: KeccakNodeRequires::new(),
            shake: Vec::new(),
            sha512_compression: Sha512CompressionRequires::new(),
            sha512_io: Sha512IoRequires::new(),
            sha256_compression: Sha256CompressionRequires::new(),
            sha256_io: Sha256IoRequires::new(),
            eval: TranscriptEvalRequires::new(),
            uint: UintStores::new(),
            ec: EcStores::new(),
            msm: EcMsmRequires::new(),
        };
        session.install_fixed_uints();
        session.ec.store.require_fixed_groups();
        session
    }

    fn install_fixed_uints(&mut self) {
        for (addr, bound_addr, limbs) in fixed::fixed_uints() {
            let value = from_limbs32(&limbs);
            let ptr = if addr == bound_addr {
                self.uint.store.pin_modulus(addr, value)
            } else {
                let bound = self.uint.store.pinned(bound_addr);
                self.uint.store.intern_fixed_pinned(addr, value, bound)
            };
            self.uint.store.require_uintval(ptr);
        }
    }

    /// Predict the exact padded main-trace heights without allocating or consuming the session.
    /// Returns `None` if any height calculation exceeds the host `usize` range.
    pub fn trace_heights(&self) -> Option<[usize; NUM_CHIPLETS]> {
        let shake_perms =
            self.shake.iter().try_fold(0usize, |n, op| n.checked_add(op.permutations()))?;
        let chunk_count =
            self.shake.iter().try_fold(self.chunk.total_chunks() as usize, |n, op| {
                n.checked_add(op.chunk_count())
            })?;
        let keccak_periods = self.sponge.total_active_rows() as usize / SPONGE_PERIOD;
        let hash_rows = required_periods(keccak_periods.checked_add(shake_perms)?, chunk_count)
            .checked_mul(SPONGE_PERIOD)?;
        let chunk_node_sponge = hash_rows.checked_next_power_of_two()?.max(SPONGE_PERIOD);
        let uint = self.uint.store.trace_height()?.max(self.uint.mul.trace_height()?);

        Some([
            chunk_node_sponge,
            self.eidos.trace_height()?,
            self.round.trace_height_with_additional_perms(shake_perms)?,
            crate::prover::primitives::byte_pair_lut::TRACE_HEIGHT,
            self.eval.trace_height()?,
            uint,
            self.uint.add.trace_height()?,
            self.ec.store.trace_height()?,
            self.ec.add.trace_height()?,
            self.msm.trace_height()?,
            self.sha512_compression.trace_height()?,
            self.sha256_compression.trace_height()?,
        ])
    }

    /// Checks the claimed output and records the same chunks on the Eidos and Keccak traces.
    pub(crate) fn record_shake256(
        &mut self,
        input_len: u32,
        output_len: u32,
        chunks: &[DataChunk],
    ) -> Result<Truthy, PrecompileError> {
        let invocation = Shake256::from_claim(input_len, output_len, chunks, &mut self.eidos)?;
        let claim = self.eval.issue_shake(invocation.digest, self.shake.len());
        self.shake.push(invocation);
        Ok(claim)
    }

    /// Record a Keccak-256 of `input`. Returns its digest and a [`Truthy`]
    /// handle to the `Binding(H_keccak, True)` claim — fold the handle into
    /// the transcript via [`assert_and`](Self::assert_and).
    ///
    /// Interning is below this layer: identical input collapses onto one
    /// keccak-node row (its `out_mult` bumped) and lays no fresh sponge /
    /// chunk / Eidos work — but each call still yields its own handle,
    /// whose uses are counted and forwarded to the provider at `finish`.
    pub fn keccak(&mut self, input: &[u8]) -> (KeccakDigest, Truthy) {
        // Seven disjoint fields borrowed in one expression — the borrow
        // checker's field-splitting allows it (these are direct field
        // accesses, not a `&mut self` method that re-borrows the rest).
        let out = self.node.require(
            input,
            &mut self.sponge,
            &mut self.chunk,
            &mut self.round,
            &mut self.bpl,
            &mut self.eidos,
        );
        let handle = self.eval.issue_keccak(out.h_keccak, out.node_row);
        (out.keccak_digest, handle)
    }

    /// Record SHA-512 and return all 64 digest bytes with its foldable assertion handle.
    pub fn sha512(&mut self, input: &[u8]) -> ([u8; 64], Truthy) {
        let out = self.sha512_io.require(input, &mut self.sha512_compression, &mut self.eidos);
        (out.digest, self.eval.issue_sha512(out.h_sha512, out.invocation))
    }

    /// Record SHA-256 and return all 32 digest bytes with its foldable assertion handle.
    pub fn sha256(&mut self, input: &[u8]) -> ([u8; 32], Truthy) {
        let out = self.sha256_io.require(input, &mut self.sha256_compression, &mut self.eidos);
        (out.digest, self.eval.issue_sha256(out.h_sha256, out.invocation))
    }

    /// Commit a uint value into the DAG as a *transient* uint leaf —
    /// the value entry point for [`uint_add`](Self::uint_add) /
    /// [`uint_mul`](Self::uint_mul) / [`uint_is`](Self::uint_is). The
    /// value is interned with canonical `(value, modulus)` dedup (a value
    /// value equal to a pinned constant lands on the pin's ptr), hashed
    /// under the uint VALUE frame `[UintPrecompile::domain(), VALUE_OP_ID, bound_ptr, 0]`, and
    /// bound as `Binding(h, Uint, ptr, bound_ptr)`. One leaf node per stored
    /// uint: re-leafing a value returns the same shared-use handle.
    ///
    /// The hash commits to the value, not its store address. The modulus must already be pinned.
    pub fn uint_leaf(&mut self, value: U256, bound_ptr: u32) -> UintNode {
        let bound = self.uint.store.pinned(bound_ptr);
        let ptr = self.uint.store.intern(value, bound);
        self.eval
            .uint_leaf(ptr, bound, to_limbs32(value), &mut self.uint.store, &mut self.eidos)
    }

    /// The DAG node `a + b mod p`: hashes the children's hashes under the uint `Add` frame,
    /// consumes their `Uint` bindings plus one
    /// [`UintAdd`](crate::prover::relations::BusId::UintAdd) relation tuple carrying the shared
    /// bound, and binds the reduced sum. Returns the result's shared-use handle.
    pub fn uint_add(&mut self, a: &UintNode, b: &UintNode) -> UintNode {
        self.uint_op(UintOpId::Add, a, b)
    }

    /// The DAG node `a − b mod p` — the `UintAdd` arrangement
    /// `b + r = a`, so no transcript-level negation opcode is needed.
    pub fn uint_sub(&mut self, a: &UintNode, b: &UintNode) -> UintNode {
        self.uint_op(UintOpId::Sub, a, b)
    }

    /// The DAG node `a · b mod p`: consumes one
    /// [`UintMul`](crate::prover::relations::BusId::UintMul) relation tuple in
    /// the plain `κₐ = 1, κ_c = 0` arrangement (the dummy `c_ptr` is the
    /// modulus — no zero uint involved).
    pub fn uint_mul(&mut self, a: &UintNode, b: &UintNode) -> UintNode {
        self.uint_op(UintOpId::Mul, a, b)
    }

    /// The `is` predicate: the DAG node asserting `a ≡ b`, consuming both
    /// children's `Uint` bindings on one shared ptr — equality enforced by
    /// the bus, zero constraints — and binding `(h, True)`. This is what
    /// makes uint values transcript-assertable: fold the returned
    /// [`Truthy`] into the root. Panics if the values differ (the claim
    /// would be unprovable); completeness across distinct DAG shapes is
    /// the canonical interning above.
    pub fn uint_is(&mut self, a: &UintNode, b: &UintNode) -> Truthy {
        self.eval.record_is(a, b, &mut self.eidos)
    }

    /// Create a curve point `(x, y)` on the fixed short-Weierstrass group
    /// selected by `group_ptr`. The group row is preseeded in the EC store;
    /// its `(a, b, bound)` metadata supplies the curve parameters and
    /// coordinate field, while `group_ptr` is the curve-context selector. Proves
    /// on-curve membership and binds `(h, Group, point_ptr)`.
    /// Returns the shared-use [`EcNode`]. Panics if `(x, y)` is not on the
    /// group or if the coordinate nodes are not stored under the group's base
    /// field bound.
    pub fn ec_create(&mut self, group_ptr: u32, x: &UintNode, y: &UintNode) -> EcNode {
        let group = EcGroupPtr::from_addr(group_ptr);
        let (_, _, bound) = self.ec.store.group_params(group);
        assert_eq!(x.bound_ptr, y.bound_ptr, "coordinates must share a modulus");
        assert_eq!(
            x.bound_ptr, bound,
            "coordinates must be stored under the group's base-field modulus",
        );
        self.eval
            .ec_create(group_ptr, x, y, self.ec.require(self.uint.require()), &mut self.eidos)
    }

    /// Declare the **scalar field** of `point`'s group: from here its MSM
    /// scalars (and the shared-base merge `mod`) live under the modulus
    /// pinned at `sbound_ptr` — the curve order `n`, not the base field `p`.
    /// Records metadata only, using an already-pinned modulus pointer. Call it **before** laying
    /// any MSM whose scalar arithmetic must be sound `mod n` (e.g. binding a GLV
    /// split `u ≡ uₐ + uᵦ·λ (mod n)`, where the split's scalar nodes must be
    /// the very ones the MSM consumes). Idempotent on the same handle.
    pub fn constrain_scalar_bound(&mut self, point: &EcNode, sbound_ptr: u32) {
        let group = self.ec.store.point_params(point.point).0;
        self.ec.store.set_scalar_bound(group, UintPtr::from_addr(sbound_ptr));
    }

    /// Create the selected group's point-at-infinity — binds `(h, Group,
    /// pai_ptr)`, the identity for `ec_add` pass-throughs (∞+Q, P+∞, ∞+∞).
    pub fn ec_pai(&mut self, group_ptr: u32) -> EcNode {
        let group = EcGroupPtr::from_addr(group_ptr);
        let _ = self.ec.store.group_params(group);
        self.eval
            .ec_pai(group_ptr, self.ec.require(self.uint.require()), &mut self.eidos)
    }

    /// The DAG node `R = P + Q`: consumes one
    /// [`EcGroupAdd`](crate::prover::relations::BusId::EcGroupAdd) relation tuple
    /// (the group law, provided at mult 1) and binds `(h, Group, r_ptr)`.
    pub fn ec_add(&mut self, p: &EcNode, q: &EcNode) -> EcNode {
        self.eval.ec_add(p, q, self.ec.require(self.uint.require()), &mut self.eidos)
    }

    /// The `is` predicate over points: asserts `P ≡ Q` (point-ptr
    /// equality, enforced on the bus — canonical interning lands equal
    /// points on one ptr across distinct DAG shapes) and binds
    /// `(h, True)`. Fold the returned [`Truthy`] into the root. Panics if
    /// the points differ.
    pub fn ec_is(&mut self, p: &EcNode, q: &EcNode) -> Truthy {
        self.eval.ec_is(p, q, &mut self.eidos)
    }

    /// Read a canonical value from this Session's uint store.
    pub(crate) fn uint_value(&self, node: &UintNode) -> U256 {
        self.uint.store.uint(node.ptr).value
    }

    /// Whether this claim has an eval row that can bind the public root.
    pub(crate) fn is_recorded_truth(&self, claim: Truthy) -> bool {
        self.eval.is_recorded_truth(claim)
    }

    /// The DAG node `R = P − Q` — one `EcBinOp/Sub` row consuming the
    /// *rearranged* `EcGroupAdd(g, R, Q, P)` (`R + Q = P`) at mult 1,
    /// binding `(h, Group, r_ptr)`. One row, one block — the EC parallel
    /// of uint sub.
    pub fn ec_sub(&mut self, p: &EcNode, q: &EcNode) -> EcNode {
        self.eval.ec_sub(p, q, self.ec.require(self.uint.require()), &mut self.eidos)
    }

    /// Promote a stored point to the 1-term MSM expression `⟨P × 1⟩` (value
    /// = P) — the base of any addition chain. Chiplet-internal: the strategy
    /// never touches the DAG, only [`ec_msm`](Self::ec_msm) does. Mechanism
    /// in [`msm::require::intro`](crate::prover::ec::msm::require::intro).
    pub fn msm_intro(&mut self, point: &EcNode) -> EcExprPtr {
        require::intro(&mut self.msm, &mut self.ec, &mut self.uint, point.point)
    }

    /// Build a foreign-domain unit term to exercise the verifier independently of the importer.
    #[cfg(test)]
    pub(crate) fn msm_intro_with_scalar(
        &mut self,
        point: &EcNode,
        one: &UintNode,
        group_ptr: u32,
    ) -> EcExprPtr {
        let coordinates = self.ec.store.point_params(point.point).1;
        let group = EcGroupPtr::from_addr(group_ptr);
        let (a, b, bound) = self.ec.store.group_params(group);
        let (beta, lambda) = self.ec.store.group_glv_params(group);
        self.ec.store.require_ecpoint(point.point);
        self.ec.store.require_ecgroup(group);
        self.msm.intro(
            group,
            one.bound_ptr,
            point.point,
            one.ptr,
            a,
            b,
            bound,
            beta,
            lambda,
            coordinates,
        )
    }

    /// Promote a stored point `P` to the 1-term MSM expression `⟨P × λ⟩`
    /// (value `= φ(P)`) — GLV's endomorphism leaf. Chiplet-internal, like
    /// [`msm_intro`](Self::msm_intro). Mechanism in
    /// [`msm::require::intro_endo`](crate::prover::ec::msm::require::intro_endo).
    /// Panics if `point` is the point at infinity — check
    /// [`is_pai`](Self::is_pai) first.
    pub fn msm_intro_endo(&mut self, point: &EcNode) -> EcExprPtr {
        require::intro_endo(&mut self.msm, &mut self.ec, &mut self.uint, point.point)
    }

    /// Promote a stored point `P` to the 1-term MSM expression `⟨P × 0⟩`
    /// (value = the group's point at infinity) — the zero-scalar leaf, dual
    /// to [`msm_intro`](Self::msm_intro). Chiplet-internal, like
    /// [`msm_intro`](Self::msm_intro). Mechanism in
    /// [`msm::require::intro_zero`](crate::prover::ec::msm::require::intro_zero).
    pub fn msm_intro_zero(&mut self, point: &EcNode) -> EcExprPtr {
        require::intro_zero(&mut self.msm, &mut self.ec, &mut self.uint, point.point)
    }

    /// True if `point` is its group's point at infinity, i.e. it has no
    /// finite `(x, y)` coordinates. The GLV endomorphism `φ` has no
    /// coordinate-formula image for the identity, so a caller building a
    /// GLV split per MSM term should check this before requesting an
    /// [`msm_intro_endo`](Self::msm_intro_endo) leg for a base.
    pub fn is_pai(&self, point: &EcNode) -> bool {
        self.ec.store.point_params(point.point).1.is_none()
    }

    /// Combine two MSM expressions: union their term multisets (shared-base
    /// scalars merge `mod` the scalar bound) and add their values; the
    /// operands' use counts are bumped. Mechanism in
    /// [`msm::require::combine`](crate::prover::ec::msm::require::combine).
    pub fn msm_combine(&mut self, a: EcExprPtr, b: EcExprPtr) -> EcExprPtr {
        require::combine(&mut self.msm, &mut self.ec, &mut self.uint, a, b)
    }

    /// Combine two MSM expressions without merging shared bases — every
    /// term of both operands survives as its own row, even across a
    /// repeated base. Mechanism in
    /// [`msm::require::combine_terms_preserving`](crate::prover::ec::msm::require::combine_terms_preserving).
    pub fn msm_combine_terms_preserving(&mut self, a: EcExprPtr, b: EcExprPtr) -> EcExprPtr {
        require::combine_terms_preserving(&mut self.msm, &mut self.ec, &mut self.uint, a, b)
    }

    /// Negate an MSM expression: every term's scalar negated (the base
    /// kept), the value negated. Mechanism in
    /// [`msm::require::neg`](crate::prover::ec::msm::require::neg).
    pub fn msm_neg(&mut self, a: EcExprPtr) -> EcExprPtr {
        require::neg(&mut self.msm, &mut self.ec, &mut self.uint, a)
    }

    /// The DAG node `R = Σ sᵢ·Pᵢ` — resolve a symbolic MSM expression into a
    /// curve point on the transcript. Lays the eval `EcMsm` node (the
    /// Eidos compression chain over the claim's `(Pᵢ, sᵢ)` terms), binding its value
    /// as a `Group` point. A third point-producing EC node beside
    /// [`ec_create`](Self::ec_create) and [`ec_add`](Self::ec_add); compare
    /// it to a claimed point with [`ec_is`](Self::ec_is) (or feed it onward
    /// like any [`EcNode`]) — that consumes it, so the claim enters the root.
    ///
    /// `terms` are the claim's `(base, scalar)` DAG-node pairs, **in absorb
    /// order**. The eval `EcMsm` seam consumes the claim's terms as a
    /// positionless multiset (`MsmClaimTerm`), so the transcript root is a function
    /// of *this* declared sequence — each term's specific base and scalar
    /// **nodes** (both are absorbed by hash), in this order — and **not** of
    /// the chiplet's internal `idx` storage order (hence not of the
    /// addition-chain strategy). The caller's pairing is validated against the
    /// expression by the bus; each scalar node must be stored under the group's
    /// scalar bound. On a new eval row, marks `expr` claimed, or a fresh copy
    /// once `expr` is claimed.
    ///
    /// Panics unless `terms` is in exact 1:1 correspondence with `expr`'s own
    /// term rows — one pair per chiplet term, each pair a real term of
    /// `expr` (repeated bases and zero scalars are fine, *as long as* they
    /// survive as their own row rather than being pre-merged: build `expr`
    /// with [`msm_combine_terms_preserving`](Self::msm_combine_terms_preserving)
    /// wherever a declared base might recur, so its rows stay in 1:1
    /// correspondence with the caller's original terms instead of collapsing
    /// two claim terms onto one merged row).
    pub fn ec_msm(&mut self, expr: EcExprPtr, terms: &[(EcNode, UintNode)]) -> EcNode {
        let (ec, uint) = (&mut self.ec, &mut self.uint);
        self.eval
            .record_ec_msm(expr, terms, &mut self.msm, &mut self.eidos, |msm, expr| {
                require::duplicate(msm, ec, uint, expr)
            })
    }

    /// Number of MSM expressions laid so far (intros + endomorphism intros +
    /// combines + negs) — a chain-cost diagnostic, e.g. to compare
    /// addition-chain [`strategies`]. Not a DAG quantity.
    #[cfg(test)]
    pub(crate) fn msm_expr_count(&self) -> usize {
        self.msm.expr_count()
    }

    /// The coordinates of an MSM expression's value point — for
    /// off-circuit cross-checks (e.g. against a reference MSM) until the
    /// eval resolve seam binds the value in-circuit. Panics if the value is
    /// the point at infinity.
    #[cfg(test)]
    pub(crate) fn msm_value_coords(&self, expr: EcExprPtr) -> (U256, U256) {
        let val = self.msm.value(expr);
        let (_, coords) = self.ec.store.point_params(val);
        let (x, y) = coords.expect("MSM value is the point at infinity");
        (self.uint.store.uint(x).value, self.uint.store.uint(y).value)
    }

    /// Records a uint operation and its Eidos commitment in the eval layer.
    fn uint_op(&mut self, op: UintOpId, a: &UintNode, b: &UintNode) -> UintNode {
        self.eval.uint_op(op, a, b, self.uint.require(), &mut self.eidos)
    }

    /// A `ZERO_HASH` leaf claim: the trivial truthy used to start a fold of claims.
    pub fn zero(&mut self) -> Truthy {
        self.eval.zero()
    }

    /// Fold two claims: assert both truthy and bind their framed Eidos AND-node digest into the
    /// transcript. Counts one use of each child (two uses when they are the same claim);
    /// returns the shared-use combined claim.
    pub fn assert_and(&mut self, a: Truthy, b: Truthy) -> Truthy {
        self.eval.record_and(a, b, &mut self.eidos)
    }

    /// Left-fold claims into the transcript from a `ZERO_HASH` base:
    /// `Hash(… Hash(Hash(0, h₀), h₁) …, hₙ)`. `assert_and_fold(keccaks)`
    /// reproduces the left-leaning spine.
    #[cfg(test)]
    pub(crate) fn assert_and_fold(&mut self, handles: impl IntoIterator<Item = Truthy>) -> Truthy {
        let mut acc = self.zero();
        for h in handles {
            acc = self.assert_and(acc, h);
        }
        acc
    }

    /// Generate every chiplet's main trace and bundle them. `root` is the
    /// transcript's top claim (its hash becomes `public_root`); it must be
    /// an asserted node, and every other issued handle must already be
    /// consumed at least once — the eval chip's `generate_trace` panics otherwise.
    ///
    /// The sweep runs in dependency order — eval first (its `out_mult`
    /// checks feed BPL), the uint store's Range16 before BPL, BPL last
    /// (every chiplet feeds it, including round and sponge's per-row byte
    /// checks, driven directly). `finish` owns that order so callers
    /// can't transpose it; each trace-gen consumes its accumulator, so a
    /// chiplet can't be laid twice.
    pub fn finish(mut self, root: Truthy) -> SessionTraces {
        macro_rules! trace_span {
            ($name:literal, $expr:expr) => {{
                let _span = tracing::trace_span!(target: "miden::vm::trace", $name).entered();
                $expr
            }};
        }

        #[cfg(debug_assertions)]
        let predicted_heights = self.trace_heights();
        let public_root = root.hash();
        self.eval.assert_no_stray_values();
        for (row, consumers) in self.eval.additional_keccak_uses() {
            self.node.add_consumers(row, consumers);
        }
        for (index, consumers) in self.eval.shake_uses() {
            self.shake[index].consumers = consumers;
        }
        // Keccak-256 nodes occupy the first chunk and sponge rows. Allocate SHAKE256 spans
        // after them regardless of the order in which the witness supplied the claims.
        let shake_rows: Vec<_> = self
            .shake
            .into_iter()
            .map(|invocation| {
                invocation.allocate(
                    &mut self.chunk,
                    &mut self.sponge,
                    &mut self.round,
                    &mut self.bpl,
                )
            })
            .collect();
        for (invocation, consumers) in self.eval.additional_sha512_uses() {
            self.sha512_io.add_consumers(invocation, consumers);
        }
        for (invocation, consumers) in self.eval.additional_sha256_uses() {
            self.sha256_io.add_consumers(invocation, consumers);
        }
        // EcCreate rows hash the group pointer and bind it through their EcPoint consume.
        let eval = trace_span!("eval", eval_trace(self.eval, root));
        let chunk_node_sponge = trace_span!(
            "chunk_node_sponge",
            chunk_node_sponge_trace(self.chunk, self.node, self.sponge, &shake_rows)
        );
        let eidos_compression =
            trace_span!("eidos_compression", eidos_compression_trace(self.eidos, &mut self.bpl));
        let sha512 = trace_span!(
            "sha512",
            sha512_trace(self.sha512_compression, self.sha512_io, &mut self.bpl)
        );
        let sha256 = trace_span!(
            "sha256",
            sha256_trace(self.sha256_compression, self.sha256_io, &mut self.bpl)
        );
        let round = trace_span!("keccak_round", round_trace(self.round, &mut self.bpl));
        // The relation traces route their store demand as they lay, so
        // they run before the store reads its provide multiplicities;
        // every Range16 consumer fires before BPL. (The EC add chiplet
        // consumes no UintVal — its predicates are ptr-level certificates
        // already routed by the uint relations.)
        let add = trace_span!("uint_add", uint_add_trace(self.uint.add, &mut self.uint.store));
        // EcMsm routes its intros' literal-1 UintVal demand into the store,
        // so it runs before the store reads its provide ledger.
        let msm = trace_span!("ec_msm", msm_trace(self.msm, &mut self.uint.store, &mut self.bpl));
        // Mul routes its own store demand internally, ahead of the store
        // reading its ledger — see `uint::store_mul::trace::generate_trace`.
        let uint = trace_span!(
            "uint_store_mul",
            uint_trace(self.uint.store, self.uint.mul, &mut self.bpl)
        );
        // The add relation routes its EcGroup / EcPoint demand as it lays,
        // so it runs before the stores read their provide ledgers; it also
        // raises the closure-cert ptr-ordering Range16 requires into BPL
        // (which is traced last, below).
        let ec_add =
            trace_span!("ec_add", ec_add_trace(self.ec.add, &mut self.ec.store, &mut self.bpl));
        let ec = trace_span!("ec_store", ec_store_trace(self.ec.store));
        let byte_pair_lut = trace_span!("byte_pair_lut", bpl_trace(self.bpl));

        let traces = SessionTraces {
            chunk_node_sponge,
            eidos_compression,
            round,
            byte_pair_lut,
            eval,
            uint,
            add,
            ec,
            ec_add,
            msm,
            sha512,
            sha256,
            public_root,
        };
        #[cfg(debug_assertions)]
        debug_assert_eq!(
            predicted_heights,
            Some(traces.mains().map(Matrix::height)),
            "preflight trace heights must match generated traces",
        );
        traces
    }
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

/// The twelve chiplet main traces plus the transcript root, ready to
/// feed `prove_multi` or a bus-balance check.
#[derive(Debug)]
pub struct SessionTraces {
    chunk_node_sponge: RowMajorMatrix<Felt>,
    eidos_compression: RowMajorMatrix<Felt>,
    round: RowMajorMatrix<Felt>,
    byte_pair_lut: RowMajorMatrix<Felt>,
    eval: RowMajorMatrix<Felt>,
    uint: RowMajorMatrix<Felt>,
    add: RowMajorMatrix<Felt>,
    ec: RowMajorMatrix<Felt>,
    ec_add: RowMajorMatrix<Felt>,
    msm: RowMajorMatrix<Felt>,
    sha512: RowMajorMatrix<Felt>,
    sha256: RowMajorMatrix<Felt>,
    public_root: EidosDigest,
}

impl SessionTraces {
    /// Lets tests change witness rows without changing their committed inputs.
    #[cfg(test)]
    pub(crate) fn eval_main_mut(&mut self) -> &mut RowMajorMatrix<Felt> {
        &mut self.eval
    }

    /// Borrows the twelve main traces in [`Self::into_mains`] order.
    #[cfg(any(test, debug_assertions, feature = "testing"))]
    pub fn mains(&self) -> [&RowMajorMatrix<Felt>; NUM_CHIPLETS] {
        [
            &self.chunk_node_sponge,
            &self.eidos_compression,
            &self.round,
            &self.byte_pair_lut,
            &self.eval,
            &self.uint,
            &self.add,
            &self.ec,
            &self.ec_add,
            &self.msm,
            &self.sha512,
            &self.sha256,
        ]
    }

    /// Consumes the bundle and returns its twelve main traces in canonical chiplet order:
    /// chunk-node-sponge, Eidos compression, Keccak round, canonical byte-pair lookup,
    /// transcript eval, uint-store-mul, uint-add, ec-point-store-groups, ec-add, ec-msm, SHA-512,
    /// and SHA-256. The AIRs, provers, and public values must use this same order.
    pub fn into_mains(self) -> Vec<RowMajorMatrix<Felt>> {
        vec![
            self.chunk_node_sponge,
            self.eidos_compression,
            self.round,
            self.byte_pair_lut,
            self.eval,
            self.uint,
            self.add,
            self.ec,
            self.ec_add,
            self.msm,
            self.sha512,
            self.sha256,
        ]
    }

    /// The four public inputs read by transcript eval: the transcript root.
    /// The other AIRs have no public inputs.
    pub fn air_inputs(&self) -> Vec<Felt> {
        self.public_root.as_array().to_vec()
    }

    /// The transcript root committed by the eval chip.
    #[cfg(test)]
    pub(crate) fn public_root(&self) -> EidosDigest {
        self.public_root
    }
}

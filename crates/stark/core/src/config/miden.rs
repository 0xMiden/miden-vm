//! Shared Miden-field STARK configurations and transcript initialization.
//!
//! Factories bind a caller-supplied relation digest. Eidos additionally takes the caller's typed
//! transcript domain so relation packages retain ownership of their protocol domains.

use alloc::vec;

use miden_core::field::QuadFelt;
use miden_crypto::{
    Felt, Word,
    hash::{
        blake::Blake3Hasher,
        eidos::{Eidos, EidosDomain, MidenEidosChallenger, Transcript},
        keccak::{Keccak256Hash, KeccakF, VECTOR_LEN},
        stateful::{ChainingHasher, SerializingStatefulSponge, StatefulSponge},
    },
};
use p3_challenger::{CanObserve, HashChallenger, SerializingChallenger64};
use p3_dft::Radix2DitParallel;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge};

use super::{EidosLmcs, GenericStarkConfig, StarkConfig, lmcs_config};
use crate::{grinding::GrindingSchedule, lmcs::config::LmcsConfig, pcs::PcsParams};

// SHARED TYPES
// ================================================================================================

/// Miden-field STARK configuration with pre-filled common type parameters.
///
/// All Miden configurations use `Felt` as the base field, its quadratic extension,
/// and `Radix2DitParallel<Felt>` as the DFT. Only the LMCS commitment scheme (`L`) and
/// Fiat-Shamir challenger (`Ch`) vary by hash function.
pub type MidenStarkConfig<L, Ch> =
    GenericStarkConfig<Felt, QuadFelt, L, Radix2DitParallel<Felt>, Ch>;

/// Number of inputs to the Merkle compression function.
const COMPRESSION_INPUTS: usize = 2;

/// Relation digest absorbed into the Fiat-Shamir transcript domain separator.
pub type RelationDigest = [Felt; 4];

/// Bind a protocol version and the canonical ACE circuit commitment into a relation digest.
pub fn relation_digest(protocol_id: u64, circuit_digest: &Word) -> RelationDigest {
    let input = [
        Felt::new_unchecked(protocol_id),
        circuit_digest[0],
        circuit_digest[1],
        circuit_digest[2],
        circuit_digest[3],
    ];
    let digest = Eidos::hash_elements(&input);
    let elements = digest.as_elements();
    [elements[0], elements[1], elements[2], elements[3]]
}

/// Starts a Miden proof transcript by absorbing the PCS geometry and grinding schedule into the
/// challenger initialized by `config`. The Miden config factories initialize that challenger
/// with the relation digest.
pub fn protocol_challenger<SC: StarkConfig<Felt, QuadFelt>>(config: &SC) -> SC::Challenger {
    let mut challenger = config.challenger();
    observe_protocol_params(*config.pcs(), config.grinding(), &mut challenger);
    challenger
}

/// Absorbs the PCS geometry and the complete grinding schedule.
///
/// The first twelve felts are the query count, the query, DEEP, and uniform fold difficulties,
/// the log blowup, the log remainder cap, the folding arity, the explicit-schedule flag, the
/// auxiliary, composition, and OOD difficulties, and the explicit schedule length.
/// A uniform schedule sets the flag and length to zero. An explicit schedule sets the flag to
/// one and the uniform fold difficulty to zero, then appends one felt per entry in fold order.
/// Blinded configurations append the packed slack numerator and denominator followed by
/// zeros through the next eight-felt boundary. Ordinary configurations end at the schedule.
fn observe_protocol_params(
    params: PcsParams,
    grinding: &GrindingSchedule,
    challenger: &mut impl CanObserve<Felt>,
) {
    let pcs = grinding.pcs();
    let folding = pcs.folding();
    let explicit = folding.per_round_bits();
    let felt = |value: usize| Felt::new_unchecked(value as u64);
    challenger.observe(Felt::from_u32(params.num_queries));
    challenger.observe(felt(pcs.query()));
    challenger.observe(felt(pcs.deep()));
    challenger.observe(felt(folding.uniform_bits().unwrap_or(0)));
    challenger.observe(felt(usize::from(params.log_blowup())));
    challenger.observe(felt(usize::from(params.log_final_degree())));
    challenger.observe(felt(1 << params.log_folding_arity()));
    challenger.observe(felt(usize::from(explicit.is_some())));
    challenger.observe(felt(grinding.auxiliary()));
    challenger.observe(felt(grinding.composition()));
    challenger.observe(felt(grinding.ood()));
    let entries = explicit.unwrap_or_default();
    challenger.observe(felt(entries.len()));
    for &bits in entries {
        challenger.observe(Felt::from_u8(bits));
    }
    let (num, den) = params.rate_slack();
    if num != 0 {
        // Complete the Eidos block containing the blinded header extension. All hash
        // configurations use the same field encoding. The uniform header has 12 felts.
        const BLOCK: usize = miden_crypto::hash::eidos::BLOCK_LEN;
        let mut suffix = [Felt::ZERO; BLOCK];
        suffix[0] = Felt::from_u16(u16::from_be_bytes([num, den]));
        let count = BLOCK - (12 + entries.len()) % BLOCK;
        challenger.observe_slice(&suffix[..count]);
    }
}

// BLAKE3
// ================================================================================================

/// Digest size in bytes for Blake3.
const BLAKE_DIGEST_SIZE: usize = 32;

/// Blake3 LMCS.
type BlakeLmcs = LmcsConfig<
    Felt,
    u8,
    ChainingHasher<Blake3Hasher>,
    CompressionFunctionFromHasher<Blake3Hasher, COMPRESSION_INPUTS, BLAKE_DIGEST_SIZE>,
    BLAKE_DIGEST_SIZE,
    BLAKE_DIGEST_SIZE,
>;

/// Blake3 challenger.
type BlakeChallenger =
    SerializingChallenger64<Felt, HashChallenger<u8, Blake3Hasher, BLAKE_DIGEST_SIZE>>;

/// Concrete STARK configuration type for Blake3.
pub type Blake3Config = MidenStarkConfig<BlakeLmcs, BlakeChallenger>;

/// Creates a Blake3_256-based STARK configuration bound to `relation_digest`.
pub fn blake3_256_config(
    params: PcsParams,
    grinding: GrindingSchedule,
    relation_digest: RelationDigest,
) -> Blake3Config {
    let lmcs = LmcsConfig::new(
        ChainingHasher::new(Blake3Hasher),
        CompressionFunctionFromHasher::new(Blake3Hasher),
    );
    let mut challenger = SerializingChallenger64::from_hasher(vec![], Blake3Hasher);
    challenger.observe_slice(&relation_digest);
    GenericStarkConfig::new(params, grinding, lmcs, Radix2DitParallel::default(), challenger)
}

// EIDOS
// ================================================================================================

/// Concrete STARK configuration type for Eidos.
pub type EidosConfig = MidenStarkConfig<EidosLmcs, MidenEidosChallenger>;

impl EidosConfig {
    /// Select blinded proving with a mask budget derived from the configured query count.
    pub fn with_zk<'a>(
        &'a self,
        rng: &'a mut dyn rand::CryptoRng,
    ) -> crate::ZkConfig<'a, Felt, Self> {
        crate::ZkConfig::new(self, rng)
    }
}

/// Creates an Eidos-based STARK configuration bound to `relation_digest` and `domain`.
///
/// The caller owns the transcript domain and supplies its registered, typed value.
pub fn eidos_config(
    params: PcsParams,
    grinding: GrindingSchedule,
    relation_digest: RelationDigest,
    domain: impl EidosDomain<Encoding = Transcript>,
) -> EidosConfig {
    let lmcs = lmcs_config().with_salt_width(4);
    let transcript_init_cv = Eidos::transcript_init_cv(domain);
    let challenger = MidenEidosChallenger::new(transcript_init_cv, relation_digest.into());
    GenericStarkConfig::new(params, grinding, lmcs, Radix2DitParallel::default(), challenger)
}

// KECCAK
// ================================================================================================

/// Keccak permutation state width (in u64 elements).
const KECCAK_WIDTH: usize = 25;
/// Keccak sponge rate (absorbable u64 elements per permutation).
const KECCAK_RATE: usize = 17;
/// Keccak digest width (in u64 elements).
const KECCAK_DIGEST: usize = 4;
/// Keccak-256 digest size in bytes (for the Fiat-Shamir challenger).
const KECCAK_CHALLENGER_DIGEST_SIZE: usize = 32;

/// Keccak MMCS sponge (padding-free, used for compression).
type KeccakMmcsSponge = PaddingFreeSponge<KeccakF, KECCAK_WIDTH, KECCAK_RATE, KECCAK_DIGEST>;

/// Keccak LMCS using the stateful binary sponge with `[Felt; VECTOR_LEN]` packing.
type KeccakLmcs = LmcsConfig<
    [Felt; VECTOR_LEN],
    [u64; VECTOR_LEN],
    SerializingStatefulSponge<StatefulSponge<KeccakF, KECCAK_WIDTH, KECCAK_RATE, KECCAK_DIGEST>>,
    CompressionFunctionFromHasher<KeccakMmcsSponge, COMPRESSION_INPUTS, KECCAK_DIGEST>,
    KECCAK_WIDTH,
    KECCAK_DIGEST,
>;

/// Keccak challenger.
type KeccakChallenger =
    SerializingChallenger64<Felt, HashChallenger<u8, Keccak256Hash, KECCAK_CHALLENGER_DIGEST_SIZE>>;

/// Concrete STARK configuration type for Keccak.
pub type KeccakConfig = MidenStarkConfig<KeccakLmcs, KeccakChallenger>;

/// Creates a Keccak-based STARK configuration.
///
/// Uses the stateful binary sponge with the Keccak permutation and `[Felt; VECTOR_LEN]` packing
/// for SIMD parallelization.
pub fn keccak_config(
    params: PcsParams,
    grinding: GrindingSchedule,
    relation_digest: RelationDigest,
) -> KeccakConfig {
    let mmcs_sponge = KeccakMmcsSponge::new(KeccakF {});
    let compress = CompressionFunctionFromHasher::new(mmcs_sponge);
    let sponge = SerializingStatefulSponge::new(StatefulSponge::new(KeccakF {}));
    let lmcs = LmcsConfig::new(sponge, compress);
    let mut challenger = SerializingChallenger64::from_hasher(vec![], Keccak256Hash {});
    challenger.observe_slice(&relation_digest);
    GenericStarkConfig::new(params, grinding, lmcs, Radix2DitParallel::default(), challenger)
}

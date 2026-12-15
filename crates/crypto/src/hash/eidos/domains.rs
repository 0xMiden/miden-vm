//! Eidos domains maintained by `miden-crypto`.
//!
//! This is the owner-local registry for namespace `0x00`. Numeric tags are consensus-visible;
//! names and descriptions make the assignments auditable and generate matching MASM constants.

use super::domain::{ByteString, Custom, DomainVersion, FeltSequence, namespace};

crate::eidos_domain_registry! {
    /// Domains maintained by `miden-crypto`.
    pub registry MidenCryptoDomainRegistry {
        namespace: namespace::MIDEN_CRYPTO;
        domains: {
            pub SMT_BUCKET_LEAF: SmtBucketLeafDomain {
                local_id: 0x0001,
                version: DomainVersion::numbered(1),
                encoding: Custom,
                description: "Reserved domain for sparse Merkle tree bucket-leaf commitments.",
                schema: "param0 = number of entries; param1 = 0; param2 = 0; payload = sorted key/value pairs",
            }
            pub MMR_PEAKS: MmrPeaksDomain {
                local_id: 0x0002,
                version: DomainVersion::numbered(1),
                encoding: Custom,
                description: "Reserved domain for Merkle mountain range peak commitments.",
                schema: "param0/param1 = low/high u32 limbs of num_leaves; param2 = 0; payload = canonical padded peak vector",
            }
            pub GENERIC_BYTE_STRING: GenericByteStringDomain {
                local_id: 0x0003,
                version: DomainVersion::numbered(1),
                encoding: ByteString,
                description: "Generic exact-length byte string.",
                schema: "param0 = number of bytes; param1 = 0; param2 = 0; zero-pad one final 64-byte block",
            }
            pub FALCON_HASH_TO_POINT: FalconHashToPointDomain {
                local_id: 0x0004,
                version: DomainVersion::numbered(2),
                encoding: Custom,
                description: "Falcon512-Eidos hash-to-point construction.",
                schema: "params = [0, 0, 0]; absorb the eight-Felt nonce, then the four-Felt message padded with four zeros to derive a fixed seed; for counters 0 through 127, compress [counter, 0, 0, 0, 0, 0, 0, 0] under that seed and emit its four Felts reduced modulo 12289 in order; 2^63 mod 12289 = 2832",
            }
            pub FALCON_PUBLIC_KEY: FalconPublicKeyDomain {
                local_id: 0x0005,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Falcon512-Eidos public-key commitment.",
                schema: "param0 = coefficient count; param1 = 0; param2 = 0; payload = 512 Falcon public-key coefficients",
            }
            pub AEAD_CTR_KEY: AeadCtrKeyDomain {
                local_id: 0x0006,
                version: DomainVersion::numbered(2),
                encoding: Custom,
                description: "Eidos AEAD counter-mode key derivation.",
                schema: "params = [0, 0, 0]; one fixed key || nonce block",
            }
            pub AEAD_MAC_KEY: AeadMacKeyDomain {
                local_id: 0x0007,
                version: DomainVersion::numbered(2),
                encoding: Custom,
                description: "Eidos AEAD polynomial-MAC key derivation.",
                schema: "params = [0, 0, 0]; one fixed key || nonce block",
            }
            pub RANDOM_COIN_STATE: RandomCoinStateDomain {
                local_id: 0x0008,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Eidos random-coin state derivation and reseeding.",
                schema: "param0 = 4 for initialization or 10 for reseeding; param1 = 0; param2 = 0; initialization payload = four-Felt seed; reseed payload = four-Felt coin state, low/high u32 next-block-counter limbs, and four-Felt reseed data",
            }
            pub RANDOM_COIN_OUTPUT: RandomCoinOutputDomain {
                local_id: 0x0009,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Eidos random-coin counter-mode output generation.",
                schema: "param0 = 6; param1 = 0; param2 = 0; payload = four-Felt coin state followed by low/high u32 next-block-counter limbs",
            }
            pub GENERIC_FELT_SEQUENCE: GenericFeltSequenceDomain {
                local_id: 0x000a,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Generic exact-length sequence of Goldilocks field elements.",
                schema: "param0 = number of Felts; param1 = 0; param2 = 0; zero-pad one final block",
            }
            pub LMCS_LEAF: LmcsLeafDomain {
                local_id: 0x000b,
                version: DomainVersion::numbered(1),
                encoding: Custom,
                description: "Canonical Eidos LMCS leaf hashing.",
                schema: "param0 = sum of matrix-row and salt widths after each is independently padded to 8 Felts; param1 = 0; param2 = 0; absorb rows in commitment order; an empty leaf returns the unmasked initial CV; the verifier fixes the row boundaries and widths",
            }
            pub ECGFP5_SEAL_KEY: Ecgfp5SealKeyDomain {
                local_id: 0x000c,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "EcGFp5-Eidos single-message key expansion; four-Felt output.",
                schema: "param0 = 8; param1 = 0; param2 = 0; payload = extracted secret(4), context digest(4)",
            }
            pub ECGFP5_SEAL_NONCE: Ecgfp5SealNonceDomain {
                local_id: 0x000d,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "EcGFp5-Eidos single-message nonce expansion; four-Felt output.",
                schema: "param0 = 8; param1 = 0; param2 = 0; payload = extracted secret(4), context digest(4)",
            }
            pub ECGFP5_SEAL_CONTEXT: Ecgfp5SealContextDomain {
                local_id: 0x000e,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "EcGFp5-Eidos application-context commitment.",
                schema: "param0 = context length in Felts; param1 = 0; param2 = 0; payload = application context",
            }
            pub ECGFP5_SEAL_EXTRACT: Ecgfp5SealExtractDomain {
                local_id: 0x000f,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "EcGFp5-Eidos single-message DH extraction; four-Felt output.",
                schema: "param0 = 24; param1 = 0; param2 = 0; payload = shared point S(5), zero(3), ephemeral point R(5), zero(3), recipient point Q(5), zero(3)",
            }
            pub ECGFP5_PUBLIC_KEY: Ecgfp5PublicKeyDomain {
                local_id: 0x0010,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "EcGFp5 public-key commitment.",
                schema: "param0 = 5; param1 = 0; param2 = 0; payload = canonical point encoding in increasing coefficient order",
            }
            pub ECGFP5_PREPROCESSED_PUBLIC_KEY: Ecgfp5PreprocessedPublicKeyDomain {
                local_id: 0x0011,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "EcGFp5 preprocessed public-key commitment.",
                schema: "param0 = 80; param1 = 0; param2 = 0; payload = twenty ordered Merkle roots of paired 16-bit multiplication tables",
            }
            pub ECGFP5_SEAL_BYTE_CONTEXT: Ecgfp5SealByteContextDomain {
                local_id: 0x0012,
                version: DomainVersion::numbered(1),
                encoding: ByteString,
                description: "EcGFp5-Eidos byte-message application-context commitment.",
                schema: "param0 = context length in bytes; param1 = 0; param2 = 0; payload = application context",
            }
            pub ECGFP5_ENVELOPE: Ecgfp5EnvelopeDomain {
                local_id: 0x0013,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "EcGFp5-Eidos envelope commitment.",
                schema: "param0 = 8 + 2 * plaintext length; param1 = 0; param2 = 0; payload = ephemeral point R(5), tag(2), plaintext length, ciphertext u32 limbs(2 * plaintext length)",
            }
            pub ML_KEM_PREPARED_KEY: MlKemPreparedKeyDomain {
                local_id: 0x0014,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "ML-KEM prepared encapsulation-key digest.",
                schema: "param0 = 256 k (k + 1) for rank k; param1 = 0; param2 = 0; payload = for each row of A^T and then for t^T, the k polynomials of the row as 256 coefficients in 0..3328 of their inverse NTT",
            }
            pub ML_KEM_PUBLIC_KEY: MlKemPublicKeyDomain {
                local_id: 0x0015,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "ML-KEM public-key commitment of a key prepared with the hashes of FIPS 203.",
                schema: "param0 = 12; param1 = 0; param2 = 0; payload = H(ek) as eight little-endian u32 limbs, ML_KEM_PREPARED_KEY digest(4)",
            }
            pub ML_KEM_ROW_CHALLENGE: MlKemRowChallengeDomain {
                local_id: 0x0016,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "ML-KEM encapsulation row-identity challenge; the point is folded from the first three output Felts.",
                schema: "param0 = 16 k eta1 + 768 (k + 1) + 4; param1 = 0; param2 = 0; payload = the PRF streams of y_0..y_(k-1) as little-endian u32 limbs, then for each of the k + 1 rows 1290240 z(256), g + 2^31(256), h(256), then the ML_KEM_PREPARED_KEY digest(4)",
            }
            pub ML_KEM_CIPHERTEXT: MlKemCiphertextDomain {
                local_id: 0x0017,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "ML-KEM ciphertext commitment.",
                schema: "param0 = ciphertext length in u32 limbs; param1 = 0; param2 = 0; payload = the ciphertext c as little-endian u32 limbs",
            }
            pub ML_DSA_PREPARED_KEY: MlDsaPreparedKeyDomain {
                local_id: 0x0018,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "ML-DSA prepared public-key digest.",
                schema: "param0 = 256 k (l + 1); param1 = 0; param2 = 0; payload = for each of the k rows, the l polynomials of the row of A as 256 coefficients in 0..q-1 of their inverse NTT, then the 256 coefficients of 2^13 t1",
            }
            pub ML_DSA_PUBLIC_KEY: MlDsaPublicKeyDomain {
                local_id: 0x0019,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "ML-DSA public-key commitment of a key prepared with the hashes of FIPS 204.",
                schema: "param0 = 20; param1 = 0; param2 = 0; payload = tr as sixteen little-endian u32 limbs, ML_DSA_PREPARED_KEY digest(4)",
            }
            pub ML_DSA_ROW_CHALLENGE: MlDsaRowChallengeDomain {
                local_id: 0x001a,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "ML-DSA verification row-identity challenge; the point is folded from the first three output Felts.",
                schema: "param0 = 512 l + 256 + 1024 k + 4; param1 = 0; param2 = 0; payload = for each of the l response polynomials z + G(256) and G - z(256), then the challenge c(256) with its coefficients 0, 1 and -1 as field elements, then for each of the k rows m ((w + gamma2) mod q)(256), its complement to m (q - 1)(256), the biased quotient(256) and the cyclic quotient(256), then the ML_DSA_PREPARED_KEY digest(4)",
            }
            pub ML_KEM_G: MlKemGDomain {
                local_id: 0x001b,
                version: DomainVersion::numbered(1),
                encoding: Custom,
                description: "ML-KEM G (FIPS 203, 4.1) of the Eidos suite: EIDOS-XOF in place of SHA3-512, 64 output bytes.",
                schema: "EIDOS-XOF; param0 = input length in bytes; param1 = 0; param2 = 0",
            }
            pub ML_KEM_H: MlKemHDomain {
                local_id: 0x001c,
                version: DomainVersion::numbered(1),
                encoding: Custom,
                description: "ML-KEM H (FIPS 203, 4.1) of the Eidos suite: EIDOS-XOF in place of SHA3-256, 32 output bytes.",
                schema: "EIDOS-XOF; param0 = input length in bytes; param1 = 0; param2 = 0",
            }
            pub ML_KEM_J: MlKemJDomain {
                local_id: 0x001d,
                version: DomainVersion::numbered(1),
                encoding: Custom,
                description: "ML-KEM J (FIPS 203, 4.1) of the Eidos suite: EIDOS-XOF in place of SHAKE256, 32 output bytes.",
                schema: "EIDOS-XOF; param0 = input length in bytes; param1 = 0; param2 = 0",
            }
            pub ML_KEM_PRF: MlKemPrfDomain {
                local_id: 0x001e,
                version: DomainVersion::numbered(1),
                encoding: Custom,
                description: "ML-KEM PRF (FIPS 203, 4.1) of the Eidos suite: EIDOS-XOF in place of SHAKE256, 64 eta output bytes.",
                schema: "EIDOS-XOF; param0 = input length in bytes; param1 = 0; param2 = 0",
            }
            pub ML_KEM_XOF: MlKemXofDomain {
                local_id: 0x001f,
                version: DomainVersion::numbered(1),
                encoding: Custom,
                description: "ML-KEM XOF (FIPS 203, 4.1) of the Eidos suite: EIDOS-XOF in place of SHAKE128.",
                schema: "EIDOS-XOF; param0 = input length in bytes; param1 = 0; param2 = 0",
            }
            pub ML_KEM_EIDOS_PUBLIC_KEY: MlKemEidosPublicKeyDomain {
                local_id: 0x0020,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "ML-KEM public-key commitment of a key prepared with the hashes of the Eidos suite.",
                schema: "param0 = 12; param1 = 0; param2 = 0; payload = H(ek) as eight little-endian u32 limbs, ML_KEM_PREPARED_KEY digest(4)",
            }
        }
    }
}

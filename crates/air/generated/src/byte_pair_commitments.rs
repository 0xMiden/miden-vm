//! Commitments to the fixed byte-pair table shared by the VM and precompile STARKs.
//!
//! `And8` and `BytePairLut` commit to the same columns in the same order. Only the
//! commitment hash and the blowup used to extend the table affect these digests.

/// Returns the Blake3 commitment to the byte-pair table, or `None` for an unsupported blowup.
pub const fn blake3_preprocessed_commitment(log_blowup: u8) -> Option<[u8; 32]> {
    match log_blowup {
        3 => Some([
            237, 165, 181, 150, 170, 183, 11, 117, 116, 34, 106, 27, 89, 68, 113, 212, 124, 97, 90,
            201, 199, 30, 220, 145, 185, 5, 104, 155, 67, 55, 138, 126,
        ]),
        4 => Some([
            229, 101, 251, 240, 180, 242, 245, 181, 67, 27, 227, 197, 59, 122, 160, 210, 37, 223,
            56, 7, 250, 107, 215, 214, 76, 173, 12, 143, 135, 88, 1, 228,
        ]),
        5 => Some([
            24, 28, 67, 224, 79, 252, 125, 177, 159, 86, 229, 93, 216, 215, 99, 150, 106, 199, 128,
            113, 36, 22, 255, 229, 2, 254, 105, 14, 14, 38, 56, 174,
        ]),
        6 => Some([
            127, 21, 218, 96, 163, 27, 7, 14, 75, 145, 202, 36, 137, 47, 209, 176, 246, 113, 178,
            183, 146, 1, 103, 113, 113, 252, 194, 181, 223, 37, 57, 44,
        ]),
        _ => None,
    }
}

/// Returns the Eidos commitment to the byte-pair table, or `None` for an unsupported blowup.
pub const fn eidos_preprocessed_commitment(log_blowup: u8) -> Option<[u64; 4]> {
    match log_blowup {
        3 => Some([
            1070440981155119101,
            2022626773377316756,
            6941685244114430330,
            5172579525468662096,
        ]),
        4 => Some([
            6996842398023604449,
            3401346607419917221,
            1128004831333890330,
            5760773401096804541,
        ]),
        5 => Some([
            4084399661674622862,
            784734303695419545,
            3568696037564673938,
            6246578179339031967,
        ]),
        6 => Some([
            4161201693518767835,
            5056958084067190998,
            1588163960628185276,
            4120447645970032748,
        ]),
        _ => None,
    }
}

/// Returns the Keccak commitment to the byte-pair table, or `None` for an unsupported blowup.
pub const fn keccak_preprocessed_commitment(log_blowup: u8) -> Option<[u64; 4]> {
    match log_blowup {
        3 => Some([
            8953595915908445159,
            18286975921588085812,
            1662605580119539545,
            8308041584975270064,
        ]),
        4 => Some([
            15728110602825252947,
            9450350092126755807,
            6485897573713117326,
            15467053952962621966,
        ]),
        5 => Some([
            9186929994479842250,
            8672281508577527046,
            11278319437374094877,
            15310627538617237149,
        ]),
        6 => Some([
            16537291195072152529,
            14373166761445416602,
            6595867582100638960,
            13142072966503184807,
        ]),
        _ => None,
    }
}

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use std::{fs, path::Path};

use miden_core::{Word, deferred::EidosFrame};
use miden_precompiles::{
    CurveId, CurvePrecompile, Limbs, ONE_LIMBS, TWO_LIMBS, UintDomain, UintDomainKind,
    UintPrecompile, ZERO_LIMBS,
};

const UINT_TEMPLATE_PATH: &str = "crates/lib/core/codegen/src/templates/uint.masm.tpl";
const UINT_TEMPLATE: &str = include_str!("templates/uint.masm.tpl");
const U256_CONSTANTS_TEMPLATE: &str = include_str!("templates/u256_constants.masm.tpl");
const FIELD_CONSTANTS_TEMPLATE: &str = include_str!("templates/field_constants.masm.tpl");
const FIELD_EXTRA_OPS_TEMPLATE: &str = include_str!("templates/field_extra_ops.masm.tpl");
const CURVE_TEMPLATE_PATH: &str = "crates/lib/core/codegen/src/templates/curve.masm.tpl";
const CURVE_TEMPLATE: &str = include_str!("templates/curve.masm.tpl");
const REGENERATE_COMMAND: &str =
    "cargo run -p miden-core-lib-codegen -- --out target/miden-core-lib-generated-asm";
const ASM_PATH_PREFIX: &str = "asm/";

fn generated_files() -> Result<Vec<GeneratedFile>, String> {
    let mut generated = Vec::with_capacity(UintDomain::ALL.len() + CurveId::ALL.len());

    for domain in UintDomain::ALL {
        let config = UintMasmConfig::new(domain);
        generated.push(GeneratedFile {
            path: config.path,
            contents: render_uint(&config)?,
        });
    }

    for curve in CurveId::ALL {
        let config = CurveMasmConfig::new(curve);
        generated.push(GeneratedFile {
            path: config.path,
            contents: render_curve(&config)?,
        });
    }

    Ok(generated)
}

fn render_uint(config: &UintMasmConfig) -> Result<String, String> {
    let domain = config.domain;
    let zero = constant(ZERO_LIMBS, domain);
    let one = constant(ONE_LIMBS, domain);
    let two = constant(TWO_LIMBS, domain);
    let domain_constants = render_uint_constants(config)?;
    let domain_extra_procs = render_uint_extra_procs(config)?;
    let value_frame = UintPrecompile::value_frame(domain);
    let add_frame = UintPrecompile::op_frame(UintPrecompile::ADD_OP_ID);
    let sub_frame = UintPrecompile::op_frame(UintPrecompile::SUB_OP_ID);
    let mul_frame = UintPrecompile::op_frame(UintPrecompile::MUL_OP_ID);
    let eq_frame = UintPrecompile::op_frame(UintPrecompile::EQ_OP_ID);

    let replacements = vec![
        ("TEMPLATE_PATH", UINT_TEMPLATE_PATH.to_string()),
        ("REGENERATE_COMMAND", REGENERATE_COMMAND.to_string()),
        ("TITLE", config.title.to_string()),
        ("DOMAIN_KIND", domain_kind(domain).to_string()),
        ("VALUE_KIND", value_kind(domain).to_string()),
        ("ENCODED_MODULUS_NOTE", encoded_modulus_note(domain).to_string()),
        ("BOUND_PTR", domain.bound_ptr().to_string()),
        ("ENCODED_MODULUS_LIMBS", limbs_literal(domain.encoded_modulus())),
        ("PRECOMPILE_ID", UintPrecompile::domain().as_u32().to_string()),
        ("VALUE_INIT_CV", initial_cv_literal(value_frame)),
        ("ADD_INIT_CV", initial_cv_literal(add_frame)),
        ("SUB_INIT_CV", initial_cv_literal(sub_frame)),
        ("MUL_INIT_CV", initial_cv_literal(mul_frame)),
        ("EQ_INIT_CV", initial_cv_literal(eq_frame)),
        ("ZERO_DIGEST", zero.digest),
        ("ZERO_LO_WORD", zero.lo_word),
        ("ZERO_HI_WORD", zero.hi_word),
        ("ONE_DIGEST", one.digest),
        ("ONE_LO_WORD", one.lo_word),
        ("ONE_HI_WORD", one.hi_word),
        ("TWO_DIGEST", two.digest),
        ("TWO_LO_WORD", two.lo_word),
        ("TWO_HI_WORD", two.hi_word),
        ("DOMAIN_CONSTANT_PROCS", domain_constants),
        ("DOMAIN_EXTRA_PROCS", domain_extra_procs),
    ];

    render_template(UINT_TEMPLATE, &replacements)
}

fn render_uint_constants(config: &UintMasmConfig) -> Result<String, String> {
    let domain = config.domain;
    if domain == UintDomain::U256 {
        let max = constant(domain.max().expect("u256 max is defined"), domain);
        return render_template(
            U256_CONSTANTS_TEMPLATE,
            &[
                ("MAX_DIGEST", max.digest),
                ("MAX_LO_WORD", max.lo_word),
                ("MAX_HI_WORD", max.hi_word),
            ],
        );
    }

    if !domain.is_prime_field() {
        return Ok(String::new());
    }

    let minus_one = constant(domain.minus_one(), domain);
    let half = constant(domain.half().expect("field half is defined"), domain);
    let pow_2_128 = constant(domain.pow2_mod(128).expect("field 2^128 is defined"), domain);
    let pow_2_256 = constant(domain.pow2_mod(256).expect("field 2^256 is defined"), domain);
    let pow_2_384 = constant(domain.pow2_mod(384).expect("field 2^384 is defined"), domain);
    render_template(
        FIELD_CONSTANTS_TEMPLATE,
        &[
            ("MINUS_ONE_DIGEST", minus_one.digest),
            ("MINUS_ONE_LO_WORD", minus_one.lo_word),
            ("MINUS_ONE_HI_WORD", minus_one.hi_word),
            ("HALF_DIGEST", half.digest),
            ("HALF_LO_WORD", half.lo_word),
            ("HALF_HI_WORD", half.hi_word),
            ("POW_2_128_DIGEST", pow_2_128.digest),
            ("POW_2_128_LO_WORD", pow_2_128.lo_word),
            ("POW_2_128_HI_WORD", pow_2_128.hi_word),
            ("POW_2_256_DIGEST", pow_2_256.digest),
            ("POW_2_256_LO_WORD", pow_2_256.lo_word),
            ("POW_2_256_HI_WORD", pow_2_256.hi_word),
            ("POW_2_384_DIGEST", pow_2_384.digest),
            ("POW_2_384_LO_WORD", pow_2_384.lo_word),
            ("POW_2_384_HI_WORD", pow_2_384.hi_word),
        ],
    )
}

fn render_uint_extra_procs(config: &UintMasmConfig) -> Result<String, String> {
    if config.domain == UintDomain::U256 || !config.domain.is_prime_field() {
        Ok(String::new())
    } else {
        render_template(FIELD_EXTRA_OPS_TEMPLATE, &[])
    }
}

fn constant(value: Limbs, domain: UintDomain) -> ConstantMasm {
    let digest = UintPrecompile::value_node(domain, value).digest();
    let [lo, hi] = value_words(value);
    ConstantMasm {
        digest: word_literal(digest_word(digest)),
        lo_word: limb_word_literal(lo),
        hi_word: limb_word_literal(hi),
    }
}

fn render_curve(config: &CurveMasmConfig) -> Result<String, String> {
    let curve = config.curve;
    let value_frame = CurvePrecompile::value_frame(curve);
    let add_frame = CurvePrecompile::op_frame(CurvePrecompile::ADD_OP_ID);
    let sub_frame = CurvePrecompile::op_frame(CurvePrecompile::SUB_OP_ID);
    let eq_frame = CurvePrecompile::op_frame(CurvePrecompile::EQ_OP_ID);
    let msm_base_cv = digest_word(
        EidosFrame::new(CurvePrecompile::domain(), [CurvePrecompile::MSM_OP_ID as u32, 0, 0])
            .initial_chaining_word(),
    );
    let replacements = vec![
        ("TEMPLATE_PATH", CURVE_TEMPLATE_PATH.to_string()),
        ("REGENERATE_COMMAND", REGENERATE_COMMAND.to_string()),
        ("TITLE", config.title.to_string()),
        ("POINT_CURVE", config.title.to_ascii_lowercase()),
        ("BASE_FIELD_MODULE", config.base_field_module.to_string()),
        ("BASE_FIELD_DESCRIPTION", config.base_field_description.to_string()),
        ("PRECOMPILE_ID", CurvePrecompile::domain().as_u32().to_string()),
        ("GROUP_PTR", curve.group_ptr().to_string()),
        ("VALUE_OP_ID", CurvePrecompile::VALUE_OP_ID.to_string()),
        ("ADD_OP_ID", CurvePrecompile::ADD_OP_ID.to_string()),
        ("SUB_OP_ID", CurvePrecompile::SUB_OP_ID.to_string()),
        ("EQ_OP_ID", CurvePrecompile::EQ_OP_ID.to_string()),
        ("MSM_OP_ID", CurvePrecompile::MSM_OP_ID.to_string()),
        ("VALUE_INIT_CV", initial_cv_literal(value_frame)),
        ("ADD_INIT_CV", initial_cv_literal(add_frame)),
        ("SUB_INIT_CV", initial_cv_literal(sub_frame)),
        ("EQ_INIT_CV", initial_cv_literal(eq_frame)),
        ("MSM_INIT_CV", initial_cv_literal(CurvePrecompile::msm_frame(1))),
        ("MSM2_INIT_CV", initial_cv_literal(CurvePrecompile::msm_frame(2))),
        ("MSM_BASE_CV_0", msm_base_cv[0].to_string()),
        ("MSM_BASE_CV_1", msm_base_cv[1].to_string()),
        ("MSM_BASE_CV_2", msm_base_cv[2].to_string()),
        ("MSM_BASE_CV_3", msm_base_cv[3].to_string()),
        (
            "IDENTITY_DIGEST",
            word_literal(digest_word(CurvePrecompile::identity_node(curve).digest())),
        ),
        (
            "GENERATOR_DIGEST",
            word_literal(digest_word(CurvePrecompile::generator_node(curve).digest())),
        ),
    ];

    render_template(CURVE_TEMPLATE, &replacements)
}

fn render_template(template: &str, replacements: &[(&str, String)]) -> Result<String, String> {
    let mut rendered = template.to_string();
    apply_template_replacements(&mut rendered, replacements)?;
    ensure_no_template_placeholders(&rendered)?;
    Ok(rendered)
}

fn apply_template_replacements(
    rendered: &mut String,
    replacements: &[(&str, String)],
) -> Result<(), String> {
    for (name, value) in replacements {
        let placeholder = format!("{{{{{name}}}}}");
        if rendered.contains(&placeholder) {
            *rendered = rendered.replace(&placeholder, value);
        } else {
            return Err(format!("template placeholder {placeholder} not found"));
        }
    }

    Ok(())
}

/// Writes generated MASM files into an assembled MASM project root.
pub fn write_math_masm(asm_dir: impl AsRef<Path>) -> Result<(), String> {
    let asm_dir = asm_dir.as_ref();
    for file in generated_files()? {
        let relative_path = file.path.strip_prefix(ASM_PATH_PREFIX).ok_or_else(|| {
            format!("generated path {} does not start with {ASM_PATH_PREFIX}", file.path)
        })?;
        write_file_if_changed(&asm_dir.join(relative_path), &file.contents)?;
    }
    Ok(())
}

/// Writes the FIPS 204 parameter sets and their public verification modules.
pub fn write_ml_dsa_masm(dsa_dir: &Path) -> Result<(), String> {
    // Table 1 gives the matrix dimensions, challenge weight, response bound parameter,
    // secret coefficient bound, number of high parts, hint limit and challenge seed length.
    for (set, k, l, tau, gamma1, eta, high_parts, omega, seed_bytes) in [
        (44, 4, 4, 39, 1 << 17, 2, 44, 80, 32),
        (65, 6, 5, 49, 1 << 19, 4, 16, 55, 48),
        (87, 8, 7, 60, 1 << 19, 2, 16, 75, 64),
    ] {
        let bits = if high_parts == 44 { 6 } else { 4 };
        let public = render_template(
            include_str!("templates/ml_dsa.masm.tpl"),
            &[("SET", set.to_string())],
        )?;
        let steps = render_template(
            include_str!("templates/ml_dsa_set.masm.tpl"),
            &[
                ("SET", set.to_string()),
                ("ROWS", k.to_string()),
                ("COLUMNS", l.to_string()),
                ("TAU", tau.to_string()),
                ("GAMMA1", gamma1.to_string()),
                ("ETA", eta.to_string()),
                ("HIGH_PARTS", high_parts.to_string()),
                ("OMEGA", omega.to_string()),
                ("SEED_BYTES", seed_bytes.to_string()),
                ("HIGH_PART_BITS", bits.to_string()),
                ("HIGH_PART_RADIX", (1u32 << bits).to_string()),
            ],
        )?;
        write_file_if_changed(&dsa_dir.join(format!("ml_dsa_{set}.masm")), &public)?;
        write_file_if_changed(&dsa_dir.join(format!("ml_dsa/set_{set}.masm")), &steps)?;
    }
    Ok(())
}

/// Generates the ML-KEM parameter sets and public encapsulation modules for both hash suites.
pub fn write_ml_kem_masm(kem_dir: &Path) -> Result<(), String> {
    // Table 2 gives the rank, the noise parameter of y and the two compression widths.
    for (set, k, eta1, du, dv) in [(512, 2, 3, 10, 4), (768, 3, 2, 10, 4), (1024, 4, 2, 11, 5)] {
        // One PRF stream for each polynomial of y, e1 and e2.
        let streams = 2 * k + 1;
        let steps = render_template(
            include_str!("templates/ml_kem_set.masm.tpl"),
            &[
                ("SET", set.to_string()),
                ("RANK", k.to_string()),
                ("ETA1", eta1.to_string()),
                ("DU", du.to_string()),
                ("DV", dv.to_string()),
                ("STREAMS", streams.to_string()),
            ],
        )?;
        // The advice holds k + 1 row blocks of k key polynomials and three witness polynomials.
        let public_params = [
            ("SET", set.to_string()),
            ("ROWS", (k + 1).to_string()),
            ("ROW_POLYNOMIALS", (k + 3).to_string()),
            ("STREAMS", streams.to_string()),
        ];
        let eidos =
            render_template(include_str!("templates/ml_kem_eidos.masm.tpl"), &public_params)?;
        let fips = render_template(include_str!("templates/ml_kem.masm.tpl"), &public_params)?;
        write_file_if_changed(&kem_dir.join(format!("ml_kem/set_{set}.masm")), &steps)?;
        write_file_if_changed(&kem_dir.join(format!("ml_kem_{set}.masm")), &fips)?;
        write_file_if_changed(&kem_dir.join(format!("ml_kem_{set}_eidos.masm")), &eidos)?;
    }
    Ok(())
}

/// Renders the generated U256 MASM module source.
pub fn render_u256_masm() -> Result<String, String> {
    render_uint(&UintMasmConfig::new(UintDomain::U256))
}

/// Writes generated MASM files into a developer preview directory.
pub fn write_to_dir(out_dir: impl AsRef<Path>) -> Result<(), String> {
    let out_dir = out_dir.as_ref();
    for file in generated_files()? {
        write_file_if_changed(&out_dir.join(file.path), &file.contents)?;
    }
    write_ml_dsa_masm(&out_dir.join("asm/crypto/dsa"))?;
    write_ml_kem_masm(&out_dir.join("asm/crypto/kem"))
}

fn ensure_no_template_placeholders(rendered: &str) -> Result<(), String> {
    if let Some(start) = rendered.find("{{") {
        let end = rendered[start..]
            .find("}}")
            .map(|offset| start + offset + 2)
            .unwrap_or_else(|| (start + 40).min(rendered.len()));
        return Err(format!("unreplaced template placeholder remains: {}", &rendered[start..end]));
    }

    if let Some(start) = rendered.find("}}") {
        let end = (start + 40).min(rendered.len());
        return Err(format!(
            "unmatched template placeholder terminator remains: {}",
            &rendered[start..end]
        ));
    }

    Ok(())
}

fn initial_cv_literal(frame: EidosFrame) -> String {
    word_literal(digest_word(frame.initial_chaining_word()))
}

fn digest_word(digest: Word) -> [u64; 4] {
    let elements = digest.as_elements();
    core::array::from_fn(|i| elements[i].as_canonical_u64())
}

fn word_literal(word: [u64; 4]) -> String {
    format!("[{}, {}, {}, {}]", word[0], word[1], word[2], word[3])
}

fn value_words(limbs: [u32; 8]) -> [[u32; 4]; 2] {
    [
        [limbs[0], limbs[1], limbs[2], limbs[3]],
        [limbs[4], limbs[5], limbs[6], limbs[7]],
    ]
}

fn limb_word_literal(word: [u32; 4]) -> String {
    format!("[{}, {}, {}, {}]", word[0], word[1], word[2], word[3])
}

fn limbs_literal(limbs: [u32; 8]) -> String {
    let limbs: Vec<String> = limbs.iter().map(|limb| format!("0x{limb:08x}")).collect();
    format!("[{}]", limbs.join(", "))
}

fn write_file_if_changed(path: &Path, contents: &str) -> Result<(), String> {
    use std::io::Write;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("failed to create {}: {error}", parent.display()))?;
    }
    match fs::read_to_string(path) {
        Ok(actual) if actual == contents => Ok(()),
        Ok(_) | Err(_) => {
            let parent = path.parent().unwrap();
            let name = path.file_stem().unwrap();
            let mut tmpfile =
                tempfile::NamedTempFile::with_prefix_in(name, parent).map_err(|error| {
                    format!("failed to create temporary file for {}: {error}", path.display())
                })?;
            tmpfile.write_all(contents.as_bytes()).map_err(|error| {
                format!(
                    "failed to write contents to temporary file for {}: {error}",
                    path.display()
                )
            })?;
            tmpfile
                .persist(path)
                .map_err(|error| format!("failed to persist {}: {error}", path.display()))?;

            Ok(())
        },
    }
}

struct ConstantMasm {
    digest: String,
    lo_word: String,
    hi_word: String,
}

struct GeneratedFile {
    path: &'static str,
    contents: String,
}

fn domain_kind(domain: UintDomain) -> &'static str {
    match domain.kind() {
        UintDomainKind::Uint => "UINT",
        UintDomainKind::Ring => "RING",
        UintDomainKind::Field => "FIELD",
    }
}

fn value_kind(domain: UintDomain) -> &'static str {
    match domain.kind() {
        UintDomainKind::Uint | UintDomainKind::Ring => "uint",
        UintDomainKind::Field => "field",
    }
}

fn encoded_modulus_note(domain: UintDomain) -> &'static str {
    if domain == UintDomain::U256 {
        ", all-zero means 2^256"
    } else {
        ""
    }
}

#[derive(Clone, Copy)]
struct UintMasmConfig {
    path: &'static str,
    title: &'static str,
    domain: UintDomain,
}

impl UintMasmConfig {
    const fn new(domain: UintDomain) -> Self {
        match domain {
            UintDomain::U256 => Self {
                path: "asm/u256.masm",
                title: "U256",
                domain,
            },
            UintDomain::K1Base => Self {
                path: "asm/fields/k1_base.masm",
                title: "SECP256K1 BASE-FIELD",
                domain,
            },
            UintDomain::K1Scalar => Self {
                path: "asm/fields/k1_scalar.masm",
                title: "SECP256K1 SCALAR-FIELD",
                domain,
            },
            UintDomain::Ed25519Base => Self {
                path: "asm/fields/ed25519_base.masm",
                title: "ED25519 BASE-FIELD",
                domain,
            },
            UintDomain::Ed25519Scalar => Self {
                path: "asm/fields/ed25519_scalar.masm",
                title: "ED25519 SCALAR-FIELD",
                domain,
            },
            UintDomain::Ed25519Order => Self {
                path: "asm/fields/ed25519_order.masm",
                title: "ED25519 ORDER",
                domain,
            },
            UintDomain::P256Base => Self {
                path: "asm/fields/p256_base.masm",
                title: "P256 BASE-FIELD",
                domain,
            },
            UintDomain::P256Scalar => Self {
                path: "asm/fields/p256_scalar.masm",
                title: "P256 SCALAR-FIELD",
                domain,
            },
        }
    }
}

#[derive(Clone, Copy)]
struct CurveMasmConfig {
    path: &'static str,
    title: &'static str,
    base_field_module: &'static str,
    base_field_description: &'static str,
    curve: CurveId,
}

impl CurveMasmConfig {
    const fn new(curve: CurveId) -> Self {
        match curve {
            CurveId::Secp256k1 => Self {
                path: "asm/curves/secp256k1.masm",
                title: "SECP256K1",
                base_field_module: "k1_base",
                base_field_description: "secp256k1 base-field",
                curve,
            },
            CurveId::Ed25519 => Self {
                path: "asm/curves/ed25519.masm",
                title: "ED25519",
                base_field_module: "ed25519_base",
                base_field_description: "Ed25519 base-field",
                curve,
            },
            CurveId::P256 => Self {
                path: "asm/curves/p256.masm",
                title: "P256",
                base_field_module: "p256_base",
                base_field_description: "P-256 base-field",
                curve,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        env, fs,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;

    #[test]
    fn write_to_dir_preserves_unrelated_files() {
        let out_dir = unique_temp_dir("miden-core-lib-codegen-write-to-dir");
        let unrelated_file = out_dir.join("notes.txt");
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(&unrelated_file, "keep me").unwrap();

        write_to_dir(&out_dir).unwrap();

        assert_eq!(fs::read_to_string(&unrelated_file).unwrap(), "keep me");
        assert!(out_dir.join("asm/u256.masm").exists());
        assert!(out_dir.join("asm/fields/k1_base.masm").exists());
        assert!(out_dir.join("asm/fields/k1_scalar.masm").exists());
        assert!(out_dir.join("asm/fields/ed25519_base.masm").exists());
        assert!(out_dir.join("asm/fields/ed25519_scalar.masm").exists());
        assert!(out_dir.join("asm/fields/ed25519_order.masm").exists());
        assert!(out_dir.join("asm/curves/secp256k1.masm").exists());
        assert!(out_dir.join("asm/curves/ed25519.masm").exists());
        assert!(out_dir.join("asm/fields/p256_base.masm").exists());
        assert!(out_dir.join("asm/fields/p256_scalar.masm").exists());
        assert!(out_dir.join("asm/curves/p256.masm").exists());

        fs::remove_dir_all(&out_dir).unwrap();
    }

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()))
    }
}

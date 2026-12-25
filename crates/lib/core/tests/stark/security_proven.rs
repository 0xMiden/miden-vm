//! The recursive estimator must retain the complete proven decoding bounds.

use miden_air::vm::{config, security::COMMITMENT_ALIGNMENT};
use miden_core::proof::HashFunction;
use miden_stark::{
    ProtocolParams,
    grinding::{FoldingGrinding, GrindingSchedule},
};
use miden_vm_stark::security;

use super::security::{CONJECTURED, PROVEN, descriptor, estimator_grid};
use crate::support::security::{
    ESTIMATOR_LOG_HEIGHT_MIN, LOG_BLOWUPS, LOG_HEIGHT_MAX, MAX_COMPOSED_CONSTRAINTS,
    MAX_CONSTRAINT_DEGREE, MAX_DEEP_TERMS, NUM_QUERIES_MAX, POW_BITS_MAX, PVM_LOG_HEIGHT_MIN,
    at_log_blowup, log_height_max,
};

/// The log blowup of both deployed presets.
const PRESET_LOG_BLOWUP: u64 = config::LOG_BLOWUP as u64;

/// The native security parameters of an MVM proof at `log_blowup` and `height`, with the preset's
/// other PCS parameters and its grinding.
fn vm_parameters(log_blowup: u64, height: u32) -> security::ProofSecurityParameters {
    security::security_parameters(
        miden_stark::ProtocolParams::from_pcs(
            &at_log_blowup(config::pcs_params(), log_blowup as u8),
            &config::grinding(),
        ),
        height,
        0,
        COMMITMENT_ALIGNMENT,
        HashFunction::Eidos,
    )
}

fn blinded_parameters(log_blowup: u64, height: u32) -> security::ProofSecurityParameters {
    security::ProofSecurityParameters {
        protocol_params: miden_stark::ProtocolParams::from_pcs(
            &at_log_blowup(config::zk_pcs_params(), log_blowup as u8),
            &config::grinding(),
        ),
        ..vm_parameters(log_blowup, height)
    }
}

/// The deployed preset is list-decoding limited. Reusing the conjectured estimator or selecting
/// only unique decoding would respectively overstate or lose this 57-bit bound.
#[test]
fn deployed_preset_selects_the_complete_list_decoding_bound() {
    let parameters = vm_parameters(PRESET_LOG_BLOWUP, 20);
    assert_eq!(parameters.proven_security_level(), 57);
    assert_eq!(run_estimator(PROVEN, &[parameters]), [57]);
}

/// The native security parameters of a PVM proof at `log_blowup` and `height`, with the preset's
/// other PCS parameters and its grinding.
fn pvm_parameters(log_blowup: u64, height: u32) -> security::ProofSecurityParameters {
    miden_precompiles_stark::setup::security::security_parameters(
        miden_stark::ProtocolParams::from_pcs(
            &at_log_blowup(
                miden_air::precompiles::policy::precompile_pcs_params(),
                log_blowup as u8,
            ),
            &miden_air::precompiles::policy::precompile_grinding(),
        ),
        height,
        COMMITMENT_ALIGNMENT,
        HashFunction::Eidos,
    )
}

fn run_both_estimators(parameters: &[security::ProofSecurityParameters]) -> (Vec<u64>, Vec<u64>) {
    (run_estimator(CONJECTURED, parameters), run_estimator(PROVEN, parameters))
}

/// Batch descriptors to avoid assembling a program for every cell. Check each encoding's peak
/// separately so the fold loop cannot hide a regression in the uniform case.
fn run_estimator(estimator: &str, parameters: &[security::ProofSecurityParameters]) -> Vec<u64> {
    assert!(!parameters.is_empty(), "the matrix must contain cases");
    // Limit each program to stay within the assembler's block size.
    let results: Vec<_> = parameters
        .chunks(256)
        .flat_map(|chunk| run_estimator_batch(estimator, chunk))
        .collect();

    let mut peaks = std::collections::BTreeMap::new();
    for (case, &(_, cycles)) in parameters.iter().zip(&results) {
        let budget = cycle_budget(estimator, &case.protocol_params);
        let peak = peaks.entry(budget).or_insert((cycles, case));
        if cycles > peak.0 {
            *peak = (cycles, case);
        }
    }
    for (budget, (cycles, case)) in peaks {
        println!("{estimator} peak: {cycles} cycles for {case:?}");
        assert!(
            cycles < budget,
            "{estimator} took {cycles} cycles, expected fewer than {budget}: {case:?}"
        );
    }
    results.into_iter().map(|(level, _)| level).collect()
}

fn cycle_budget(estimator: &str, params: &security::ProtocolParams) -> u64 {
    let explicit = params.grinding.folding.per_round_bits().is_some();
    // The matrix includes all four blowups. Explicit schedules require a scan of the active
    // folds for the conjectured estimate and a second scan for proven list decoding.
    match (estimator, explicit) {
        (CONJECTURED, false) => 950,
        (CONJECTURED, true) => 1_400,
        (PROVEN, false) => {
            // The blinded layout also corrects the query rate for its larger remainder.
            // Grinding before the PCS rounds requires the full conjectured estimator.
            if params.grinding.auxiliary == 0
                && params.grinding.composition == 0
                && params.grinding.ood == 0
            {
                2_700
            } else {
                2_900
            }
        },
        (PROVEN, true) => 4_100,
        _ => unreachable!("unknown security estimator"),
    }
}

fn run_estimator_batch(
    estimator: &str,
    parameters: &[security::ProofSecurityParameters],
) -> Vec<(u64, u64)> {
    use std::fmt::Write;

    use miden_core::Felt;
    use miden_processor::ContextId;

    let mut source = String::from("use miden::core::stark::security\nbegin\n");
    for (index, parameters) in parameters.iter().enumerate() {
        for value in descriptor(parameters).into_iter().rev() {
            writeln!(source, "push.{value}").unwrap();
        }
        let address = 3 * index;
        writeln!(source, "clk mem_store.{}", address + 1).unwrap();
        writeln!(source, "exec.security::{estimator} mem_store.{address}").unwrap();
        writeln!(source, "clk mem_store.{}", address + 2).unwrap();
    }
    source.push_str("end");
    let (output, _) = build_test!(source.as_str(), &[])
        .execute_for_output()
        .expect("security estimator matrix execution failed");
    (0..parameters.len())
        .map(|index| {
            let read = |address| {
                output
                    .memory
                    .read_element(ContextId::root(), Felt::from_u32(address))
                    .expect("each matrix result and cycle count was stored")
                    .as_canonical_u64()
            };
            let address = 3 * index as u32;
            let cycles = read(address + 2) - read(address + 1);
            (read(address), cycles)
        })
        .collect()
}

/// Requires the conjectured estimate to equal native, and the proven estimate to lie at most one
/// bit below both native and the exhaustive reference.
#[track_caller]
pub(super) fn assert_matches_native(
    parameters: &security::ProofSecurityParameters,
    conjectured: u64,
    proven: u64,
    context: &str,
) {
    let native = u64::from(parameters.conjectured_security_level());
    assert_eq!(conjectured, native, "conjectured mismatch, {context}: {parameters:?}");
    let native = u64::from(parameters.proven_security_level());
    assert!(
        proven <= native && native - proven <= 1,
        "proven {proven} against native {native}, {context}: {parameters:?}"
    );
    let exhaustive = exhaustive_level(parameters);
    assert!(
        proven <= exhaustive && exhaustive - proven <= 1,
        "proven {proven} against exhaustive {exhaustive}, {context}: {parameters:?}"
    );
}

/// Independent reference: exact coefficients rounded to Q16, enumerating every permissible m.
/// It shares none of the MASM's logarithm approximation, query bound, or search.
///
/// Every round credits the grinding before its challenge, and each active fold is graded on its
/// own layer at its own difficulty, in both decoding regimes.
fn exhaustive_level(parameters: &security::ProofSecurityParameters) -> u64 {
    const ONE: i64 = 1 << 16;
    let upper_log = |value: f64| (value.log2() * ONE as f64).ceil() as i64;
    let protocol = &parameters.protocol_params;
    let air = &parameters.air_shape;
    let h = parameters.instance_shape.log_max_height;
    let b = u32::from(protocol.log_blowup);
    let height = (1u64 << h) as f64;
    let blowup = (1u64 << b) as f64;
    let n = air.num_deep_terms.unwrap() + u32::from(protocol.mode.is_blinded());
    let domain = blowup * height;
    let dimension = if protocol.mode.is_blinded() {
        9.0 * height / 8.0
    } else {
        height
    };
    let expanded = dimension + 2.0;
    let cap = i64::from(parameters.conjectured_security_level()) * ONE;
    let batch_pow = i64::from(protocol.grinding.deep) * ONE;
    let query_pow = i64::from(protocol.grinding.query) * ONE;
    let queries = i64::from(protocol.num_queries);
    // Each active fold's layer log height and difficulty. Fold count depends only on trace height,
    // arity, and final degree, so the preset PCS parameters apply at every log blowup.
    let folds: Vec<(f64, i64)> = (0..super::grinding::num_folds(config::pcs_params(), h as usize))
        .map(|fold| {
            let bits = protocol.grinding.folding.bits(fold).expect("the schedule covers its folds");
            (f64::from(h) - 2.0 * fold as f64, bits as i64 * ONE)
        })
        .collect();
    // The descriptor has no quotient-chunk count; the recursive estimator allows all eight.
    let degree = f64::from(air.max_constraint_degree.max(1));
    let factor = (degree * (expanded - 1.0) + height - 1.0).max(8.0 * height + expanded - 1.0);
    let composition = 125 * ONE + i64::from(protocol.grinding.composition) * ONE
        - upper_log(f64::from(air.num_composed_constraints));
    let ood = 125 * ONE + i64::from(protocol.grinding.ood) * ONE - upper_log(factor);
    // The lookup round's Q16 bound carries its own grinding. List decoding charges it the list
    // size, as it does the composition and OOD rounds.
    let lookup = parameters
        .conjectured_security_report()
        .terms()
        .iter()
        .find(|term| term.label == p3_security::budget::report::LOOKUP_LABEL)
        .map(|term| term.bits as i64)
        .unwrap();
    let base = composition.min(ood).min(lookup);

    // Unique decoding. Each query passes with probability at most (1 + expanded / domain) / 2.
    let alpha_udr = (1.0 + expanded / domain) / 2.0;
    let mut best = query_pow - queries * upper_log(alpha_udr);
    if n > 1 {
        best =
            best.min(125 * ONE + batch_pow - i64::from(h + b) * ONE - upper_log(f64::from(n - 1)));
    }
    for &(layer, fold_pow) in &folds {
        let lde_size = 2f64.powf(layer + f64::from(b));
        best = best.min(125 * ONE + fold_pow - upper_log(3.0 * (lde_size + 1.0)));
    }
    best = best.min(base).min(cap);

    // List decoding with list parameter m, where the list has (2m+1) * 2^(b/2-1) codewords and a
    // query passes with probability at most sqrt(rate) * (1 + 1/(2m)).
    let line_count = |layer: f64, u: f64| {
        ((2.0 * (layer + f64::from(b)) + 3.0 * u.log2() - (2f64.powf(layer) - 1.0).log2())
            * ONE as f64)
            .ceil() as i64
    };
    let rate = if protocol.mode.is_blinded() {
        expanded / domain
    } else {
        height / domain
    };
    for m in 3..=1000.min((1usize << h) / 2) {
        let u = (2 * m + 1) as f64;
        let list = upper_log(u) + i64::from(b - 2) * ONE / 2;
        let alpha_ldr = rate.sqrt() * (1.0 + 1.0 / (2 * m) as f64);
        let query = query_pow - queries * upper_log(alpha_ldr);
        let mut candidate = query.min(base - list).min(cap);
        if n > 1 {
            candidate = candidate.min(
                125 * ONE + batch_pow + (3.0f64.log2() * ONE as f64).floor() as i64
                    - upper_log(f64::from(n - 1))
                    - line_count(f64::from(h), u),
            );
        }
        for &(layer, fold_pow) in &folds {
            candidate = candidate.min(125 * ONE + fold_pow - line_count(layer, u));
        }
        best = best.max(candidate);
    }
    (best / ONE) as u64
}

/// Exercise the MVM and PVM shapes at every supported blowup, including synthetic MVM heights
/// below the And8 table. These cover the no-fold cases and every fixed LDR endpoint. The proven
/// estimate must be conservative and within one bit of native.
#[test]
fn deployed_shapes_are_conservative_and_track_exhaustive_search() {
    let mut cases = Vec::new();
    for log_blowup in LOG_BLOWUPS {
        let largest = log_height_max(log_blowup) as u32;
        for base in [
            vm_parameters(log_blowup, 6),
            vm_parameters(log_blowup, 7),
            vm_parameters(log_blowup, 8),
            vm_parameters(log_blowup, 9),
            vm_parameters(log_blowup, 10),
            vm_parameters(log_blowup, 11),
            vm_parameters(log_blowup, 16),
            vm_parameters(log_blowup, 20),
            vm_parameters(log_blowup, largest),
            blinded_parameters(log_blowup, 6),
            blinded_parameters(log_blowup, 7),
            blinded_parameters(log_blowup, 8),
            blinded_parameters(log_blowup, 9),
            blinded_parameters(log_blowup, 10),
            blinded_parameters(log_blowup, 11),
            blinded_parameters(log_blowup, 16),
            blinded_parameters(log_blowup, 17),
            blinded_parameters(log_blowup, largest.min(28)),
            pvm_parameters(log_blowup, 16),
            pvm_parameters(log_blowup, 20),
            pvm_parameters(log_blowup, largest),
        ] {
            for queries in 0..=150 {
                for (query_pow, deep_pow, folding_pow) in
                    [(0, 0, 0), (31, 0, 0), (0, 31, 0), (0, 0, 31), (31, 31, 31), (17, 12, 4)]
                {
                    let mut parameters = base;
                    parameters.protocol_params.num_queries = queries;
                    parameters.protocol_params.grinding.query = query_pow;
                    parameters.protocol_params.grinding.deep = deep_pow;
                    parameters.protocol_params.grinding.folding =
                        FoldingGrinding::uniform(folding_pow as u8);
                    cases.push(parameters);
                }
            }
        }
    }
    for (parameters, actual) in cases.iter().zip(run_estimator(PROVEN, &cases)) {
        let native = u64::from(parameters.proven_security_level());
        let exhaustive = exhaustive_level(parameters);
        assert!(actual <= native, "overstated native {native}: actual {actual}, {parameters:?}");
        assert!(native - actual <= 1, "lost native {native}: actual {actual}, {parameters:?}");
        assert!(
            actual <= exhaustive,
            "overstated exhaustive {exhaustive}: {actual}, {parameters:?}"
        );
        assert!(
            exhaustive - actual <= 1,
            "missed exhaustive {exhaustive}: {actual}, {parameters:?}"
        );
    }
}

/// One raw term needs no batching in ordinary proofs. Blinded proofs add one mask term,
/// even at the upper limit of 8192 raw terms.
#[test]
fn deep_term_count_boundaries_remain_conservative() {
    let mut cases = Vec::new();
    for log_blowup in LOG_BLOWUPS {
        let largest = log_height_max(log_blowup) as u32;
        for (base, terms) in [
            (vm_parameters(log_blowup, 6), 1),
            (vm_parameters(log_blowup, 7), 1),
            (vm_parameters(log_blowup, 8), 1),
            (vm_parameters(log_blowup, largest), 1),
            (blinded_parameters(log_blowup, 6), 1),
            (blinded_parameters(log_blowup, 8), 1),
            (blinded_parameters(log_blowup, largest.min(28)), 8192),
        ] {
            for degree in [0, 1, 7, 8, 9] {
                let mut parameters = base;
                parameters.air_shape.num_composed_constraints = 1;
                parameters.air_shape.max_constraint_degree = degree;
                parameters.air_shape.num_quotient_chunks =
                    degree.saturating_sub(1).max(1).next_power_of_two();
                parameters.air_shape.num_deep_terms = Some(terms);
                parameters.air_shape.lookup = Some(security::LookupShape {
                    fractions_per_row: 1,
                    max_message_width: 255,
                });
                parameters.num_lookup_boundary_terms = 0;
                parameters.protocol_params.num_queries = 67;
                parameters.protocol_params.grinding.query = 12;
                parameters.protocol_params.grinding.deep = 0;
                parameters.protocol_params.grinding.folding = FoldingGrinding::uniform(0);
                cases.push(parameters);
            }
        }
    }
    for (parameters, actual) in cases.iter().zip(run_estimator(PROVEN, &cases)) {
        assert!(actual <= u64::from(parameters.proven_security_level()), "{parameters:?}");
        let exhaustive = exhaustive_level(parameters);
        assert!(actual <= exhaustive && exhaustive - actual <= 1, "{parameters:?}");
    }
}

/// The largest accepted lookup coefficient and boundary correction leave the least room for
/// the list-scaled lookup round, and the list grows with the log blowup. Its subtractions must
/// stay in range and remain conservative at every log blowup.
#[test]
fn list_scaled_lookup_stays_in_range_at_the_envelope_corner() {
    let cases: Vec<_> = LOG_BLOWUPS
        .flat_map(|log_blowup| {
            [6, 7, 11, log_height_max(log_blowup) as u32].map(|h| {
                let mut parameters = vm_parameters(log_blowup, h);
                parameters.air_shape.lookup = Some(security::LookupShape {
                    fractions_per_row: 1,
                    max_message_width: 65534,
                });
                parameters.num_lookup_boundary_terms = 4096;
                parameters
            })
        })
        .collect();
    for (parameters, actual) in cases.iter().zip(run_estimator(PROVEN, &cases)) {
        assert!(actual <= u64::from(parameters.proven_security_level()), "{parameters:?}");
        let exhaustive = exhaustive_level(parameters);
        assert!(actual <= exhaustive && exhaustive - actual <= 1, "{parameters:?}");
    }
}

/// Exercise each grinding site at every log blowup. Explicit schedules include later folds with
/// less grinding than earlier ones. The transcript binds all eleven entries, but only active
/// folds earn credit.
#[test]
fn grinding_schedules_match_native_estimates() {
    let schedules: [[u8; 11]; 5] = [
        [31, 0, 31, 31, 31, 31, 31, 31, 31, 31, 31],
        [31, 31, 31, 31, 31, 31, 31, 31, 31, 31, 0],
        [31, 29, 27, 25, 23, 21, 19, 17, 15, 13, 11],
        [0; 11],
        [12, 7, 31, 3, 18, 0, 25, 9, 30, 1, 16],
    ];
    let mut cases = Vec::new();
    let bases = LOG_BLOWUPS.flat_map(|log_blowup| {
        let largest = log_height_max(log_blowup) as u32;
        [
            vm_parameters(log_blowup, 8),
            vm_parameters(log_blowup, 10),
            vm_parameters(log_blowup, 16),
            vm_parameters(log_blowup, largest),
            blinded_parameters(log_blowup, 8),
            blinded_parameters(log_blowup, 16),
            blinded_parameters(log_blowup, largest.min(28)),
            pvm_parameters(log_blowup, 16),
            pvm_parameters(log_blowup, largest),
        ]
    });
    for base in bases {
        let folds = [FoldingGrinding::uniform(0), FoldingGrinding::uniform(31)]
            .into_iter()
            .chain(schedules.iter().map(|entries| FoldingGrinding::per_round(entries).unwrap()));
        for folding_grinding in folds {
            // With less composition than OOD grinding and the lookup round at its cap, the
            // composition round binds.
            for (auxiliary, composition, ood) in [
                (0, 0, 0),
                (31, 0, 0),
                (0, 31, 0),
                (0, 0, 31),
                (31, 0, 31),
                (31, 31, 31),
                (17, 12, 5),
            ] {
                // With 41 queries and full query and DEEP grinding, UDR is query-bound and the
                // LDR queries meet the fold bound at small m, so a later fold with little grinding
                // sets the level.
                for (queries, query_pow, deep_pow) in
                    [(7, 0, 0), (27, 17, 12), (41, 31, 31), (150, 31, 31)]
                {
                    let mut parameters = base;
                    let protocol = &mut parameters.protocol_params;
                    protocol.grinding.auxiliary = auxiliary;
                    protocol.grinding.composition = composition;
                    protocol.grinding.ood = ood;
                    protocol.num_queries = queries;
                    protocol.grinding.query = query_pow;
                    protocol.grinding.deep = deep_pow;
                    protocol.grinding.folding = folding_grinding;
                    cases.push(parameters);
                }
            }
        }
    }

    let (conjectured, proven) = run_both_estimators(&cases);
    for ((parameters, conjectured), proven) in cases.iter().zip(conjectured).zip(proven) {
        assert_matches_native(parameters, conjectured, proven, "schedule case");
    }

    // At log height 10 and log blowup 3, the second fold acts on a layer of log height 8.
    // Without grinding it contributes 123 - 3 - 8 = 112 bits, below every round of the
    // uniform 31-bit schedule.
    let mut later_low = vm_parameters(PRESET_LOG_BLOWUP, 10);
    let protocol = &mut later_low.protocol_params;
    (
        protocol.grinding.auxiliary,
        protocol.grinding.composition,
        protocol.grinding.ood,
    ) = (31, 31, 31);
    (protocol.num_queries, protocol.grinding.query, protocol.grinding.deep) = (150, 31, 31);
    let mut uniform = later_low;
    later_low.protocol_params.grinding.folding = FoldingGrinding::per_round(&[31, 0]).unwrap();
    uniform.protocol_params.grinding.folding = FoldingGrinding::uniform(31);
    let pair = [later_low, uniform];
    let (conjectured, proven) = run_both_estimators(&pair);
    assert_eq!([conjectured[0], proven[0]], [112, 112], "later low-difficulty fold");
    assert_eq!(u64::from(later_low.proven_security_level()), 112);
    assert!(conjectured[1] > 112 && proven[1] > 112, "uniform: {conjectured:?}, {proven:?}");
}

// LINE SWEEPS
// ================================================================================================

/// Native security parameters for an AIR shape and the lowest descriptor height tested.
struct Relation {
    name: &'static str,
    parameters: fn(u64, u32) -> security::ProofSecurityParameters,
    log_height_min: u64,
}

impl Relation {
    /// The descriptor heights tested at `log_blowup`.
    fn heights(&self, log_blowup: u64) -> core::ops::RangeInclusive<u64> {
        self.log_height_min..=log_height_max(log_blowup)
    }

    /// The relation's native security parameters at `log_blowup` and `height`.
    fn parameters(&self, log_blowup: u64, height: u64) -> security::ProofSecurityParameters {
        (self.parameters)(log_blowup, height as u32)
    }
}

const RELATIONS: [Relation; 2] = [
    Relation {
        name: "MVM",
        parameters: vm_parameters,
        // Include synthetic descriptors below the fixed And8 height.
        log_height_min: ESTIMATOR_LOG_HEIGHT_MIN,
    },
    Relation {
        name: "PVM",
        parameters: pvm_parameters,
        log_height_min: PVM_LOG_HEIGHT_MIN,
    },
];

/// One proof parameter that a line sweep moves through its whole range.
#[derive(Clone, Copy, Debug)]
enum Swept {
    Queries,
    QueryPow,
    DeepPow,
    AuxiliaryPow,
    CompositionPow,
    OodPow,
    /// The single difficulty of a uniform schedule.
    UniformFold,
    /// One entry of an explicit schedule.
    Fold(usize),
}

impl Swept {
    /// The number of values the parameter takes, starting at zero.
    fn values(self) -> u64 {
        match self {
            Self::Queries => NUM_QUERIES_MAX + 1,
            _ => POW_BITS_MAX + 1,
        }
    }

    fn set(self, protocol: &mut security::ProtocolParams, value: u32) {
        match self {
            Self::Queries => protocol.num_queries = value,
            Self::QueryPow => protocol.grinding.query = value as u8,
            Self::DeepPow => protocol.grinding.deep = value as u8,
            Self::AuxiliaryPow => protocol.grinding.auxiliary = value as u8,
            Self::CompositionPow => protocol.grinding.composition = value as u8,
            Self::OodPow => protocol.grinding.ood = value as u8,
            Self::UniformFold => protocol.grinding.folding = FoldingGrinding::uniform(value as u8),
            Self::Fold(index) => {
                let mut entries = protocol
                    .grinding
                    .folding
                    .per_round_bits()
                    .expect("an entry is swept in an explicit schedule")
                    .to_vec();
                entries[index] = value as u8;
                protocol.grinding.folding = FoldingGrinding::per_round(&entries).unwrap();
            },
        }
    }
}

/// The base points of [`line_sweeps_match_native_estimates`] at `log_blowup`: a relation's
/// deployed preset (`None`), and the upper corner of the parameter space with a uniform and with
/// an explicit schedule.
fn base_points(log_blowup: u64) -> [Option<ProtocolParams>; 3] {
    let maximum = POW_BITS_MAX as u8;
    let mut corner = ProtocolParams {
        log_blowup: log_blowup as u8,
        num_queries: NUM_QUERIES_MAX as u32,
        grinding: GrindingSchedule {
            auxiliary: maximum,
            composition: maximum,
            ood: maximum,
            deep: maximum,
            folding: FoldingGrinding::uniform(maximum),
            query: maximum,
        },
        ..ProtocolParams::from_pcs(&config::pcs_params(), &config::grinding())
    };
    let uniform = corner;
    corner.grinding.folding = FoldingGrinding::per_round(&[maximum; 11]).unwrap();
    [None, Some(uniform), Some(corner)]
}

/// Moves one proof parameter at a time through its whole range at each tested descriptor height,
/// starting from one base point for the selected AIR shape and log blowup.
///
/// A line crosses every boundary along its axis: the values at which the swept round starts or
/// stops binding, reaches a cap, or changes the list-decoding optimum. At every cell the
/// conjectured estimator must equal the native one, and the proven estimator must stay
/// conservative and within one bit of native. Neither estimate may decrease along a line.
///
/// A schedule entry past a proof's folds earns no credit, so both estimates must stay constant
/// along its line.
#[rstest::rstest]
fn line_sweeps_match_native_estimates(
    #[values(0, 1)] relation_index: usize,
    #[values(0, 1, 2)] point_index: usize,
    #[values(3, 4, 5, 6)] log_blowup: u64,
) {
    let relation = &RELATIONS[relation_index];
    let point = &base_points(log_blowup)[point_index];
    let base = |height: u64| {
        let mut parameters = relation.parameters(log_blowup, height);
        if let Some(point) = point {
            parameters.protocol_params = *point;
        }
        parameters
    };
    let relation_heights = relation.heights(log_blowup);
    let schedule_len = base(*relation_heights.start())
        .protocol_params
        .grinding
        .folding
        .per_round_bits()
        .map(<[u8]>::len);
    let mut lines = vec![
        Swept::Queries,
        Swept::QueryPow,
        Swept::DeepPow,
        Swept::AuxiliaryPow,
        Swept::CompositionPow,
        Swept::OodPow,
    ];
    match schedule_len {
        None => lines.push(Swept::UniformFold),
        Some(len) => lines.extend((0..len).map(Swept::Fold)),
    }

    let first_height = *relation_heights.start();
    let heights = relation_heights.end() - first_height + 1;
    for swept in lines {
        let cell = |height: u64, value: u64| {
            let mut parameters = base(first_height + height);
            swept.set(&mut parameters.protocol_params, value as u32);
            parameters
        };
        let conjectured = estimator_grid(CONJECTURED, heights, swept.values(), &cell);
        let proven = estimator_grid(PROVEN, heights, swept.values(), &cell);
        let values = swept.values() as usize;
        for (line, (conjectured, proven)) in
            conjectured.chunks(values).zip(proven.chunks(values)).enumerate()
        {
            let height = first_height + line as u64;
            let folds = super::grinding::num_folds(config::pcs_params(), height as usize);
            let unused_entry = matches!(swept, Swept::Fold(index) if index >= folds);
            let mut previous = (0, 0);
            for (value, ((parameters, conjectured), (_, proven))) in
                conjectured.iter().zip(proven).enumerate()
            {
                let (conjectured, proven) = (*conjectured, *proven);
                let context = || {
                    format!(
                        "{} at log blowup {log_blowup}, height {height}, {swept:?} = {value}, \
                         from {point:?}",
                        relation.name
                    )
                };
                if unused_entry && value > 0 {
                    assert_eq!((conjectured, proven), previous, "unused entry: {}", context());
                    continue;
                }
                assert_matches_native(parameters, conjectured, proven, &context());
                assert!(
                    conjectured >= previous.0 && proven >= previous.1,
                    "an estimate decreased from {previous:?}: {}",
                    context()
                );
                previous = (conjectured, proven);
            }
        }
    }
}

// SCHEDULE LENGTHS AND THE COMPOSITION ROUND
// ================================================================================================

/// An explicit schedule must list every fold of its proof, and may list more.
///
/// Compare both estimators with native at the exact fold count and, when space permits, with
/// one extra entry. Both must reject a schedule one entry short.
#[test]
fn explicit_schedules_are_graded_at_the_fold_count_and_rejected_below_it() {
    // Distinct difficulties, so that dropping or misplacing an entry changes the level.
    const ENTRIES: [u8; 11] = [12, 7, 31, 3, 18, 0, 25, 9, 30, 1, 16];
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    for log_blowup in LOG_BLOWUPS {
        let corner = base_points(log_blowup)[1].expect("the uniform corner");
        for relation in &RELATIONS {
            for height in relation.heights(log_blowup) {
                let folds = super::grinding::num_folds(config::pcs_params(), height as usize);
                let with_entries = |len: usize| {
                    let mut parameters = relation.parameters(log_blowup, height);
                    parameters.protocol_params = corner;
                    parameters.protocol_params.grinding.folding =
                        FoldingGrinding::per_round(&ENTRIES[..len]).unwrap();
                    parameters
                };
                accepted.push(with_entries(folds));
                if folds < ENTRIES.len() {
                    accepted.push(with_entries(folds + 1));
                }
                if folds > 0 {
                    rejected.push(with_entries(folds - 1));
                }
            }
        }
    }

    let (conjectured, proven) = run_both_estimators(&accepted);
    for ((parameters, conjectured), proven) in accepted.iter().zip(conjectured).zip(proven) {
        assert_matches_native(parameters, conjectured, proven, "covering schedule");
    }
    for parameters in &rejected {
        for estimator in [CONJECTURED, PROVEN] {
            let source =
                format!("use miden::core::stark::security\nbegin exec.security::{estimator} end");
            let test = build_test!(source.as_str(), &descriptor(parameters));
            expect_assert_error_code_from_msg!(test, "FRI schedule does not cover every fold");
        }
    }
}

/// The proven estimator computes the composition round only where it can bind: with less
/// composition than OOD grinding, or with more than eight composed constraints per trace row.
///
/// Sweep both difficulties at each test height for each AIR shape. Repeat the sweep on synthetic
/// descriptors with constraint counts just below, at and just above eight per row.
/// The other rounds are at their maximum, so the composition or the
/// OOD round binds wherever it can. The conjectured estimate must equal native, and the proven
/// estimate must stay within one bit below the exhaustive reference.
#[rstest::rstest]
fn composition_round_is_graded_wherever_it_can_bind(#[values(3, 4, 5, 6)] log_blowup: u64) {
    let corner = base_points(log_blowup)[1].expect("the uniform corner");
    let at_corner = |mut parameters: security::ProofSecurityParameters| {
        parameters.protocol_params = corner;
        parameters.protocol_params.grinding.composition = 0;
        parameters.protocol_params.grinding.ood = 0;
        parameters
    };
    let mut shapes = Vec::new();
    for relation in &RELATIONS {
        for height in relation.heights(log_blowup) {
            shapes.push(at_corner(relation.parameters(log_blowup, height)));
        }
    }
    for height in ESTIMATOR_LOG_HEIGHT_MIN as u32..=10 {
        let eight_per_row = 8 << height;
        for composed in [eight_per_row - 1, eight_per_row, eight_per_row + 1] {
            if composed <= MAX_COMPOSED_CONSTRAINTS {
                let mut parameters = at_corner(vm_parameters(log_blowup, height));
                parameters.air_shape.num_composed_constraints = composed;
                shapes.push(parameters);
            }
        }
    }

    for shape in shapes {
        let cell = |composition: u64, ood: u64| {
            let mut parameters = shape;
            parameters.protocol_params.grinding.composition = composition as u8;
            parameters.protocol_params.grinding.ood = ood as u8;
            parameters
        };
        let pairs = POW_BITS_MAX + 1;
        let conjectured = estimator_grid(CONJECTURED, pairs, pairs, &cell);
        let proven = estimator_grid(PROVEN, pairs, pairs, &cell);
        for ((parameters, conjectured), (_, proven)) in conjectured.iter().zip(&proven) {
            assert_eq!(
                *conjectured,
                u64::from(parameters.conjectured_security_level()),
                "conjectured mismatch: {parameters:?}"
            );
            let exhaustive = exhaustive_level(parameters);
            assert!(
                *proven <= exhaustive && exhaustive - *proven <= 1,
                "exhaustive {exhaustive}: {proven}, {parameters:?}"
            );
        }
    }
}

// SYNTHETIC SHAPES
// ================================================================================================

/// The proven estimate never exceeds the conjectured one, also where the native proven report
/// does.
///
/// With a single DEEP term the native proven report has no batching round, while the conjectured
/// report still grades the DEEP round. Without DEEP grinding and with every other difficulty at
/// its maximum, the DEEP round sets the conjectured level and the native proven level lies above
/// it. The proven estimator then returns the conjectured level.
#[test]
fn proven_estimate_is_capped_at_the_conjectured_level() {
    // Only the smallest log blowup admits the largest height.
    let log_blowup = *LOG_BLOWUPS.start();
    let corner = base_points(log_blowup)[1].expect("the uniform corner");
    let mut parameters = vm_parameters(log_blowup, LOG_HEIGHT_MAX as u32);
    parameters.air_shape.num_deep_terms = Some(1);
    parameters.protocol_params = corner;
    parameters.protocol_params.grinding.deep = 0;

    let conjectured = u64::from(parameters.conjectured_security_level());
    assert!(
        u64::from(parameters.proven_security_level()) > conjectured,
        "the native proven level must exceed the conjectured one for the cap to bind"
    );
    let (actual, proven) = run_both_estimators(&[parameters]);
    assert_eq!(actual, [conjectured]);
    assert_eq!(proven, [conjectured]);
}

/// Seeded descriptors over AIR shapes that neither deployed relation has: every accepted
/// constraint degree, one or more DEEP terms, and lookup coefficients across the envelope, at
/// every log blowup and at the extreme heights, query counts, and difficulties as well as between
/// them. The line sweeps cover the deployed shapes only.
///
/// The estimators accept every query count up to 150. A verifier returns at least seven, so the
/// cases below that exercise the estimator envelope only.
///
/// The conjectured estimate may be one bit below native, where the lookup slack bound borrows. The
/// proven estimate must not exceed native or the exhaustive reference.
#[test]
fn synthetic_shapes_stay_conservative() {
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    // One of `corners` half of the time, otherwise uniform over `range`.
    fn pick(rng: &mut ChaCha20Rng, corners: &[u32], range: core::ops::RangeInclusive<u32>) -> u32 {
        if rng.random_bool(0.5) {
            corners[rng.random_range(0..corners.len())]
        } else {
            rng.random_range(range)
        }
    }

    let mut rng = ChaCha20Rng::seed_from_u64(2026);
    let cases: Vec<_> = (0..1024)
        .map(|_| {
            let log_blowup = rng.random_range(LOG_BLOWUPS);
            let largest = log_height_max(log_blowup) as u32;
            let height = pick(&mut rng, &[6, 7, largest], 6..=largest);
            let mut parameters = vm_parameters(log_blowup, height);
            let degree = pick(&mut rng, &[0, 1, MAX_CONSTRAINT_DEGREE], 0..=MAX_CONSTRAINT_DEGREE);
            let air = &mut parameters.air_shape;
            air.max_constraint_degree = degree;
            air.num_quotient_chunks = degree.saturating_sub(1).max(1).next_power_of_two();
            air.num_composed_constraints =
                pick(&mut rng, &[1, MAX_COMPOSED_CONSTRAINTS], 1..=MAX_COMPOSED_CONSTRAINTS);
            air.num_deep_terms = Some(pick(&mut rng, &[1, 2, MAX_DEEP_TERMS], 1..=MAX_DEEP_TERMS));
            // A lookup coefficient (width + 2) * fractions inside 257..=65536.
            let fractions = pick(&mut rng, &[1, 4096], 1..=4096);
            let widths = 257u32.div_ceil(fractions).max(2)..=65536 / fractions;
            let width_plus_two = pick(&mut rng, &[*widths.start(), *widths.end()], widths);
            air.lookup = Some(security::LookupShape {
                fractions_per_row: fractions,
                max_message_width: width_plus_two - 2,
            });
            // A boundary correction of a few bits at most, so the lookup round stays in range.
            let boundary_terms = (u64::from(fractions) << height.min(20)).saturating_mul(4);
            parameters.num_lookup_boundary_terms =
                rng.random_range(0..=boundary_terms.min(4096) as u32);

            let bits = |rng: &mut ChaCha20Rng| pick(rng, &[0, 31], 0..=31) as u8;
            let folds = super::grinding::num_folds(config::pcs_params(), height as usize);
            let schedule = if rng.random_bool(0.5) {
                FoldingGrinding::uniform(bits(&mut rng))
            } else {
                let entries: Vec<u8> =
                    (0..rng.random_range(folds..=11)).map(|_| bits(&mut rng)).collect();
                FoldingGrinding::per_round(&entries).unwrap()
            };
            parameters.protocol_params.num_queries = pick(&mut rng, &[0, 7, 150], 0..=150);
            parameters.protocol_params.grinding = GrindingSchedule {
                query: bits(&mut rng),
                deep: bits(&mut rng),
                auxiliary: bits(&mut rng),
                composition: bits(&mut rng),
                ood: bits(&mut rng),
                folding: schedule,
            };
            parameters
        })
        .collect();

    let (conjectured, proven) = run_both_estimators(&cases);
    for ((parameters, conjectured), proven) in cases.iter().zip(conjectured).zip(proven) {
        let native = u64::from(parameters.conjectured_security_level());
        assert!(
            conjectured <= native && native - conjectured <= 1,
            "conjectured {conjectured}, native {native}: {parameters:?}"
        );
        let native = u64::from(parameters.proven_security_level());
        assert!(proven <= native, "overstated native {native}: {proven}, {parameters:?}");
        let exhaustive = exhaustive_level(parameters);
        assert!(
            proven <= exhaustive,
            "overstated exhaustive {exhaustive}: {proven}, {parameters:?}"
        );
    }
}

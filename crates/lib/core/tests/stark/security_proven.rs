//! The recursive estimator must retain the complete proven decoding bounds.

use miden_air::vm::{config, security::COMMITMENT_ALIGNMENT};
use miden_core::proof::HashFunction;
use miden_stark::grinding::FoldingGrinding;
use miden_vm_stark::security;

use super::security::{CONJECTURED, PROVEN, descriptor, estimator_grid};
use crate::support::security::{
    LOG_HEIGHT_MAX, MVM_LOG_HEIGHT_MIN, NUM_QUERIES_MAX, POW_BITS_MAX, PVM_LOG_HEIGHT_MIN,
    ProofParameters,
};

/// The estimator's bound on the number of composed constraints.
const MAX_COMPOSED_CONSTRAINTS: u32 = 8192;

fn vm_parameters(height: u32) -> security::ProofSecurityParameters {
    security::proof_security_parameters(
        &config::pcs_params(),
        &config::grinding(),
        height,
        0,
        COMMITMENT_ALIGNMENT,
        HashFunction::Eidos,
    )
}

fn blinded_parameters(height: u32) -> security::ProofSecurityParameters {
    security::ProofSecurityParameters {
        protocol_params: miden_stark::security::protocol_params(
            &config::zk_pcs_params(),
            &config::grinding(),
        ),
        ..vm_parameters(height)
    }
}

/// The deployed preset is list-decoding limited. Reusing the conjectured estimator or selecting
/// only unique decoding would respectively overstate or lose this 57-bit bound.
#[test]
fn deployed_preset_selects_the_complete_list_decoding_bound() {
    let parameters = vm_parameters(20);
    assert_eq!(parameters.proven_security_level(), 57);
    assert_eq!(run_estimators(&[parameters]), [57]);
}

fn pvm_parameters(height: u32) -> security::ProofSecurityParameters {
    miden_precompiles_stark::setup::security::proof_security_parameters(
        &miden_air::precompiles::policy::precompile_pcs_params(),
        &miden_air::precompiles::policy::precompile_grinding(),
        height,
        COMMITMENT_ALIGNMENT,
        HashFunction::Eidos,
    )
}

/// Batch calls into one execution so the matrix checks arithmetic and search boundaries without
/// recompiling a separate VM program at every cell. Every descriptor comes from a native builder.
fn run_estimators(parameters: &[security::ProofSecurityParameters]) -> Vec<u64> {
    run_estimators_with(PROVEN, parameters, 3_000)
}

/// Runs `estimator` on every descriptor and checks that the slowest call stays below `budget`
/// cycles.
fn run_estimators_with(
    estimator: &str,
    parameters: &[security::ProofSecurityParameters],
    budget: u64,
) -> Vec<u64> {
    // Limit each program to stay within the assembler's block size. Collect every cycle count
    // before checking the budget so a regression reports the worst case, not the first one.
    let results: Vec<_> = parameters
        .chunks(256)
        .flat_map(|chunk| run_estimator_batch(estimator, chunk))
        .collect();
    let (index, &(_, peak)) = results
        .iter()
        .enumerate()
        .max_by_key(|(_, (_, cycles))| cycles)
        .expect("the matrix must contain cases");
    println!(
        "{estimator} peak: {peak} cycles for {:?}",
        parameters[index]
    );
    assert!(
        peak < budget,
        "estimation took {peak} cycles: {:?}",
        parameters[index]
    );
    results.into_iter().map(|(level, _)| level).collect()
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
        .expect("proven estimator matrix execution failed");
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
    assert_eq!(
        conjectured, native,
        "conjectured mismatch, {context}: {parameters:?}"
    );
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
    let height = (1u64 << h) as f64;
    let n = air.num_deep_terms.unwrap() + u32::from(protocol.mode.is_blinded());
    let domain = 8.0 * height;
    let dimension = if protocol.mode.is_blinded() {
        9.0 * height / 8.0
    } else {
        height
    };
    let expanded = dimension + 2.0;
    let cap = i64::from(parameters.conjectured_security_level()) * ONE;
    let batch_pow = i64::from(protocol.deep_pow_bits) * ONE;
    let query_pow = i64::from(protocol.query_pow_bits) * ONE;
    let queries = i64::from(protocol.num_queries);
    // Each active fold's layer log height and difficulty.
    let folds: Vec<(f64, i64)> = (0..super::grinding::num_folds(config::pcs_params(), h as usize))
        .map(|fold| {
            let bits = protocol
                .folding_grinding
                .bits(fold)
                .expect("the schedule covers its folds");
            (f64::from(h) - 2.0 * fold as f64, bits as i64 * ONE)
        })
        .collect();
    // The descriptor has no quotient-chunk count; the recursive estimator allows all eight.
    let degree = f64::from(air.max_constraint_degree.max(1));
    let factor = (degree * (expanded - 1.0) + height - 1.0).max(8.0 * height + expanded - 1.0);
    let composition = 125 * ONE + i64::from(protocol.composition_pow_bits) * ONE
        - upper_log(f64::from(air.num_composed_constraints));
    let ood = 125 * ONE + i64::from(protocol.ood_pow_bits) * ONE - upper_log(factor);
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

    // Unique decoding. A fold on a layer of 2^h' rows errs with probability 3(2^(h'+3)+1)/2^125.
    let alpha_udr = (1.0 + expanded / domain) / 2.0;
    let mut best = query_pow - queries * upper_log(alpha_udr);
    if n > 1 {
        best =
            best.min(125 * ONE + batch_pow - i64::from(h + 3) * ONE - upper_log(f64::from(n - 1)));
    }
    for &(layer, fold_pow) in &folds {
        best = best.min(125 * ONE + fold_pow - upper_log(3.0 * (2f64.powf(layer + 3.0) + 1.0)));
    }
    best = best.min(base).min(cap);

    // List decoding with list parameter m. A layer of 2^h' rows loses `line_count(h', 2m+1)`.
    let line_count = |layer: f64, u: f64| {
        ((2.0 * layer + 6.0 + 3.0 * u.log2() - (2f64.powf(layer) - 1.0).log2()) * ONE as f64).ceil()
            as i64
    };
    let rate = if protocol.mode.is_blinded() {
        expanded / domain
    } else {
        height / domain
    };
    for m in 3..=1000.min((1usize << h) / 2) {
        let u = (2 * m + 1) as f64;
        let list = upper_log(u) + ONE / 2;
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

/// Exercise both relations through their maximum log heights (29 for ordinary proofs,
/// 28 for blinded proofs). Synthetic heights 6 through 11 cover zero folds and the small
/// list-decoding search intervals.
#[test]
fn deployed_shapes_are_conservative_and_track_exhaustive_search() {
    let mut cases = Vec::new();
    for base in [
        vm_parameters(6),
        vm_parameters(7),
        vm_parameters(8),
        vm_parameters(9),
        vm_parameters(10),
        vm_parameters(11),
        vm_parameters(16),
        vm_parameters(20),
        vm_parameters(29),
        blinded_parameters(6),
        blinded_parameters(7),
        blinded_parameters(8),
        blinded_parameters(9),
        blinded_parameters(10),
        blinded_parameters(11),
        blinded_parameters(16),
        blinded_parameters(17),
        blinded_parameters(28),
        pvm_parameters(16),
        pvm_parameters(20),
        pvm_parameters(29),
    ] {
        for queries in 0..=150 {
            for (query_pow, deep_pow, folding_pow) in [
                (0, 0, 0),
                (31, 0, 0),
                (0, 31, 0),
                (0, 0, 31),
                (31, 31, 31),
                (17, 12, 4),
            ] {
                let mut parameters = base;
                parameters.protocol_params.num_queries = queries;
                parameters.protocol_params.query_pow_bits = query_pow;
                parameters.protocol_params.deep_pow_bits = deep_pow;
                parameters.protocol_params.folding_grinding =
                    FoldingGrinding::uniform(folding_pow as u8);
                cases.push(parameters);
            }
        }
    }
    for (parameters, actual) in cases.iter().zip(run_estimators(&cases)) {
        let native = u64::from(parameters.proven_security_level());
        let exhaustive = exhaustive_level(parameters);
        assert!(
            actual <= native,
            "overstated native {native}: actual {actual}, {parameters:?}"
        );
        assert!(
            native - actual <= 1,
            "lost native {native}: actual {actual}, {parameters:?}"
        );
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
    for (base, terms) in [
        (vm_parameters(6), 1),
        (vm_parameters(7), 1),
        (vm_parameters(8), 1),
        (vm_parameters(29), 1),
        (blinded_parameters(6), 1),
        (blinded_parameters(8), 1),
        (blinded_parameters(28), 8192),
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
            parameters.protocol_params.query_pow_bits = 12;
            parameters.protocol_params.deep_pow_bits = 0;
            parameters.protocol_params.folding_grinding = FoldingGrinding::uniform(0);
            cases.push(parameters);
        }
    }
    for (parameters, actual) in cases.iter().zip(run_estimators(&cases)) {
        assert!(
            actual <= u64::from(parameters.proven_security_level()),
            "{parameters:?}"
        );
        let exhaustive = exhaustive_level(parameters);
        assert!(
            actual <= exhaustive && exhaustive - actual <= 1,
            "{parameters:?}"
        );
    }
}

/// The largest accepted lookup coefficient and boundary correction leave the least room for
/// the list-scaled lookup round. Its subtractions must stay in range and remain conservative.
#[test]
fn list_scaled_lookup_stays_in_range_at_the_envelope_corner() {
    let cases: Vec<_> = [6, 7, 11, 29]
        .into_iter()
        .map(|h| {
            let mut parameters = vm_parameters(h);
            parameters.air_shape.lookup = Some(security::LookupShape {
                fractions_per_row: 1,
                max_message_width: 65534,
            });
            parameters.num_lookup_boundary_terms = 4096;
            parameters
        })
        .collect();
    for (parameters, actual) in cases.iter().zip(run_estimators(&cases)) {
        assert!(
            actual <= u64::from(parameters.proven_security_level()),
            "{parameters:?}"
        );
        let exhaustive = exhaustive_level(parameters);
        assert!(
            actual <= exhaustive && exhaustive - actual <= 1,
            "{parameters:?}"
        );
    }
}

/// Grinding at every site and explicit FRI schedules, including later folds with less grinding
/// than earlier ones. Each schedule lists eleven entries, which covers every accepted height; the
/// entries past a proof's folds are bound but earn no credit. The conjectured estimator must match
/// native exactly, and the proven estimator must stay conservative and within one bit of native.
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
    for base in [
        vm_parameters(8),
        vm_parameters(10),
        vm_parameters(16),
        vm_parameters(29),
        blinded_parameters(8),
        blinded_parameters(16),
        blinded_parameters(28),
        pvm_parameters(16),
        pvm_parameters(29),
    ] {
        let folds = [FoldingGrinding::uniform(0), FoldingGrinding::uniform(31)]
            .into_iter()
            .chain(
                schedules
                    .iter()
                    .map(|entries| FoldingGrinding::per_round(entries).unwrap()),
            );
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
                    protocol.lookup_pow_bits = auxiliary;
                    protocol.composition_pow_bits = composition;
                    protocol.ood_pow_bits = ood;
                    protocol.num_queries = queries;
                    protocol.query_pow_bits = query_pow;
                    protocol.deep_pow_bits = deep_pow;
                    protocol.folding_grinding = folding_grinding;
                    cases.push(parameters);
                }
            }
        }
    }

    // Each estimator grades every active fold of an explicit schedule, up to eleven of them.
    let conjectured = run_estimators_with(CONJECTURED, &cases, 1_500);
    let proven = run_estimators_with(PROVEN, &cases, 4_500);
    for ((parameters, conjectured), proven) in cases.iter().zip(conjectured).zip(proven) {
        assert_matches_native(parameters, conjectured, proven, "schedule case");
    }

    // A later fold with less grinding than the first lowers both estimates. At height 10 the
    // second fold folds a layer of height 8, so without grinding its round is 120 - 8 = 112 bits,
    // below every round of the uniform 31-bit schedule.
    let mut later_low = vm_parameters(10);
    let protocol = &mut later_low.protocol_params;
    (
        protocol.lookup_pow_bits,
        protocol.composition_pow_bits,
        protocol.ood_pow_bits,
    ) = (31, 31, 31);
    (
        protocol.num_queries,
        protocol.query_pow_bits,
        protocol.deep_pow_bits,
    ) = (150, 31, 31);
    let mut uniform = later_low;
    later_low.protocol_params.folding_grinding = FoldingGrinding::per_round(&[31, 0]).unwrap();
    uniform.protocol_params.folding_grinding = FoldingGrinding::uniform(31);
    let pair = [later_low, uniform];
    let conjectured = run_estimators_with(CONJECTURED, &pair, 1_500);
    let proven = run_estimators_with(PROVEN, &pair, 4_500);
    assert_eq!(
        [conjectured[0], proven[0]],
        [112, 112],
        "later low-difficulty fold"
    );
    assert_eq!(u64::from(later_low.proven_security_level()), 112);
    assert!(
        conjectured[1] > 112 && proven[1] > 112,
        "uniform: {conjectured:?}, {proven:?}"
    );
}

// LINE SWEEPS
// ================================================================================================

/// A deployed relation: its native security parameters at a height, and its accepted heights.
struct Relation {
    name: &'static str,
    parameters: fn(u32) -> security::ProofSecurityParameters,
    heights: core::ops::RangeInclusive<u64>,
}

const RELATIONS: [Relation; 2] = [
    Relation {
        name: "MVM",
        parameters: vm_parameters,
        heights: MVM_LOG_HEIGHT_MIN..=LOG_HEIGHT_MAX,
    },
    Relation {
        name: "PVM",
        parameters: pvm_parameters,
        heights: PVM_LOG_HEIGHT_MIN..=LOG_HEIGHT_MAX,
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
            Self::QueryPow => protocol.query_pow_bits = value,
            Self::DeepPow => protocol.deep_pow_bits = value,
            Self::AuxiliaryPow => protocol.lookup_pow_bits = value,
            Self::CompositionPow => protocol.composition_pow_bits = value,
            Self::OodPow => protocol.ood_pow_bits = value,
            Self::UniformFold => protocol.folding_grinding = FoldingGrinding::uniform(value as u8),
            Self::Fold(index) => {
                let mut entries = protocol
                    .folding_grinding
                    .per_round_bits()
                    .expect("an entry is swept in an explicit schedule")
                    .to_vec();
                entries[index] = value as u8;
                protocol.folding_grinding = FoldingGrinding::per_round(&entries).unwrap();
            }
        }
    }
}

/// The base points of [`line_sweeps_match_native_estimates`]: a relation's deployed preset
/// (`None`), and the upper corner of the parameter space with a uniform and with an explicit
/// schedule.
fn base_points() -> [Option<ProofParameters>; 3] {
    let maximum = POW_BITS_MAX as u32;
    let corner = ProofParameters {
        num_queries: NUM_QUERIES_MAX as u32,
        query_pow_bits: maximum,
        deep_pow_bits: maximum,
        auxiliary_pow_bits: maximum,
        composition_pow_bits: maximum,
        ood_pow_bits: maximum,
        folds: FoldingGrinding::uniform(maximum as u8),
    };
    [
        None,
        Some(corner),
        Some(ProofParameters {
            folds: FoldingGrinding::per_round(&[maximum as u8; 11]).unwrap(),
            ..corner
        }),
    ]
}

/// Moves one proof parameter at a time through its whole range, at every accepted height of a
/// deployed relation, starting from one base point.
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
) {
    let relation = &RELATIONS[relation_index];
    let point = &base_points()[point_index];
    let base = |height: u64| {
        let mut parameters = (relation.parameters)(height as u32);
        if let Some(point) = point {
            point.apply(&mut parameters.protocol_params);
        }
        parameters
    };
    let schedule_len = base(*relation.heights.start())
        .protocol_params
        .folding_grinding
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

    let first_height = *relation.heights.start();
    let heights = relation.heights.end() - first_height + 1;
    for swept in lines {
        let cell = |height: u64, value: u64| {
            let mut parameters = base(first_height + height);
            swept.set(&mut parameters.protocol_params, value as u32);
            parameters
        };
        let conjectured = estimator_grid(CONJECTURED, heights, swept.values(), &cell);
        let proven = estimator_grid(PROVEN, heights, swept.values(), &cell);
        let values = swept.values() as usize;
        for (line, (conjectured, proven)) in conjectured
            .chunks(values)
            .zip(proven.chunks(values))
            .enumerate()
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
                        "{} at height {height}, {swept:?} = {value}, from {point:?}",
                        relation.name
                    )
                };
                if unused_entry && value > 0 {
                    assert_eq!(
                        (conjectured, proven),
                        previous,
                        "unused entry: {}",
                        context()
                    );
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
/// At every accepted height of both relations, a schedule with exactly as many entries as the
/// proof has folds, and one with one entry more, must be graded as natively. A schedule with one
/// entry fewer must be rejected by both estimators.
#[test]
fn explicit_schedules_are_graded_at_the_fold_count_and_rejected_below_it() {
    // Distinct difficulties, so that dropping or misplacing an entry changes the level.
    const ENTRIES: [u8; 11] = [12, 7, 31, 3, 18, 0, 25, 9, 30, 1, 16];
    let corner = base_points()[1].expect("the uniform corner");
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    for relation in &RELATIONS {
        for height in relation.heights.clone() {
            let folds = super::grinding::num_folds(config::pcs_params(), height as usize);
            let with_entries = |len: usize| {
                let mut parameters = (relation.parameters)(height as u32);
                corner.apply(&mut parameters.protocol_params);
                parameters.protocol_params.folding_grinding =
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

    let conjectured = run_estimators_with(CONJECTURED, &accepted, 1_500);
    let proven = run_estimators_with(PROVEN, &accepted, 4_500);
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
/// This checks that rule over its whole domain. Every pair of the two difficulties is graded at
/// every accepted height of both relations, and again with the constraint count just below, at,
/// and just above eight per row. The other rounds are at their maximum, so the composition or the
/// OOD round binds wherever it can. The conjectured estimate must equal native, and the proven
/// estimate must stay within one bit below the exhaustive reference.
#[test]
fn composition_round_is_graded_wherever_it_can_bind() {
    let corner = base_points()[1].expect("the uniform corner");
    let at_corner = |mut parameters: security::ProofSecurityParameters| {
        corner.apply(&mut parameters.protocol_params);
        parameters.protocol_params.composition_pow_bits = 0;
        parameters.protocol_params.ood_pow_bits = 0;
        parameters
    };
    let mut shapes = Vec::new();
    for relation in &RELATIONS {
        for height in relation.heights.clone() {
            shapes.push(at_corner((relation.parameters)(height as u32)));
        }
    }
    for height in MVM_LOG_HEIGHT_MIN as u32..=10 {
        let eight_per_row = 8 << height;
        for composed in [eight_per_row - 1, eight_per_row, eight_per_row + 1] {
            if composed <= MAX_COMPOSED_CONSTRAINTS {
                let mut parameters = at_corner(vm_parameters(height));
                parameters.air_shape.num_composed_constraints = composed;
                shapes.push(parameters);
            }
        }
    }

    for shape in shapes {
        let cell = |composition: u64, ood: u64| {
            let mut parameters = shape;
            parameters.protocol_params.composition_pow_bits = composition as u32;
            parameters.protocol_params.ood_pow_bits = ood as u32;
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
    let corner = base_points()[1].expect("the uniform corner");
    let mut parameters = vm_parameters(LOG_HEIGHT_MAX as u32);
    parameters.air_shape.num_deep_terms = Some(1);
    ProofParameters {
        deep_pow_bits: 0,
        ..corner
    }
    .apply(&mut parameters.protocol_params);

    let conjectured = u64::from(parameters.conjectured_security_level());
    assert!(
        u64::from(parameters.proven_security_level()) > conjectured,
        "the native proven level must exceed the conjectured one for the cap to bind"
    );
    assert_eq!(
        run_estimators_with(CONJECTURED, &[parameters], 1_500),
        [conjectured]
    );
    assert_eq!(run_estimators(&[parameters]), [conjectured]);
}

/// Seeded descriptors over AIR shapes that neither deployed relation has: every accepted
/// constraint degree, one or more DEEP terms, and lookup coefficients across the envelope, at the
/// extreme heights, query counts, and difficulties as well as between them. The line sweeps cover
/// the deployed shapes only.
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
    let cases: Vec<_> = (0..512)
        .map(|_| {
            let height = pick(&mut rng, &[6, 7, 29], 6..=29);
            let mut parameters = vm_parameters(height);
            let degree = pick(&mut rng, &[0, 1, 9], 0..=9);
            let air = &mut parameters.air_shape;
            air.max_constraint_degree = degree;
            air.num_quotient_chunks = degree.saturating_sub(1).max(1).next_power_of_two();
            air.num_composed_constraints = pick(&mut rng, &[1, MAX_COMPOSED_CONSTRAINTS], 1..=8192);
            air.num_deep_terms = Some(pick(&mut rng, &[1, 2, 8192], 1..=8192));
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

            let bits = |rng: &mut ChaCha20Rng| pick(rng, &[0, 31], 0..=31);
            let folds = super::grinding::num_folds(config::pcs_params(), height as usize);
            let schedule = if rng.random_bool(0.5) {
                FoldingGrinding::uniform(bits(&mut rng) as u8)
            } else {
                let entries: Vec<u8> = (0..rng.random_range(folds..=11))
                    .map(|_| bits(&mut rng) as u8)
                    .collect();
                FoldingGrinding::per_round(&entries).unwrap()
            };
            ProofParameters {
                num_queries: pick(&mut rng, &[0, 7, 150], 0..=150),
                query_pow_bits: bits(&mut rng),
                deep_pow_bits: bits(&mut rng),
                auxiliary_pow_bits: bits(&mut rng),
                composition_pow_bits: bits(&mut rng),
                ood_pow_bits: bits(&mut rng),
                folds: schedule,
            }
            .apply(&mut parameters.protocol_params);
            parameters
        })
        .collect();

    let conjectured = run_estimators_with(CONJECTURED, &cases, 1_500);
    let proven = run_estimators_with(PROVEN, &cases, 4_500);
    for ((parameters, conjectured), proven) in cases.iter().zip(conjectured).zip(proven) {
        let native = u64::from(parameters.conjectured_security_level());
        assert!(
            conjectured <= native && native - conjectured <= 1,
            "conjectured {conjectured}, native {native}: {parameters:?}"
        );
        let native = u64::from(parameters.proven_security_level());
        assert!(
            proven <= native,
            "overstated native {native}: {proven}, {parameters:?}"
        );
        let exhaustive = exhaustive_level(parameters);
        assert!(
            proven <= exhaustive,
            "overstated exhaustive {exhaustive}: {proven}, {parameters:?}"
        );
    }
}

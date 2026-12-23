//! Grinding witnesses in recursive proof streams, and the witness checks shared by the MVM and
//! PVM verifier tests.

use miden_core::{Felt, mast::error_code_from_msg};
use miden_processor::{
    ExecutionError, ProcessorError, advice::AdviceError, operation::OperationError,
};
use miden_stark::{
    grinding::GrindingSchedule,
    pcs::PcsParams,
    testing::{canonical_domain, fri_final_poly_len, fri_num_rounds},
};

/// Replacement witnesses tried at one site before the test gives up.
const MAX_REPLACEMENT_CANDIDATES: u64 = 64;

/// A grinding witness in a proof stream and the difficulty its check enforces.
pub(super) struct GrindingSite {
    pub(super) name: String,
    pub(super) index: usize,
    pub(super) difficulty: usize,
    pub(super) fold: bool,
}

/// Returns the number of full FRI folds for a proof of `log_max_height`.
pub(super) fn num_folds(pcs: PcsParams, log_max_height: usize) -> usize {
    // Only the trace height determines the round count for this PCS. Use the trace domain
    // alone so the estimator can test height 2^29 on a 32-bit host, where 2^32 does not fit.
    let domain = canonical_domain::<Felt>(log_max_height.try_into().unwrap(), 0);
    fri_num_rounds(&pcs, &domain)
}

/// Returns every grinding witness of a proof stream in stream order: before the auxiliary,
/// composition, OOD, and DEEP challenges, before each active fold, and before the query positions.
///
/// `main_offset` is the position of the main-trace commitment and `aux_value_felts` the length of
/// the auxiliary values; `append_proof_payload` places the first three witnesses after them. The
/// stream ends with the DEEP witness, a commitment and a witness for each fold, the final
/// polynomial's extension coefficients, and the query witness. Count those witnesses from the end.
pub(super) fn grinding_sites(
    stream_len: usize,
    main_offset: usize,
    aux_value_felts: usize,
    log_max_height: usize,
    pcs: PcsParams,
    grinding: &GrindingSchedule,
) -> Vec<GrindingSite> {
    let auxiliary = main_offset + 4;
    let composition = auxiliary + 1 + 4 + aux_value_felts;
    let ood = composition + 1 + 4;
    let mut sites = vec![
        GrindingSite {
            name: "auxiliary".into(),
            index: auxiliary,
            difficulty: grinding.auxiliary(),
            fold: false,
        },
        GrindingSite {
            name: "composition".into(),
            index: composition,
            difficulty: grinding.composition(),
            fold: false,
        },
        GrindingSite {
            name: "OOD".into(),
            index: ood,
            difficulty: grinding.ood(),
            fold: false,
        },
    ];

    let domain = canonical_domain::<Felt>(log_max_height.try_into().unwrap(), pcs.log_blowup());
    let num_folds = fri_num_rounds(&pcs, &domain);
    let final_poly_felts = 2 * fri_final_poly_len(&pcs, &domain);
    let first_fold = stream_len - 1 - final_poly_felts - 5 * num_folds;
    sites.push(GrindingSite {
        name: "DEEP".into(),
        index: first_fold - 1,
        difficulty: grinding.pcs().deep(),
        fold: false,
    });
    for fold in 0..num_folds {
        sites.push(GrindingSite {
            name: format!("fold {fold}"),
            index: first_fold + 5 * fold + 4,
            difficulty: grinding
                .pcs()
                .folding()
                .bits(fold)
                .expect("the schedule covers every fold"),
            fold: true,
        });
    }
    sites.push(GrindingSite {
        name: "query".into(),
        index: stream_len - 1,
        difficulty: grinding.pcs().query(),
        fold: false,
    });
    sites
}

/// Requires each grinding witness to be rejected by its own check.
///
/// Checks of one kind share an assertion code, so a rejection of the full stream alone could
/// come from a later check on the changed transcript. Each site is therefore tested on the stream
/// cut immediately after its witness, where no later check can run. With the original witness,
/// execution passes the site's check and reaches advice exhaustion. A replacement that fails
/// the site's assertion on that prefix was rejected by the site's check, and the full stream must
/// reject it the same way. At zero difficulty the check requires a zero witness.
///
/// The query witness ends the stream, so its prefix is the whole stream: the original witness
/// must verify, and a replacement that passes the check is skipped.
pub(super) fn assert_grinding_witnesses_are_checked(
    stream: &[u64],
    sites: &[GrindingSite],
    verify: impl Fn(Vec<u64>) -> Result<(), ExecutionError>,
) {
    for site in sites {
        let check = match (site.fold, site.difficulty) {
            (true, 0) => {
                "FRI folding proof-of-work nonce must be zero when grinding factor is zero"
            },
            (true, _) => "per-round FRI folding grinding check failed",
            (false, 0) => "proof-of-work nonce must be zero when grinding factor is zero",
            (false, _) => "proof-of-work check failed",
        };
        let witness = stream[site.index];
        let with_witness = |value: u64, len: usize| {
            let mut changed = stream[..len].to_vec();
            changed[site.index] = value;
            verify(changed)
        };
        let prefix = site.index + 1;
        let whole_stream = prefix == stream.len();

        let original = with_witness(witness, prefix);
        assert!(
            if whole_stream {
                original.is_ok()
            } else {
                exhausts_advice(&original)
            },
            "the original {} witness must pass its check on the cut stream: {original:?}",
            site.name
        );

        let mut replacement = None;
        for delta in 1..=MAX_REPLACEMENT_CANDIDATES {
            let candidate = witness ^ delta;
            let result = with_witness(candidate, prefix);
            if fails_with(&result, check) {
                replacement = Some(candidate);
                break;
            }
            assert!(
                whole_stream || exhausts_advice(&result),
                "a changed {} witness failed before reaching its check: {result:?}",
                site.name
            );
        }
        let replacement = replacement.unwrap_or_else(|| {
            panic!("no changed {} witness failed its grinding check on the cut stream", site.name)
        });

        let full = with_witness(replacement, stream.len());
        assert!(
            fails_with(&full, check),
            "the full stream must reject the changed {} witness at its check: {full:?}",
            site.name
        );
    }
}

fn fails_with(result: &Result<(), ExecutionError>, message: &str) -> bool {
    matches!(
        result.as_ref().map_err(ExecutionError::kind),
        Err(ProcessorError::Operation(OperationError::FailedAssertion { err_code, .. }))
            if *err_code == error_code_from_msg(message)
    )
}

fn exhausts_advice(result: &Result<(), ExecutionError>) -> bool {
    matches!(
        result.as_ref().map_err(ExecutionError::kind),
        Err(ProcessorError::Advice(AdviceError::StackReadFailed))
    )
}

#[test]
fn both_request_adapters_preserve_the_schedule_length_error() {
    use miden_precompiles_stark::recursive::PvmRecursiveVerifierInputsError;
    use miden_stark::{
        grinding::{FoldingGrinding, PcsGrinding},
        recursive::advice::packed_proof_parameters,
    };
    use miden_vm_stark::recursive::RecursiveVerifierInputsError;

    let folds = FoldingGrinding::per_round(&[0; 63]).unwrap();
    let grinding = GrindingSchedule::from_pcs(PcsGrinding::new(0, folds, 0).unwrap());
    let error =
        packed_proof_parameters(&miden_air::vm::config::pcs_params(), &grinding).unwrap_err();
    assert_eq!(RecursiveVerifierInputsError::from(error).to_string(), error.to_string());
    assert_eq!(PvmRecursiveVerifierInputsError::from(error).to_string(), error.to_string());
}

//! Grinding witnesses in recursive proof streams, and the witness checks shared by the MVM and
//! PVM verifier tests.

use miden_core::{
    Felt,
    field::{Field, QuadFelt},
    mast::error_code_from_msg,
};
use miden_crypto::hash::eidos::MidenEidosChallenger;
use miden_processor::{
    ExecutionError, ProcessorError, advice::AdviceError, operation::OperationError,
};
use miden_stark::{
    grinding::GrindingSchedule,
    pcs::PcsParams,
    testing::{Coset, canonical_domain, fri_final_poly_len, fri_num_rounds},
};
use p3_challenger::{CanObserve, FieldChallenger, GrindingChallenger};

/// A grinding witness in a proof stream and the difficulty its check enforces.
pub(super) struct GrindingSite {
    name: String,
    index: usize,
    pub(super) difficulty: usize,
    pub(super) fold: bool,
    replacement: u64,
}

/// Returns the number of full FRI folds for a proof of `log_max_height`.
pub(super) fn num_folds(pcs: PcsParams, log_max_height: usize) -> usize {
    // Only the trace height determines the round count for this PCS. Use the trace domain
    // alone so the estimator can test height 2^29 on a 32-bit host, where 2^32 does not fit.
    let domain = canonical_domain::<Felt>(log_max_height.try_into().unwrap(), 0);
    fri_num_rounds(&pcs, &domain)
}

/// Replay an ordinary proof from the native challenger after it has absorbed the statement
/// and trace heights. Select the replacement at each site before running the MASM verifier.
pub(super) fn grinding_sites(
    stream: &[u64],
    mut challenger: MidenEidosChallenger,
    main_offset: usize,
    aux_value_felts: usize,
    log_max_height: usize,
    pcs: PcsParams,
    grinding: &GrindingSchedule,
) -> Vec<GrindingSite> {
    let domain = canonical_domain::<Felt>(log_max_height.try_into().unwrap(), pcs.log_blowup());
    let num_folds = fri_num_rounds(&pcs, &domain);
    let final_poly_felts = 2 * fri_final_poly_len(&pcs, &domain);
    // Each fold contributes a four-felt commitment and one witness before the final
    // polynomial and the query witness.
    let first_fold = stream.len() - 1 - final_poly_felts - 5 * num_folds;
    let mut sites = Vec::new();
    let mut site = |name: &str, fold, index: usize, difficulty, coin: &mut MidenEidosChallenger| {
        let original = Felt::new_unchecked(stream[index]);
        let replacement = if difficulty == 0 {
            assert_eq!(original, Felt::ZERO);
            1
        } else {
            let replacement = witness_at_boundary(coin, difficulty);
            assert!(coin.check_witness(difficulty, original), "{name} witness");
            replacement.as_canonical_u64()
        };
        sites.push(GrindingSite {
            name: name.into(),
            fold,
            index,
            difficulty,
            replacement,
        });
    };

    let values: Vec<_> = stream.iter().copied().map(Felt::new_unchecked).collect();
    let auxiliary = main_offset + 4;
    let composition = auxiliary + 1 + 4 + aux_value_felts;
    let ood = composition + 1 + 4;
    challenger.observe_slice(&values[main_offset..auxiliary]);
    site("auxiliary", false, auxiliary, grinding.auxiliary(), &mut challenger);
    let _: [QuadFelt; 2] = std::array::from_fn(|_| challenger.sample_algebra_element());

    challenger.observe_slice(&values[auxiliary + 1..composition]);
    site("composition", false, composition, grinding.composition(), &mut challenger);
    let _: [QuadFelt; 2] = std::array::from_fn(|_| challenger.sample_algebra_element());

    challenger.observe_slice(&values[composition + 1..ood]);
    site("OOD", false, ood, grinding.ood(), &mut challenger);
    loop {
        let z: QuadFelt = challenger.sample_algebra_element();
        if !z.is_zero() && !domain.trace_subgroup().contains(z) && !domain.lde_coset().contains(z) {
            break;
        }
    }

    // Advice carries the two coordinates of the DEEP column challenge ahead of the OOD
    // evaluations. Only the evaluations enter the transcript.
    challenger.observe_slice(&values[ood + 3..first_fold - 1]);
    site("DEEP", false, first_fold - 1, grinding.pcs().deep(), &mut challenger);
    let _: [QuadFelt; 2] = std::array::from_fn(|_| challenger.sample_algebra_element());
    for fold in 0..num_folds {
        let start = first_fold + 5 * fold;
        challenger.observe_slice(&values[start..start + 4]);
        let bits = grinding.pcs().folding().bits(fold).unwrap();
        site(&format!("fold {fold}"), true, start + 4, bits, &mut challenger);
        let _: QuadFelt = challenger.sample_algebra_element();
    }
    let query = values.len() - 1;
    challenger.observe_slice(&values[query - final_poly_felts..query]);
    site("query", false, query, grinding.pcs().query(), &mut challenger);
    sites
}

/// A witness that passes at one bit below the required difficulty and fails at the
/// required difficulty. Both checks start from the same native transcript state.
pub(super) fn witness_at_boundary(
    challenger: &(impl GrindingChallenger<Witness = Felt> + Clone),
    bits: usize,
) -> Felt {
    (0..1 << 22)
        .map(Felt::from_u32)
        .find(|&w| {
            challenger.clone().check_witness(bits - 1, w)
                && !challenger.clone().check_witness(bits, w)
        })
        .expect("a witness at the requested bit boundary")
}

/// Stop after each witness so that a later check with the same error code cannot mask a
/// missing check. The original must reach advice exhaustion and the replacement must fail
/// at that site on both streams. The query witness already ends the full stream.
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

        let cut = with_witness(site.replacement, prefix);
        assert!(fails_with(&cut, check), "cut stream, {}: {cut:?}", site.name);
        if !whole_stream {
            let full = with_witness(site.replacement, stream.len());
            assert!(fails_with(&full, check), "full stream, {}: {full:?}", site.name);
        }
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

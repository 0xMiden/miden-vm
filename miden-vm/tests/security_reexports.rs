use miden_vm::{
    DecodingRegime, FiniteSecurityReport, ProofSecurityParameters, ProvenSecurityReport,
    RegimeReport, SecurityEstimateError, SecurityReport, SecurityTerm,
};

#[test]
fn security_types_are_available_through_the_vm_crate() {
    let _: Option<ProofSecurityParameters> = None;
    let _: Option<ProvenSecurityReport> = None;
    let _: Option<FiniteSecurityReport> = None;
    let _: Option<RegimeReport> = None;
    let _: Option<SecurityTerm> = None;
    let _: Option<DecodingRegime> = None;
    let _: Option<SecurityEstimateError> = None;
    let _: Option<SecurityReport> = None;
}

#[test]
fn serialized_proven_terms_express_fractional_bits() {
    let term = SecurityTerm {
        label: "low-degree-test",
        bits: 96 * 65536 - 1,
    };
    assert_eq!(
        serde_json::to_value(term).unwrap(),
        serde_json::json!({"label": "low-degree-test", "bits": 96.0 - 1.0 / 65536.0})
    );
}

#[test]
fn security_estimator_roots_are_available_through_the_vm_crate() {
    assert_eq!(
        miden_vm::finite_security_estimator_root(),
        miden_core_lib::CoreLibrary::default().finite_security_estimator_root(),
    );
    assert_eq!(
        miden_vm::proven_security_estimator_root(),
        miden_core_lib::CoreLibrary::default().proven_security_estimator_root(),
    );
}

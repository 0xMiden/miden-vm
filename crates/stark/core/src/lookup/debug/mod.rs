//! Validation support for the LogUp lookup-argument API.

pub mod validation;

pub use validation::{
    LookupDegreeReport, ValidateLayout, ValidateLookupAir, ValidationBuilder, ValidationError,
    validate,
};

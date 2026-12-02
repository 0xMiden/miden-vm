// Copyright (c) Facebook, Inc. and its affiliates.
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::String,
    sync::Arc,
    vec::Vec,
};
use core::mem::size_of;

/// Deserializes a wincode schema and rejects trailing bytes.
///
/// Unlike `wincode::config::deserialize_exact`, this accepts schema adapters whose decoded type
/// differs from the schema type.
pub fn deserialize_schema_exact<'de, T, C>(
    mut bytes: &'de [u8],
    _config: C,
) -> wincode::ReadResult<T::Dst>
where
    T: wincode::SchemaRead<'de, C>,
    C: wincode::config::Config,
{
    use wincode::io::Reader as _;

    let value = T::get(bytes.by_ref())?;
    if bytes.is_empty() {
        Ok(value)
    } else {
        Err(wincode::error::trailing_bytes())
    }
}

#[cfg(test)]
mod wincode_tests {
    use serde_wincode::SerdeCompat;

    use super::deserialize_schema_exact;

    #[test]
    fn exact_deserialization_rejects_trailing_bytes() {
        let config = wincode::config::Configuration::default();
        let mut bytes =
            <SerdeCompat<u8> as wincode::config::Serialize<_>>::serialize(&7, config).unwrap();

        assert_eq!(deserialize_schema_exact::<SerdeCompat<u8>, _>(&bytes, config).unwrap(), 7);

        bytes.push(0);
        assert!(matches!(
            deserialize_schema_exact::<SerdeCompat<u8>, _>(&bytes, config),
            Err(wincode::error::ReadError::TrailingBytes)
        ));
    }
}

// ERROR
// ================================================================================================

/// Defines errors which can occur during deserialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeserializationError {
    /// Indicates that the deserialization failed because of insufficient data.
    UnexpectedEOF,
    /// Indicates that the deserialization failed because the value was not valid.
    InvalidValue(String),
    /// Indicates that deserialization failed for an unknown reason.
    UnknownError(String),
}

impl core::error::Error for DeserializationError {}

impl core::fmt::Display for DeserializationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnexpectedEOF => write!(f, "unexpected end of file"),
            Self::InvalidValue(msg) => write!(f, "invalid value: {msg}"),
            Self::UnknownError(msg) => write!(f, "unknown error: {msg}"),
        }
    }
}

mod byte_reader;
#[cfg(feature = "std")]
pub use byte_reader::ReadAdapter;
pub use byte_reader::{BudgetedReader, ByteReader, ReadManyIter, SliceReader};

mod byte_writer;
pub use byte_writer::ByteWriter;

#[cfg(feature = "std")]
mod file;
#[cfg(feature = "std")]
pub use file::read_file_bounded;

// BOUNDED LENGTH HELPERS
// ================================================================================================

/// Reads and validates a serialized length before it is used for allocation.
///
/// `label` names the collection being read and is only used to build the error message.
/// `min_element_size` is the minimum number of bytes one element occupies once serialized.
///
/// # Errors
/// Returns an error if the length cannot be read, or if it fails the checks described in
/// [`validate_bounded_len`].
pub fn read_bounded_len<R: ByteReader>(
    source: &mut R,
    label: &str,
    min_element_size: usize,
) -> Result<usize, DeserializationError> {
    let len = source.read_usize()?;
    validate_bounded_len(source, label, len, min_element_size)?;
    Ok(len)
}

/// Validates that a serialized length fits both the reader budget and remaining input.
///
/// This guards against malicious length prefixes that would otherwise cause a compact payload
/// to be amplified into a large allocation.
///
/// # Errors
/// Returns [`DeserializationError::InvalidValue`] if:
/// * `len` exceeds the number of elements the reader's remaining budget allows.
/// * `len * min_element_size` overflows.
/// * The source does not hold `len * min_element_size` more bytes.
pub fn validate_bounded_len<R: ByteReader>(
    source: &R,
    label: &str,
    len: usize,
    min_element_size: usize,
) -> Result<(), DeserializationError> {
    let max_len = source.max_alloc(min_element_size);
    if len > max_len {
        return Err(DeserializationError::InvalidValue(format!(
            "{label} count {len} exceeds budget {max_len}"
        )));
    }

    let min_bytes = len.checked_mul(min_element_size).ok_or_else(|| {
        DeserializationError::InvalidValue(format!(
            "{label} count {len} overflows minimum serialized size {min_element_size}"
        ))
    })?;
    source.check_eor(min_bytes).map_err(|err| match err {
        DeserializationError::UnexpectedEOF => DeserializationError::InvalidValue(format!(
            "{label} count {len} exceeds remaining input"
        )),
        err => err,
    })
}

// SERIALIZABLE TRAIT
// ================================================================================================

/// Defines how to serialize `Self` into bytes.
pub trait Serializable {
    // REQUIRED METHODS
    // --------------------------------------------------------------------------------------------
    /// Serializes `self` into bytes and writes these bytes into the `target`.
    fn write_into<W: ByteWriter>(&self, target: &mut W);

    // PROVIDED METHODS
    // --------------------------------------------------------------------------------------------

    /// Serializes `self` into a vector of bytes.
    fn to_bytes(&self) -> Vec<u8> {
        let mut result = Vec::with_capacity(self.get_size_hint());
        self.write_into(&mut result);
        result
    }

    /// Returns an estimate of how many bytes are needed to represent self.
    ///
    /// The default implementation returns zero.
    fn get_size_hint(&self) -> usize {
        0
    }
}

impl<T: Serializable> Serializable for &T {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        (*self).write_into(target)
    }

    fn get_size_hint(&self) -> usize {
        (*self).get_size_hint()
    }
}

impl Serializable for () {
    fn write_into<W: ByteWriter>(&self, _target: &mut W) {}

    fn get_size_hint(&self) -> usize {
        0
    }
}

impl<T1> Serializable for (T1,)
where
    T1: Serializable,
{
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        self.0.write_into(target);
    }

    fn get_size_hint(&self) -> usize {
        self.0.get_size_hint()
    }
}

impl<T1, T2> Serializable for (T1, T2)
where
    T1: Serializable,
    T2: Serializable,
{
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        self.0.write_into(target);
        self.1.write_into(target);
    }

    // Size hints sum the in-memory sizes of the value's parts; the total cannot exceed the value's own in-memory size, so it cannot overflow `usize`.
    #[allow(clippy::arithmetic_side_effects)]
    fn get_size_hint(&self) -> usize {
        self.0.get_size_hint() + self.1.get_size_hint()
    }
}

impl<T1, T2, T3> Serializable for (T1, T2, T3)
where
    T1: Serializable,
    T2: Serializable,
    T3: Serializable,
{
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        self.0.write_into(target);
        self.1.write_into(target);
        self.2.write_into(target);
    }

    // Size hints sum the in-memory sizes of the value's parts; the total cannot exceed the value's own in-memory size, so it cannot overflow `usize`.
    #[allow(clippy::arithmetic_side_effects)]
    fn get_size_hint(&self) -> usize {
        self.0.get_size_hint() + self.1.get_size_hint() + self.2.get_size_hint()
    }
}

impl<T1, T2, T3, T4> Serializable for (T1, T2, T3, T4)
where
    T1: Serializable,
    T2: Serializable,
    T3: Serializable,
    T4: Serializable,
{
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        self.0.write_into(target);
        self.1.write_into(target);
        self.2.write_into(target);
        self.3.write_into(target);
    }

    // Size hints sum the in-memory sizes of the value's parts; the total cannot exceed the value's own in-memory size, so it cannot overflow `usize`.
    #[allow(clippy::arithmetic_side_effects)]
    fn get_size_hint(&self) -> usize {
        self.0.get_size_hint()
            + self.1.get_size_hint()
            + self.2.get_size_hint()
            + self.3.get_size_hint()
    }
}

impl<T1, T2, T3, T4, T5> Serializable for (T1, T2, T3, T4, T5)
where
    T1: Serializable,
    T2: Serializable,
    T3: Serializable,
    T4: Serializable,
    T5: Serializable,
{
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        self.0.write_into(target);
        self.1.write_into(target);
        self.2.write_into(target);
        self.3.write_into(target);
        self.4.write_into(target);
    }

    // Size hints sum the in-memory sizes of the value's parts; the total cannot exceed the value's own in-memory size, so it cannot overflow `usize`.
    #[allow(clippy::arithmetic_side_effects)]
    fn get_size_hint(&self) -> usize {
        self.0.get_size_hint()
            + self.1.get_size_hint()
            + self.2.get_size_hint()
            + self.3.get_size_hint()
            + self.4.get_size_hint()
    }
}

impl<T1, T2, T3, T4, T5, T6> Serializable for (T1, T2, T3, T4, T5, T6)
where
    T1: Serializable,
    T2: Serializable,
    T3: Serializable,
    T4: Serializable,
    T5: Serializable,
    T6: Serializable,
{
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        self.0.write_into(target);
        self.1.write_into(target);
        self.2.write_into(target);
        self.3.write_into(target);
        self.4.write_into(target);
        self.5.write_into(target);
    }

    // Size hints sum the in-memory sizes of the value's parts; the total cannot exceed the value's own in-memory size, so it cannot overflow `usize`.
    #[allow(clippy::arithmetic_side_effects)]
    fn get_size_hint(&self) -> usize {
        self.0.get_size_hint()
            + self.1.get_size_hint()
            + self.2.get_size_hint()
            + self.3.get_size_hint()
            + self.4.get_size_hint()
            + self.5.get_size_hint()
    }
}

impl Serializable for u8 {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_u8(*self);
    }

    fn get_size_hint(&self) -> usize {
        size_of::<u8>()
    }
}

impl Serializable for u16 {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_u16(*self);
    }

    fn get_size_hint(&self) -> usize {
        size_of::<u16>()
    }
}

impl Serializable for u32 {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_u32(*self);
    }

    fn get_size_hint(&self) -> usize {
        size_of::<u32>()
    }
}

impl Serializable for u64 {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_u64(*self);
    }

    fn get_size_hint(&self) -> usize {
        size_of::<u64>()
    }
}

impl Serializable for u128 {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_u128(*self);
    }

    fn get_size_hint(&self) -> usize {
        size_of::<u128>()
    }
}

impl Serializable for usize {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_usize(*self)
    }

    fn get_size_hint(&self) -> usize {
        byte_writer::usize_encoded_len(*self as u64)
    }
}

impl<T: Serializable> Serializable for Option<T> {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        match self {
            Some(v) => {
                target.write_bool(true);
                v.write_into(target);
            },
            None => target.write_bool(false),
        }
    }

    // Size hints sum the in-memory sizes of the value's parts; the total cannot exceed the value's own in-memory size, so it cannot overflow `usize`.
    #[allow(clippy::arithmetic_side_effects)]
    fn get_size_hint(&self) -> usize {
        size_of::<bool>() + self.as_ref().map(Serializable::get_size_hint).unwrap_or(0)
    }
}

impl<T: Serializable, const C: usize> Serializable for [T; C] {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_many(self)
    }

    // Size hints sum the in-memory sizes of the value's parts; the total cannot exceed the value's own in-memory size, so it cannot overflow `usize`.
    #[allow(clippy::arithmetic_side_effects)]
    fn get_size_hint(&self) -> usize {
        let mut size = 0;
        for item in self {
            size += item.get_size_hint();
        }
        size
    }
}

impl<T: Serializable> Serializable for [T] {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_usize(self.len());
        for element in self.iter() {
            element.write_into(target);
        }
    }

    // Size hints sum the in-memory sizes of the value's parts; the total cannot exceed the value's own in-memory size, so it cannot overflow `usize`.
    #[allow(clippy::arithmetic_side_effects)]
    fn get_size_hint(&self) -> usize {
        let mut size = self.len().get_size_hint();
        for element in self {
            size += element.get_size_hint();
        }
        size
    }
}

impl<T: Serializable> Serializable for Vec<T> {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_usize(self.len());
        target.write_many(self);
    }

    // Size hints sum the in-memory sizes of the value's parts; the total cannot exceed the value's own in-memory size, so it cannot overflow `usize`.
    #[allow(clippy::arithmetic_side_effects)]
    fn get_size_hint(&self) -> usize {
        let mut size = self.len().get_size_hint();
        for item in self {
            size += item.get_size_hint();
        }
        size
    }
}

impl<K: Serializable, V: Serializable> Serializable for BTreeMap<K, V> {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_usize(self.len());
        target.write_many(self);
    }

    // Size hints sum the in-memory sizes of the value's parts; the total cannot exceed the value's own in-memory size, so it cannot overflow `usize`.
    #[allow(clippy::arithmetic_side_effects)]
    fn get_size_hint(&self) -> usize {
        let mut size = self.len().get_size_hint();
        for item in self {
            size += item.get_size_hint();
        }
        size
    }
}

impl<T: Serializable> Serializable for BTreeSet<T> {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_usize(self.len());
        target.write_many(self);
    }

    // Size hints sum the in-memory sizes of the value's parts; the total cannot exceed the value's own in-memory size, so it cannot overflow `usize`.
    #[allow(clippy::arithmetic_side_effects)]
    fn get_size_hint(&self) -> usize {
        let mut size = self.len().get_size_hint();
        for item in self {
            size += item.get_size_hint();
        }
        size
    }
}

impl Serializable for str {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_usize(self.len());
        target.write_many(self.as_bytes());
    }

    // Size hints sum the in-memory sizes of the value's parts; the total cannot exceed the value's own in-memory size, so it cannot overflow `usize`.
    #[allow(clippy::arithmetic_side_effects)]
    fn get_size_hint(&self) -> usize {
        self.len().get_size_hint() + self.len()
    }
}

impl Serializable for String {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        self.as_str().write_into(target);
    }

    fn get_size_hint(&self) -> usize {
        self.as_str().get_size_hint()
    }
}

impl Serializable for Arc<str> {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        self.as_ref().write_into(target);
    }

    fn get_size_hint(&self) -> usize {
        self.as_ref().get_size_hint()
    }
}

// DESERIALIZABLE
// ================================================================================================

/// Defines how to deserialize `Self` from bytes.
pub trait Deserializable: Sized {
    // REQUIRED METHODS
    // --------------------------------------------------------------------------------------------

    /// Reads a sequence of bytes from the provided `source`, attempts to deserialize these bytes
    /// into `Self`, and returns the result.
    ///
    /// # Errors
    /// Returns an error if:
    /// * The `source` does not contain enough bytes to deserialize `Self`.
    /// * Bytes read from the `source` do not represent a valid value for `Self`.
    #[track_caller]
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError>;

    /// Returns the minimum serialized size for one instance of this type.
    ///
    /// This is used by [`ByteReader::max_alloc`] to estimate how many elements can be
    /// deserialized from the remaining budget, preventing denial-of-service attacks from
    /// malicious length prefixes.
    ///
    /// The default implementation returns `size_of::<Self>()`, which is conservative: it may
    /// reject valid input for types where the serialized size is smaller than the in-memory
    /// size (e.g., structs with computed/cached fields that aren't serialized).
    ///
    /// Override this method for types where the serialized representation is smaller than
    /// the in-memory representation to allow more elements to be deserialized.
    fn min_serialized_size() -> usize {
        size_of::<Self>()
    }

    // PROVIDED METHODS
    // --------------------------------------------------------------------------------------------

    /// Attempts to deserialize the provided `bytes` into `Self` and returns the result.
    ///
    /// # Errors
    /// Returns an error if:
    /// * The `bytes` do not contain enough information to deserialize `Self`.
    /// * The `bytes` do not represent a valid value for `Self`.
    ///
    /// Note: if `bytes` contains more data than needed to deserialize `self`, no error is
    /// returned.
    ///
    /// # Security
    /// This method is for trusted input. It does not bound allocations or reject trailing bytes.
    /// Use [`Deserializable::read_from_bytes_with_budget`] for attacker-controlled bytes.
    #[track_caller]
    fn read_from_bytes(bytes: &[u8]) -> Result<Self, DeserializationError> {
        Self::read_from(&mut SliceReader::new(bytes))
    }

    /// Deserializes `Self` from bytes with a byte budget limit.
    ///
    /// This is the recommended method for deserializing untrusted input. The budget limits
    /// how many bytes can be consumed during deserialization, preventing denial-of-service
    /// attacks that exploit length fields to cause huge allocations.
    ///
    /// # Errors
    /// Returns an error if:
    /// * The budget is exhausted before deserialization completes.
    /// * The `bytes` do not contain enough information to deserialize `Self`.
    /// * The `bytes` do not represent a valid value for `Self`.
    #[track_caller]
    fn read_from_bytes_with_budget(
        bytes: &[u8],
        budget: usize,
    ) -> Result<Self, DeserializationError> {
        Self::read_from(&mut BudgetedReader::new(SliceReader::new(bytes), budget))
    }
}

impl Deserializable for () {
    fn read_from<R: ByteReader>(_source: &mut R) -> Result<Self, DeserializationError> {
        Ok(())
    }
}

impl<T1> Deserializable for (T1,)
where
    T1: Deserializable,
{
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let v1 = T1::read_from(source)?;
        Ok((v1,))
    }

    fn min_serialized_size() -> usize {
        T1::min_serialized_size()
    }
}

impl<T1, T2> Deserializable for (T1, T2)
where
    T1: Deserializable,
    T2: Deserializable,
{
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let v1 = T1::read_from(source)?;
        let v2 = T2::read_from(source)?;
        Ok((v1, v2))
    }

    fn min_serialized_size() -> usize {
        T1::min_serialized_size().saturating_add(T2::min_serialized_size())
    }
}

impl<T1, T2, T3> Deserializable for (T1, T2, T3)
where
    T1: Deserializable,
    T2: Deserializable,
    T3: Deserializable,
{
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let v1 = T1::read_from(source)?;
        let v2 = T2::read_from(source)?;
        let v3 = T3::read_from(source)?;
        Ok((v1, v2, v3))
    }

    fn min_serialized_size() -> usize {
        T1::min_serialized_size()
            .saturating_add(T2::min_serialized_size())
            .saturating_add(T3::min_serialized_size())
    }
}

impl<T1, T2, T3, T4> Deserializable for (T1, T2, T3, T4)
where
    T1: Deserializable,
    T2: Deserializable,
    T3: Deserializable,
    T4: Deserializable,
{
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let v1 = T1::read_from(source)?;
        let v2 = T2::read_from(source)?;
        let v3 = T3::read_from(source)?;
        let v4 = T4::read_from(source)?;
        Ok((v1, v2, v3, v4))
    }

    fn min_serialized_size() -> usize {
        T1::min_serialized_size()
            .saturating_add(T2::min_serialized_size())
            .saturating_add(T3::min_serialized_size())
            .saturating_add(T4::min_serialized_size())
    }
}

impl<T1, T2, T3, T4, T5> Deserializable for (T1, T2, T3, T4, T5)
where
    T1: Deserializable,
    T2: Deserializable,
    T3: Deserializable,
    T4: Deserializable,
    T5: Deserializable,
{
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let v1 = T1::read_from(source)?;
        let v2 = T2::read_from(source)?;
        let v3 = T3::read_from(source)?;
        let v4 = T4::read_from(source)?;
        let v5 = T5::read_from(source)?;
        Ok((v1, v2, v3, v4, v5))
    }

    fn min_serialized_size() -> usize {
        T1::min_serialized_size()
            .saturating_add(T2::min_serialized_size())
            .saturating_add(T3::min_serialized_size())
            .saturating_add(T4::min_serialized_size())
            .saturating_add(T5::min_serialized_size())
    }
}

impl<T1, T2, T3, T4, T5, T6> Deserializable for (T1, T2, T3, T4, T5, T6)
where
    T1: Deserializable,
    T2: Deserializable,
    T3: Deserializable,
    T4: Deserializable,
    T5: Deserializable,
    T6: Deserializable,
{
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let v1 = T1::read_from(source)?;
        let v2 = T2::read_from(source)?;
        let v3 = T3::read_from(source)?;
        let v4 = T4::read_from(source)?;
        let v5 = T5::read_from(source)?;
        let v6 = T6::read_from(source)?;
        Ok((v1, v2, v3, v4, v5, v6))
    }

    fn min_serialized_size() -> usize {
        T1::min_serialized_size()
            .saturating_add(T2::min_serialized_size())
            .saturating_add(T3::min_serialized_size())
            .saturating_add(T4::min_serialized_size())
            .saturating_add(T5::min_serialized_size())
            .saturating_add(T6::min_serialized_size())
    }
}

impl Deserializable for u8 {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        source.read_u8()
    }
}

impl Deserializable for u16 {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        source.read_u16()
    }
}

impl Deserializable for u32 {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        source.read_u32()
    }
}

impl Deserializable for u64 {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        source.read_u64()
    }
}

impl Deserializable for u128 {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        source.read_u128()
    }
}

impl Deserializable for usize {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        source.read_usize()
    }

    fn min_serialized_size() -> usize {
        1 // vint64 encoding: minimum 1 byte for values 0-127
    }
}

impl<T: Deserializable> Deserializable for Option<T> {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        if source.read_bool()? {
            Ok(Some(T::read_from(source)?))
        } else {
            Ok(None)
        }
    }

    /// Returns 1 (just the bool discriminator).
    ///
    /// The `Some` variant would be `1 + T::min_serialized_size()`, but we use the minimum
    /// to allow more elements through the early check.
    fn min_serialized_size() -> usize {
        1
    }
}

impl<T: Deserializable, const C: usize> Deserializable for [T; C] {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let data: Vec<T> = source.read_many_iter(C)?.collect::<Result<_, _>>()?;

        // The iterator yields exactly C elements (or fails early), so this always succeeds
        Ok(data.try_into().unwrap_or_else(|v: Vec<T>| {
            panic!("Expected a Vec of length {} but it was {}", C, v.len())
        }))
    }

    fn min_serialized_size() -> usize {
        C.saturating_mul(T::min_serialized_size())
    }
}

impl<T: Deserializable> Deserializable for Vec<T> {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let len = source.read_usize()?;
        source.read_many_iter(len)?.collect()
    }

    /// Returns 1 (the minimum vint length prefix size).
    ///
    /// The actual serialized size depends on the number of elements, which we don't know
    /// at the point this is called. Using the minimum allows more elements through the
    /// early check; budget enforcement during actual reads provides the real protection.
    fn min_serialized_size() -> usize {
        1
    }
}

impl<T: Serializable> Serializable for VecDeque<T> {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_usize(self.len());
        for item in self {
            item.write_into(target);
        }
    }

    // Size hints sum the in-memory sizes of the value's parts; the total cannot exceed the value's own in-memory size, so it cannot overflow `usize`.
    #[allow(clippy::arithmetic_side_effects)]
    fn get_size_hint(&self) -> usize {
        let mut size = self.len().get_size_hint();
        for item in self {
            size += item.get_size_hint();
        }
        size
    }
}

impl<T: Deserializable> Deserializable for VecDeque<T> {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let len = source.read_usize()?;
        source.read_many_iter(len)?.collect()
    }

    /// Returns 1 (the minimum vint length prefix size).
    ///
    /// See the note on the `Vec` impl above: budget enforcement during the actual reads provides
    /// the real protection against oversized length prefixes.
    fn min_serialized_size() -> usize {
        1
    }
}

impl<K: Deserializable + Ord, V: Deserializable> Deserializable for BTreeMap<K, V> {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let len = source.read_usize()?;
        let mut map = BTreeMap::new();
        for entry in source.read_many_iter(len)? {
            let (key, value) = entry?;
            if map.insert(key, value).is_some() {
                return Err(DeserializationError::InvalidValue(String::from(
                    "duplicate key in BTreeMap encoding",
                )));
            }
        }
        Ok(map)
    }

    fn min_serialized_size() -> usize {
        1 // minimum vint length prefix
    }
}

impl<T: Deserializable + Ord> Deserializable for BTreeSet<T> {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let len = source.read_usize()?;
        let mut set = BTreeSet::new();
        for item in source.read_many_iter(len)? {
            if !set.insert(item?) {
                return Err(DeserializationError::InvalidValue(String::from(
                    "duplicate item in BTreeSet encoding",
                )));
            }
        }
        Ok(set)
    }

    fn min_serialized_size() -> usize {
        1 // minimum vint length prefix
    }
}

impl Deserializable for String {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let len = source.read_usize()?;
        let data: Vec<u8> = source.read_many_iter(len)?.collect::<Result<_, _>>()?;

        String::from_utf8(data).map_err(|err| DeserializationError::InvalidValue(format!("{err}")))
    }

    fn min_serialized_size() -> usize {
        1 // minimum vint length prefix
    }
}

impl Deserializable for Arc<str> {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        String::read_from(source).map(Arc::from)
    }

    fn min_serialized_size() -> usize {
        1 // minimum vint length prefix
    }
}

// PLONKY3 FIELD IMPLEMENTATIONS
// ================================================================================================

impl<F, const D: usize> Serializable for p3_field::extension::BinomialExtensionField<F, D>
where
    F: p3_field::Field + p3_field::extension::BinomiallyExtendable<D> + Serializable,
{
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        let coefficients =
            <Self as p3_field::BasedVectorSpace<F>>::as_basis_coefficients_slice(self);
        target.write_many(coefficients);
    }

    fn get_size_hint(&self) -> usize {
        <Self as p3_field::BasedVectorSpace<F>>::as_basis_coefficients_slice(self)
            .iter()
            .map(Serializable::get_size_hint)
            .sum()
    }
}

impl<F, const D: usize> Deserializable for p3_field::extension::BinomialExtensionField<F, D>
where
    F: p3_field::Field + p3_field::extension::BinomiallyExtendable<D> + Deserializable,
{
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        Ok(Self::new(<[F; D]>::read_from(source)?))
    }

    fn min_serialized_size() -> usize {
        D.saturating_mul(F::min_serialized_size())
    }
}

impl Serializable for p3_goldilocks::Goldilocks {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        use p3_field::PrimeField64;
        target.write_u64(self.as_canonical_u64());
    }

    fn get_size_hint(&self) -> usize {
        size_of::<u64>()
    }
}

impl Deserializable for p3_goldilocks::Goldilocks {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        use p3_field::integers::QuotientMap;

        let value = source.read_u64()?;
        Self::from_canonical_checked(value).ok_or_else(|| {
            DeserializationError::InvalidValue(format!(
                "value {value} is not a valid Goldilocks field element"
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::VecDeque, sync::Arc};

    use p3_field::extension::BinomialExtensionField;
    use p3_goldilocks::Goldilocks;
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn string_and_arc_str_share_encoding(random in any::<String>()) {
            for text in ["", "hello world", "héllo 🌍", random.as_str()] {
                let bytes = [String::from(text).to_bytes(), Arc::<str>::from(text).to_bytes()];
                prop_assert_eq!(&bytes[0], &bytes[1]);
                for bytes in bytes {
                    prop_assert_eq!(String::read_from_bytes(&bytes).unwrap(), text);
                    let decoded = Arc::<str>::read_from_bytes(&bytes).unwrap();
                    prop_assert_eq!(&*decoded, text);
                }
            }
        }
    }

    #[test]
    fn vec_deque_roundtrip_and_vec_compatibility() {
        let original = VecDeque::from([1u32, 2, 3]);
        let bytes = original.to_bytes();

        assert_eq!(VecDeque::<u32>::read_from_bytes(&bytes).unwrap(), original);
        assert_eq!(Vec::<u32>::read_from_bytes(&bytes).unwrap(), Vec::from([1, 2, 3]));
        assert_eq!(
            VecDeque::<u32>::read_from_bytes(&Vec::from([1u32, 2, 3]).to_bytes()).unwrap(),
            original
        );
    }

    #[test]
    fn binomial_extension_field_roundtrip() {
        let coefficients = [Goldilocks::new(1), Goldilocks::new(2)];
        let original = BinomialExtensionField::<Goldilocks, 2>::new(coefficients);
        let bytes = original.to_bytes();

        assert_eq!(bytes, coefficients.to_bytes());
        assert_eq!(
            BinomialExtensionField::<Goldilocks, 2>::read_from_bytes(&bytes).unwrap(),
            original
        );
    }

    #[test]
    fn btree_map_rejects_duplicate_keys() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&2usize.to_bytes());
        bytes.extend_from_slice(&7u8.to_bytes());
        bytes.extend_from_slice(&1u8.to_bytes());
        bytes.extend_from_slice(&7u8.to_bytes());
        bytes.extend_from_slice(&2u8.to_bytes());

        let result = BTreeMap::<u8, u8>::read_from_bytes(&bytes);

        assert!(matches!(result, Err(DeserializationError::InvalidValue(_))));
    }

    #[test]
    fn btree_set_rejects_duplicate_items() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&2usize.to_bytes());
        bytes.extend_from_slice(&7u8.to_bytes());
        bytes.extend_from_slice(&7u8.to_bytes());

        let result = BTreeSet::<u8>::read_from_bytes(&bytes);

        assert!(matches!(result, Err(DeserializationError::InvalidValue(_))));
    }

    #[test]
    fn read_bounded_len_accepts_a_length_backed_by_enough_input() {
        let mut bytes = 3usize.to_bytes();
        bytes.extend_from_slice(&[0u8; 3]);
        let mut source = SliceReader::new(&bytes);

        assert_eq!(read_bounded_len(&mut source, "elements", 1).unwrap(), 3);
    }

    #[test]
    fn read_bounded_len_rejects_a_length_exceeding_remaining_input() {
        let mut bytes = 8usize.to_bytes();
        bytes.extend_from_slice(&[0u8; 3]);
        let mut source = SliceReader::new(&bytes);

        assert!(matches!(
            read_bounded_len(&mut source, "elements", 1),
            Err(DeserializationError::InvalidValue(_))
        ));
    }

    #[test]
    fn read_bounded_len_rejects_a_length_exceeding_the_budget() {
        let mut bytes = 64usize.to_bytes();
        bytes.extend_from_slice(&[0u8; 64]);
        let mut source = BudgetedReader::new(SliceReader::new(&bytes), 16);

        assert!(matches!(
            read_bounded_len(&mut source, "elements", 1),
            Err(DeserializationError::InvalidValue(_))
        ));
    }

    #[test]
    fn validate_bounded_len_rejects_a_length_overflowing_the_element_size() {
        let source = SliceReader::new(&[]);

        assert!(matches!(
            validate_bounded_len(&source, "elements", usize::MAX, 2),
            Err(DeserializationError::InvalidValue(_))
        ));
    }

    #[test]
    fn budgeted_vec_of_one_element_tuples_accepts_exact_budget() {
        let values = Vec::<(usize,)>::from([(0,), (1,), (2,)]);
        let bytes = values.to_bytes();

        let decoded = Vec::<(usize,)>::read_from_bytes_with_budget(&bytes, bytes.len()).unwrap();

        assert_eq!(decoded, values);
    }
}

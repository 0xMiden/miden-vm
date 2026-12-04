//! Type definitions for the debug_info section.
//!
//! This module provides types for storing debug information in MASP packages,
//! enabling debuggers to provide meaningful source-level debugging experiences.
//!
//! # Overview
//!
//! The debug info section contains:
//! - **Type definitions**: Describe the types of variables (primitives, structs, arrays, etc.)
//! - **Source file paths**: Deduplicated file paths for source locations
//! - **Function metadata**: Function signatures and source locations
//!
//! # Usage
//!
//! Debuggers can use this information along with MAST debug metadata to provide source-level
//! variable inspection, stepping, and call stack visualization.

#![allow(
    clippy::empty_enums,
    reason = "zerocopy derives generate uninhabited helper types"
)]

use alloc::{sync::Arc, vec::Vec};
use core::{marker::PhantomData, num::NonZeroU32};

use miden_assembly_syntax::ast::{DebugVarInfo, DebugVarLocation, TypeExpr, types::Type};
#[cfg(all(feature = "arbitrary", test))]
use miden_core::serde::{Deserializable, Serializable};
use miden_core::{Word, mast::MastNodeId, operations::AssemblyOp};
use miden_debug_types::{
    ByteIndex, ColumnIndex, ColumnNumber, LineIndex, LineNumber, SourceSpan, Span,
};
use miden_utils_indexing::{Idx, newtype_id};

use super::{DebugInfo, FxHashMap, FxHashSet, PackageDebugInfo, SourceNodeIdMarker};

// DEBUG SOURCE GRAPH LOOKUP ERROR
// ================================================================================================

/// Error returned when a caller needs a unique source/debug occurrence but the graph cannot supply
/// one.
pub type DebugSourceGraphLookupError = SourceGraphLookupError<MastNodeId, DebugSourceNodeId>;

/// Error returned when a caller needs a unique source/debug occurrence but the graph cannot supply
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SourceGraphLookupError<Exec: Idx, Src: Idx> {
    /// A referenced source/debug occurrence is not present.
    #[error("source/debug occurrence {source_node:?} is not present")]
    MissingSourceNode { source_node: Src },
    /// Multiple source/debug roots point at the same executable MAST node.
    #[error("multiple source/debug roots point at executable MAST node {exec_node:?}")]
    AmbiguousRoot { exec_node: Exec },
}

// PACKAGE DEBUG INFO MERGE ERROR
// ================================================================================================

/// Error returned when package-owned source/debug metadata cannot be remapped after a
/// [`miden_core::mast::MastForest`] merge.
pub type PackageDebugInfoMergeError = DebugInfoMergeError<MastNodeId, DebugSourceNodeId>;

/// Error returned when the index-bearing tables of one [`DebugInfo`] cannot be remapped into
/// another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DebugInfoTableRemapError {
    /// A stable-layout optional field has an invalid discriminant.
    #[error("invalid optional field discriminant for {context}: {err}")]
    InvalidOptionField {
        context: &'static str,
        #[source]
        err: InvalidOptionalIndexError,
    },
    /// A type row refers to a string that is not present in the source string table.
    #[error(
        "debug type references string index {string_idx}, which is not present in the string table"
    )]
    MissingTypeString { string_idx: DebugStringIdx },
    /// A type row refers to a type that is not present in the source type table.
    #[error(
        "debug info references type index {type_idx:?}, which is not present in the type table"
    )]
    MissingType { type_idx: DebugTypeIdx },
    /// A file or error-message row refers to a string that is not present in the source table.
    #[error(
        "debug info references string index {string_idx}, which is not present in the string table"
    )]
    MissingSourceString { string_idx: DebugStringIdx },
    /// A location row refers to a file that is not present in the source file table.
    #[error(
        "debug info references source file index {file_idx}, which is not present in the file table"
    )]
    MissingSourceFile { file_idx: DebugFileIdx },
}

/// Error returned when package-owned source/debug metadata cannot be remapped after a
/// [`miden_core::mast::MastForest`] merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DebugInfoMergeError<Exec: Idx, Src: Idx> {
    /// A stable-layout optional field has an invalid discriminant.
    #[error(
        "debug info for forest {forest_index} has an invalid optional field discriminant for {context}: {err}"
    )]
    InvalidOptionField {
        forest_index: usize,
        context: &'static str,
        #[source]
        err: InvalidOptionalIndexError,
    },
    /// The package has source-keyed metadata rows without a source graph to define source IDs.
    #[error("debug info for forest {forest_index} has source-map rows but no source graph")]
    SourceMapWithoutGraph { forest_index: usize },
    /// A source/debug occurrence points at an execution node that was not present in the merge map.
    #[error(
        "debug info for forest {forest_index} references execution node {exec_node:?}, which is not present in the merge map"
    )]
    MissingExecNodeMapping { forest_index: usize, exec_node: Exec },
    /// A source-keyed metadata row refers to a source/debug occurrence that was not present in the
    /// corresponding source graph.
    #[error(
        "debug info for forest {forest_index} references source/debug occurrence {source_node:?}, which is not present in the source graph"
    )]
    MissingSourceNodeMapping { forest_index: usize, source_node: Src },
    /// A debug type row refers to a string index that is not present in its type string table.
    #[error(
        "debug info for forest {forest_index} references type string index {string_idx}, which is not present in the type string table"
    )]
    MissingTypeStringMapping {
        forest_index: usize,
        string_idx: DebugStringIdx,
    },
    /// A debug type or function row refers to a type index that is not present in its type table.
    #[error(
        "debug info for forest {forest_index} references type index {type_idx:?}, which is not present in the type table"
    )]
    MissingTypeMapping {
        forest_index: usize,
        type_idx: DebugTypeIdx,
    },
    /// A debug source-file row refers to a string index that is not present in its source string
    /// table.
    #[error(
        "debug info for forest {forest_index} references source string index {string_idx}, which is not present in the source string table"
    )]
    MissingSourceStringMapping {
        forest_index: usize,
        string_idx: DebugStringIdx,
    },

    /// A debug function or inline-call row refers to a source-file index that is not present in its
    /// source-file table.
    #[error(
        "debug info for forest {forest_index} references source file index {file_idx}, which is not present in the source file table"
    )]
    MissingSourceFileMapping {
        forest_index: usize,
        file_idx: DebugFileIdx,
    },
    #[error(
        "debug info for forest {forest_index} references source location index {location_idx}, which is not present in the location table"
    )]
    MissingSourceLocationMapping {
        forest_index: usize,
        location_idx: DebugLocIdx,
    },
    /// A debug function row refers to a string index that is not present in its function string
    /// table.
    #[error(
        "debug info for forest {forest_index} references function string index {string_idx}, which is not present in the function string table"
    )]
    MissingFunctionStringMapping {
        forest_index: usize,
        string_idx: DebugStringIdx,
    },
    /// A debug inline-call row refers to a function index that is not present in its function
    /// table.
    #[error(
        "debug info for forest {forest_index} references function index {function_idx}, which is not present in the function table"
    )]
    MissingFunctionMapping {
        forest_index: usize,
        function_idx: DebugFunctionIdx,
    },
}

newtype_id!(
    #[derive(
        zerocopy::FromBytes, zerocopy::Immutable, zerocopy::IntoBytes, zerocopy::KnownLayout,
    )]
    /// A strongly-typed index into the strings table of [`PackageDebugInfo`].
    ///
    /// This prevents accidental misuse of raw `u32` indices (e.g., using a string index
    /// where a type index is expected).
    #[cfg_attr(
        all(feature = "arbitrary", test),
        miden_test_serialization_macros::serialization_test
    )]
    pub struct DebugStringIdx;
);

newtype_id!(
    #[derive(
        zerocopy::FromBytes, zerocopy::Immutable, zerocopy::IntoBytes, zerocopy::KnownLayout,
    )]
    /// A strongly-typed index into the type table of [`PackageDebugInfo`].
    ///
    /// This prevents accidental misuse of raw `u32` indices (e.g., using a string index
    /// where a type index is expected).
    #[cfg_attr(
        all(feature = "arbitrary", test),
        miden_test_serialization_macros::serialization_test
    )]
    pub struct DebugTypeIdx;
);

newtype_id!(
    #[derive(
        zerocopy::FromBytes, zerocopy::Immutable, zerocopy::IntoBytes, zerocopy::KnownLayout,
    )]
    /// A strongly-typed index into the sources table of [`PackageDebugInfo`].
    ///
    /// This prevents accidental misuse of raw `u32` indices (e.g., using a string index
    /// where a type index is expected).
    #[cfg_attr(
        all(feature = "arbitrary", test),
        miden_test_serialization_macros::serialization_test
    )]
    pub struct DebugFileIdx;
);

newtype_id!(
    #[derive(
        zerocopy::FromBytes, zerocopy::Immutable, zerocopy::IntoBytes, zerocopy::KnownLayout,
    )]
    /// A strongly-typed index into the functions table of [`PackageDebugInfo`].
    ///
    /// This prevents accidental misuse of raw `u32` indices (e.g., using a string index
    /// where a type index is expected).
    #[cfg_attr(
        all(feature = "arbitrary", test),
        miden_test_serialization_macros::serialization_test
    )]
    pub struct DebugFunctionIdx;
);

newtype_id!(
    #[derive(
        zerocopy::FromBytes, zerocopy::Immutable, zerocopy::IntoBytes, zerocopy::KnownLayout,
    )]
    /// A strongly-typed index into the locations table of [`PackageDebugInfo`].
    ///
    /// This prevents accidental misuse of raw `u32` indices (e.g., using a string index
    /// where a type index is expected).
    #[cfg_attr(
        all(feature = "arbitrary", test),
        miden_test_serialization_macros::serialization_test
    )]
    pub struct DebugLocIdx;
);

newtype_id!(
    #[derive(
        zerocopy::FromBytes, zerocopy::Immutable, zerocopy::IntoBytes, zerocopy::KnownLayout,
    )]
    /// A strongly-typed index into the assembly source nodes table of [`PackageDebugInfo`].
    ///
    /// This prevents accidental misuse of raw `u32` indices (e.g., using a string index
    /// where a type index is expected).
    #[cfg_attr(
        all(feature = "arbitrary", test),
        miden_test_serialization_macros::serialization_test
    )]
    pub struct DebugSourceNodeId;
);

impl SourceNodeIdMarker for DebugSourceNodeId {}

// STABLE OPTION TYPE
// ================================================================================================

/// An optional index with a stable, fully initialized memory layout.
///
/// The first `u32` is the discriminant: zero means `None`, one means `Some`, and other values are
/// invalid. The second `u32` holds the index payload and is initialized for every discriminant.
#[repr(transparent)]
#[derive(
    Copy,
    Clone,
    zerocopy::FromBytes,
    zerocopy::Immutable,
    zerocopy::IntoBytes,
    zerocopy::KnownLayout,
)]
pub struct OptionalIndex<T: Idx> {
    raw: [u32; 2],
    marker: PhantomData<fn() -> T>,
}

impl<T: Idx> Default for OptionalIndex<T> {
    #[inline(always)]
    fn default() -> Self {
        Self::none()
    }
}

impl<T: Idx> OptionalIndex<T> {
    fn none() -> Self {
        Self { raw: [0, 0], marker: PhantomData }
    }

    fn some(value: T) -> Self {
        Self {
            raw: [1, value.into()],
            marker: PhantomData,
        }
    }

    #[cfg(test)]
    fn invalid(discriminant: u32) -> Self {
        Self {
            raw: [discriminant, 0],
            marker: PhantomData,
        }
    }

    /// Convert this value into an [`Option<T>`].
    ///
    /// NOTE: This function will panic if the discriminant tag is invalid, use `try_into_option`
    /// for a non-panicking equivalent.
    pub fn into_option(self) -> Option<T> {
        self.try_into().unwrap_or_else(|err| {
            panic!("{err} (concrete type is {})", core::any::type_name::<Self>())
        })
    }

    /// Convert this value into an [`Option<T>`] without panicking if the underlying discriminant
    /// is out of range.
    #[inline(always)]
    pub(crate) fn try_into_option(self) -> Result<Option<T>, InvalidOptionalIndexError> {
        self.try_into()
    }
}

impl<T: Idx> Eq for OptionalIndex<T> {}

impl<T: Idx> PartialEq for OptionalIndex<T> {
    fn eq(&self, other: &Self) -> bool {
        match (self.raw[0], other.raw[0]) {
            (0, 0) => true,
            (1, 0) | (0, 1) => false,
            (1, 1) => self.raw[1] == other.raw[1],
            (invalid1, invalid2) => invalid1 == invalid2,
        }
    }
}

impl<T: Idx> core::fmt::Debug for OptionalIndex<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.raw[0] {
            0 => write!(f, "None"),
            1 => f.debug_tuple("Some").field(&T::from(self.raw[1])).finish(),
            invalid => write!(f, "Invalid(discriminant={invalid})"),
        }
    }
}

impl<T: Idx> From<Option<T>> for OptionalIndex<T> {
    fn from(value: Option<T>) -> Self {
        match value {
            Some(t) => Self::some(t),
            None => Self::none(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid optional value - discriminant tag of {0} is invalid (expected 0 or 1)")]
pub struct InvalidOptionalIndexError(u32);

impl<T: Idx> TryFrom<OptionalIndex<T>> for Option<T> {
    type Error = InvalidOptionalIndexError;
    fn try_from(value: OptionalIndex<T>) -> Result<Self, Self::Error> {
        match value.raw[0] {
            0 => Ok(None),
            1 => Ok(Some(T::from(value.raw[1]))),
            invalid => Err(InvalidOptionalIndexError(invalid)),
        }
    }
}

// PACKAGE DEBUG INFO
// ================================================================================================

/// Trusted package-owned debug information decoded from well-known debug sections.
#[derive(
    Debug,
    Copy,
    Clone,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    zerocopy::FromBytes,
    zerocopy::Immutable,
    zerocopy::IntoBytes,
    zerocopy::KnownLayout,
)]
#[repr(C)]
pub struct DebugLoc {
    pub file_idx: DebugFileIdx,
    pub start: ByteIndex,
    pub end: ByteIndex,
}

// Ensure that DebugLoc records adhere to size/alignment requirements we assume elsewhere
const _DEBUG_LOC_SIZE_CHECK: () = const {
    assert!(
        size_of::<DebugLoc>().is_multiple_of(align_of::<DebugLoc>()),
        "expected the size of DebugLoc to be a multiple of its alignment"
    );
};

// DEBUG SOURCE GRAPH SECTION
// ================================================================================================

/// A source/debug occurrence for code that produced an executable MAST node.
///
/// The `exec_node` field points into the package [`MastForest`](crate::MastForest) after executable
/// MAST reduction and deduplication. More than one [`DebugSourceNode`] may point at the same
/// `exec_node`: for example, two source procedures can compile to the same MAST root while still
/// carrying different source spans, assembly-op rows, or debug-variable rows. Consumers should
/// treat the [`DebugSourceNodeId`] as the identity of the source occurrence and use `exec_node`
/// only to find the executable node it describes.
///
/// Assembly-operation, variable, and inline-call rows are stored directly on each source
/// occurrence.
#[cfg_attr(
    all(feature = "arbitrary", test),
    miden_test_serialization_macros::serialization_test
)]
pub type DebugSourceNode = SourceNode<MastNodeId, DebugSourceNodeId>;

/// A source/debug occurrence for code that produced an executable MAST node.
///
/// Indexed by a given execution node index, with children indexed by the given source node index
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceNode<Exec: Idx, Src: Idx> {
    /// The executable MAST node represented by this source occurrence.
    pub exec_node: Exec,
    /// Child source occurrences, in the same order as the executable node's children.
    pub children: Vec<Src>,
    /// Inclusive start operation index in the executable node.
    pub op_start: u32,
    /// Exclusive end operation index in the executable node.
    pub op_end: u32,
    /// Operation metadata for operations attached to this node
    pub asm_ops: Vec<DebugSourceAsmOp>,
    /// Debug variable metadata for operations attached to this node
    pub debug_vars: Vec<DebugSourceVar>,
    /// Inline-call metadata for operations attached to this node.
    ///
    /// A zero-width external occurrence may carry rows at its start index. Those rows describe the
    /// inline chain inherited by the resolved target rather than an operation on the external
    /// node.
    pub inline_calls: Vec<DebugSourceInlineCall>,
}

impl<Exec: Idx, Src: Idx> SourceNode<Exec, Src> {
    pub fn asm_op_for_operation(&self, op_idx: u32) -> Option<&DebugSourceAsmOp> {
        let insertion_index = self.asm_ops.partition_point(|row| row.op_idx <= op_idx);
        insertion_index.checked_sub(1).and_then(|index| self.asm_ops.get(index))
    }

    pub(crate) fn debug_vars_for_operation(
        &self,
        op_idx: u32,
    ) -> impl Iterator<Item = &DebugSourceVar> + '_ {
        self.debug_vars.iter().filter(move |row| row.op_idx == op_idx)
    }

    pub fn debug_infos_for_operation(
        &self,
        op_idx: u32,
        debug_info: &DebugInfo<Exec, Src>,
    ) -> impl Iterator<Item = DebugVarInfo> {
        let mut type_cache = FxHashMap::<DebugTypeIdx, (Type, Option<Arc<TypeExpr>>)>::default();
        self.debug_vars_for_operation(op_idx).filter_map(move |source_var| {
            let name = debug_info.get_string(source_var.name_idx)?;
            let mut info = DebugVarInfo::new(name, source_var.value_location.clone());
            if let Some(arg_idx) = source_var.arg_idx {
                info.set_arg_index(arg_idx.get())
            }
            if let Some(loc) = source_var.location_idx {
                info.set_location(debug_info.get_location(loc)?)
            }
            if let Some(tid) = source_var.type_id {
                if let Some((ty, declared_ty)) = type_cache.get(&tid) {
                    info.set_ty(ty.clone(), declared_ty.clone());
                } else if let Some((ty, declared_type)) =
                    recover_type_at(tid, debug_info, &mut type_cache)
                {
                    type_cache.insert(tid, (ty.clone(), declared_type.clone()));
                    info.set_ty(ty, declared_type);
                }
            }
            Some(info)
        })
    }
}

/// Assembly operation metadata keyed by a source/debug MAST occurrence.
#[derive(
    Debug,
    Copy,
    Clone,
    PartialEq,
    Eq,
    zerocopy::FromBytes,
    zerocopy::Immutable,
    zerocopy::IntoBytes,
    zerocopy::KnownLayout,
)]
#[repr(C)]
pub struct DebugSourceAsmOp {
    /// Operation index local to the reduced execution node.
    pub op_idx: u32,
    /// Source location index in the locations table
    pub location_idx: OptionalIndex<DebugLocIdx>,
    /// Assembly context name index in the strings table
    pub context_name_idx: DebugStringIdx,
    /// Assembly operation text index in the strings table
    pub op_name_idx: DebugStringIdx,
    /// Number of VM cycles taken by the operation.
    pub num_cycles: u8,
    pub(super) _padding: [u8; 3],
}

impl DebugSourceAsmOp {
    // Ensure that DebugSourceAsmOp records adhere to size/alignment requirements we assume
    // elsewhere
    const _ASM_OP_SIZE_CHECK: () = const {
        assert!(
            size_of::<DebugSourceAsmOp>().is_multiple_of(align_of::<DebugSourceAsmOp>()),
            "expected the size of DebugSourceAsmOp to be a multiple of its alignment"
        );
    };

    pub fn new(
        op_idx: u32,
        location_idx: Option<DebugLocIdx>,
        context_name_idx: DebugStringIdx,
        op_name_idx: DebugStringIdx,
        num_cycles: u8,
    ) -> Self {
        Self {
            op_idx,
            location_idx: location_idx.into(),
            context_name_idx,
            op_name_idx,
            num_cycles,
            _padding: [0; _],
        }
    }

    pub fn to_assembly_op(&self, debug_info: &PackageDebugInfo) -> Option<AssemblyOp> {
        let location = self
            .location_idx
            .try_into_option()
            .ok()?
            .and_then(|loc| debug_info.get_location(loc));
        let context_name = debug_info.get_string(self.context_name_idx)?;
        let op = debug_info.get_string(self.op_name_idx)?;
        Some(AssemblyOp::new(location, context_name, self.num_cycles, op))
    }
}

/// Debug variable metadata keyed by a source/debug MAST occurrence.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(feature = "arbitrary", test),
    miden_test_serialization_macros::serialization_test
)]
pub struct DebugSourceVar {
    /// Operation index local to the reduced execution node.
    pub op_idx: u32,
    /// Variable name as it appears in source code.
    pub name_idx: DebugStringIdx,
    /// Low-level structural type information
    pub type_id: Option<DebugTypeIdx>,
    /// If this is a function parameter, its 1-based index.
    pub arg_idx: Option<NonZeroU32>,
    /// Source file location (file:line:column).
    /// This should only be set when the location differs from the AssemblyOp location associated
    /// with the same instruction, to avoid package bloat.
    pub location_idx: Option<DebugLocIdx>,
    /// Where to find the variable's value at this point
    pub value_location: DebugVarLocation,
}

/// Inline-call metadata keyed by a source/debug MAST occurrence.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(C)]
#[cfg_attr(
    all(feature = "arbitrary", test),
    miden_test_serialization_macros::serialization_test
)]
pub struct DebugSourceInlineCall {
    /// Inclusive operation start index local to the reduced execution node.
    pub op_idx: u32,
    /// Exclusive operation end index. A zero-width external boundary has equal start and end.
    pub op_end: u32,
    /// Inlined callee function index in the debug functions table.
    pub callee_idx: DebugFunctionIdx,
    /// Call-site source location index in the debug locations table.
    pub loc_idx: DebugLocIdx,
}

impl DebugSourceInlineCall {
    /// Returns whether this range applies to an operation or zero-width external boundary.
    pub fn contains_operation(&self, op_idx: u32) -> bool {
        self.op_idx <= op_idx
            && (op_idx < self.op_end || self.op_idx == self.op_end && op_idx == self.op_idx)
    }
}

// DEBUG ERROR MESSAGES
// ================================================================================================

/// Assertion error message keyed by its runtime error code.
#[derive(
    Debug,
    Copy,
    Clone,
    PartialEq,
    Eq,
    zerocopy::FromBytes,
    zerocopy::Immutable,
    zerocopy::IntoBytes,
    zerocopy::KnownLayout,
)]
#[repr(C)]
pub struct DebugErrorMessage {
    /// Runtime error code emitted by the assembled assertion operation.
    pub err_code: u64,
    /// String table index of the error message content
    pub message: DebugStringIdx,
    /// Pads out this struct to a multiple of its alignment
    pub(super) _padding: [u8; 4],
}

impl DebugErrorMessage {
    // Ensure that DebugErrorMessage records adhere to size/alignment requirements we assume
    // elsewhere
    const _DEBUG_ERROR_MESSAGE_SIZE_CHECK: () = const {
        assert!(
            size_of::<DebugErrorMessage>().is_multiple_of(align_of::<DebugErrorMessage>()),
            "expected the size of DebugErrorMessage to be a multiple of its alignment"
        );
    };

    pub fn new(err_code: u64, message: DebugStringIdx) -> Self {
        Self { err_code, message, _padding: [0; _] }
    }
}

// DEBUG TYPE INFO
// ================================================================================================

/// Type information for debug purposes.
///
/// This encodes the type of a variable or expression, enabling debuggers to properly
/// display values on the stack or in memory.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(
    all(feature = "arbitrary", test),
    miden_test_serialization_macros::serialization_test
)]
pub enum DebugTypeInfo {
    /// A primitive type (e.g., i32, i64, felt, etc.)
    Primitive(DebugPrimitiveType),
    /// A pointer type pointing to another type
    Pointer {
        /// The type being pointed to (index into type table)
        pointee_type_idx: DebugTypeIdx,
    },
    /// An array type
    Array {
        /// The element type (index into type table)
        element_type_idx: DebugTypeIdx,
        /// Number of elements (None for dynamically-sized arrays)
        count: Option<u32>,
    },
    /// A struct type
    Struct {
        /// Name of the struct (index into string table)
        name_idx: DebugStringIdx,
        /// Size in bytes
        size: u32,
        /// Fields of the struct
        fields: Vec<DebugFieldInfo>,
    },
    /// A function type
    Function {
        /// Return type (index into type table, None for void)
        return_type_idx: Option<DebugTypeIdx>,
        /// Parameter types (indices into type table)
        param_type_indices: Vec<DebugTypeIdx>,
    },
    /// An enum type.
    Enum {
        /// Name of the enum (index into string table).
        name_idx: DebugStringIdx,
        /// Size in bytes.
        size: u32,
        /// Type of the enum discriminant.
        discriminant_type_idx: DebugTypeIdx,
        /// Variants of the enum.
        variants: Vec<DebugVariantInfo>,
    },
    /// Represents a variable number (zero or more) of types in function argument or result position
    ///
    /// Variadic type parameters are always in trailing position, but may be preceded by
    /// non-variadic type parameters
    Variadic,
    /// An unknown or opaque type
    Unknown,
}

/// Primitive type variants supported by the debug info format.
///
/// New variants must be added at the end to maintain backwards compatibility
/// with previously serialized debug info.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DebugPrimitiveType {
    /// Void type (0 bytes)
    #[warn(
        deprecated_in_future,
        reason = "void is deprecated in favor of function types with no results"
    )]
    Void = 0,
    /// Boolean (1 byte)
    Bool,
    /// Signed 8-bit integer
    I8,
    /// Unsigned 8-bit integer
    U8,
    /// Signed 16-bit integer
    I16,
    /// Unsigned 16-bit integer
    U16,
    /// Signed 32-bit integer
    I32,
    /// Unsigned 32-bit integer
    U32,
    /// Signed 64-bit integer
    I64,
    /// Unsigned 64-bit integer
    U64,
    /// Signed 128-bit integer
    I128,
    /// Unsigned 128-bit integer
    U128,
    /// 32-bit floating point
    F32,
    /// 64-bit floating point
    F64,
    /// Miden field element (64-bit, but with field semantics)
    Felt,
    /// Miden word (4 field elements)
    Word,
    /// Unsigned 256-bit integer
    U256,
}

impl TryFrom<DebugPrimitiveType> for Type {
    type Error = DebugPrimitiveType;

    fn try_from(value: DebugPrimitiveType) -> Result<Self, Self::Error> {
        Ok(match value {
            value @ (DebugPrimitiveType::Void
            | DebugPrimitiveType::Word
            | DebugPrimitiveType::F32) => return Err(value),
            DebugPrimitiveType::Bool => Type::I1,
            DebugPrimitiveType::I8 => Type::I8,
            DebugPrimitiveType::U8 => Type::U8,
            DebugPrimitiveType::I16 => Type::I16,
            DebugPrimitiveType::U16 => Type::U16,
            DebugPrimitiveType::I32 => Type::I32,
            DebugPrimitiveType::U32 => Type::U32,
            DebugPrimitiveType::I64 => Type::I64,
            DebugPrimitiveType::U64 => Type::U64,
            DebugPrimitiveType::I128 => Type::I128,
            DebugPrimitiveType::U128 => Type::U128,
            DebugPrimitiveType::F64 => Type::F64,
            DebugPrimitiveType::Felt => Type::Felt,
            DebugPrimitiveType::U256 => Type::U256,
        })
    }
}

impl DebugPrimitiveType {
    /// Converts a discriminant byte to a primitive type.
    pub(crate) fn from_discriminant(discriminant: u8) -> Option<Self> {
        match discriminant {
            0 => Some(Self::Void),
            1 => Some(Self::Bool),
            2 => Some(Self::I8),
            3 => Some(Self::U8),
            4 => Some(Self::I16),
            5 => Some(Self::U16),
            6 => Some(Self::I32),
            7 => Some(Self::U32),
            8 => Some(Self::I64),
            9 => Some(Self::U64),
            10 => Some(Self::I128),
            11 => Some(Self::U128),
            12 => Some(Self::F32),
            13 => Some(Self::F64),
            14 => Some(Self::Felt),
            15 => Some(Self::Word),
            16 => Some(Self::U256),
            _ => None,
        }
    }
}

/// Field information within a struct type.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(
    all(feature = "arbitrary", test),
    miden_test_serialization_macros::serialization_test
)]
pub struct DebugFieldInfo {
    /// Name of the field (index into string table)
    pub name_idx: DebugStringIdx,
    /// Type of the field (index into type table)
    pub type_idx: DebugTypeIdx,
    /// Byte offset within the struct
    pub offset: u32,
}

/// Variant information within an enum type.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(
    all(feature = "arbitrary", test),
    miden_test_serialization_macros::serialization_test
)]
pub struct DebugVariantInfo {
    /// Name of the variant (index into string table).
    pub name_idx: DebugStringIdx,
    /// Payload type of this variant (index into type table), if present.
    pub type_idx: Option<DebugTypeIdx>,
    /// Byte offset of the payload from the base of the enum value, if present.
    pub payload_offset: Option<u32>,
    /// Discriminant value for this variant.
    pub discriminant: u128,
}

/// The deepest chain of type rows recovery will follow.
///
/// A decoded debug type graph is bounded only by its byte budget, so a small package can describe
/// a chain of many thousands of rows. Recovery walks a row's children as it goes, so without a
/// bound such a graph exhausts the stack. This matches the nesting the package type codec itself
/// permits, so no type that arrived through it can exceed this.
const MAX_DEBUG_TYPE_DEPTH: usize = 128;

/// Recovers the type at `root`, including recursive types.
///
/// Recovery must start from an index rather than a row: a debug type graph records recursion as a
/// cycle of indices, so without knowing the root's own index there is no way to tell that a child
/// points back at it.
///
/// The reachable subgraph is partitioned into strongly connected components, which are recovered
/// in dependency order. A component containing an aggregate is rebuilt through
/// `RecursiveTypeBuilder`, which enforces the same guardedness rule as any other construction
/// path, so a cycle that crosses no pointer, list, or function is rejected here too.
pub fn recover_type_at<Exec: Idx, Src: Idx>(
    root: DebugTypeIdx,
    debug_info: &DebugInfo<Exec, Src>,
    cached_types: &mut FxHashMap<DebugTypeIdx, (Type, Option<Arc<TypeExpr>>)>,
) -> Option<(Type, Option<Arc<TypeExpr>>)> {
    if let Some(recovered) = cached_types.get(&root) {
        return Some(recovered.clone());
    }

    for component in reachable_components(root, debug_info)? {
        recover_component(&component, debug_info, cached_types)?;
    }

    cached_types.get(&root).cloned()
}

/// The type table indices directly referenced by a row.
fn row_children(ty: &DebugTypeInfo) -> Vec<DebugTypeIdx> {
    match ty {
        DebugTypeInfo::Pointer { pointee_type_idx } => alloc::vec![*pointee_type_idx],
        DebugTypeInfo::Array { element_type_idx, .. } => alloc::vec![*element_type_idx],
        DebugTypeInfo::Struct { fields, .. } => fields.iter().map(|f| f.type_idx).collect(),
        DebugTypeInfo::Enum { discriminant_type_idx, variants, .. } => {
            let mut children = alloc::vec![*discriminant_type_idx];
            children.extend(variants.iter().filter_map(|v| v.type_idx));
            children
        },
        DebugTypeInfo::Function { return_type_idx, param_type_indices } => {
            let mut children = Vec::new();
            children.extend(return_type_idx.iter().copied());
            children.extend(param_type_indices.iter().copied());
            children
        },
        DebugTypeInfo::Primitive(_) | DebugTypeInfo::Variadic | DebugTypeInfo::Unknown => {
            Vec::new()
        },
    }
}

/// Strongly connected components of the subgraph reachable from `root`, dependencies first.
fn reachable_components<Exec: Idx, Src: Idx>(
    root: DebugTypeIdx,
    debug_info: &DebugInfo<Exec, Src>,
) -> Option<Vec<Vec<DebugTypeIdx>>> {
    #[derive(Clone, Copy)]
    struct State {
        index: usize,
        lowlink: usize,
        on_stack: bool,
    }

    let mut state = FxHashMap::<DebugTypeIdx, State>::default();
    let mut stack = Vec::new();
    let mut components = Vec::new();
    let mut next_index = 0usize;

    // Each frame keeps its own child list. Recomputing it per edge would allocate and copy all of
    // a node's children once per child, which is quadratic in a row's fanout and reachable from
    // untrusted debug data.
    let mut call_stack = alloc::vec![(root, 0usize, row_children(debug_info.get_type(root)?))];
    state.insert(root, State { index: 0, lowlink: 0, on_stack: true });
    next_index += 1;
    stack.push(root);

    while let Some(frame) = call_stack.last_mut() {
        let node = frame.0;
        let successor = if frame.1 < frame.2.len() {
            let successor = frame.2[frame.1];
            frame.1 += 1;
            Some(successor)
        } else {
            None
        };
        if let Some(successor) = successor {
            match state.get(&successor).copied() {
                None => {
                    let children = row_children(debug_info.get_type(successor)?);
                    state.insert(
                        successor,
                        State {
                            index: next_index,
                            lowlink: next_index,
                            on_stack: true,
                        },
                    );
                    next_index += 1;
                    stack.push(successor);
                    call_stack.push((successor, 0, children));
                },
                Some(successor_state) if successor_state.on_stack => {
                    let node_state = state.get_mut(&node).expect("visited");
                    node_state.lowlink = node_state.lowlink.min(successor_state.index);
                },
                Some(_) => {},
            }
            continue;
        }

        call_stack.pop();
        let node_state = *state.get(&node).expect("visited");
        if node_state.lowlink == node_state.index {
            let mut component = Vec::new();
            while let Some(member) = stack.pop() {
                state.get_mut(&member).expect("visited").on_stack = false;
                component.push(member);
                if member == node {
                    break;
                }
            }
            components.push(component);
        }
        if let Some(parent) = call_stack.last() {
            let child_lowlink = node_state.lowlink;
            let parent_state = state.get_mut(&parent.0).expect("visited");
            parent_state.lowlink = parent_state.lowlink.min(child_lowlink);
        }
    }

    Some(components)
}

/// Whether a recovered aggregate lays out exactly as its debug row records.
fn layout_matches_row(ty: &Type, row: &DebugTypeInfo) -> bool {
    match (ty, row) {
        (Type::Struct(recovered), DebugTypeInfo::Struct { size, fields, .. }) => {
            let recovered = recovered.get();
            u32::try_from(recovered.size()).is_ok_and(|recovered_size| recovered_size == *size)
                && recovered.fields().len() == fields.len()
                && recovered
                    .fields()
                    .iter()
                    .zip(fields)
                    .all(|(recovered, row)| recovered.offset == row.offset)
        },
        (Type::Enum(recovered), DebugTypeInfo::Enum { size, variants, .. }) => {
            let recovered = recovered.get();
            u32::try_from(recovered.size_in_bytes())
                .is_ok_and(|recovered_size| recovered_size == *size)
                && recovered.variants().len() == variants.len()
                && recovered.variant_offsets().zip(variants).all(|((offset, variant), row)| {
                    variant.value.is_none() == row.payload_offset.is_none()
                        && row.payload_offset.is_none_or(|expected| offset == expected)
                })
        },
        _ => false,
    }
}

fn is_aggregate_row(ty: &DebugTypeInfo) -> bool {
    matches!(ty, DebugTypeInfo::Struct { .. } | DebugTypeInfo::Enum { .. })
}

/// Recover one strongly connected component, populating `cached_types` for each of its members.
fn recover_component<Exec: Idx, Src: Idx>(
    component: &[DebugTypeIdx],
    debug_info: &DebugInfo<Exec, Src>,
    cached_types: &mut FxHashMap<DebugTypeIdx, (Type, Option<Arc<TypeExpr>>)>,
) -> Option<()> {
    let is_cyclic = component.len() > 1
        || row_children(debug_info.get_type(component[0])?).contains(&component[0]);

    if !is_cyclic {
        // An ordinary type: every child is outside the component and already recovered.
        let index = component[0];
        if cached_types.contains_key(&index) {
            return Some(());
        }
        let mut resolving = FxHashSet::default();
        let recovered = debug_info.get_type(index)?.recover_registered_type_inner(
            debug_info,
            cached_types,
            &mut resolving,
        )?;
        cached_types.insert(index, recovered);
        return Some(());
    }

    recover_recursive_component(component, debug_info, cached_types)
}

fn recover_recursive_component<Exec: Idx, Src: Idx>(
    component: &[DebugTypeIdx],
    debug_info: &DebugInfo<Exec, Src>,
    cached_types: &mut FxHashMap<DebugTypeIdx, (Type, Option<Arc<TypeExpr>>)>,
) -> Option<()> {
    use miden_assembly_syntax::ast::types::RecursiveTypeBuilder;

    // Only aggregates can be recursive definitions. Any other row in the component is part of
    // some aggregate's body. A component with no aggregate at all is a degenerate cycle, such as
    // a pointer row that points at itself, which denotes no type.
    let mut definitions = Vec::new();
    for index in component {
        if is_aggregate_row(debug_info.get_type(*index)?) {
            definitions.push(*index);
        }
    }
    if definitions.is_empty() {
        return None;
    }

    // Names are the group's ordering key and must be distinct within it. Debug rows carry a name,
    // but it may be absent, anonymous, or shared, so fall back to the table index, which is
    // unique by construction.
    let mut names = FxHashMap::<DebugTypeIdx, Arc<str>>::default();
    let mut seen = alloc::collections::BTreeSet::<Arc<str>>::new();
    for index in &definitions {
        let declared = match debug_info.get_type(*index)? {
            DebugTypeInfo::Struct { name_idx, .. } | DebugTypeInfo::Enum { name_idx, .. } => {
                debug_info.get_string(*name_idx)
            },
            _ => None,
        };
        let name = match declared {
            Some(name) if name.as_ref() != "<anon>" && !seen.contains(&name) => name,
            _ => Arc::from(alloc::format!("#{}", index.to_usize())),
        };
        if !seen.insert(name.clone()) {
            return None;
        }
        names.insert(*index, name);
    }

    let mut builder = RecursiveTypeBuilder::new();
    for index in &definitions {
        match debug_info.get_type(*index)? {
            DebugTypeInfo::Struct { .. } => {
                let template = struct_template(*index, debug_info, &names, cached_types, 0)?;
                builder.define_struct(names[index].clone(), template);
            },
            DebugTypeInfo::Enum { .. } => {
                let template = enum_template(*index, debug_info, &names, cached_types, 0)?;
                builder.define_enum(names[index].clone(), template);
            },
            _ => return None,
        }
    }

    // The builder rejects unguarded recursion, which is what makes a cycle crossing no barrier,
    // or crossing only fixed-length arrays, fail here rather than producing an infinite type.
    let built = builder.build().ok()?;
    for index in &definitions {
        let ty = built.get(&names[index])?.clone();
        // The rebuilt type must describe the same memory the row does. `DebugTypeInfo` records no
        // representation, so a row written from a packed or over-aligned aggregate rebuilds with
        // the default layout, and its fields land at different offsets. Recovering it anyway
        // would hand back a type that disagrees with the record it came from.
        if !layout_matches_row(&ty, debug_info.get_type(*index)?) {
            return None;
        }
        cached_types.insert(*index, (ty, None));
    }

    // The component also holds the rows the cycle passes *through* -- the pointer, list, or
    // function that breaks it, and any aggregate nested beneath one. A debug variable may name
    // any of those, so recover them too. Their children are either cached aggregates or other
    // rows of this component, so the ordinary path terminates now that the aggregates are known.
    for index in component {
        if cached_types.contains_key(index) {
            continue;
        }
        let mut resolving = FxHashSet::default();
        let recovered = debug_info.get_type(*index)?.recover_registered_type_inner(
            debug_info,
            cached_types,
            &mut resolving,
        )?;
        cached_types.insert(*index, recovered);
    }

    Some(())
}

/// Build a struct definition template from a debug row, mapping references back into the group to
/// named back-references and everything else to already-recovered types.
fn struct_template<Exec: Idx, Src: Idx>(
    index: DebugTypeIdx,
    debug_info: &DebugInfo<Exec, Src>,
    names: &FxHashMap<DebugTypeIdx, Arc<str>>,
    cached_types: &FxHashMap<DebugTypeIdx, (Type, Option<Arc<TypeExpr>>)>,
    depth: usize,
) -> Option<miden_assembly_syntax::ast::types::StructTemplate> {
    use miden_assembly_syntax::ast::types::{FieldTemplate, StructTemplate, TypeRepr};

    let DebugTypeInfo::Struct { name_idx, fields, .. } = debug_info.get_type(index)? else {
        return None;
    };
    let name = debug_info.get_string(*name_idx);
    let mut field_templates = Vec::with_capacity(fields.len());
    for field in fields {
        field_templates.push(FieldTemplate {
            name: debug_info.get_string(field.name_idx),
            ty: type_template(field.type_idx, debug_info, names, cached_types, depth)?,
        });
    }
    // `DebugTypeInfo::Struct` does not record the representation, so recovery is limited to the
    // default one, exactly as it already is for non-recursive structs.
    Some(StructTemplate {
        name: name.filter(|n| n.as_ref() != "<anon>"),
        repr: TypeRepr::Default,
        fields: field_templates,
    })
}

fn enum_template<Exec: Idx, Src: Idx>(
    index: DebugTypeIdx,
    debug_info: &DebugInfo<Exec, Src>,
    names: &FxHashMap<DebugTypeIdx, Arc<str>>,
    cached_types: &FxHashMap<DebugTypeIdx, (Type, Option<Arc<TypeExpr>>)>,
    depth: usize,
) -> Option<miden_assembly_syntax::ast::types::EnumTemplate> {
    use miden_assembly_syntax::ast::types::{EnumTemplate, VariantTemplate};

    let DebugTypeInfo::Enum {
        name_idx,
        discriminant_type_idx,
        variants,
        ..
    } = debug_info.get_type(index)?
    else {
        return None;
    };
    let name = debug_info.get_string(*name_idx)?;
    // The discriminant is an integer primitive, so it is never part of the recursion.
    let (discriminant, _) = cached_types.get(discriminant_type_idx)?.clone();
    let mut variant_templates = Vec::with_capacity(variants.len());
    for variant in variants {
        variant_templates.push(VariantTemplate {
            name: debug_info.get_string(variant.name_idx)?,
            value: match variant.type_idx {
                Some(ty) => Some(type_template(ty, debug_info, names, cached_types, depth)?),
                None => None,
            },
            discriminant_value: Some(variant.discriminant),
        });
    }
    Some(EnumTemplate {
        name,
        discriminant,
        variants: variant_templates,
    })
}

fn type_template<Exec: Idx, Src: Idx>(
    index: DebugTypeIdx,
    debug_info: &DebugInfo<Exec, Src>,
    names: &FxHashMap<DebugTypeIdx, Arc<str>>,
    cached_types: &FxHashMap<DebugTypeIdx, (Type, Option<Arc<TypeExpr>>)>,
    depth: usize,
) -> Option<miden_assembly_syntax::ast::types::TypeTemplate> {
    use miden_assembly_syntax::ast::types::TypeTemplate;

    // The rows between a definition and its back-reference are walked here, and a decoded graph
    // can chain arbitrarily many of them together.
    if depth >= MAX_DEBUG_TYPE_DEPTH {
        return None;
    }
    let depth = depth + 1;

    // A reference back to a group member becomes a back-reference by name.
    if let Some(name) = names.get(&index) {
        return Some(TypeTemplate::rec(name.clone()));
    }

    // Anything already recovered is outside the group and is embedded as an ordinary type.
    if let Some((ty, _)) = cached_types.get(&index) {
        return Some(TypeTemplate::Type(ty.clone()));
    }

    // Otherwise this row is part of the group's body: structure on the path to a back-reference.
    Some(match debug_info.get_type(index)? {
        DebugTypeInfo::Pointer { pointee_type_idx } => TypeTemplate::ptr(type_template(
            *pointee_type_idx,
            debug_info,
            names,
            cached_types,
            depth,
        )?),
        DebugTypeInfo::Array { element_type_idx, count } => {
            let element = type_template(*element_type_idx, debug_info, names, cached_types, depth)?;
            match count {
                Some(count) => TypeTemplate::array(element, usize::try_from(*count).ok()?),
                None => TypeTemplate::list(element),
            }
        },
        DebugTypeInfo::Struct { .. } => TypeTemplate::Struct(alloc::boxed::Box::new(
            struct_template(index, debug_info, names, cached_types, depth)?,
        )),
        DebugTypeInfo::Enum { .. } => TypeTemplate::Enum(alloc::boxed::Box::new(enum_template(
            index,
            debug_info,
            names,
            cached_types,
            depth,
        )?)),
        DebugTypeInfo::Function { return_type_idx, param_type_indices } => {
            use miden_assembly_syntax::ast::types::CallConv;

            let mut params = Vec::with_capacity(param_type_indices.len());
            for param in param_type_indices {
                params.push(type_template(*param, debug_info, names, cached_types, depth)?);
            }
            let mut results = Vec::new();
            if let Some(result) = return_type_idx {
                // A void return is recorded as a primitive, and recovers as an empty result list.
                if !matches!(
                    debug_info.get_type(*result)?,
                    DebugTypeInfo::Primitive(DebugPrimitiveType::Void)
                ) {
                    results.push(type_template(*result, debug_info, names, cached_types, depth)?);
                }
            }
            TypeTemplate::function(CallConv::Fast, params, results)
        },
        // A primitive reached here was not recovered as part of an earlier component, which
        // means the graph is malformed.
        DebugTypeInfo::Primitive(_) | DebugTypeInfo::Variadic | DebugTypeInfo::Unknown => {
            return None;
        },
    })
}

impl DebugTypeInfo {
    /// Recovers the structural and source-level types represented by this debug type.
    ///
    /// Returns `None` when the debug type contains an invalid reference, cannot be represented by
    /// the assembly type system, or participates in a reference cycle.
    pub fn recover_registered_type<Exec: Idx, Src: Idx>(
        &self,
        debug_info: &DebugInfo<Exec, Src>,
        cached_types: &mut FxHashMap<DebugTypeIdx, (Type, Option<Arc<TypeExpr>>)>,
    ) -> Option<(Type, Option<Arc<TypeExpr>>)> {
        let mut resolving = FxHashSet::default();
        self.recover_registered_type_inner(debug_info, cached_types, &mut resolving)
    }

    fn recover_registered_type_inner<Exec: Idx, Src: Idx>(
        &self,
        debug_info: &DebugInfo<Exec, Src>,
        cached_types: &mut FxHashMap<DebugTypeIdx, (Type, Option<Arc<TypeExpr>>)>,
        resolving: &mut FxHashSet<DebugTypeIdx>,
    ) -> Option<(Type, Option<Arc<TypeExpr>>)> {
        use miden_assembly_syntax::ast;

        match self {
            Self::Primitive(ty) => {
                let ty = Type::try_from(*ty).ok()?;
                let declared_ty = Some(Arc::new(TypeExpr::Primitive(Span::unknown(ty.clone()))));
                Some((ty, declared_ty))
            },
            Self::Pointer { pointee_type_idx } => {
                let (pointee, declared_pointee) = Self::recover_type_index(
                    *pointee_type_idx,
                    debug_info,
                    cached_types,
                    resolving,
                )?;
                let declared_ty = declared_pointee
                    .as_deref()
                    .map(|t| Arc::new(TypeExpr::Ptr(ast::PointerType::new(t.clone()))));
                let ty = Type::Ptr(Arc::new(ast::types::PointerType::new(pointee)));
                Some((ty, declared_ty))
            },
            Self::Array { element_type_idx, count } => {
                let (element, declared_element) = Self::recover_type_index(
                    *element_type_idx,
                    debug_info,
                    cached_types,
                    resolving,
                )?;
                match count {
                    Some(count) => {
                        let count = usize::try_from(*count).ok()?;
                        let declared_ty = declared_element.as_deref().map(|element| {
                            Arc::new(TypeExpr::Array(ast::ArrayType::new(element.clone(), count)))
                        });
                        let ty = Type::Array(Arc::new(ast::types::ArrayType::new(element, count)));
                        Some((ty, declared_ty))
                    },
                    None => Some((Type::List(Arc::new(element)), None)),
                }
            },
            Self::Struct { name_idx, size, fields } => {
                // `StructType` admits at most 255 fields, since the wire format encodes the
                // count as a u8. Admitting 256 here would reach its constructor and panic.
                if fields.len() > usize::from(u8::MAX) {
                    return None;
                }

                let name = debug_info.get_string(*name_idx)?;
                let mut structural_fields = Vec::with_capacity(fields.len());
                let mut declared_fields = Vec::with_capacity(fields.len());
                let mut has_declared_type = true;
                for field in fields {
                    let field_name = debug_info.get_string(field.name_idx)?;
                    let (field_ty, declared_field_ty) = Self::recover_type_index(
                        field.type_idx,
                        debug_info,
                        cached_types,
                        resolving,
                    )?;
                    structural_fields.push((field_name.clone(), field_ty));

                    match (ast::Ident::new(field_name.as_ref()), declared_field_ty) {
                        (Ok(name), Some(ty)) if has_declared_type => {
                            declared_fields.push(ast::StructField {
                                span: SourceSpan::UNKNOWN,
                                name,
                                ty: Arc::unwrap_or_clone(ty),
                            });
                        },
                        _ => has_declared_type = false,
                    }
                }

                let structural_types =
                    structural_fields.iter().map(|(_, ty)| ty.clone()).collect::<Vec<_>>();
                let (field_offsets, recovered_size) =
                    checked_default_struct_layout(&structural_types)?;
                if recovered_size != *size
                    || field_offsets
                        .iter()
                        .zip(fields)
                        .any(|(actual, field)| *actual != field.offset)
                {
                    return None;
                }

                let is_anonymous = name.as_ref() == "<anon>";
                let structural_ty = if is_anonymous {
                    ast::types::StructType::new(structural_fields)
                } else {
                    ast::types::StructType::named(name.clone(), structural_fields)
                };
                let ty = Type::from(structural_ty);

                let declared_name = if is_anonymous {
                    Some(None)
                } else {
                    ast::Ident::new(name.as_ref()).ok().map(Some)
                };
                let declared_ty = declared_name.filter(|_| has_declared_type).map(|name| {
                    Arc::new(TypeExpr::Struct(ast::StructType::new(name, declared_fields)))
                });

                Some((ty, declared_ty))
            },
            Self::Function { return_type_idx, param_type_indices } => {
                let mut params = Vec::with_capacity(param_type_indices.len());
                for param_type_idx in param_type_indices {
                    let (param, _) = Self::recover_type_index(
                        *param_type_idx,
                        debug_info,
                        cached_types,
                        resolving,
                    )?;
                    params.push(param);
                }

                let mut results = Vec::with_capacity(1);
                if let Some(return_type_idx) = return_type_idx
                    && !matches!(
                        debug_info.get_type(*return_type_idx),
                        Some(Self::Primitive(DebugPrimitiveType::Void))
                    )
                {
                    let (result, _) = Self::recover_type_index(
                        *return_type_idx,
                        debug_info,
                        cached_types,
                        resolving,
                    )?;
                    results.push(result);
                }

                let ty = Type::Function(Arc::new(ast::types::FunctionType::new(
                    ast::types::CallConv::Fast,
                    params,
                    results,
                )));
                Some((ty, None))
            },
            Self::Enum {
                name_idx,
                size,
                discriminant_type_idx,
                variants,
            } => {
                let name = debug_info.get_string(*name_idx)?;
                let (discriminant, _) = Self::recover_type_index(
                    *discriminant_type_idx,
                    debug_info,
                    cached_types,
                    resolving,
                )?;
                let mut recovered_variants = Vec::with_capacity(variants.len());
                for variant in variants {
                    let variant_name = debug_info.get_string(variant.name_idx)?;
                    let recovered_variant = match variant.type_idx {
                        Some(type_idx) => {
                            let (payload, _) = Self::recover_type_index(
                                type_idx,
                                debug_info,
                                cached_types,
                                resolving,
                            )?;
                            let (payload_offsets, _) = checked_default_struct_layout(&[
                                discriminant.clone(),
                                payload.clone(),
                            ])?;
                            let expected_offset = payload_offsets[1];
                            if variant.payload_offset != Some(expected_offset) {
                                return None;
                            }
                            ast::types::Variant::new(
                                variant_name,
                                payload,
                                Some(variant.discriminant),
                            )
                        },
                        None => {
                            if variant.payload_offset.is_some() {
                                return None;
                            }
                            ast::types::Variant::c_like(variant_name, Some(variant.discriminant))
                        },
                    };
                    recovered_variants.push(recovered_variant);
                }

                let enum_ty =
                    ast::types::EnumType::new(name, discriminant, recovered_variants).ok()?;
                if enum_ty.size_in_bytes() != *size as usize {
                    return None;
                }
                Some((Type::from(Arc::new(enum_ty)), None))
            },
            Self::Variadic => Some((Type::Variadic, None)),
            Self::Unknown => Some((Type::Unknown, None)),
        }
    }

    fn recover_type_index<Exec: Idx, Src: Idx>(
        type_idx: DebugTypeIdx,
        debug_info: &DebugInfo<Exec, Src>,
        cached_types: &mut FxHashMap<DebugTypeIdx, (Type, Option<Arc<TypeExpr>>)>,
        resolving: &mut FxHashSet<DebugTypeIdx>,
    ) -> Option<(Type, Option<Arc<TypeExpr>>)> {
        if let Some(recovered) = cached_types.get(&type_idx) {
            return Some(recovered.clone());
        }
        // `resolving` holds one entry per level currently in flight, so its size is the depth.
        if resolving.len() >= MAX_DEBUG_TYPE_DEPTH {
            return None;
        }
        if !resolving.insert(type_idx) {
            return None;
        }

        let recovered = debug_info.get_type(type_idx).and_then(|type_info| {
            type_info.recover_registered_type_inner(debug_info, cached_types, resolving)
        });
        resolving.remove(&type_idx);

        if let Some(recovered) = recovered.as_ref() {
            cached_types.insert(type_idx, recovered.clone());
        }
        recovered
    }
}

fn checked_default_struct_layout(types: &[Type]) -> Option<(Vec<u32>, u32)> {
    let mut field_sizes = Vec::with_capacity(types.len());
    let mut field_alignments = Vec::with_capacity(types.len());
    for ty in types {
        field_sizes.push(u32::try_from(checked_type_size_in_bytes(ty)?).ok()?);
        field_alignments.push(u16::try_from(ty.min_alignment()).ok()?);
    }

    let struct_alignment = field_alignments.iter().copied().max().unwrap_or(1);
    let mut offset = 0u32;
    let mut offsets = Vec::with_capacity(types.len());
    for (size, alignment) in field_sizes.into_iter().zip(field_alignments) {
        offset = checked_align_up(offset, u32::from(alignment))?;
        offsets.push(offset);
        offset = offset.checked_add(size)?;
    }
    let size = checked_align_up(offset, u32::from(struct_alignment))?;
    Some((offsets, size))
}

fn checked_align_up(value: u32, alignment: u32) -> Option<u32> {
    let remainder = value % alignment;
    if remainder == 0 {
        Some(value)
    } else {
        value.checked_add(alignment - remainder)
    }
}

fn checked_type_size_in_bytes(ty: &Type) -> Option<usize> {
    let bits = checked_type_size_in_bits(ty)?;
    (bits / 8).checked_add(usize::from(!bits.is_multiple_of(8)))
}

fn checked_type_size_in_bits(ty: &Type) -> Option<usize> {
    match ty {
        Type::Unknown | Type::Never | Type::Variadic => Some(0),
        Type::I1 => Some(1),
        Type::I8 | Type::U8 => Some(8),
        Type::I16 | Type::U16 => Some(16),
        Type::I32 | Type::U32 | Type::Felt | Type::Ptr(_) | Type::Function(_) => Some(32),
        Type::I64 | Type::U64 | Type::F64 => Some(64),
        Type::I128 | Type::U128 => Some(128),
        Type::U256 => Some(256),
        Type::Struct(ty) => ty.size().checked_mul(8),
        Type::Enum(ty) => ty.size_in_bytes().checked_mul(8),
        Type::Array(ty) => match ty.len() {
            0 => Some(0),
            1 => checked_type_size_in_bits(ty.element_type()),
            count => {
                let element_size = checked_type_size_in_bits(ty.element_type())?;
                let element_alignment = ty.element_type().min_alignment().checked_mul(8)?;
                let padded_element_size = checked_align_up_usize(element_size, element_alignment)?;
                padded_element_size.checked_mul(count - 1)?.checked_add(element_size)
            },
        },
        // A list is a fat pointer: a 32-bit length followed by a 32-bit pointer.
        Type::List(_) => Some(64),
    }
}

fn checked_align_up_usize(value: usize, alignment: usize) -> Option<usize> {
    let remainder = value % alignment;
    if remainder == 0 {
        Some(value)
    } else {
        value.checked_add(alignment - remainder)
    }
}

// DEBUG FILE INFO
// ================================================================================================

/// Source file information.
///
/// Contains the path and optional metadata for a source file referenced by debug info.
///
/// TODO: Consider adding `directory_idx: Option<u32>` to reduce serialized debug info size.
/// When `directory_idx` is set, `path_idx` would be a relative path; otherwise `path_idx`
/// is expected to be absolute. This would allow sharing common directory prefixes across
/// multiple files.
#[derive(
    Debug,
    Copy,
    Clone,
    PartialEq,
    Eq,
    Hash,
    zerocopy::FromBytes,
    zerocopy::Immutable,
    zerocopy::IntoBytes,
    zerocopy::KnownLayout,
)]
#[repr(C)]
#[cfg_attr(
    all(feature = "arbitrary", test),
    miden_test_serialization_macros::serialization_test
)]
pub struct DebugFileInfo {
    /// Full path to the source file (index into string table).
    pub path_idx: DebugStringIdx,
    /// Optional checksum of the file content for verification.
    ///
    /// When present, debuggers can use this to verify that the source file on disk
    /// matches the version used during compilation.
    ///
    /// Boxed to reduce the size of `DebugFileInfo` when checksums are not used.
    pub(super) checksum: [u8; 32],
}

impl DebugFileInfo {
    // Ensure that DebugFileInfo records adhere to size/alignment requirements we assume elsewhere
    const _DEBUG_FILE_INFO_SIZE_CHECK: () = const {
        assert!(
            size_of::<DebugFileInfo>().is_multiple_of(align_of::<DebugFileInfo>()),
            "expected the size of DebugFileInfo to be a multiple of its alignment"
        );
    };

    pub(crate) const EMPTY_CHECKSUM: [u8; 32] = [0u8; 32];

    /// Creates a new file info with a path.
    pub fn new(path_idx: DebugStringIdx) -> Self {
        Self { path_idx, checksum: Self::EMPTY_CHECKSUM }
    }

    /// Sets the checksum.
    pub fn with_checksum(mut self, checksum: [u8; 32]) -> Self {
        self.checksum = checksum;
        self
    }

    pub fn checksum(&self) -> Option<&[u8; 32]> {
        if self.checksum == Self::EMPTY_CHECKSUM {
            None
        } else {
            Some(&self.checksum)
        }
    }
}

// DEBUG FUNCTION INFO
// ================================================================================================

/// Debug information for a function.
///
/// Links source-level function information to the compiled MAST representation.
pub type DebugFunctionInfo = FunctionInfo<DebugSourceNodeId>;

// The ordering of fields in this struct is carefully chosen to ensure there are no padding bytes
// between fields - you must ensure that adding new fields or removing them is done such that this
// property is perserved.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(C)]
pub struct FunctionInfo<N: Idx> {
    /// MAST root digest of this function.
    ///
    /// This links the debug info to the compiled code if `source_node` is unknown
    pub mast_root: Word,
    /// The source occurrance this function is linked to, if known
    pub source_node: OptionalIndex<N>,
    /// Type signature of this function (index into type table, optional)
    pub type_idx: OptionalIndex<DebugTypeIdx>,
    /// Assembler/linker-visible name (index into string table, optional).
    ///
    /// Set when the name known to the linker differs from the name as written in the source code
    /// (which is tracked by name_idx).
    pub linkage_name_idx: OptionalIndex<DebugStringIdx>,
    /// Name of the function (index into string table).
    ///
    /// When `linkage_name_idx` is unset, this is also the assembler/linker-visible name.
    pub name_idx: DebugStringIdx,
    /// File containing this function (index into file table)
    pub file_idx: DebugFileIdx,
    /// Line index where the function starts (0-indexed)
    pub line: LineIndex,
    /// Column index where the function starts (0-indexed)
    pub column: ColumnIndex,
}

impl<N: Idx> FunctionInfo<N> {
    // Ensure that FunctionInfo records adhere to size/alignment requirements we assume elsewhere
    const _FUNCTION_INFO_SIZE_CHECK: () = const {
        assert!(
            size_of::<FunctionInfo<N>>().is_multiple_of(align_of::<FunctionInfo<N>>()),
            "expected the size of FunctionInfo to be a multiple of its alignment"
        );
    };

    /// Creates a new function info.
    pub fn new(
        source_node: Option<N>,
        name_idx: DebugStringIdx,
        file_idx: DebugFileIdx,
        line: LineNumber,
        column: ColumnNumber,
        mast_root: Word,
    ) -> Self {
        Self {
            source_node: source_node.into(),
            name_idx,
            linkage_name_idx: OptionalIndex::none(),
            file_idx,
            line: line.to_index(),
            column: column.to_index(),
            type_idx: OptionalIndex::none(),
            mast_root,
        }
    }

    /// Sets the linkage name.
    pub fn with_linkage_name(mut self, linkage_name_idx: DebugStringIdx) -> Self {
        self.linkage_name_idx = OptionalIndex::some(linkage_name_idx);
        self
    }

    /// Sets the type index.
    pub fn with_type(mut self, type_idx: DebugTypeIdx) -> Self {
        self.type_idx = OptionalIndex::some(type_idx);
        self
    }
}

#[cfg(test)]
impl PackageDebugInfo {
    /// Corrupts a decoded file-table reference so package validation tests can exercise invalid
    /// serialized input that the public builder intentionally refuses to construct.
    pub(crate) fn set_file_path_index_for_test(
        &mut self,
        file_idx: DebugFileIdx,
        path_idx: DebugStringIdx,
    ) {
        self.files[file_idx].path_idx = path_idx;
    }

    /// Corrupts a decoded location-table reference for package validation tests.
    pub(crate) fn set_location_file_index_for_test(
        &mut self,
        location_idx: DebugLocIdx,
        file_idx: DebugFileIdx,
    ) {
        self.locations[location_idx].file_idx = file_idx;
    }

    /// Corrupts an error-message string reference for package validation tests.
    pub(crate) fn set_error_message_index_for_test(
        &mut self,
        message_idx: usize,
        string_idx: DebugStringIdx,
    ) {
        self.error_messages[message_idx].message = string_idx;
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;

    use miden_debug_types::{ByteIndex, Location, Uri};

    use super::*;
    use crate::debug_info::PackageDebugInfoBuilder;

    fn source_node(
        exec_node: MastNodeId,
        children: Vec<DebugSourceNodeId>,
        op_start: u32,
        op_end: u32,
    ) -> DebugSourceNode {
        DebugSourceNode {
            exec_node,
            children,
            op_start,
            op_end,
            asm_ops: Vec::new(),
            debug_vars: Vec::new(),
            inline_calls: Vec::new(),
        }
    }

    fn debug_info_builder_with_function() -> (PackageDebugInfoBuilder, DebugFunctionIdx) {
        let mut builder = PackageDebugInfoBuilder::default();
        let file_idx = builder.add_file(Uri::new("invalid-option.masm"), None);
        let name_idx = builder.add_string("function");
        let function_idx = builder.add_function(DebugFunctionInfo::new(
            None,
            name_idx,
            file_idx,
            LineNumber::new(1).unwrap(),
            ColumnNumber::new(1).unwrap(),
            Word::default(),
        ));
        (builder, function_idx)
    }

    #[test]
    fn recover_registered_pointer_caches_its_pointee() {
        let mut builder = PackageDebugInfoBuilder::default();
        let pointee_idx = builder.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U32));
        let pointer_idx =
            builder.add_type(DebugTypeInfo::Pointer { pointee_type_idx: pointee_idx });
        let debug_info = builder.build();
        let mut cache = FxHashMap::default();

        let (recovered, declared) = debug_info[pointer_idx]
            .recover_registered_type(debug_info.as_ref(), &mut cache)
            .expect("pointer should be recoverable");

        let Type::Ptr(pointer) = recovered else {
            panic!("expected a recovered pointer");
        };
        assert_eq!(pointer.pointee(), &Type::U32);
        assert!(matches!(declared.as_deref(), Some(TypeExpr::Ptr(_))));
        assert_eq!(cache.get(&pointee_idx).map(|(ty, _)| ty), Some(&Type::U32));
    }

    #[test]
    fn recover_registered_fixed_and_dynamic_arrays() {
        let mut builder = PackageDebugInfoBuilder::default();
        let element_idx = builder.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U16));
        let fixed_idx = builder.add_type(DebugTypeInfo::Array {
            element_type_idx: element_idx,
            count: Some(3),
        });
        let dynamic_idx = builder.add_type(DebugTypeInfo::Array {
            element_type_idx: element_idx,
            count: None,
        });
        let debug_info = builder.build();
        let mut cache = FxHashMap::default();

        let (fixed, fixed_declared) = debug_info[fixed_idx]
            .recover_registered_type(debug_info.as_ref(), &mut cache)
            .expect("fixed array should be recoverable");
        let Type::Array(fixed) = fixed else {
            panic!("expected a recovered fixed array");
        };
        assert_eq!(fixed.element_type(), &Type::U16);
        assert_eq!(fixed.len(), 3);
        assert!(matches!(fixed_declared.as_deref(), Some(TypeExpr::Array(_))));

        let (dynamic, dynamic_declared) = debug_info[dynamic_idx]
            .recover_registered_type(debug_info.as_ref(), &mut cache)
            .expect("dynamic array should be recoverable as a list");
        let Type::List(element) = dynamic else {
            panic!("expected a recovered list");
        };
        assert_eq!(element.as_ref(), &Type::U16);
        assert!(dynamic_declared.is_none());
    }

    fn recursive_node_type() -> Type {
        use miden_assembly_syntax::ast::types::{
            RecursiveTypeBuilder, StructTemplate, TypeRepr, TypeTemplate,
        };

        let mut builder = RecursiveTypeBuilder::new();
        builder.define_struct(
            "Node",
            StructTemplate::named(
                "Node",
                TypeRepr::Default,
                [
                    ("value", TypeTemplate::from(Type::U32)),
                    ("next", TypeTemplate::ptr(TypeTemplate::rec("Node"))),
                ],
            ),
        );
        builder.build().expect("Node should build").remove("Node").expect("Node")
    }

    #[test]
    fn register_and_recover_a_self_recursive_struct() {
        let node = recursive_node_type();

        let mut builder = PackageDebugInfoBuilder::default();
        let node_idx = builder
            .register_debug_type(None, None, &node)
            .expect("a recursive struct should be registerable");
        let debug_info = builder.build();
        let mut cache = FxHashMap::default();

        let (recovered, _) = recover_type_at(node_idx, debug_info.as_ref(), &mut cache)
            .expect("a recursive struct should be recoverable");

        // The debug format stores one name per aggregate row, so it cannot carry both a
        // definition's binding key and its declared name. Recovery therefore reproduces the
        // type's shape rather than its exact identity, in the same way it already cannot
        // reproduce `TypeRepr`. What must survive is the recursion itself.
        let Type::Struct(recovered_ref) = &recovered else {
            panic!("expected a struct")
        };
        assert!(recovered_ref.is_recursive());
        assert_eq!(recovered_ref.name().as_deref(), Some("Node"));
        assert_eq!(recovered_ref.size(), node.size_in_bytes());

        let body = recovered_ref.get();
        assert_eq!(body.fields().len(), 2);
        assert_eq!(body.fields()[0].ty, Type::U32);
        let Type::Ptr(next) = &body.fields()[1].ty else {
            panic!("expected a pointer")
        };
        // Descending through the backedge lands back on the recovered type.
        assert_eq!(next.pointee(), &recovered);
    }

    #[test]
    fn register_and_recover_mutually_recursive_structs() {
        use miden_assembly_syntax::ast::types::{
            RecursiveTypeBuilder, StructTemplate, TypeRepr, TypeTemplate,
        };

        let mut builder = RecursiveTypeBuilder::new();
        builder
            .define_struct(
                "A",
                StructTemplate::named(
                    "A",
                    TypeRepr::Default,
                    [("b", TypeTemplate::ptr(TypeTemplate::rec("B")))],
                ),
            )
            .define_struct(
                "B",
                StructTemplate::named(
                    "B",
                    TypeRepr::Default,
                    [("a", TypeTemplate::ptr(TypeTemplate::rec("A")))],
                ),
            );
        let built = builder.build().expect("should build");
        let a = built.get("A").expect("A").clone();

        let mut debug_builder = PackageDebugInfoBuilder::default();
        let a_idx = debug_builder
            .register_debug_type(None, None, &a)
            .expect("a mutual group should be registerable");
        let debug_info = debug_builder.build();
        let mut cache = FxHashMap::default();

        let (recovered, _) = recover_type_at(a_idx, debug_info.as_ref(), &mut cache)
            .expect("a mutual group should be recoverable");

        // A -> b -> B -> a must come back around to A.
        let Type::Struct(a_ref) = &recovered else {
            panic!("expected a struct")
        };
        assert!(a_ref.is_recursive());
        assert_eq!(a_ref.name().as_deref(), Some("A"));

        let a_body = a_ref.get();
        let Type::Ptr(to_b) = &a_body.fields()[0].ty else {
            panic!("expected a pointer")
        };
        let Type::Struct(b_ref) = to_b.pointee() else {
            panic!("expected a struct")
        };
        assert_eq!(b_ref.name().as_deref(), Some("B"));

        let b_body = b_ref.get();
        let Type::Ptr(to_a) = &b_body.fields()[0].ty else {
            panic!("expected a pointer")
        };
        assert_eq!(to_a.pointee(), &recovered);
    }

    #[test]
    fn recovery_rejects_a_cycle_that_crosses_no_barrier() {
        // A struct whose field points straight back at the struct denotes an infinitely sized
        // type. Emission cannot produce this, but a corrupt or hostile package can.
        let mut builder = PackageDebugInfoBuilder::default();
        let name_idx = builder.add_string("Bad");
        let field_name = builder.add_string("self");
        let reserved = builder.add_type(DebugTypeInfo::Unknown);
        builder.replace_type_for_test(
            reserved,
            DebugTypeInfo::Struct {
                name_idx,
                size: 0,
                fields: vec![DebugFieldInfo {
                    name_idx: field_name,
                    type_idx: reserved,
                    offset: 0,
                }],
            },
        );
        let debug_info = builder.build();
        let mut cache = FxHashMap::default();

        assert!(recover_type_at(reserved, debug_info.as_ref(), &mut cache).is_none());
    }

    #[test]
    fn recovery_rejects_a_cycle_with_no_aggregate() {
        // A pointer row that points at itself denotes no type at all.
        let mut builder = PackageDebugInfoBuilder::default();
        let reserved = builder.add_type(DebugTypeInfo::Unknown);
        builder
            .replace_type_for_test(reserved, DebugTypeInfo::Pointer { pointee_type_idx: reserved });
        let debug_info = builder.build();
        let mut cache = FxHashMap::default();

        assert!(recover_type_at(reserved, debug_info.as_ref(), &mut cache).is_none());
    }

    #[test]
    fn recovery_from_a_row_inside_the_cycle_succeeds() {
        // A debug variable's type_id can name any row, including the pointer that closes a
        // recursive cycle. Recovering from there must work, not just from the aggregate.
        let node = recursive_node_type();

        let mut builder = PackageDebugInfoBuilder::default();
        let node_idx = builder.register_debug_type(None, None, &node).expect("registerable");
        let debug_info = builder.build();

        let DebugTypeInfo::Struct { fields, .. } = &debug_info[node_idx] else {
            panic!("expected a struct row");
        };
        let pointer_idx = fields[1].type_idx;
        assert!(
            matches!(debug_info[pointer_idx], DebugTypeInfo::Pointer { .. }),
            "expected the `next` field to be a pointer row"
        );

        let mut cache = FxHashMap::default();
        let (recovered, _) = recover_type_at(pointer_idx, debug_info.as_ref(), &mut cache)
            .expect("a row inside the cycle should be recoverable");
        assert!(recovered.is_pointer());
    }

    #[test]
    fn recovery_rejects_a_struct_row_with_too_many_fields() {
        // `StructType` admits at most 255 fields, so a row carrying 256 must be rejected rather
        // than reaching the constructor and panicking.
        let mut builder = PackageDebugInfoBuilder::default();
        let name_idx = builder.add_string("Big");
        let u8_idx = builder.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U8));
        let fields = (0..256)
            .map(|i| DebugFieldInfo {
                name_idx: builder.add_string(alloc::format!("f{i}")),
                type_idx: u8_idx,
                offset: i,
            })
            .collect::<Vec<_>>();
        let big = builder.add_type(DebugTypeInfo::Struct { name_idx, size: 256, fields });
        let debug_info = builder.build();
        let mut cache = FxHashMap::default();

        assert!(recover_type_at(big, debug_info.as_ref(), &mut cache).is_none());
    }

    #[test]
    fn recovery_handles_a_long_decoded_pointer_chain_without_aborting() {
        // A metered decode accepts a graph like this, so recovery has to survive it: a struct
        // whose field starts a long pointer chain that loops back to the struct.
        const POINTER_COUNT: u32 = 100_000;

        let mut builder = PackageDebugInfoBuilder::default();
        let struct_name = builder.add_string("Node");
        let field_name = builder.add_string("next");
        let root = DebugTypeIdx::from(0);
        let first_pointer = DebugTypeIdx::from(1);
        assert_eq!(
            builder.add_type(DebugTypeInfo::Struct {
                name_idx: struct_name,
                size: 4,
                fields: vec![DebugFieldInfo {
                    name_idx: field_name,
                    type_idx: first_pointer,
                    offset: 0,
                }],
            }),
            root
        );
        for index in 1..=POINTER_COUNT {
            let target = if index == POINTER_COUNT {
                root
            } else {
                DebugTypeIdx::from(index + 1)
            };
            assert_eq!(
                builder.add_type(DebugTypeInfo::Pointer { pointee_type_idx: target }),
                DebugTypeIdx::from(index)
            );
        }

        let debug_info = builder.build();
        let mut cache = FxHashMap::default();

        // Either a recovered type or a clean refusal is fine; aborting is not.
        let _ = recover_type_at(root, debug_info.as_ref(), &mut cache);
    }

    #[test]
    fn recovery_rejects_a_recursive_row_whose_layout_does_not_match() {
        // A packed row: size 9 with fields at 0/1/5. Recovery rebuilds the type with the default
        // representation, which lays those fields out at 0/4/8 with size 12, so the recovered
        // type does not describe the same memory the row does.
        let mut builder = PackageDebugInfoBuilder::default();
        let name_idx = builder.add_string("Packed");
        let u8_idx = builder.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U8));
        let u32_idx = builder.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U32));
        let root = builder.add_type(DebugTypeInfo::Unknown);
        let pointer = builder.add_type(DebugTypeInfo::Pointer { pointee_type_idx: root });
        let a = builder.add_string("a");
        let b = builder.add_string("b");
        let next = builder.add_string("next");
        let fields = vec![
            DebugFieldInfo { name_idx: a, type_idx: u8_idx, offset: 0 },
            DebugFieldInfo {
                name_idx: b,
                type_idx: u32_idx,
                offset: 1,
            },
            DebugFieldInfo {
                name_idx: next,
                type_idx: pointer,
                offset: 5,
            },
        ];
        builder.replace_type_for_test(root, DebugTypeInfo::Struct { name_idx, size: 9, fields });
        let debug_info = builder.build();
        let mut cache = FxHashMap::default();

        assert!(recover_type_at(root, debug_info.as_ref(), &mut cache).is_none());
    }

    #[test]
    fn register_and_recover_list_round_trips() {
        let mut builder = PackageDebugInfoBuilder::default();
        let list_ty = Type::List(Arc::new(Type::U16));
        let list_idx = builder
            .register_debug_type(None, None, &list_ty)
            .expect("list should be registerable");
        let debug_info = builder.build();
        let mut cache = FxHashMap::default();

        let (recovered, _) = debug_info[list_idx]
            .recover_registered_type(debug_info.as_ref(), &mut cache)
            .expect("list should be recoverable");

        assert_eq!(recovered, list_ty);
    }

    #[test]
    fn register_and_recover_struct_containing_a_list_field() {
        use miden_assembly_syntax::ast::types::StructType;

        let mut builder = PackageDebugInfoBuilder::default();
        let struct_ty = Type::from(Arc::new(StructType::named(
            Arc::from("holder"),
            [
                (Arc::from("count"), Type::U32),
                (Arc::from("items"), Type::List(Arc::new(Type::U8))),
            ],
        )));
        let struct_idx = builder
            .register_debug_type(None, None, &struct_ty)
            .expect("struct should be registerable");
        let debug_info = builder.build();
        let mut cache = FxHashMap::default();

        let (recovered, _) = debug_info[struct_idx]
            .recover_registered_type(debug_info.as_ref(), &mut cache)
            .expect("struct containing a list should be recoverable");

        assert_eq!(recovered, struct_ty);
    }

    #[test]
    fn recover_registered_struct_and_enum_round_trip() {
        use miden_assembly_syntax::ast::types::{ArrayType, EnumType, StructType, Variant};

        let array = Type::Array(Arc::new(ArrayType::new(Type::U8, 2)));
        let struct_ty = Type::from(Arc::new(StructType::named(
            Arc::from("pair"),
            [(Arc::from("left"), Type::U32), (Arc::from("right"), array)],
        )));
        let enum_ty = Type::from(Arc::new(
            EnumType::new(
                Arc::from("option_u32"),
                Type::U8,
                [
                    Variant::c_like(Arc::from("none"), Some(0)),
                    Variant::new(Arc::from("some"), Type::U32, Some(1)),
                ],
            )
            .unwrap(),
        ));
        let mut builder = PackageDebugInfoBuilder::default();
        let struct_idx = builder.register_debug_type(None, None, &struct_ty).unwrap();
        let enum_idx = builder.register_debug_type(None, None, &enum_ty).unwrap();
        let debug_info = builder.build();
        let mut cache = FxHashMap::default();

        let (recovered_struct, declared_struct) = debug_info[struct_idx]
            .recover_registered_type(debug_info.as_ref(), &mut cache)
            .expect("struct should be recoverable");
        assert_eq!(recovered_struct, struct_ty);
        assert!(matches!(declared_struct.as_deref(), Some(TypeExpr::Struct(_))));

        let (recovered_enum, declared_enum) = debug_info[enum_idx]
            .recover_registered_type(debug_info.as_ref(), &mut cache)
            .expect("enum should be recoverable");
        assert_eq!(recovered_enum, enum_ty);
        assert!(declared_enum.is_none());
    }

    #[test]
    fn recover_registered_functions_use_fast_calling_convention() {
        use miden_assembly_syntax::ast::types::CallConv;

        let mut builder = PackageDebugInfoBuilder::default();
        let u32_idx = builder.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U32));
        let void_idx = builder.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::Void));
        let no_return_idx = builder.add_type(DebugTypeInfo::Function {
            return_type_idx: None,
            param_type_indices: vec![u32_idx],
        });
        let void_return_idx = builder.add_type(DebugTypeInfo::Function {
            return_type_idx: Some(void_idx),
            param_type_indices: vec![u32_idx],
        });
        let value_return_idx = builder.add_type(DebugTypeInfo::Function {
            return_type_idx: Some(u32_idx),
            param_type_indices: vec![u32_idx],
        });
        let debug_info = builder.build();
        let mut cache = FxHashMap::default();

        for function_idx in [no_return_idx, void_return_idx] {
            let (function, declared) = debug_info[function_idx]
                .recover_registered_type(debug_info.as_ref(), &mut cache)
                .expect("function should be recoverable");
            let Type::Function(function) = function else {
                panic!("expected a recovered function");
            };
            assert_eq!(function.calling_convention(), CallConv::Fast);
            assert_eq!(function.params(), &[Type::U32]);
            assert!(function.results().is_empty());
            assert!(declared.is_none());
        }

        let (function, _) = debug_info[value_return_idx]
            .recover_registered_type(debug_info.as_ref(), &mut cache)
            .expect("function should be recoverable");
        let Type::Function(function) = function else {
            panic!("expected a recovered function");
        };
        assert_eq!(function.calling_convention(), CallConv::Fast);
        assert_eq!(function.results(), &[Type::U32]);
    }

    #[test]
    fn recover_registered_type_rejects_cycles_and_unsized_aggregates() {
        let mut cyclic_builder = PackageDebugInfoBuilder::default();
        let first = cyclic_builder
            .add_type(DebugTypeInfo::Pointer { pointee_type_idx: DebugTypeIdx::from(1) });
        let second = cyclic_builder
            .add_type(DebugTypeInfo::Pointer { pointee_type_idx: DebugTypeIdx::from(0) });
        assert_eq!(first, DebugTypeIdx::from(0));
        assert_eq!(second, DebugTypeIdx::from(1));
        let cyclic = cyclic_builder.build();
        assert!(
            cyclic[first]
                .recover_registered_type(cyclic.as_ref(), &mut FxHashMap::default())
                .is_none()
        );

        let mut aggregate_builder = PackageDebugInfoBuilder::default();
        let name_idx = aggregate_builder.add_string("unsized");
        let field_name_idx = aggregate_builder.add_string("items");
        let element_idx =
            aggregate_builder.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U8));
        let list_idx = aggregate_builder.add_type(DebugTypeInfo::Array {
            element_type_idx: element_idx,
            count: None,
        });
        let struct_idx = aggregate_builder.add_type(DebugTypeInfo::Struct {
            name_idx,
            size: 0,
            fields: vec![DebugFieldInfo {
                name_idx: field_name_idx,
                type_idx: list_idx,
                offset: 0,
            }],
        });
        let aggregate = aggregate_builder.build();
        assert!(
            aggregate[struct_idx]
                .recover_registered_type(aggregate.as_ref(), &mut FxHashMap::default())
                .is_none()
        );
    }

    #[test]
    fn file_uri_lookup_uses_the_stored_representation() {
        let mut builder = PackageDebugInfoBuilder::default();
        let uri = Uri::new("file:///src/main.masm");
        let file_idx = builder.add_file(uri.clone(), None);

        assert_eq!(builder.get_file_index_by_uri(&uri), Some(file_idx));

        let debug_info = builder.build();
        assert_eq!(debug_info.get_file_index_by_uri(&uri), Some(file_idx));
    }

    #[test]
    fn trimming_file_paths_does_not_mutate_shared_strings() {
        let absolute_path: Arc<str> = Arc::from("/workspace/src/main.masm");
        let trimmed_path: Arc<str> = Arc::from("src/main.masm");
        let mut builder = PackageDebugInfoBuilder::default();
        let file_a = builder.add_file(Uri::from(absolute_path.clone()), None);
        let file_b = builder.add_file(Uri::from(absolute_path.clone()), Some([1; 32]));
        let trimmed_path_idx = builder.add_string(trimmed_path.clone());
        assert!(builder.add_error_message(7, absolute_path.clone()));
        let mut debug_info = *builder.build();
        let mut trim_calls = 0;

        debug_info.trim_file_paths(|path| {
            trim_calls += 1;
            assert_eq!(path, absolute_path.as_ref());
            Some(trimmed_path.clone())
        });

        assert_eq!(trim_calls, 1, "a shared file path should only be trimmed once");
        assert_eq!(debug_info[file_a].path_idx, trimmed_path_idx);
        assert_eq!(debug_info[file_b].path_idx, trimmed_path_idx);
        assert_eq!(debug_info.error_message(7).as_deref(), Some(absolute_path.as_ref()));
        assert_eq!(debug_info.strings().len(), 2, "the existing trimmed string should be reused");
    }

    #[test]
    fn trimming_file_paths_identity_is_a_noop_for_shared_paths() {
        let absolute_path: Arc<str> = Arc::from("/workspace/src/main.masm");
        let mut builder = PackageDebugInfoBuilder::default();
        builder.add_file(Uri::from(absolute_path.clone()), None);
        assert!(builder.add_error_message(7, absolute_path));
        let mut debug_info = *builder.build();
        let original = debug_info.clone();

        debug_info.trim_file_paths(|path| Some(Arc::from(path)));

        assert_eq!(debug_info, original);
    }

    #[test]
    fn trimming_file_paths_preserves_each_non_file_string_user() {
        use miden_assembly_syntax::ast::DebugVarLocation;

        fn assert_preserved<Handle>(
            kind: &str,
            configure: impl FnOnce(&mut PackageDebugInfoBuilder, DebugFileIdx, DebugStringIdx) -> Handle,
            resolve: impl Fn(&PackageDebugInfo, &Handle) -> DebugStringIdx,
        ) {
            let absolute_path: Arc<str> = Arc::from("/workspace/src/main.masm");
            let trimmed_path: Arc<str> = Arc::from("src/main.masm");
            let mut builder = PackageDebugInfoBuilder::default();
            let file_idx = builder.add_file(Uri::from(absolute_path.clone()), None);
            let shared_idx = builder.add_string(absolute_path.clone());
            let handle = configure(&mut builder, file_idx, shared_idx);
            let mut debug_info = *builder.build();
            assert_eq!(resolve(&debug_info, &handle), shared_idx, "{kind} before trimming");

            debug_info.trim_file_paths(|_| Some(trimmed_path.clone()));

            assert_ne!(debug_info[file_idx].path_idx, shared_idx, "{kind}");
            assert_eq!(
                debug_info.get_string(debug_info[file_idx].path_idx).as_deref(),
                Some(trimmed_path.as_ref()),
                "{kind}"
            );
            let resolved_idx = resolve(&debug_info, &handle);
            assert_eq!(resolved_idx, shared_idx, "{kind} after trimming");
            assert_eq!(
                debug_info.get_string(resolved_idx).as_deref(),
                Some(absolute_path.as_ref()),
                "{kind}"
            );
        }

        assert_preserved(
            "struct name",
            |builder, _, shared_idx| {
                builder.add_type(DebugTypeInfo::Struct {
                    name_idx: shared_idx,
                    size: 0,
                    fields: Vec::new(),
                })
            },
            |debug_info, type_idx| match debug_info.get_type(*type_idx).unwrap() {
                DebugTypeInfo::Struct { name_idx, .. } => *name_idx,
                _ => unreachable!(),
            },
        );
        assert_preserved(
            "field name",
            |builder, _, shared_idx| {
                let name_idx = builder.add_string("struct");
                let type_idx = builder.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U8));
                builder.add_type(DebugTypeInfo::Struct {
                    name_idx,
                    size: 1,
                    fields: vec![DebugFieldInfo {
                        name_idx: shared_idx,
                        type_idx,
                        offset: 0,
                    }],
                })
            },
            |debug_info, type_idx| match debug_info.get_type(*type_idx).unwrap() {
                DebugTypeInfo::Struct { fields, .. } => fields[0].name_idx,
                _ => unreachable!(),
            },
        );
        assert_preserved(
            "enum name",
            |builder, _, shared_idx| {
                let discriminant_type_idx =
                    builder.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U8));
                builder.add_type(DebugTypeInfo::Enum {
                    name_idx: shared_idx,
                    size: 1,
                    discriminant_type_idx,
                    variants: Vec::new(),
                })
            },
            |debug_info, type_idx| match debug_info.get_type(*type_idx).unwrap() {
                DebugTypeInfo::Enum { name_idx, .. } => *name_idx,
                _ => unreachable!(),
            },
        );
        assert_preserved(
            "variant name",
            |builder, _, shared_idx| {
                let name_idx = builder.add_string("enum");
                let discriminant_type_idx =
                    builder.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U8));
                builder.add_type(DebugTypeInfo::Enum {
                    name_idx,
                    size: 1,
                    discriminant_type_idx,
                    variants: vec![DebugVariantInfo {
                        name_idx: shared_idx,
                        type_idx: None,
                        payload_offset: None,
                        discriminant: 0,
                    }],
                })
            },
            |debug_info, type_idx| match debug_info.get_type(*type_idx).unwrap() {
                DebugTypeInfo::Enum { variants, .. } => variants[0].name_idx,
                _ => unreachable!(),
            },
        );
        assert_preserved(
            "function name",
            |builder, file_idx, shared_idx| {
                builder.add_function(DebugFunctionInfo::new(
                    None,
                    shared_idx,
                    file_idx,
                    LineNumber::new(1).unwrap(),
                    ColumnNumber::new(1).unwrap(),
                    Word::default(),
                ))
            },
            |debug_info, function_idx| debug_info.get_function(*function_idx).unwrap().name_idx,
        );
        assert_preserved(
            "function linkage name",
            |builder, file_idx, shared_idx| {
                let name_idx = builder.add_string("function");
                builder.add_function(
                    DebugFunctionInfo::new(
                        None,
                        name_idx,
                        file_idx,
                        LineNumber::new(1).unwrap(),
                        ColumnNumber::new(1).unwrap(),
                        Word::default(),
                    )
                    .with_linkage_name(shared_idx),
                )
            },
            |debug_info, function_idx| {
                debug_info
                    .get_function(*function_idx)
                    .unwrap()
                    .linkage_name_idx
                    .into_option()
                    .unwrap()
            },
        );
        assert_preserved(
            "operation name",
            |builder, _, shared_idx| {
                let context_name_idx = builder.add_string("context");
                let mut node = source_node(MastNodeId::new_unchecked(0), Vec::new(), 0, 1);
                node.asm_ops
                    .push(DebugSourceAsmOp::new(0, None, context_name_idx, shared_idx, 1));
                builder.add_node(node).unwrap()
            },
            |debug_info, source_idx| debug_info[*source_idx].asm_ops[0].op_name_idx,
        );
        assert_preserved(
            "debug variable name",
            |builder, _, shared_idx| {
                let mut node = source_node(MastNodeId::new_unchecked(0), Vec::new(), 0, 1);
                node.debug_vars.push(DebugSourceVar {
                    op_idx: 0,
                    name_idx: shared_idx,
                    type_id: None,
                    arg_idx: None,
                    location_idx: None,
                    value_location: DebugVarLocation::Stack(0),
                });
                builder.add_node(node).unwrap()
            },
            |debug_info, source_idx| debug_info[*source_idx].debug_vars[0].name_idx,
        );
    }

    #[test]
    fn trimming_file_paths_replaces_file_only_strings_in_place() {
        let absolute_path: Arc<str> = Arc::from("/workspace/src/main.masm");
        let trimmed_path: Arc<str> = Arc::from("src/main.masm");
        let mut builder = PackageDebugInfoBuilder::default();
        let file_idx = builder.add_file(Uri::from(absolute_path.clone()), None);
        builder.add_string(trimmed_path.clone());
        let mut debug_info = *builder.build();
        let path_idx = debug_info[file_idx].path_idx;

        debug_info.trim_file_paths(|path| {
            assert_eq!(path, absolute_path.as_ref());
            Some(trimmed_path.clone())
        });

        assert_eq!(debug_info[file_idx].path_idx, path_idx);
        assert_eq!(debug_info.get_string(path_idx).as_deref(), Some(trimmed_path.as_ref()));
        assert!(!debug_info.strings().iter().any(|string| string == &absolute_path));
    }

    #[test]
    fn trimming_file_paths_does_not_mutate_a_remap_target() {
        let path_a: Arc<str> = Arc::from("a.masm");
        let path_b: Arc<str> = Arc::from("b.masm");
        let path_c: Arc<str> = Arc::from("c.masm");

        for paths in [[path_a.clone(), path_b.clone()], [path_b.clone(), path_a.clone()]] {
            let mut builder = PackageDebugInfoBuilder::default();
            let mut file_a = None;
            let mut file_b = None;
            for path in paths {
                let file_idx = builder.add_file(Uri::from(path.clone()), None);
                if path == path_a {
                    file_a = Some(file_idx);
                } else {
                    file_b = Some(file_idx);
                }
            }
            assert!(builder.add_error_message(7, path_a.clone()));
            let mut debug_info = *builder.build();

            debug_info.trim_file_paths(|path| match path {
                "a.masm" => Some(path_b.clone()),
                "b.masm" => Some(path_c.clone()),
                _ => None,
            });

            let file_a = file_a.unwrap();
            let file_b = file_b.unwrap();
            assert_eq!(
                debug_info.get_string(debug_info[file_a].path_idx).as_deref(),
                Some("b.masm")
            );
            assert_eq!(
                debug_info.get_string(debug_info[file_b].path_idx).as_deref(),
                Some("c.masm")
            );
            assert_eq!(debug_info.error_message(7).as_deref(), Some("a.masm"));
        }
    }

    #[test]
    fn trimming_file_paths_preserves_retained_targets_when_paths_converge() {
        let shared_path: Arc<str> = Arc::from("shared.masm");
        let path_a: Arc<str> = Arc::from("a.masm");
        let path_b: Arc<str> = Arc::from("b.masm");
        let path_x: Arc<str> = Arc::from("x.masm");
        let mut builder = PackageDebugInfoBuilder::default();
        let shared_file = builder.add_file(Uri::from(shared_path.clone()), None);
        let file_b = builder.add_file(Uri::from(path_b), None);
        let file_a = builder.add_file(Uri::from(path_a.clone()), None);
        assert!(builder.add_error_message(7, shared_path));
        let mut debug_info = *builder.build();

        debug_info.trim_file_paths(|path| match path {
            "shared.masm" => Some(path_a.clone()),
            "a.masm" | "b.masm" => Some(path_x.clone()),
            _ => None,
        });

        assert_eq!(
            debug_info.get_string(debug_info[shared_file].path_idx).as_deref(),
            Some("a.masm")
        );
        assert_eq!(debug_info.get_string(debug_info[file_a].path_idx).as_deref(), Some("x.masm"));
        assert_eq!(debug_info.get_string(debug_info[file_b].path_idx).as_deref(), Some("x.masm"));
        assert_eq!(debug_info[file_a].path_idx, debug_info[file_b].path_idx);
        assert_eq!(debug_info.error_message(7).as_deref(), Some("shared.masm"));
    }

    #[test]
    fn trimming_file_paths_reuses_an_in_place_duplicate() {
        let path_a: Arc<str> = Arc::from("a.masm");
        let path_b: Arc<str> = Arc::from("b.masm");
        let path_c: Arc<str> = Arc::from("c.masm");
        let path_d: Arc<str> = Arc::from("d.masm");
        let mut builder = PackageDebugInfoBuilder::default();
        let file_a = builder.add_file(Uri::from(path_a), None);
        builder.add_file(Uri::from(path_b.clone()), None);
        let file_d = builder.add_file(Uri::from(path_d.clone()), None);
        assert!(builder.add_error_message(7, path_d));
        let mut debug_info = *builder.build();

        debug_info.trim_file_paths(|path| match path {
            "a.masm" | "d.masm" => Some(path_b.clone()),
            "b.masm" => Some(path_c.clone()),
            _ => None,
        });

        assert_eq!(debug_info[file_a].path_idx, debug_info[file_d].path_idx);
        assert_eq!(
            debug_info.strings().iter().filter(|string| string.as_ref() == "b.masm").count(),
            1
        );
        assert_eq!(debug_info.error_message(7).as_deref(), Some("d.masm"));
    }

    #[test]
    fn trimming_file_paths_keeps_distinct_file_only_indices_and_calls_trimmer_once() {
        let path_a: Arc<str> = Arc::from("a.masm");
        let path_b: Arc<str> = Arc::from("b.masm");
        let mut builder = PackageDebugInfoBuilder::default();
        let file_a = builder.add_file(Uri::from(path_a), None);
        let file_b = builder.add_file(Uri::from(path_b.clone()), None);
        let mut debug_info = *builder.build();

        debug_info.trim_file_paths(|path| (path == "a.masm").then(|| path_b.clone()));
        assert_ne!(debug_info[file_a].path_idx, debug_info[file_b].path_idx);

        let mut trim_calls = 0;
        debug_info.trim_file_paths(|path| {
            assert_eq!(path, "b.masm");
            trim_calls += 1;
            Some(Arc::from(format!("trimmed-{trim_calls}.masm")))
        });

        assert_eq!(trim_calls, 1);
        assert_eq!(
            debug_info.get_string(debug_info[file_a].path_idx).as_deref(),
            Some("trimmed-1.masm")
        );
        assert_eq!(
            debug_info.get_string(debug_info[file_b].path_idx).as_deref(),
            Some("trimmed-1.masm")
        );
    }

    #[test]
    fn trimming_file_paths_twice_reuses_and_preserves_assembly_contexts() {
        let path_a: Arc<str> = Arc::from("a.masm");
        let path_b: Arc<str> = Arc::from("b.masm");
        let path_c: Arc<str> = Arc::from("c.masm");
        let mut builder = PackageDebugInfoBuilder::default();
        let file_idx = builder.add_file(Uri::from(path_a.clone()), None);
        let source_context_idx = builder.add_string(path_a.clone());
        let unrelated_context_idx = builder.add_string(path_b.clone());
        let op_name_idx = builder.add_string("add");
        let location_idx = builder.add_location(Location::new(
            Uri::from(path_a.clone()),
            ByteIndex::new(0),
            ByteIndex::new(1),
        ));
        let mut source_node_row = source_node(MastNodeId::new_unchecked(0), Vec::new(), 0, 1);
        source_node_row.asm_ops.push(DebugSourceAsmOp::new(
            0,
            Some(location_idx),
            source_context_idx,
            op_name_idx,
            1,
        ));
        let source_node_idx = builder.add_node(source_node_row).unwrap();
        let mut unrelated_node = source_node(MastNodeId::new_unchecked(1), Vec::new(), 0, 1);
        unrelated_node.asm_ops.push(DebugSourceAsmOp::new(
            0,
            Some(location_idx),
            unrelated_context_idx,
            op_name_idx,
            1,
        ));
        let unrelated_node_idx = builder.add_node(unrelated_node).unwrap();
        assert!(builder.add_error_message(7, path_a));
        let mut debug_info = *builder.build();

        debug_info.trim_file_paths(|path| (path == "a.masm").then(|| path_b.clone()));
        assert_eq!(debug_info[file_idx].path_idx, unrelated_context_idx);

        debug_info.trim_file_paths(|path| (path == "b.masm").then(|| path_c.clone()));

        let source_context_idx = debug_info[source_node_idx].asm_ops[0].context_name_idx;
        let unrelated_context_idx = debug_info[unrelated_node_idx].asm_ops[0].context_name_idx;
        assert_eq!(debug_info.get_string(debug_info[file_idx].path_idx).as_deref(), Some("c.masm"));
        assert_eq!(debug_info.get_string(source_context_idx).as_deref(), Some("a.masm"));
        assert_eq!(debug_info.get_string(unrelated_context_idx).as_deref(), Some("b.masm"));
        assert_eq!(debug_info.error_message(7).as_deref(), Some("a.masm"));
    }

    #[test]
    #[should_panic(expected = "invalid debug function linkage name index")]
    fn trimming_file_paths_rejects_invalid_function_linkage_options() {
        let (mut builder, function_idx) = debug_info_builder_with_function();
        builder.debug_info_mut().functions[function_idx].linkage_name_idx =
            OptionalIndex::invalid(3);
        let mut debug_info = *builder.build();

        debug_info.trim_file_paths(|_| None);
    }

    #[test]
    #[should_panic(
        expected = "debug file path index DebugStringIdx(3) exceeds string table length 1"
    )]
    fn trimming_file_paths_rejects_invalid_file_path_indices() {
        let mut builder = PackageDebugInfoBuilder::default();
        let file_idx = builder.add_file(Uri::new("source.masm"), None);
        builder.debug_info_mut().files[file_idx].path_idx = DebugStringIdx::from(3);
        let mut debug_info = *builder.build();

        debug_info.trim_file_paths(|_| None);
    }

    #[test]
    fn trimming_file_paths_preserves_same_location_same_text_context() {
        let absolute_path: Arc<str> = Arc::from("/workspace/src/main.masm");
        let trimmed_path: Arc<str> = Arc::from("src/main.masm");
        let mut builder = PackageDebugInfoBuilder::default();
        let file_idx = builder.add_file(Uri::from(absolute_path.clone()), None);
        let context_name_idx = builder.add_string(absolute_path.clone());
        let op_name_idx = builder.add_string("add");
        let location_idx = builder.add_location(Location::new(
            Uri::from(absolute_path.clone()),
            ByteIndex::new(0),
            ByteIndex::new(1),
        ));
        let mut source_node_row = source_node(MastNodeId::new_unchecked(0), Vec::new(), 0, 1);
        source_node_row.asm_ops.push(DebugSourceAsmOp::new(
            0,
            Some(location_idx),
            context_name_idx,
            op_name_idx,
            1,
        ));
        let source_node_idx = builder.add_node(source_node_row).unwrap();
        assert!(builder.add_error_message(7, absolute_path.clone()));
        let mut debug_info = *builder.build();

        debug_info.trim_file_paths(|path| {
            assert_eq!(path, absolute_path.as_ref());
            Some(trimmed_path.clone())
        });

        let file_path = debug_info.get_string(debug_info[file_idx].path_idx).unwrap();
        let source_context_idx = debug_info[source_node_idx].asm_ops[0].context_name_idx;
        assert_eq!(file_path.as_ref(), trimmed_path.as_ref());
        assert_eq!(
            debug_info.get_string(source_context_idx).as_deref(),
            Some(absolute_path.as_ref())
        );
        assert_eq!(debug_info.error_message(7).as_deref(), Some(absolute_path.as_ref()));
    }

    #[test]
    fn test_debug_source_map_inline_calls_are_keyed_by_source_operation() {
        let inline_a = DebugSourceInlineCall {
            op_idx: 3,
            op_end: 4,
            callee_idx: DebugFunctionIdx::from(0),
            loc_idx: DebugLocIdx::from(0),
        };
        let inline_b = DebugSourceInlineCall {
            op_idx: 3,
            op_end: 4,
            callee_idx: DebugFunctionIdx::from(1),
            loc_idx: DebugLocIdx::from(0),
        };
        let mut builder = PackageDebugInfoBuilder::default();
        let mut node_a = source_node(MastNodeId::new_unchecked(0), Vec::new(), 0, 4);
        node_a.inline_calls.push(inline_a);
        let source_a = builder.add_node(node_a).unwrap();
        let mut node_b = source_node(MastNodeId::new_unchecked(1), Vec::new(), 0, 4);
        node_b.inline_calls.push(inline_b);
        let source_b = builder.add_node(node_b).unwrap();
        let debug_info = builder.build();

        assert_eq!(
            debug_info.inline_calls_for_source_node(source_a).collect::<Vec<_>>(),
            vec![&inline_a]
        );
        assert_eq!(
            debug_info.inline_calls_for_source_node(source_b).collect::<Vec<_>>(),
            vec![&inline_b]
        );
        assert_eq!(
            debug_info.inline_calls_for_operation(source_a, 3).collect::<Vec<_>>(),
            vec![&inline_a],
        );
        assert!(debug_info.inline_calls_for_operation(source_a, 4).next().is_none());
    }

    #[test]
    fn merge_tables_into_validates_before_mutating_target() {
        let mut source = PackageDebugInfoBuilder::default();
        source.add_string("source");
        source.add_type(DebugTypeInfo::Pointer { pointee_type_idx: DebugTypeIdx::from(99) });
        let source = source.build();

        let mut target = PackageDebugInfoBuilder::default();
        target.add_string("target");
        target.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U8));
        let before_strings = target.debug_info().strings().len();
        let before_types = target.debug_info().types().len();

        let error = source.merge_tables_into(&mut target).unwrap_err();

        assert_eq!(
            error,
            DebugInfoTableRemapError::MissingType { type_idx: DebugTypeIdx::from(99) },
        );
        assert_eq!(target.debug_info().strings().len(), before_strings);
        assert_eq!(target.debug_info().types().len(), before_types);
    }

    #[test]
    fn merge_tables_into_rejects_invalid_function_options_before_mutating_target() {
        let (mut invalid_type, function_idx) = debug_info_builder_with_function();
        invalid_type.debug_info_mut().functions[function_idx].type_idx = OptionalIndex::invalid(2);
        let invalid_type = invalid_type.build();

        let (mut invalid_linkage, function_idx) = debug_info_builder_with_function();
        invalid_linkage.debug_info_mut().functions[function_idx].linkage_name_idx =
            OptionalIndex::invalid(3);
        let invalid_linkage = invalid_linkage.build();

        for (source, expected_context, expected_err) in [
            (invalid_type, "debug function type", InvalidOptionalIndexError(2)),
            (invalid_linkage, "debug function linkage name", InvalidOptionalIndexError(3)),
        ] {
            let mut target = PackageDebugInfoBuilder::default();
            target.add_string("existing target string");
            let before = (
                target.debug_info().strings().len(),
                target.debug_info().files().len(),
                target.debug_info().functions().len(),
            );

            let error = source.merge_tables_into(&mut target).unwrap_err();

            assert_eq!(
                error,
                DebugInfoTableRemapError::InvalidOptionField {
                    context: expected_context,
                    err: expected_err,
                },
            );
            assert_eq!(
                (
                    target.debug_info().strings().len(),
                    target.debug_info().files().len(),
                    target.debug_info().functions().len(),
                ),
                before,
            );
        }
    }

    #[test]
    fn merge_source_debug_rejects_invalid_function_source_option() {
        let (mut source, function_idx) = debug_info_builder_with_function();
        source.debug_info_mut().functions[function_idx].source_node = OptionalIndex::invalid(4);
        let source = source.build();

        let error = PackageDebugInfo::merge_source_debug(
            [(0, source.as_ref())],
            &miden_core::mast::MastForestRootMap::default(),
        )
        .unwrap_err();

        assert_eq!(
            error,
            DebugInfoMergeError::InvalidOptionField {
                forest_index: 0,
                context: "debug function source node",
                err: InvalidOptionalIndexError(4),
            },
        );
    }

    #[test]
    fn merge_source_debug_rejects_invalid_asm_location_option() {
        use miden_core::{
            mast::{BasicBlockNodeBuilder, DenseMastForestBuilder, MastForest},
            operations::Operation,
        };

        let mut forest_builder = DenseMastForestBuilder::new();
        let block = forest_builder
            .push_node(BasicBlockNodeBuilder::new(vec![Operation::Add]))
            .unwrap();
        forest_builder.mark_root(block);
        let (forest, remapping) = forest_builder.build_with_id_map().unwrap();
        let block = remapping.get(block).unwrap();
        let (_merged_forest, root_map) = MastForest::merge([&forest]).unwrap();

        let mut source = PackageDebugInfoBuilder::default();
        let context_name_idx = source.add_string("context");
        let op_name_idx = source.add_string("add");
        let mut asm_op = DebugSourceAsmOp::new(0, None, context_name_idx, op_name_idx, 1);
        asm_op.location_idx = OptionalIndex::invalid(5);
        let mut node = source_node(block, Vec::new(), 0, 1);
        node.asm_ops.push(asm_op);
        source.add_node(node).unwrap();
        let source = source.build();

        let error =
            PackageDebugInfo::merge_source_debug([(0, source.as_ref())], &root_map).unwrap_err();

        assert_eq!(
            error,
            DebugInfoMergeError::InvalidOptionField {
                forest_index: 0,
                context: "debug source assembly op location",
                err: InvalidOptionalIndexError(5),
            },
        );
    }

    #[test]
    fn merge_tables_into_keeps_builder_type_cache_coherent() {
        let mut source = PackageDebugInfoBuilder::default();
        let source_type = source.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U32));
        let source = source.build();

        let mut target = PackageDebugInfoBuilder::default();
        target.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U8));
        let tables = source.merge_tables_into(&mut target).unwrap();
        let imported_type = tables.ty(source_type).unwrap();

        assert_eq!(imported_type, DebugTypeIdx::from(1));
        assert_eq!(
            target.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U32)),
            imported_type,
        );
        assert_eq!(target.debug_info().types().len(), 2);
    }

    #[test]
    fn test_package_source_debug_merge_remaps_execution_nodes_without_collapsing_sources() {
        use miden_assembly_syntax::ast::DebugVarLocation;
        use miden_core::{
            mast::{BasicBlockNodeBuilder, DenseMastForestBuilder, MastForest},
            operations::Operation,
        };

        fn forest_with_add_block() -> (MastForest, MastNodeId) {
            let mut builder = DenseMastForestBuilder::new();
            let block = builder
                .push_node(BasicBlockNodeBuilder::new(alloc::vec![Operation::Add]))
                .unwrap();
            builder.mark_root(block);
            let (forest, remapping) = builder.build_with_id_map().unwrap();
            let block = remapping.get(block).unwrap();
            (forest, block)
        }

        fn debug_info_for_block(
            block: MastNodeId,
            context: &str,
            var_name: &str,
        ) -> PackageDebugInfo {
            let mut builder = PackageDebugInfoBuilder::default();
            let source_node = DebugSourceNodeId::from(0);
            let uri = Uri::new(alloc::format!("{context}.masm"));
            let file_idx = builder.add_file(uri.clone(), None);
            let loc_idx =
                builder.add_location(Location::new(uri, ByteIndex::new(8), ByteIndex::new(9)));
            let name_idx = builder.add_string(Arc::from(alloc::format!("{context}_callee")));
            let callee_idx = builder.add_function(DebugFunctionInfo::new(
                Some(source_node),
                name_idx,
                file_idx,
                LineNumber::new(7).unwrap(),
                ColumnNumber::new(3).unwrap(),
                Word::default(),
            ));
            let context_name_idx = builder.add_string(context);
            let op_name_idx = builder.add_string("add");
            let var_name_idx = builder.add_string(var_name);
            let node = DebugSourceNode {
                exec_node: block,
                children: Vec::new(),
                op_start: 0,
                op_end: 1,
                asm_ops: vec![DebugSourceAsmOp::new(0, None, context_name_idx, op_name_idx, 1)],
                debug_vars: vec![DebugSourceVar {
                    op_idx: 0,
                    name_idx: var_name_idx,
                    type_id: None,
                    arg_idx: None,
                    location_idx: None,
                    value_location: DebugVarLocation::Stack(0),
                }],
                inline_calls: vec![DebugSourceInlineCall {
                    op_idx: 0,
                    op_end: 1,
                    callee_idx,
                    loc_idx,
                }],
            };
            assert_eq!(builder.add_node(node).unwrap(), source_node);
            builder.add_root(source_node);
            *builder.build()
        }

        let (forest_a, block_a) = forest_with_add_block();
        let (forest_b, block_b) = forest_with_add_block();
        let debug_a = debug_info_for_block(block_a, "alias_a", "x");
        let debug_b = debug_info_for_block(block_b, "alias_b", "y");

        let (_merged_forest, root_map) = MastForest::merge([&forest_a, &forest_b]).unwrap();
        let merged_a = root_map.map_root(0, &block_a).unwrap();
        let merged_b = root_map.map_root(1, &block_b).unwrap();
        assert_eq!(merged_a, merged_b);

        let merged_debug =
            PackageDebugInfo::merge_source_debug([(0, &debug_a), (1, &debug_b)], &root_map)
                .unwrap();
        assert_eq!(merged_debug.nodes().len(), 2);
        assert_eq!(merged_debug.roots().len(), 2);
        assert!(merged_debug.nodes().iter().all(|node| node.exec_node == merged_a));

        let source_a = merged_debug.roots()[0];
        let source_b = merged_debug.roots()[1];
        assert_ne!(source_a, source_b);
        assert_eq!(
            merged_debug
                [merged_debug.first_asm_op_for_source_node(source_a).unwrap().context_name_idx]
                .as_ref(),
            "alias_a",
        );
        assert_eq!(
            merged_debug
                [merged_debug.first_asm_op_for_source_node(source_b).unwrap().context_name_idx]
                .as_ref(),
            "alias_b",
        );
        assert_eq!(
            merged_debug
                .debug_vars_for_operation(source_a, 0)
                .map(|row| merged_debug[row.name_idx].as_ref())
                .collect::<Vec<_>>(),
            alloc::vec!["x"],
        );
        assert_eq!(
            merged_debug
                .debug_vars_for_operation(source_b, 0)
                .map(|row| merged_debug[row.name_idx].as_ref())
                .collect::<Vec<_>>(),
            alloc::vec!["y"],
        );
        let inline_a = merged_debug.inline_calls_for_operation(source_a, 0).collect::<Vec<_>>();
        let inline_b = merged_debug.inline_calls_for_operation(source_b, 0).collect::<Vec<_>>();
        assert_eq!(inline_a.len(), 1);
        assert_eq!(inline_b.len(), 1);

        let call_loc_a = merged_debug.locations()[inline_a[0].loc_idx];
        let function_a = merged_debug.get_function(inline_a[0].callee_idx).unwrap();
        assert_eq!(function_a.source_node.into_option(), Some(source_a));
        let file_a = merged_debug.get_file(function_a.file_idx).unwrap();
        let path_a = merged_debug.get_string(file_a.path_idx).unwrap();
        let function_name_a = merged_debug.get_string(function_a.name_idx).unwrap();
        assert_eq!(path_a.as_ref(), "alias_a.masm");
        assert_eq!(function_name_a.as_ref(), "alias_a_callee");
        assert_eq!(function_a.file_idx, call_loc_a.file_idx);

        let call_loc_b = merged_debug.locations()[inline_b[0].loc_idx];
        let function_b = merged_debug.get_function(inline_b[0].callee_idx).unwrap();
        assert_eq!(function_b.source_node.into_option(), Some(source_b));
        let file_b = merged_debug.get_file(function_b.file_idx).unwrap();
        let path_b = merged_debug.get_string(file_b.path_idx).unwrap();
        let function_name_b = merged_debug.get_string(function_b.name_idx).unwrap();
        assert_eq!(path_b.as_ref(), "alias_b.masm");
        assert_eq!(function_name_b.as_ref(), "alias_b_callee");
        assert_eq!(function_b.file_idx, call_loc_b.file_idx);
    }

    #[test]
    fn test_package_source_debug_merge_remaps_first_input_execution_nodes() {
        use miden_core::{
            mast::{
                BasicBlockNodeBuilder, DenseMastForestBuilder, ExternalNodeBuilder, MastForest,
            },
            operations::Operation,
        };

        let mut source_builder = DenseMastForestBuilder::new();
        let block = source_builder
            .push_node(BasicBlockNodeBuilder::new(alloc::vec![Operation::Add]))
            .unwrap();
        source_builder.mark_root(block);
        let (source_forest, source_remapping) = source_builder.build_with_id_map().unwrap();
        let block = source_remapping.get(block).unwrap();

        // External nodes are finalized before basic blocks, forcing the first forest's block ID to
        // move in the merged forest.
        let mut other_builder = DenseMastForestBuilder::new();
        let external = other_builder.push_node(ExternalNodeBuilder::new(Word::default())).unwrap();
        other_builder.mark_root(external);
        let (other_forest, _) = other_builder.build_with_id_map().unwrap();

        let (_merged_forest, root_map) =
            MastForest::merge([&source_forest, &other_forest]).unwrap();
        let merged_block = root_map.map_node(0, &block).unwrap();
        assert_ne!(merged_block, block, "test setup must renumber the first forest's block");

        let mut debug_builder = PackageDebugInfoBuilder::default();
        let source_root = debug_builder.add_node(source_node(block, Vec::new(), 0, 1)).unwrap();
        debug_builder.add_root(source_root);
        let debug_info = debug_builder.build();

        let merged_debug =
            PackageDebugInfo::merge_source_debug([(0, debug_info.as_ref())], &root_map).unwrap();

        assert_eq!(merged_debug[source_root].exec_node, merged_block);
    }

    #[test]
    fn test_package_source_debug_merge_supports_forward_and_cyclic_type_references() {
        use miden_core::mast::MastForestRootMap;

        let mut base_builder = PackageDebugInfoBuilder::default();
        let base_type = base_builder.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U8));
        assert_eq!(base_type, DebugTypeIdx::from(0));
        let base = base_builder.build();

        let mut cyclic_builder = PackageDebugInfoBuilder::default();
        let first = cyclic_builder
            .add_type(DebugTypeInfo::Pointer { pointee_type_idx: DebugTypeIdx::from(1) });
        let second = cyclic_builder
            .add_type(DebugTypeInfo::Pointer { pointee_type_idx: DebugTypeIdx::from(0) });
        assert_eq!(first, DebugTypeIdx::from(0));
        assert_eq!(second, DebugTypeIdx::from(1));
        let cyclic = cyclic_builder.build();

        let merged = PackageDebugInfo::merge_source_debug(
            [(0, base.as_ref()), (1, cyclic.as_ref())],
            &MastForestRootMap::default(),
        )
        .unwrap();

        let merged_first = DebugTypeIdx::from(1);
        let merged_second = DebugTypeIdx::from(2);
        assert_eq!(
            merged[merged_first],
            DebugTypeInfo::Pointer { pointee_type_idx: merged_second }
        );
        assert_eq!(
            merged[merged_second],
            DebugTypeInfo::Pointer { pointee_type_idx: merged_first }
        );
    }

    #[test]
    fn test_package_source_debug_merge_remaps_debug_variable_types() {
        use miden_assembly_syntax::ast::DebugVarLocation;
        use miden_core::{
            mast::{BasicBlockNodeBuilder, DenseMastForestBuilder, MastForest},
            operations::Operation,
        };

        fn forest_with_add_block() -> (MastForest, MastNodeId) {
            let mut builder = DenseMastForestBuilder::new();
            let block = builder
                .push_node(BasicBlockNodeBuilder::new(alloc::vec![Operation::Add]))
                .unwrap();
            builder.mark_root(block);
            let (forest, remapping) = builder.build_with_id_map().unwrap();
            (forest, remapping.get(block).unwrap())
        }

        fn debug_info_with_variable(
            block: MastNodeId,
            type_info: DebugTypeInfo,
            variable_name: &str,
        ) -> PackageDebugInfo {
            let mut builder = PackageDebugInfoBuilder::default();
            let type_id = builder.add_type(type_info);
            let name_idx = builder.add_string(variable_name);
            let mut node = source_node(block, Vec::new(), 0, 1);
            node.debug_vars.push(DebugSourceVar {
                op_idx: 0,
                name_idx,
                type_id: Some(type_id),
                arg_idx: None,
                location_idx: None,
                value_location: DebugVarLocation::Stack(0),
            });
            let root = builder.add_node(node).unwrap();
            builder.add_root(root);
            *builder.build()
        }

        let (forest_a, block_a) = forest_with_add_block();
        let (forest_b, block_b) = forest_with_add_block();
        let debug_a = debug_info_with_variable(
            block_a,
            DebugTypeInfo::Primitive(DebugPrimitiveType::U8),
            "a",
        );
        let debug_b = debug_info_with_variable(
            block_b,
            DebugTypeInfo::Primitive(DebugPrimitiveType::U32),
            "b",
        );
        let (_merged_forest, root_map) = MastForest::merge([&forest_a, &forest_b]).unwrap();

        let merged =
            PackageDebugInfo::merge_source_debug([(0, &debug_a), (1, &debug_b)], &root_map)
                .unwrap();

        let first_type = merged
            .debug_vars_for_source_node(merged.roots()[0])
            .next()
            .unwrap()
            .type_id
            .unwrap();
        let second_type = merged
            .debug_vars_for_source_node(merged.roots()[1])
            .next()
            .unwrap()
            .type_id
            .unwrap();
        assert_eq!(first_type, DebugTypeIdx::from(0));
        assert_eq!(second_type, DebugTypeIdx::from(1));
        assert_eq!(merged[second_type], DebugTypeInfo::Primitive(DebugPrimitiveType::U32),);
    }

    #[test]
    fn test_package_source_debug_merge_remaps_non_root_execution_nodes() {
        use miden_core::{
            mast::{BasicBlockNodeBuilder, CallNodeBuilder, DenseMastForestBuilder, MastForest},
            operations::Operation,
        };

        let mut builder = DenseMastForestBuilder::new();
        let callee = builder
            .push_node(BasicBlockNodeBuilder::new(alloc::vec![Operation::Add]))
            .unwrap();
        let call = builder.push_node(CallNodeBuilder::new(callee)).unwrap();
        builder.mark_root(call);
        let (forest, remapping) = builder.build_with_id_map().unwrap();
        let callee = remapping.get(callee).unwrap();
        let call = remapping.get(call).unwrap();

        let mut debug_builder = PackageDebugInfoBuilder::default();
        let context_name_idx = debug_builder.add_string("callee");
        let op_name_idx = debug_builder.add_string("add");
        let mut child = source_node(callee, Vec::new(), 0, 1);
        child
            .asm_ops
            .push(DebugSourceAsmOp::new(0, None, context_name_idx, op_name_idx, 1));
        let child_source = debug_builder.add_node(child).unwrap();
        let root_source =
            debug_builder.add_node(source_node(call, vec![child_source], 0, 1)).unwrap();
        debug_builder.add_root(root_source);
        let debug_info = debug_builder.build();

        let (_merged_forest, root_map) = MastForest::merge([&forest]).unwrap();
        let merged_callee = root_map.map_node(0, &callee).unwrap();

        let merged_debug =
            PackageDebugInfo::merge_source_debug([(0, debug_info.as_ref())], &root_map).unwrap();
        let merged_child =
            merged_debug.child_source_node(merged_debug.roots()[0], 0).unwrap().unwrap().0;
        assert_eq!(merged_debug[merged_child].exec_node, merged_callee);
        assert_eq!(
            merged_debug[merged_debug
                .first_asm_op_for_source_node(merged_child)
                .unwrap()
                .context_name_idx]
                .as_ref(),
            "callee",
        );
    }

    #[test]
    fn test_source_debug_lookup_uses_source_node_identity() {
        let exec_node = MastNodeId::new_unchecked(7);
        let mut builder = PackageDebugInfoBuilder::default();
        let add_idx = builder.add_string("add");
        let mul_idx = builder.add_string("mul");
        let alias_a_idx = builder.add_string("alias_a");
        let alias_b_idx = builder.add_string("alias_b");
        let alias_b_later_idx = builder.add_string("alias_b_later");
        let x_idx = builder.add_string("x");
        let y_idx = builder.add_string("y");
        let mut node_a = source_node(exec_node, Vec::new(), 0, 1);
        node_a.asm_ops.push(DebugSourceAsmOp::new(0, None, alias_a_idx, add_idx, 1));
        node_a.debug_vars.push(DebugSourceVar {
            op_idx: 0,
            name_idx: x_idx,
            type_id: None,
            arg_idx: None,
            location_idx: None,
            value_location: DebugVarLocation::Stack(0),
        });
        let source_a = builder.add_node(node_a).unwrap();
        let mut node_b = source_node(exec_node, Vec::new(), 0, 3);
        node_b.asm_ops.extend([
            DebugSourceAsmOp::new(0, None, alias_b_idx, add_idx, 1),
            DebugSourceAsmOp::new(2, None, alias_b_later_idx, mul_idx, 1),
        ]);
        node_b.debug_vars.push(DebugSourceVar {
            op_idx: 0,
            name_idx: y_idx,
            type_id: None,
            arg_idx: None,
            location_idx: None,
            value_location: DebugVarLocation::Stack(1),
        });
        let source_b = builder.add_node(node_b).unwrap();
        builder.add_root(source_a);
        builder.add_root(source_b);
        let debug_info = builder.build();

        assert_eq!(debug_info.nodes().iter().filter(|node| node.exec_node == exec_node).count(), 2);
        assert_eq!(debug_info.source_node(source_a).unwrap().exec_node, exec_node);
        let asm_a = debug_info.asm_op_for_operation(source_a, 0).unwrap();
        let asm_b = debug_info.asm_op_for_operation(source_b, 0).unwrap();
        assert_eq!(debug_info[asm_a.context_name_idx].as_ref(), "alias_a");
        assert_eq!(debug_info[asm_b.context_name_idx].as_ref(), "alias_b");
        assert_eq!(
            debug_info[debug_info.first_asm_op_for_source_node(source_b).unwrap().context_name_idx]
                .as_ref(),
            "alias_b",
        );
        let vars_b = debug_info.debug_vars_for_operation(source_b, 0).collect::<Vec<_>>();
        assert_eq!(vars_b.len(), 1);
        assert_eq!(debug_info[vars_b[0].name_idx].as_ref(), "y");
    }

    #[test]
    fn test_source_graph_navigation_uses_child_indices() {
        let root_exec = MastNodeId::new_unchecked(7);
        let child_exec = MastNodeId::new_unchecked(8);
        let other_exec = MastNodeId::new_unchecked(9);
        let mut builder = PackageDebugInfoBuilder::default();
        let child_a = builder.add_node(source_node(child_exec, Vec::new(), 0, 1)).unwrap();
        let child_b = builder.add_node(source_node(child_exec, Vec::new(), 0, 1)).unwrap();
        let root = builder.add_node(source_node(root_exec, vec![child_a, child_b], 0, 1)).unwrap();
        let other_root = builder.add_node(source_node(root_exec, Vec::new(), 0, 1)).unwrap();
        builder.add_root(root);

        assert_eq!(
            builder.debug_info().unique_source_root_for_exec_node(root_exec).unwrap(),
            Some(root)
        );
        assert_eq!(
            builder.debug_info().unique_source_root_for_exec_node(other_exec).unwrap(),
            None
        );
        assert_eq!(builder.debug_info().child_source_node(root, 0).unwrap().unwrap().0, child_a);
        assert_eq!(builder.debug_info().child_source_node(root, 1).unwrap().unwrap().0, child_b);
        assert!(builder.debug_info().child_source_node(root, 2).unwrap().is_none());
        assert_eq!(
            builder.debug_info().child_source_node(DebugSourceNodeId::from(99), 0),
            Err(DebugSourceGraphLookupError::MissingSourceNode {
                source_node: DebugSourceNodeId::from(99),
            }),
        );

        builder.add_root(other_root);
        let mut package_debug = builder.build();
        assert_eq!(
            package_debug.unique_source_root_for_exec_node(root_exec),
            Err(DebugSourceGraphLookupError::AmbiguousRoot { exec_node: root_exec }),
        );
        assert_eq!(package_debug.child_source_node(root, 1).unwrap().unwrap().0, child_b);

        let missing_root = DebugSourceNodeId::from(99);
        package_debug.roots.push(missing_root);
        assert_eq!(
            package_debug.unique_source_root_for_exec_node(root_exec),
            Err(DebugSourceGraphLookupError::MissingSourceNode { source_node: missing_root })
        );
    }

    #[test]
    fn test_primitive_type_roundtrip() {
        for discriminant in 0..=16 {
            let ty = DebugPrimitiveType::from_discriminant(discriminant).unwrap();
            assert_eq!(ty as u8, discriminant);
        }
        assert!(DebugPrimitiveType::from_discriminant(17).is_none());
    }
}

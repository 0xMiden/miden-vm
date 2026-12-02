use alloc::{boxed::Box, sync::Arc};

use miden_assembly_syntax::{
    ast::types::{EnumRef, RecTypeRef, StructRef},
    diagnostics::Report,
};
use miden_core::mast::MastNodeId;
use miden_debug_types::{Location, Uri};
use miden_utils_indexing::{Idx, IndexedVecError};

use super::{
    DebugErrorMessage, DebugInfo, DebugLoc, DebugLocIdx, DebugSourceNodeId, FunctionInfo,
    FxHashMap, FxHashSet, SourceNode, SourceNodeIdMarker,
    types::{
        DebugFileIdx, DebugFileInfo, DebugFunctionIdx, DebugStringIdx, DebugTypeIdx, DebugTypeInfo,
    },
};
use crate::debug_info::{DebugFieldInfo, DebugPrimitiveType, DebugVariantInfo};

// PACKAGE DEBUG INFO BUILDER
// ================================================================================================

/// This type is used to construct/modify [super::PackageDebugInfo] appended to a Miden package.
///
/// It is a type alias for [`DebugInfoBuilder<MastNodeId, DebugSourceNodeId>`] - see its
/// documentation for more details.
pub type PackageDebugInfoBuilder = DebugInfoBuilder<MastNodeId, DebugSourceNodeId>;

/// This type is used to construct/modify [DebugInfo] during assembly/packaging.
///
/// This type is generic over the index type used for representing execution nodes (unique
/// references into a [`miden_core::mast::MastForest`]) and source occurrances (a unique set of
/// debug information attached to an execution node). This allows us to use the same data structure
/// for representing/constructing debug information during assembly (before execution/source node
/// indices are finalized) and packaging (once execution/source nodes are finalized).
///
/// The [`DebugInfo`] type is heavily reliant on struct-of-arrays layout, with references between
/// different data types using typed indices rather than pointers or owned references. This requires
/// care to construct and maintain correctly, so it provides a largely immutable interface, with
/// responsibility for safely constructing/maintaining it handled by [DebugInfoBuilder].
pub struct DebugInfoBuilder<Exec: Idx, Src: Idx> {
    /// Provides uniquing of values stored in the strings table of the underlying `DebugInfo`
    string_indices: FxHashMap<Arc<str>, DebugStringIdx>,
    /// Provides uniquing of files stored in the files table of the underlying `DebugInfo`
    file_indices: FxHashMap<DebugFileInfo, DebugFileIdx>,
    /// Maps a path string to the first file in the files table that uses it
    file_indices_by_path: FxHashMap<DebugStringIdx, DebugFileIdx>,
    /// The error codes recorded in the error messages table of the underlying `DebugInfo`
    error_codes: FxHashSet<u64>,
    /// Set when the underlying `DebugInfo` was handed out mutably, which means the string, file
    /// and error code indices may no longer match its tables
    indices_stale: bool,
    /// Provides uniquing of locations stored in the locations table of the underlying `DebugInfo`
    location_indices: FxHashMap<DebugLoc, DebugLocIdx>,
    /// Provides uniquing of locations stored in the locations table of the underlying `DebugInfo`
    type_indices: FxHashMap<DebugTypeInfo, DebugTypeIdx>,
    /// Recursive aggregates whose rows are reserved but not yet finalized.
    ///
    /// A recursive aggregate's row must exist before its body is registered, so that the
    /// backedge has an index to point at. Lookups here are cheap: `RecTypeRef` hashes by its
    /// group's cached hash and compares by pointer first.
    reserved_recursive_types: FxHashMap<RecTypeRef, DebugTypeIdx>,
    /// The debug info being built
    debug_info: Box<DebugInfo<Exec, Src>>,
}

// FUNDAMENTAL TRAITS
// ================================================================================================

impl<Exec: Idx, Src: Idx> core::fmt::Debug for DebugInfoBuilder<Exec, Src> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DebugInfoBuilder")
            .field("string_indices", &self.string_indices)
            .field("debug_info", &self.debug_info)
            .finish()
    }
}

impl<Exec: Idx, Src: Idx> Default for DebugInfoBuilder<Exec, Src> {
    fn default() -> Self {
        Self {
            string_indices: Default::default(),
            file_indices: Default::default(),
            file_indices_by_path: Default::default(),
            error_codes: Default::default(),
            indices_stale: false,
            location_indices: Default::default(),
            type_indices: Default::default(),
            reserved_recursive_types: Default::default(),
            debug_info: Default::default(),
        }
    }
}

impl<Exec: Idx + Clone, Src: Idx + Clone> Clone for DebugInfoBuilder<Exec, Src> {
    fn clone(&self) -> Self {
        Self {
            string_indices: self.string_indices.clone(),
            file_indices: self.file_indices.clone(),
            file_indices_by_path: self.file_indices_by_path.clone(),
            error_codes: self.error_codes.clone(),
            indices_stale: self.indices_stale,
            location_indices: self.location_indices.clone(),
            type_indices: self.type_indices.clone(),
            reserved_recursive_types: self.reserved_recursive_types.clone(),
            debug_info: self.debug_info.clone(),
        }
    }
}

// TYPED INDEXING
// ================================================================================================

impl<Exec: Idx, Src: Idx> core::ops::Index<DebugStringIdx> for DebugInfoBuilder<Exec, Src> {
    type Output = Arc<str>;

    fn index(&self, index: DebugStringIdx) -> &Self::Output {
        &self.debug_info[index]
    }
}

impl<Exec: Idx, Src: Idx> core::ops::Index<DebugFileIdx> for DebugInfoBuilder<Exec, Src> {
    type Output = DebugFileInfo;

    fn index(&self, index: DebugFileIdx) -> &Self::Output {
        &self.debug_info[index]
    }
}

impl<Exec: Idx, Src: Idx> core::ops::Index<DebugFunctionIdx> for DebugInfoBuilder<Exec, Src> {
    type Output = FunctionInfo<Src>;

    fn index(&self, index: DebugFunctionIdx) -> &Self::Output {
        &self.debug_info[index]
    }
}

impl<Exec: Idx, Src: Idx> core::ops::Index<DebugLocIdx> for DebugInfoBuilder<Exec, Src> {
    type Output = DebugLoc;

    fn index(&self, index: DebugLocIdx) -> &Self::Output {
        &self.debug_info[index]
    }
}

impl<Exec: Idx, Src: Idx> core::ops::Index<DebugTypeIdx> for DebugInfoBuilder<Exec, Src> {
    type Output = DebugTypeInfo;

    fn index(&self, index: DebugTypeIdx) -> &Self::Output {
        &self.debug_info[index]
    }
}

impl<Exec: Idx, Src: SourceNodeIdMarker> core::ops::Index<Src> for DebugInfoBuilder<Exec, Src> {
    type Output = SourceNode<Exec, Src>;

    fn index(&self, index: Src) -> &Self::Output {
        &self.debug_info[index]
    }
}

impl<Exec: Idx, Src: SourceNodeIdMarker> core::ops::IndexMut<Src> for DebugInfoBuilder<Exec, Src> {
    fn index_mut(&mut self, index: Src) -> &mut Self::Output {
        &mut self.debug_info.nodes[index]
    }
}

// CONSTRUCTION
// ================================================================================================

impl<Exec: Idx, Src: Idx> From<Box<DebugInfo<Exec, Src>>> for DebugInfoBuilder<Exec, Src> {
    fn from(debug_info: Box<DebugInfo<Exec, Src>>) -> Self {
        use hashbrown::hash_map::Entry;

        let mut location_indices = FxHashMap::default();
        for (i, loc) in debug_info.locations().iter().enumerate() {
            if let Entry::Vacant(entry) = location_indices.entry(*loc) {
                let idx = DebugLocIdx::from(i as u32);
                entry.insert(idx);
            }
        }
        let mut type_indices = FxHashMap::default();
        for (i, ty) in debug_info.types().iter().enumerate() {
            if let Entry::Vacant(entry) = type_indices.entry(ty.clone()) {
                let idx = DebugTypeIdx::from(i as u32);
                entry.insert(idx);
            }
        }
        let mut builder = Self {
            location_indices,
            type_indices,
            debug_info,
            ..Default::default()
        };
        builder.rebuild_indices();
        builder
    }
}

impl<Exec: Idx, Src: Idx> DebugInfoBuilder<Exec, Src> {
    /// Finalize construction of the underlying `DebugInfo` and return it
    ///
    /// NOTE: `DebugInfo` is a very large type, so it is heap-allocated and returned via `Box`
    #[inline]
    pub fn build(self) -> Box<DebugInfo<Exec, Src>> {
        self.debug_info
    }
}

// ACCESSORS
// ================================================================================================

impl<Exec: Idx, Src: Idx> DebugInfoBuilder<Exec, Src> {
    /// Get a reference to the current state of the `DebugInfo` being built
    pub fn debug_info(&self) -> &DebugInfo<Exec, Src> {
        &self.debug_info
    }

    /// Get a mutable reference to the current state of the `DebugInfo` being built
    ///
    /// The string, file and error code indices are rebuilt before the builder next uses them, so
    /// changes made through the returned reference (e.g. [DebugInfo::trim_file_paths]) are
    /// respected.
    #[cfg(test)]
    pub(crate) fn debug_info_mut(&mut self) -> &mut DebugInfo<Exec, Src> {
        self.indices_stale = true;
        &mut self.debug_info
    }

    /// Like [Self::debug_info_mut], but without invalidating the indices.
    ///
    /// Callers must not modify the strings, files or error messages tables through it.
    pub(super) fn debug_info_mut_unindexed(&mut self) -> &mut DebugInfo<Exec, Src> {
        &mut self.debug_info
    }

    /// Rebuilds the string, file and error code indices if [Self::debug_info_mut] was called
    /// since they were last built
    fn sync_indices(&mut self) {
        if self.indices_stale {
            self.rebuild_indices();
        }
    }

    fn rebuild_indices(&mut self) {
        self.string_indices.clear();
        for (i, string) in self.debug_info.strings.iter().enumerate() {
            self.string_indices
                .entry(string.clone())
                .or_insert_with(|| DebugStringIdx::from(i as u32));
        }
        self.file_indices.clear();
        self.file_indices_by_path.clear();
        for (i, file) in self.debug_info.files.iter().enumerate() {
            let idx = DebugFileIdx::from(i as u32);
            self.file_indices.entry(*file).or_insert(idx);
            self.file_indices_by_path.entry(file.path_idx).or_insert(idx);
        }
        self.error_codes = self.debug_info.error_messages.iter().map(|msg| msg.err_code).collect();
        self.indices_stale = false;
    }
}

// STRINGS
// ================================================================================================

impl<Exec: Idx, Src: Idx> DebugInfoBuilder<Exec, Src> {
    /// Gets a string by index.
    pub fn get_string(&self, idx: DebugStringIdx) -> Option<Arc<str>> {
        self.debug_info.strings.get(idx).cloned()
    }

    /// Gets the [DebugStringIdx] for a string, if it is already interned by the builder
    pub fn get_string_index(&self, s: &str) -> Option<DebugStringIdx> {
        if self.indices_stale {
            return self
                .debug_info
                .strings
                .iter()
                .position(|string| string.as_ref() == s)
                .map(|pos| DebugStringIdx::from(pos as u32));
        }
        self.string_indices.get(s).copied()
    }

    /// Adds a string to the string table and returns its index.
    ///
    /// Strings are uniqued/interned - so adding the same string twice will return the same index
    pub fn add_string(&mut self, s: impl Into<Arc<str>>) -> DebugStringIdx {
        self.sync_indices();
        let s = s.into();
        if let Some(exists) = self.string_indices.get(&s).copied() {
            return exists;
        }
        let idx = self.debug_info.strings.push(s.clone()).expect("too many strings");
        self.string_indices.insert(s, idx);
        idx
    }
}

// SOURCE FILES
// ================================================================================================

impl<Exec: Idx, Src: Idx> DebugInfoBuilder<Exec, Src> {
    /// Gets the [DebugFileIdx] for a source file whose URI is `uri`, if it is recorded in the
    /// debug info built so far.
    #[cfg(test)]
    pub(crate) fn get_file_index_by_uri(&self, uri: &Uri) -> Option<DebugFileIdx> {
        self.debug_info.get_file_index_by_uri(uri)
    }

    pub(crate) fn get_file_index_by_path_index(
        &self,
        path_idx: DebugStringIdx,
    ) -> Option<DebugFileIdx> {
        if self.indices_stale {
            return self
                .debug_info
                .files
                .iter()
                .position(|file| file.path_idx == path_idx)
                .map(|pos| DebugFileIdx::from(pos as u32));
        }
        self.file_indices_by_path.get(&path_idx).copied()
    }

    /// Adds a file to the file table under `uri`, with an optional checksum, and returns its index.
    ///
    /// If the same `uri` and `checksum` pair is already recorded, then the previously recorded
    /// index is returned
    pub fn add_file(&mut self, uri: Uri, checksum: Option<[u8; 32]>) -> DebugFileIdx {
        let path_idx = self.add_string(uri);
        self.add_file_info(
            DebugFileInfo::new(path_idx)
                .with_checksum(checksum.unwrap_or(DebugFileInfo::EMPTY_CHECKSUM)),
        )
    }

    /// Adds a file to the file table and returns its index.
    pub fn add_file_info(&mut self, file: DebugFileInfo) -> DebugFileIdx {
        self.sync_indices();
        assert!(
            self.debug_info.strings.get(file.path_idx).is_some(),
            "invalid path string index"
        );
        if let Some(idx) = self.file_indices.get(&file).copied() {
            return idx;
        }
        let idx = self.debug_info.files.push(file).expect("too many files");
        self.file_indices.insert(file, idx);
        self.file_indices_by_path.entry(file.path_idx).or_insert(idx);
        idx
    }
}

// LOCATIONS
// ================================================================================================

impl<Exec: Idx, Src: Idx> DebugInfoBuilder<Exec, Src> {
    /// Adds `loc` to the set of unique source locations maintained by the builder
    pub fn add_location(&mut self, loc: Location) -> DebugLocIdx {
        let path_idx = self.add_string(loc.uri().clone());
        let file_idx = self
            .get_file_index_by_path_index(path_idx)
            .unwrap_or_else(|| self.add_file_info(DebugFileInfo::new(path_idx)));
        self.add_location_info(DebugLoc { file_idx, start: loc.start, end: loc.end })
    }

    /// Adds a source location whose file is already registered with this builder.
    ///
    /// This form preserves the exact file-table relationship when importing debug information
    /// that may contain multiple records for the same path with different checksums.
    pub fn add_location_info(&mut self, loc: DebugLoc) -> DebugLocIdx {
        use hashbrown::hash_map::Entry;

        assert!(self.debug_info.files.get(loc.file_idx).is_some(), "invalid source file index");

        match self.location_indices.entry(loc) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                let index = self.debug_info.locations.push(loc).expect("too many locations");
                entry.insert(index);
                index
            },
        }
    }
}

// TYPE INFO
// ================================================================================================

impl<Exec: Idx, Src: Idx> DebugInfoBuilder<Exec, Src> {
    /// Adds `ty` to the set of unique types maintained by the builder, and returns its index
    pub fn add_type(&mut self, ty: DebugTypeInfo) -> DebugTypeIdx {
        use hashbrown::hash_map::Entry;
        match self.type_indices.entry(ty.clone()) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                let index = self.debug_info.types.push(ty).expect("too many types");
                entry.insert(index);
                index
            },
        }
    }

    /// Reserves a row for a type whose body has not been registered yet.
    ///
    /// The row is deliberately kept out of the uniquing map: it holds a placeholder, and uniquing
    /// against a placeholder would let an unrelated type collapse onto it. Only
    /// [`Self::finish_reserved_type`] makes the row visible to uniquing.
    fn reserve_type(&mut self) -> DebugTypeIdx {
        self.debug_info.types.push(DebugTypeInfo::Unknown).expect("too many types")
    }

    /// Fills in a row reserved by [`Self::reserve_type`], and makes it available for uniquing.
    fn finish_reserved_type(&mut self, index: DebugTypeIdx, ty: DebugTypeInfo) {
        self.debug_info.types[index] = ty.clone();
        self.type_indices.entry(ty).or_insert(index);
    }

    /// Overwrite a row, for tests that need to build a cyclic type table by hand.
    #[cfg(test)]
    pub(crate) fn replace_type_for_test(&mut self, index: DebugTypeIdx, ty: DebugTypeInfo) {
        self.debug_info.types[index] = ty;
    }

    /// Appends a type without uniquing it, while keeping the builder's type cache coherent.
    ///
    /// This is used when importing a complete type table: all output indices must be reserved
    /// before any row is rewritten so that forward and cyclic type references remain valid.
    pub(crate) fn push_type(&mut self, ty: DebugTypeInfo) -> DebugTypeIdx {
        let index = self.debug_info.types.push(ty.clone()).expect("too many types");
        self.type_indices.entry(ty).or_insert(index);
        index
    }
}

// FUNCTION INFO
// ================================================================================================

impl<Exec: Idx, Src: Idx> DebugInfoBuilder<Exec, Src> {
    /// Look up the index of a function info record by its [`miden_assembly_syntax::Path`].
    ///
    /// The path is matched against both the linkage name and the source name of each function.
    /// Linkage name matches take precedence over source name matches.
    pub fn get_function_index_by_path(
        &self,
        path: &miden_assembly_syntax::Path,
    ) -> Option<DebugFunctionIdx> {
        let path = path.as_str();
        let mut name_match = None;
        for (pos, f) in self.debug_info.functions.iter().enumerate() {
            if let Some(linkage_name_idx) = f.linkage_name_idx.into_option()
                && self.debug_info[linkage_name_idx].as_ref() == path
            {
                return Some(DebugFunctionIdx::from(pos as u32));
            }
            if name_match.is_none() && self.debug_info[f.name_idx].as_ref() == path {
                name_match = Some(pos);
            }
        }
        name_match.map(|pos| DebugFunctionIdx::from(pos as u32))
    }

    /// Adds a function to the function table.
    pub fn add_function(&mut self, func: FunctionInfo<Src>) -> DebugFunctionIdx {
        self.debug_info.functions.push(func).expect("too many functions")
    }

    /// Sets the `source_node` field of the [`FunctionInfo`] referred to by `index`
    pub fn set_function_source_node(&mut self, index: DebugFunctionIdx, node: Src) {
        self.debug_info.functions[index].source_node = Some(node).into();
    }
}

// ERROR MESSAGES
// ================================================================================================

impl<Exec: Idx, Src: Idx> DebugInfoBuilder<Exec, Src> {
    /// Add an error message record keyed by `err_code`.
    ///
    /// Returns `true` if `err_code` was not previously registered, otherwise `false`
    pub fn add_error_message(&mut self, err_code: u64, message: Arc<str>) -> bool {
        self.sync_indices();
        if self.error_codes.insert(err_code) {
            let message = self.add_string(message);
            self.debug_info.error_messages.push(DebugErrorMessage::new(err_code, message));
            true
        } else {
            false
        }
    }

    /// Add an error message like `add_error_message`, but use a [DebugStringIdx] for the
    /// error message string.
    ///
    /// This function asserts that `message` exists in the debug info strings table, and will panic
    /// if it doesn't
    pub fn add_error_message_with_index(&mut self, err_code: u64, message: DebugStringIdx) {
        assert!(
            self.debug_info.get_string(message).is_some(),
            "invalid string index for message"
        );
        self.sync_indices();
        if self.error_codes.insert(err_code) {
            self.debug_info.error_messages.push(DebugErrorMessage::new(err_code, message));
        }
    }
}

// SOURCE NODES
// ================================================================================================

impl<Exec: Idx, Src: Idx> DebugInfoBuilder<Exec, Src> {
    /// Add `node` to the set of sources nodes in the debug info source graph
    pub fn add_node(&mut self, mut node: SourceNode<Exec, Src>) -> Result<Src, IndexedVecError> {
        assert!(node.op_end >= node.op_start);
        assert!(node.children.iter().copied().all(|n| self.debug_info.source_node(n).is_some()));
        node.asm_ops.sort_unstable_by_key(|row| row.op_idx);
        self.debug_info.nodes.push(node)
    }

    /// Get a reference to the set of source node indices which correspond to procedure roots
    pub fn roots(&self) -> &[Src] {
        self.debug_info.roots()
    }

    /// Mark `node` as a procedure root
    pub fn add_root(&mut self, node: Src) {
        assert!(self.debug_info.source_node(node).is_some());
        if !self.debug_info.roots.contains(&node) {
            self.debug_info.roots.push(node);
        }
    }
}

impl<Exec: Idx, Src: Idx> DebugInfoBuilder<Exec, Src> {
    /// This visits a type exported or used in a procedure signature, and emits records to the
    /// provided debug types section corresponding to it.
    ///
    /// The declared name and type expression can be optionally provided to give additional useful
    /// context to the debug info type produced, e.g. type name, field names, etc.
    /// Build the debug record for a struct, registering its field types.
    ///
    /// This is separate from [`Self::register_debug_type`] so a recursive aggregate can fill in a
    /// row that was reserved before its body was walked, rather than appending a second row.
    fn struct_debug_type(
        &mut self,
        declared_name: Option<DebugStringIdx>,
        declared_ty: Option<&miden_assembly_syntax::ast::TypeExpr>,
        struct_ty: &miden_assembly_syntax::ast::types::StructType,
    ) -> Result<DebugTypeInfo, Report> {
        use miden_assembly_syntax::ast::TypeExpr;

        let declared_field_tys = declared_ty.and_then(|t| match t {
            TypeExpr::Struct(t) => Some(&t.fields),
            _ => None,
        });
        let mut fields = vec![];
        for (i, field) in struct_ty.fields().iter().enumerate() {
            let decl = declared_field_tys.and_then(|fields| fields.get(i));
            let field_name =
                decl.map(|decl| decl.name.clone().into_inner()).or_else(|| field.name.clone());
            let declared_ty = decl.map(|decl| &decl.ty);
            let field_type_name = declared_type_name(declared_ty);
            let field_type_name = field_type_name.map(|name| self.add_string(name));
            let type_idx = self.register_debug_type(field_type_name, declared_ty, &field.ty)?;
            let name_idx = self.add_string(field_name.unwrap_or_else(|| format!("{i}").into()));
            fields.push(DebugFieldInfo { name_idx, type_idx, offset: field.offset });
        }
        let struct_name =
            declared_name.or_else(|| struct_ty.name().map(|name| self.add_string(name)));
        let name_idx = struct_name.unwrap_or_else(|| self.add_string("<anon>"));
        let size = u32::try_from(struct_ty.size()).map_err(|_| {
            if let Some(declared_name) = struct_name.as_ref() {
                Report::msg(format!(
                    "invalid struct type '{}': struct is too large",
                    self.get_string(*declared_name).unwrap()
                ))
            } else {
                Report::msg("invalid struct type: struct is too large")
            }
        })?;
        Ok(DebugTypeInfo::Struct { name_idx, size, fields })
    }

    /// Build the debug record for an enum, registering its discriminant and payload types.
    fn enum_debug_type(
        &mut self,
        enum_ty: &miden_assembly_syntax::ast::types::EnumType,
    ) -> Result<DebugTypeInfo, Report> {
        let discrim_ty = self.register_debug_type(None, None, enum_ty.discriminant())?;
        let name_idx = self.add_string(enum_ty.name().clone());
        let size = u32::try_from(enum_ty.size_in_bytes()).map_err(|_| {
            Report::msg(format!("invalid enum type '{}': enum is too large", enum_ty.name()))
        })?;
        let variants = enum_ty
            .variant_offsets()
            .zip(enum_ty.discriminant_values())
            .map(|((payload_offset, variant), discriminant)| {
                let name_idx = self.add_string(variant.name.clone());
                let type_idx = variant
                    .value
                    .as_ref()
                    .map(|ty| self.register_debug_type(None, None, ty))
                    .transpose()?;
                let payload_offset = variant.value.as_ref().map(|_| payload_offset);
                Ok(DebugVariantInfo {
                    name_idx,
                    type_idx,
                    payload_offset,
                    discriminant,
                })
            })
            .collect::<Result<_, Report>>()?;
        Ok(DebugTypeInfo::Enum {
            name_idx,
            size,
            discriminant_type_idx: discrim_ty,
            variants,
        })
    }

    pub fn register_debug_type(
        &mut self,
        declared_name: Option<DebugStringIdx>,
        declared_ty: Option<&miden_assembly_syntax::ast::TypeExpr>,
        ty: &miden_assembly_syntax::ast::types::Type,
    ) -> Result<DebugTypeIdx, Report> {
        use miden_assembly_syntax::ast::{
            TypeExpr,
            types::{StructType, Type},
        };
        Ok(match ty {
            Type::I1 => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::Bool)),
            Type::I8 => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::I8)),
            Type::U8 => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U8)),
            Type::I16 => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::I16)),
            Type::U16 => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U16)),
            Type::I32 => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::I32)),
            Type::U32 => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U32)),
            Type::I64 => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::I64)),
            Type::U64 => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U64)),
            Type::I128 => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::I128)),
            Type::U128 => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U128)),
            Type::Felt => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::Felt)),
            Type::F64 => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::F64)),
            Type::U256 => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::U256)),
            Type::Unknown => self.add_type(DebugTypeInfo::Unknown),
            Type::Never => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::Void)),
            Type::Variadic => self.add_type(DebugTypeInfo::Variadic),
            Type::Ptr(ptr) => {
                let pointee_name = declared_ty.and_then(|t| match t {
                    TypeExpr::Ptr(p) => match p.pointee.as_ref() {
                        TypeExpr::Ref(p) => Some(Arc::from(p.inner().as_str())),
                        _ => None,
                    },
                    _ => None,
                });
                let pointee_name = pointee_name.map(|name| self.add_string(name));
                let pointee_decl = declared_ty.and_then(|t| match t {
                    TypeExpr::Ptr(p) => Some(p.pointee.as_ref()),
                    _ => None,
                });
                let pointee_type_idx =
                    self.register_debug_type(pointee_name, pointee_decl, ptr.pointee())?;
                self.add_type(DebugTypeInfo::Pointer { pointee_type_idx })
            },
            Type::Array(array) => {
                let element_name = declared_ty.and_then(|t| match t {
                    TypeExpr::Array(array) => match array.elem.as_ref() {
                        TypeExpr::Ref(t) => Some(Arc::from(t.inner().as_str())),
                        _ => None,
                    },
                    _ => None,
                });
                let element_name = element_name.map(|name| self.add_string(name));
                let element_decl = declared_ty.and_then(|t| match t {
                    TypeExpr::Array(p) => Some(p.elem.as_ref()),
                    _ => None,
                });
                let element_type_idx =
                    self.register_debug_type(element_name, element_decl, array.element_type())?;
                let count = u32::try_from(array.len())
                    .map_err(|_| Report::msg("array type is too large"))?;
                self.add_type(DebugTypeInfo::Array { element_type_idx, count: Some(count) })
            },
            Type::List(element_ty) => {
                // A list is emitted as an array with no fixed element count, which is what
                // recovery expects. Emitting the fat pointer's `{ len, ptr }` layout as a
                // synthetic struct instead would not round-trip, as such a record is
                // indistinguishable from an ordinary struct on the way back.
                //
                // `TypeExpr` cannot express a list, so there is never a declared type or name
                // to propagate here.
                let element_type_idx = self.register_debug_type(None, None, element_ty)?;
                self.add_type(DebugTypeInfo::Array { element_type_idx, count: None })
            },
            // A recursive aggregate must have a row before its body is registered, so that the
            // backedge has somewhere to point. Reserve first, register the body -- which will
            // find the reservation when it reaches the backedge -- then fill the row in.
            Type::Struct(StructRef::Rec(rec)) | Type::Enum(EnumRef::Rec(rec)) => {
                if let Some(reserved) = self.reserved_recursive_types.get(rec) {
                    return Ok(*reserved);
                }

                let reserved = self.reserve_type();
                self.reserved_recursive_types.insert(rec.clone(), reserved);

                let body = match ty {
                    Type::Struct(ty) => {
                        self.struct_debug_type(declared_name, declared_ty, &ty.get())
                    },
                    Type::Enum(ty) => self.enum_debug_type(&ty.get()),
                    _ => unreachable!("matched a recursive struct or enum above"),
                };

                self.reserved_recursive_types.remove(rec);
                // On failure the row keeps the placeholder it was reserved with, so nothing
                // half-built is reachable.
                self.finish_reserved_type(reserved, body?);
                reserved
            },
            Type::Struct(struct_ty) => {
                let info = self.struct_debug_type(declared_name, declared_ty, &struct_ty.get())?;
                self.add_type(info)
            },
            Type::Enum(enum_ty) => {
                let info = self.enum_debug_type(&enum_ty.get())?;
                self.add_type(info)
            },
            Type::Function(fty) => {
                let return_type_index = match fty.results() {
                    [] => self.add_type(DebugTypeInfo::Primitive(DebugPrimitiveType::Void)),
                    [ty] => self.register_debug_type(None, None, ty)?,
                    types => {
                        let ty = StructType::new(types.iter().cloned());
                        let size = u32::try_from(ty.size()).map_err(|_| {
                        if let Some(declared_name) = declared_name.as_ref() {
                            Report::msg(format!(
                                "invalid signature for '{declared_name}': return type is too big"
                            ))
                        } else {
                            Report::msg("invalid signature: return type is too big")
                        }
                    })?;
                        let mut fields = vec![];
                        for (i, field) in ty.fields().iter().enumerate() {
                            let name_idx = self.add_string(format!("{i}"));
                            let type_idx = self.register_debug_type(None, None, &field.ty)?;
                            fields.push(DebugFieldInfo {
                                name_idx,
                                type_idx,
                                offset: field.offset,
                            });
                        }
                        let name_idx = self.add_string("<anon>");
                        self.add_type(DebugTypeInfo::Struct { name_idx, size, fields })
                    },
                };
                let mut param_type_indices = vec![];
                for param in fty.params() {
                    param_type_indices.push(self.register_debug_type(None, None, param)?);
                }
                self.add_type(DebugTypeInfo::Function {
                    return_type_idx: Some(return_type_index),
                    param_type_indices,
                })
            },
        })
    }
}

fn declared_type_name(
    declared_ty: Option<&miden_assembly_syntax::ast::TypeExpr>,
) -> Option<Arc<str>> {
    use miden_assembly_syntax::ast::TypeExpr;
    match declared_ty? {
        TypeExpr::Ref(path) => Some(Arc::from(path.inner().as_str())),
        TypeExpr::Struct(ty) => ty.name.as_ref().map(|name| name.clone().into_inner()),
        TypeExpr::Primitive(_) | TypeExpr::Ptr(_) | TypeExpr::Array(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;

    use miden_assembly_syntax::{
        Path,
        ast::types::{CallConv, EnumType, FunctionType, StructType, Type, Variant},
    };
    use miden_core::Word;
    use miden_debug_types::{ColumnNumber, LineNumber, Uri};
    use miden_utils_indexing::Idx;

    use super::*;

    #[test]
    fn registers_c_like_enum_debug_type() {
        let mut builder = PackageDebugInfoBuilder::default();
        let enum_ty = EnumType::new(
            Arc::from("Status"),
            Type::U16,
            [
                Variant::c_like(Arc::from("Ok"), Some(200)),
                Variant::c_like(Arc::from("NotFound"), Some(404)),
            ],
        )
        .unwrap();
        let ty = Type::from(Arc::new(enum_ty));

        let type_idx = builder.register_debug_type(None, None, &ty).unwrap();

        let DebugTypeInfo::Enum {
            name_idx,
            size,
            discriminant_type_idx,
            variants,
        } = &builder[type_idx]
        else {
            panic!("expected enum debug type");
        };
        assert_eq!(builder.get_string(*name_idx).as_deref(), Some("Status"));
        assert_eq!(*size, 2);
        assert_eq!(
            &builder[*discriminant_type_idx],
            &DebugTypeInfo::Primitive(DebugPrimitiveType::U16)
        );
        assert_eq!(variants.len(), 2);
        assert_eq!(builder.get_string(variants[0].name_idx).as_deref(), Some("Ok"));
        assert_eq!(variants[0].type_idx, None);
        assert_eq!(variants[0].payload_offset, None);
        assert_eq!(variants[0].discriminant, 200);
        assert_eq!(builder.get_string(variants[1].name_idx).as_deref(), Some("NotFound"));
        assert_eq!(variants[1].type_idx, None);
        assert_eq!(variants[1].payload_offset, None);
        assert_eq!(variants[1].discriminant, 404);
    }

    #[test]
    fn registers_payload_enum_debug_type() {
        let mut builder = PackageDebugInfoBuilder::default();
        let enum_ty = EnumType::new(
            Arc::from("OptionU32"),
            Type::U8,
            [
                Variant::c_like(Arc::from("None"), Some(0)),
                Variant::new(Arc::from("Some"), Type::U32, Some(1)),
            ],
        )
        .unwrap();
        let ty = Type::from(Arc::new(enum_ty));

        let type_idx = builder.register_debug_type(None, None, &ty).unwrap();

        let DebugTypeInfo::Enum { variants, .. } = &builder[type_idx] else {
            panic!("expected enum debug type");
        };
        assert_eq!(variants.len(), 2);
        assert_eq!(variants[0].type_idx, None);
        let payload_type_idx = variants[1].type_idx.expect("Some variant should have payload");
        assert_eq!(&builder[payload_type_idx], &DebugTypeInfo::Primitive(DebugPrimitiveType::U32));
        assert_eq!(variants[1].payload_offset, Some(4));
        assert_eq!(variants[1].discriminant, 1);
    }

    #[test]
    fn function_debug_types_preserve_resolved_struct_metadata() {
        let felt_wrapper = Type::from(Arc::new(StructType::named(
            "felt-wrapper".into(),
            [(Arc::from("inner"), Type::Felt)],
        )));
        let account_id = Type::from(Arc::new(StructType::named(
            "account-id".into(),
            [(Arc::from("prefix"), felt_wrapper.clone()), (Arc::from("suffix"), felt_wrapper)],
        )));
        let function = Type::Function(Arc::new(FunctionType::new(
            CallConv::ComponentModel,
            [account_id.clone()],
            [account_id],
        )));
        let mut builder = PackageDebugInfoBuilder::default();

        let function_name = builder.add_string("take-account-id");
        let function_idx = builder
            .register_debug_type(Some(function_name), None, &function)
            .expect("function type should register");

        let (return_type_idx, param_type_idx) = match &builder[function_idx] {
            DebugTypeInfo::Function {
                return_type_idx: Some(return_type_idx),
                param_type_indices,
            } => {
                assert_eq!(param_type_indices.len(), 1);
                (*return_type_idx, param_type_indices[0])
            },
            other => panic!("expected function debug type, got {other:?}"),
        };

        assert_struct_debug_type(
            &builder,
            param_type_idx,
            "account-id",
            &[("prefix", "felt-wrapper"), ("suffix", "felt-wrapper")],
        );
        assert_struct_debug_type(
            &builder,
            return_type_idx,
            "account-id",
            &[("prefix", "felt-wrapper"), ("suffix", "felt-wrapper")],
        );
    }

    fn assert_struct_debug_type(
        builder: &PackageDebugInfoBuilder,
        type_idx: DebugTypeIdx,
        expected_name: &str,
        expected_fields: &[(&str, &str)],
    ) {
        let DebugTypeInfo::Struct { name_idx, fields, .. } = &builder[type_idx] else {
            panic!("expected struct debug type");
        };

        assert_eq!(builder[*name_idx].as_ref(), expected_name);
        assert_eq!(fields.len(), expected_fields.len());
        for (field, (expected_name, expected_type_name)) in fields.iter().zip(expected_fields) {
            assert_eq!(builder[field.name_idx].as_ref(), *expected_name);

            let DebugTypeInfo::Struct { name_idx, .. } = &builder[field.type_idx] else {
                panic!("expected struct field type");
            };
            assert_eq!(builder[*name_idx].as_ref(), *expected_type_name);
        }
    }

    #[test]
    fn test_debug_info_string_dedup() {
        let mut builder = PackageDebugInfoBuilder::default();

        let idx1 = builder.add_string(Arc::from("test.rs"));
        let idx2 = builder.add_string(Arc::from("main.rs"));
        let idx3 = builder.add_string(Arc::from("test.rs")); // Duplicate

        assert_eq!(idx1.to_usize(), 0);
        assert_eq!(idx2.to_usize(), 1);
        assert_eq!(idx3.to_usize(), 0); // Should return same index
        assert_eq!(builder.string_indices.len(), 2);
        assert_eq!(builder.debug_info.strings.len(), 2);
    }

    #[test]
    fn debug_info_mut_keeps_string_index_in_sync() {
        let mut builder = PackageDebugInfoBuilder::default();
        let file_idx = builder.add_file(Uri::new("/project/source.masm"), None);
        let path_idx = builder[file_idx].path_idx;

        builder.debug_info_mut().trim_file_paths(|_| Some(Arc::from("source.masm")));

        assert_eq!(builder.get_string_index("/project/source.masm"), None);
        assert_eq!(builder.get_string_index("source.masm"), Some(path_idx));
        assert_eq!(builder.add_string("source.masm"), path_idx);

        let absolute_path_idx = builder.add_string("/project/source.masm");
        assert_ne!(absolute_path_idx, path_idx);
        assert_eq!(builder.get_string(absolute_path_idx).unwrap().as_ref(), "/project/source.masm");
    }

    fn add_test_function(
        builder: &mut PackageDebugInfoBuilder,
        name: &str,
        linkage_name: Option<&str>,
    ) -> DebugFunctionIdx {
        let file_idx = builder.add_file(Uri::new("test.masm"), None);
        let line = LineNumber::new(1).unwrap();
        let column = ColumnNumber::new(1).unwrap();
        let name_idx = builder.add_string(name);
        let func = FunctionInfo::new(None, name_idx, file_idx, line, column, Word::default());
        let func = match linkage_name {
            Some(linkage_name) => {
                let linkage_name_idx = builder.add_string(linkage_name);
                func.with_linkage_name(linkage_name_idx)
            },
            None => func,
        };
        builder.add_function(func)
    }

    #[test]
    fn function_path_lookup_no_match() {
        let mut builder = PackageDebugInfoBuilder::default();
        add_test_function(&mut builder, "::module::plain", None);
        add_test_function(&mut builder, "duplicate", Some("::module::linked"));

        assert_eq!(builder.get_function_index_by_path(Path::new("::module::missing")), None);
    }

    #[test]
    fn function_path_lookup_matches_name() {
        let mut builder = PackageDebugInfoBuilder::default();
        let plain_function_idx = add_test_function(&mut builder, "::module::plain", None);

        assert_eq!(
            builder.get_function_index_by_path(Path::new("::module::plain")),
            Some(plain_function_idx),
        );
    }

    #[test]
    fn function_path_lookup_matches_linkage_name() {
        let mut builder = PackageDebugInfoBuilder::default();
        let linked_function_idx =
            add_test_function(&mut builder, "duplicate", Some("::module::linked"));

        assert_eq!(
            builder.get_function_index_by_path(Path::new("::module::linked")),
            Some(linked_function_idx),
        );
    }

    #[test]
    fn function_path_lookup_matches_source_name_of_linked_function() {
        let mut builder = PackageDebugInfoBuilder::default();
        let linked_function_idx =
            add_test_function(&mut builder, "::module::source", Some("::module::linked"));

        assert_eq!(
            builder.get_function_index_by_path(Path::new("::module::source")),
            Some(linked_function_idx),
        );
    }

    #[test]
    fn function_path_lookup_prefers_linkage_name() {
        let mut builder = PackageDebugInfoBuilder::default();
        // The name-matching function comes first in the table, but the linkage name match must
        // still take precedence.
        add_test_function(&mut builder, "::module::shared", None);
        let linked_function_idx =
            add_test_function(&mut builder, "duplicate", Some("::module::shared"));

        assert_eq!(
            builder.get_function_index_by_path(Path::new("::module::shared")),
            Some(linked_function_idx),
        );
    }

    fn checksum(i: u32) -> [u8; 32] {
        let mut checksum = [0u8; 32];
        checksum[..4].copy_from_slice(&i.to_le_bytes());
        checksum
    }

    #[test]
    fn builder_from_debug_info_reuses_file_and_error_rows() {
        let mut builder = PackageDebugInfoBuilder::default();
        let path = builder.add_string("a.masm");
        let message = builder.add_string("message");
        let first = builder.add_file_info(DebugFileInfo::new(path).with_checksum(checksum(1)));
        let second = builder.add_file_info(DebugFileInfo::new(path).with_checksum(checksum(2)));
        builder.add_error_message_with_index(7, message);

        let mut builder = PackageDebugInfoBuilder::from(builder.build());
        assert_eq!(
            builder.add_file_info(DebugFileInfo::new(path).with_checksum(checksum(2))),
            second
        );
        assert_eq!(builder.get_file_index_by_path_index(path), Some(first));
        assert!(!builder.add_error_message(7, Arc::from("other")));
        assert!(builder.add_error_message(8, Arc::from("other")));
        assert_eq!(builder.debug_info().files().len(), 2);
        assert_eq!(builder.debug_info().error_messages().len(), 2);
    }

    #[test]
    fn builder_indices_follow_trimmed_file_paths() {
        let mut builder = PackageDebugInfoBuilder::default();
        let original = builder.add_file(Uri::new("/work/a.masm"), None);
        let trimmed_path = builder.add_string("a.masm");
        // Sharing the absolute path forces trimming to retarget the file row instead of
        // replacing its path string in place.
        assert!(builder.add_error_message(7, Arc::from("/work/a.masm")));

        builder
            .debug_info_mut()
            .trim_file_paths(|path| path.strip_prefix("/work/").map(Arc::from));
        assert_eq!(builder.get_file_index_by_path_index(trimmed_path), Some(original));
        assert_eq!(builder.debug_info().error_message(7).as_deref(), Some("/work/a.masm"));

        // The original file row now points at the trimmed path, so re-adding the original file
        // must append a new row instead of returning the trimmed one.
        let readded = builder.add_file(Uri::new("/work/a.masm"), None);
        assert_ne!(readded, original);
        assert_eq!(builder.debug_info().files().len(), 2);
        assert_eq!(builder.add_file(Uri::new("a.masm"), None), original);
        assert_eq!(builder.get_file_index_by_path_index(trimmed_path), Some(original));
    }

    #[test]
    fn merge_of_large_file_and_error_tables_reuses_rows() {
        const ROWS: u32 = 20_000;

        let mut source = PackageDebugInfoBuilder::default();
        let path = source.add_string("a.masm");
        let message = source.add_string("message");
        for i in 0..ROWS {
            source.add_file_info(DebugFileInfo::new(path).with_checksum(checksum(i)));
            source.add_error_message_with_index(u64::from(i), message);
        }
        let source = source.build();

        let mut target = PackageDebugInfoBuilder::default();
        source.merge_tables_into(&mut target).unwrap();
        source.merge_tables_into(&mut target).unwrap();

        assert_eq!(target.debug_info().files().len(), ROWS as usize);
        assert_eq!(target.debug_info().error_messages().len(), ROWS as usize);
    }
}

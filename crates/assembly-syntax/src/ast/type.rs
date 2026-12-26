use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};

use midenc_hir_type::{AddressSpace, Type, TypeRepr, TypeTemplate};

use super::{
    ConstantExpr, DocString, GlobalItemIndex, Ident, ItemIndex, SymbolResolution,
    SymbolResolutionError, Visibility, types,
};
use crate::{
    Path,
    debuginfo::{SourceManager, SourceSpan, Span, Spanned},
};

/// Maximum allowed nesting depth of type expressions during parsing and resolution.
///
/// This limit is intended to prevent stack overflows from maliciously deep type expressions while
/// remaining far above typical type nesting in real programs.
pub(crate) const MAX_TYPE_EXPR_NESTING: usize = 256;

/// Abstracts over resolving an item to a concrete [Type], using one of:
///
/// * A [GlobalItemIndex]
/// * An [ItemIndex]
/// * A [Path]
/// * A [TypeExpr]
///
/// Since type resolution happens in two different contexts during assembly, this abstraction allows
/// us to share more of the resolution logic in both places.
///
/// NOTE: Most methods of this trait take a mutable reference to the resolver, so that the resolver
/// can mutate its own state as necessary during resolution (e.g. to manage a cache, or other side
/// table-like data structures).
pub trait TypeResolver<E> {
    fn source_manager(&self) -> Arc<dyn SourceManager>;
    /// Should be called by consumers of this resolver to convert a [SymbolResolutionError] to the
    /// error type used by the [TypeResolver] implementation.
    fn resolve_local_failed(&self, err: SymbolResolutionError) -> E;
    /// Resolve the item given by `gid` to a type template.
    ///
    /// This yields a template rather than a [Type] because a declaration may be part of a
    /// recursive group that is still being resolved, in which case the only thing that can be
    /// produced for it is a back-reference. Nothing becomes a [Type] until the whole group is
    /// known; see [`Self::finalize`].
    ///
    /// `depth` is the cumulative expression depth at the declaration body. A root starts at zero,
    /// and a referring [`TypeExpr::Ref`] adds one before calling this method. Preserve this depth
    /// when rebinding modules or re-expanding aliases. Cached types and recursive back-references
    /// return without descending into a body. This is separate from the active-declaration limit.
    fn get_type(
        &mut self,
        context: SourceSpan,
        gid: GlobalItemIndex,
        depth: usize,
    ) -> Result<Option<TypeTemplate>, E>;
    /// Resolve the item in the current module given by `id` to a type template.
    ///
    /// `depth` follows the same cumulative expression-depth contract as [`Self::get_type`].
    fn get_local_type(
        &mut self,
        context: SourceSpan,
        id: ItemIndex,
        depth: usize,
    ) -> Result<Option<TypeTemplate>, E>;
    /// Attempt to resolve a symbol path, given by a `TypeExpr::Ref`, to an item
    fn resolve_type_ref(&mut self, ty: Span<&Path>) -> Result<SymbolResolution, E>;
    /// Materialize a template as a concrete [Type], building any recursive group it takes part in.
    fn finalize(&mut self, context: SourceSpan, template: TypeTemplate) -> Result<Type, E>;
    /// Resolve a [TypeExpr] to a concrete [Type]
    fn resolve(&mut self, ty: &TypeExpr) -> Result<Option<Type>, E> {
        match ty.resolve_template(self)? {
            Some(template) => self.finalize(ty.span(), template).map(Some),
            None => Ok(None),
        }
    }
}

// TYPE DECLARATION
// ================================================================================================

/// An abstraction over the different types of type declarations allowed in Miden Assembly
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeDecl {
    /// A named type, i.e. a type alias
    Alias(TypeAlias),
    /// A C-like enumeration type with associated constants
    Enum(EnumType),
}

impl TypeDecl {
    /// Adds documentation to this type alias
    pub fn with_docs(self, docs: Option<Span<String>>) -> Self {
        match self {
            Self::Alias(ty) => Self::Alias(ty.with_docs(docs)),
            Self::Enum(ty) => Self::Enum(ty.with_docs(docs)),
        }
    }

    /// Get the name assigned to this type declaration
    pub fn name(&self) -> &Ident {
        match self {
            Self::Alias(ty) => &ty.name,
            Self::Enum(ty) => &ty.name,
        }
    }

    /// Get the visibility of this type declaration
    pub const fn visibility(&self) -> Visibility {
        match self {
            Self::Alias(ty) => ty.visibility,
            Self::Enum(ty) => ty.visibility,
        }
    }

    /// Get the documentation of this enum type
    pub fn docs(&self) -> Option<Span<&str>> {
        match self {
            Self::Alias(ty) => ty.docs(),
            Self::Enum(ty) => ty.docs(),
        }
    }

    /// Get the type expression associated with this declaration
    pub fn ty(&self) -> TypeExpr {
        match self {
            Self::Alias(ty) => ty.ty.clone(),
            Self::Enum(ty) => TypeExpr::Primitive(Span::new(ty.span, ty.ty.clone())),
        }
    }
}

impl Spanned for TypeDecl {
    fn span(&self) -> SourceSpan {
        match self {
            Self::Alias(spanned) => spanned.span,
            Self::Enum(spanned) => spanned.span,
        }
    }
}

impl From<TypeAlias> for TypeDecl {
    fn from(value: TypeAlias) -> Self {
        Self::Alias(value)
    }
}

impl From<EnumType> for TypeDecl {
    fn from(value: EnumType) -> Self {
        Self::Enum(value)
    }
}

impl crate::prettier::PrettyPrint for TypeDecl {
    fn render(&self) -> crate::prettier::Document {
        match self {
            Self::Alias(ty) => ty.render(),
            Self::Enum(ty) => ty.render(),
        }
    }
}

// FUNCTION TYPE
// ================================================================================================

/// A procedure type signature
#[derive(Debug, Clone)]
pub struct FunctionType {
    pub span: SourceSpan,
    pub cc: types::CallConv,
    pub args: Vec<TypeExpr>,
    /// Parameter names, where known. Like `span`, equality and hashing ignore them.
    pub(crate) arg_names: Vec<Option<Ident>>,
    pub results: Vec<TypeExpr>,
}

impl Eq for FunctionType {}

impl PartialEq for FunctionType {
    fn eq(&self, other: &Self) -> bool {
        self.cc == other.cc && self.args == other.args && self.results == other.results
    }
}

impl core::hash::Hash for FunctionType {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.cc.hash(state);
        self.args.hash(state);
        self.results.hash(state);
    }
}

impl Spanned for FunctionType {
    fn span(&self) -> SourceSpan {
        self.span
    }
}

impl FunctionType {
    pub fn new(cc: types::CallConv, args: Vec<TypeExpr>, results: Vec<TypeExpr>) -> Self {
        Self {
            span: SourceSpan::UNKNOWN,
            cc,
            args,
            arg_names: Vec::new(),
            results,
        }
    }

    /// Override the default source span
    #[inline]
    pub fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = span;
        self
    }

    /// Set the parameter names
    #[inline]
    pub fn with_arg_names(mut self, arg_names: Vec<Option<Ident>>) -> Self {
        debug_assert_eq!(arg_names.len(), self.args.len());
        self.arg_names = arg_names;
        self
    }
}

impl crate::prettier::PrettyPrint for FunctionType {
    fn render(&self) -> crate::prettier::Document {
        use crate::prettier::*;

        let render_arg = |(index, ty): (usize, &TypeExpr)| {
            if matches!(ty, TypeExpr::Primitive(prim) if matches!(prim.inner(), Type::Variadic)) {
                return ty.render();
            }
            let name = match self.arg_names.get(index) {
                Some(Some(name)) => display(name),
                _ => text(format!("arg{index}")),
            };
            name + const_text(": ") + ty.render()
        };
        let singleline_args = self
            .args
            .iter()
            .enumerate()
            .map(render_arg)
            .reduce(|acc, arg| acc + const_text(", ") + arg)
            .unwrap_or(Document::Empty);
        let multiline_args = indent(
            4,
            nl() + self
                .args
                .iter()
                .enumerate()
                .map(render_arg)
                .reduce(|acc, arg| acc + const_text(",") + nl() + arg)
                .unwrap_or(Document::Empty),
        ) + nl();
        let args = singleline_args | multiline_args;
        let args = const_text("(") + args + const_text(")");

        match self.results.len() {
            0 => args,
            1 => args + const_text(" -> ") + self.results[0].render(),
            _ => {
                let results = self
                    .results
                    .iter()
                    .map(PrettyPrint::render)
                    .reduce(|acc, r| acc + const_text(", ") + r)
                    .unwrap_or(Document::Empty);
                args + const_text(" -> ") + const_text("(") + results + const_text(")")
            },
        }
    }
}

// TYPE EXPRESSION
// ================================================================================================

/// A syntax-level type expression (i.e. primitive type, reference to nominal type, etc.)
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub enum TypeExpr {
    /// A primitive integral type, e.g. `i1`, `u16`
    Primitive(Span<Type>),
    /// A pointer type expression, e.g. `*u8`
    Ptr(PointerType),
    /// An array type expression, e.g. `[u8; 32]`
    Array(ArrayType),
    /// A struct type expression, e.g. `struct { a: u32 }`
    Struct(StructType),
    /// A reference to a type aliased by name, e.g. `Foo`
    Ref(Span<Arc<Path>>),
}

impl TypeExpr {
    /// Set the name associated with this type expression, if applicable.
    ///
    /// Currently this just sets the name of struct types, but if we add other types with names in
    /// the future, we can support them here.
    pub fn set_name(&mut self, name: Ident) {
        match self {
            Self::Struct(struct_ty) => {
                struct_ty.name = Some(name);
            },
            Self::Primitive(_) | Self::Ptr(_) | Self::Array(_) | Self::Ref(_) => (),
        }
    }

    /// Get any references to other types present in this expression
    pub fn references(&self) -> Vec<Span<Arc<Path>>> {
        use alloc::collections::BTreeSet;

        let mut worklist = smallvec::SmallVec::<[_; 4]>::from_slice(&[self]);
        let mut references = BTreeSet::new();

        while let Some(ty) = worklist.pop() {
            match ty {
                Self::Primitive(_) => {},
                Self::Ptr(ty) => {
                    worklist.push(&ty.pointee);
                },
                Self::Array(ty) => {
                    worklist.push(&ty.elem);
                },
                Self::Struct(ty) => {
                    for field in ty.fields.iter() {
                        worklist.push(&field.ty);
                    }
                },
                Self::Ref(ty) => {
                    references.insert(ty.clone());
                },
            }
        }

        references.into_iter().collect()
    }

    /// Resolve this type expression to a concrete type, using `resolver`
    /// Resolve this expression to a template, leaving references to declarations which are still
    /// being resolved as back-references.
    pub fn resolve_template<E, R>(&self, resolver: &mut R) -> Result<Option<TypeTemplate>, E>
    where
        R: ?Sized + TypeResolver<E>,
    {
        self.resolve_template_with_depth(resolver, 0)
    }

    /// Resolve a template while retaining the depth of enclosing declaration expansions.
    ///
    /// `depth` starts at zero for a root expression. Descending into an array element, pointer
    /// pointee, or struct field adds one. A reference adds one before entering its declaration
    /// body, and the resolver must retain that depth across module changes and alias re-expansion.
    /// Cached types and recursive back-references do not descend into another expression body.
    pub fn resolve_template_with_depth<E, R>(
        &self,
        resolver: &mut R,
        depth: usize,
    ) -> Result<Option<TypeTemplate>, E>
    where
        R: ?Sized + TypeResolver<E>,
    {
        if depth > MAX_TYPE_EXPR_NESTING {
            let source_manager = resolver.source_manager();
            return Err(resolver.resolve_local_failed(
                SymbolResolutionError::type_expression_depth_exceeded(
                    self.span(),
                    MAX_TYPE_EXPR_NESTING,
                    source_manager.as_ref(),
                ),
            ));
        }

        match self {
            TypeExpr::Ref(path) => {
                let mut current_path = path.clone();
                loop {
                    match resolver.resolve_type_ref(current_path.as_deref())? {
                        SymbolResolution::Local(item) => {
                            return resolver.get_local_type(
                                current_path.span(),
                                item.into_inner(),
                                depth + 1,
                            );
                        },
                        SymbolResolution::External(path) => {
                            // We don't have a definition for this type yet
                            if path == current_path {
                                break Ok(None);
                            }
                            current_path = path;
                        },
                        SymbolResolution::Exact { gid, .. } => {
                            return resolver.get_type(current_path.span(), gid, depth + 1);
                        },
                        SymbolResolution::Module { path: module_path, .. } => {
                            break Err(resolver.resolve_local_failed(
                                SymbolResolutionError::invalid_symbol_type(
                                    path.span(),
                                    "type",
                                    module_path.span(),
                                    &resolver.source_manager(),
                                ),
                            ));
                        },
                        SymbolResolution::MastRoot(item) => {
                            break Err(resolver.resolve_local_failed(
                                SymbolResolutionError::invalid_symbol_type(
                                    path.span(),
                                    "type",
                                    item.span(),
                                    &resolver.source_manager(),
                                ),
                            ));
                        },
                    }
                }
            },
            TypeExpr::Primitive(t) => Ok(Some(TypeTemplate::Type(t.inner().clone()))),
            TypeExpr::Array(t) => Ok(t
                .elem
                .resolve_template_with_depth(resolver, depth + 1)?
                .map(|elem| TypeTemplate::array(elem, t.arity))),
            TypeExpr::Ptr(ty) => Ok(ty
                .pointee
                .resolve_template_with_depth(resolver, depth + 1)?
                .map(|pointee| TypeTemplate::ptr_in(ty.address_space(), pointee))),
            TypeExpr::Struct(t) => {
                let mut fields = Vec::with_capacity(t.fields.len());
                for field in t.fields.iter() {
                    let field_ty = field.ty.resolve_template_with_depth(resolver, depth + 1)?;
                    if let Some(field_ty) = field_ty {
                        fields.push(types::FieldTemplate {
                            name: Some(field.name.clone().into_inner()),
                            ty: field_ty,
                        });
                    } else {
                        return Ok(None);
                    }
                }
                Ok(Some(TypeTemplate::Struct(Box::new(types::StructTemplate {
                    name: t.name.clone().map(Ident::into_inner),
                    repr: t.repr.into_inner(),
                    fields,
                }))))
            },
        }
    }
}

impl From<Type> for TypeExpr {
    fn from(ty: Type) -> Self {
        let mut expanding = Vec::new();
        type_expr_from(ty, &mut expanding)
    }
}

/// Convert a [Type] to a [TypeExpr], rendering a recursive aggregate's backedge as a reference by
/// name rather than expanding it again.
///
/// `expanding` holds the recursive definitions whose bodies are currently being written out.
/// Without it a recursive struct expands forever: the body is unfolded, its pointer field is
/// converted, and converting the pointee unfolds the same body again.
fn type_expr_from(ty: Type, expanding: &mut Vec<types::RecTypeRef>) -> TypeExpr {
    match ty {
        Type::Array(t) => TypeExpr::Array(ArrayType::new(
            type_expr_from(t.element_type().clone(), expanding),
            t.len(),
        )),
        Type::Struct(t) => {
            let name = t.name().and_then(|name| Ident::new(name.as_ref()).ok());

            // A backedge to a definition already being written out becomes a reference to it,
            // which is how it would have been written in source in the first place.
            if let Some(rec) = t.as_recursive() {
                if expanding.contains(rec) {
                    let name = name.unwrap_or_else(|| {
                        panic!(
                            "unrepresentable type value: a recursive struct without a name cannot \
                             be referred to as a type expression"
                        )
                    });
                    return TypeExpr::Ref(Span::unknown(
                        Path::from_ident(&name).into_owned().into(),
                    ));
                }
                expanding.push(rec.clone());
            }

            let is_recursive = t.is_recursive();
            let body = t.get();
            let fields = body
                .fields()
                .iter()
                .enumerate()
                .map(|(i, ft)| {
                    let name = ft
                        .name
                        .as_deref()
                        .map(Ident::new)
                        .and_then(Result::ok)
                        .unwrap_or_else(|| Ident::new(format!("field{i}")).unwrap());
                    StructField {
                        span: SourceSpan::UNKNOWN,
                        name,
                        ty: type_expr_from(ft.ty.clone(), expanding),
                    }
                })
                .collect::<Vec<_>>();
            let converted = TypeExpr::Struct(
                StructType::new(name, fields)
                    .with_repr(Span::unknown(body.repr()))
                    .with_span(SourceSpan::UNKNOWN),
            );

            if is_recursive {
                expanding.pop();
            }
            converted
        },
        Type::Ptr(t) => TypeExpr::Ptr(
            PointerType::new(type_expr_from(t.pointee().clone(), expanding))
                .with_address_space(t.addrspace()),
        ),
        Type::Function(_) => {
            TypeExpr::Ptr(PointerType::new(TypeExpr::Primitive(Span::unknown(Type::Felt))))
        },
        Type::List(t) => TypeExpr::Ptr(
            PointerType::new(type_expr_from((*t).clone(), expanding))
                .with_address_space(AddressSpace::Byte),
        ),
        Type::Unknown | Type::Never | Type::F64 => {
            panic!("unrepresentable type value: {ty}")
        },
        ty => TypeExpr::Primitive(Span::unknown(ty)),
    }
}

impl Spanned for TypeExpr {
    fn span(&self) -> SourceSpan {
        match self {
            Self::Primitive(spanned) => spanned.span(),
            Self::Ptr(spanned) => spanned.span(),
            Self::Array(spanned) => spanned.span(),
            Self::Struct(spanned) => spanned.span(),
            Self::Ref(spanned) => spanned.span(),
        }
    }
}

impl crate::prettier::PrettyPrint for TypeExpr {
    fn render(&self) -> crate::prettier::Document {
        use crate::prettier::*;

        match self {
            Self::Primitive(ty) => display(ty),
            Self::Ptr(ty) => ty.render(),
            Self::Array(ty) => ty.render(),
            Self::Struct(ty) => ty.render(),
            Self::Ref(ty) => display(ty),
        }
    }
}

// POINTER TYPE
// ================================================================================================

#[derive(Debug, Clone)]
pub struct PointerType {
    pub span: SourceSpan,
    pub pointee: Box<TypeExpr>,
    addrspace: Option<AddressSpace>,
}

impl From<types::PointerType> for PointerType {
    fn from(ty: types::PointerType) -> Self {
        let types::PointerType { addrspace, pointee } = ty;
        let pointee = Box::new(TypeExpr::from(pointee));
        Self {
            span: SourceSpan::UNKNOWN,
            pointee,
            addrspace: Some(addrspace),
        }
    }
}

impl Eq for PointerType {}

impl PartialEq for PointerType {
    fn eq(&self, other: &Self) -> bool {
        self.address_space() == other.address_space() && self.pointee == other.pointee
    }
}

impl core::hash::Hash for PointerType {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.pointee.hash(state);
        self.address_space().hash(state);
    }
}

impl Spanned for PointerType {
    fn span(&self) -> SourceSpan {
        self.span
    }
}

impl PointerType {
    pub fn new(pointee: TypeExpr) -> Self {
        Self {
            span: SourceSpan::UNKNOWN,
            pointee: Box::new(pointee),
            addrspace: None,
        }
    }

    /// Override the default source span
    #[inline]
    pub fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = span;
        self
    }

    /// Override the default address space
    #[inline]
    pub fn with_address_space(mut self, addrspace: AddressSpace) -> Self {
        self.addrspace = Some(addrspace);
        self
    }

    /// Get the address space of this pointer type
    #[inline]
    pub fn address_space(&self) -> AddressSpace {
        self.addrspace.unwrap_or(AddressSpace::Element)
    }
}

impl crate::prettier::PrettyPrint for PointerType {
    fn render(&self) -> crate::prettier::Document {
        use crate::prettier::*;

        let doc = const_text("ptr<") + self.pointee.render();
        if let Some(addrspace) = self.addrspace.as_ref() {
            doc + const_text(", ") + text(format!("addrspace({addrspace})")) + const_text(">")
        } else {
            doc + const_text(">")
        }
    }
}

// ARRAY TYPE
// ================================================================================================

#[derive(Debug, Clone)]
pub struct ArrayType {
    pub span: SourceSpan,
    pub elem: Box<TypeExpr>,
    pub arity: usize,
}

impl Eq for ArrayType {}

impl PartialEq for ArrayType {
    fn eq(&self, other: &Self) -> bool {
        self.arity == other.arity && self.elem == other.elem
    }
}

impl core::hash::Hash for ArrayType {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.elem.hash(state);
        self.arity.hash(state);
    }
}

impl Spanned for ArrayType {
    fn span(&self) -> SourceSpan {
        self.span
    }
}

impl ArrayType {
    pub fn new(elem: TypeExpr, arity: usize) -> Self {
        Self {
            span: SourceSpan::UNKNOWN,
            elem: Box::new(elem),
            arity,
        }
    }

    /// Override the default source span
    #[inline]
    pub fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = span;
        self
    }
}

impl crate::prettier::PrettyPrint for ArrayType {
    fn render(&self) -> crate::prettier::Document {
        use crate::prettier::*;

        const_text("[")
            + self.elem.render()
            + const_text("; ")
            + display(self.arity)
            + const_text("]")
    }
}

// STRUCT TYPE
// ================================================================================================

#[derive(Debug, Clone)]
pub struct StructType {
    pub span: SourceSpan,
    pub name: Option<Ident>,
    pub repr: Span<TypeRepr>,
    pub fields: Vec<StructField>,
}

impl Eq for StructType {}

impl PartialEq for StructType {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.repr == other.repr && self.fields == other.fields
    }
}

impl core::hash::Hash for StructType {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.name.hash(state);
        self.repr.hash(state);
        self.fields.hash(state);
    }
}

impl Spanned for StructType {
    fn span(&self) -> SourceSpan {
        self.span
    }
}

impl StructType {
    pub fn new(name: Option<Ident>, fields: impl IntoIterator<Item = StructField>) -> Self {
        Self {
            span: SourceSpan::UNKNOWN,
            name,
            repr: Span::unknown(TypeRepr::Default),
            fields: fields.into_iter().collect(),
        }
    }

    /// Override the default struct representation
    #[inline]
    pub fn with_repr(mut self, repr: Span<TypeRepr>) -> Self {
        self.repr = repr;
        self
    }

    /// Override the default source span
    #[inline]
    pub fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = span;
        self
    }
}

impl crate::prettier::PrettyPrint for StructType {
    fn render(&self) -> crate::prettier::Document {
        use crate::prettier::*;

        let repr = match &*self.repr {
            TypeRepr::Default => Document::Empty,
            repr @ (TypeRepr::Align(_) | TypeRepr::Packed(_) | TypeRepr::Transparent) => {
                text(format!(" @{repr}"))
            },
        };

        let singleline_body = self
            .fields
            .iter()
            .map(PrettyPrint::render)
            .reduce(|acc, field| acc + const_text(", ") + field)
            .unwrap_or(Document::Empty);
        let multiline_body = indent(
            4,
            nl() + self
                .fields
                .iter()
                .map(PrettyPrint::render)
                .reduce(|acc, field| acc + const_text(",") + nl() + field)
                .unwrap_or(Document::Empty),
        ) + nl();
        let body = singleline_body | multiline_body;

        const_text("struct") + repr + const_text(" { ") + body + const_text(" }")
    }
}

// STRUCT FIELD
// ================================================================================================

#[derive(Debug, Clone)]
pub struct StructField {
    pub span: SourceSpan,
    pub name: Ident,
    pub ty: TypeExpr,
}

impl Eq for StructField {}

impl PartialEq for StructField {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.ty == other.ty
    }
}

impl core::hash::Hash for StructField {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.name.hash(state);
        self.ty.hash(state);
    }
}

impl Spanned for StructField {
    fn span(&self) -> SourceSpan {
        self.span
    }
}

impl crate::prettier::PrettyPrint for StructField {
    fn render(&self) -> crate::prettier::Document {
        use crate::prettier::*;

        display(&self.name) + const_text(": ") + self.ty.render()
    }
}

// TYPE ALIAS
// ================================================================================================

/// A [TypeAlias] represents a named [Type].
///
/// Type aliases correspond to type declarations in Miden Assembly source files. They are called
/// aliases, rather than declarations, as the type system for Miden Assembly is structural, rather
/// than nominal, and so two aliases with the same underlying type are considered equivalent.
#[derive(Debug, Clone)]
pub struct TypeAlias {
    span: SourceSpan,
    /// The documentation string attached to this definition.
    docs: Option<DocString>,
    /// The visibility of this type alias
    pub visibility: Visibility,
    /// The name of this type alias
    pub name: Ident,
    /// The concrete underlying type
    pub ty: TypeExpr,
}

impl TypeAlias {
    /// Create a new type alias from a name and type
    pub fn new(visibility: Visibility, name: Ident, ty: TypeExpr) -> Self {
        Self {
            span: name.span(),
            docs: None,
            visibility,
            name,
            ty,
        }
    }

    /// Adds documentation to this type alias
    pub fn with_docs(mut self, docs: Option<Span<String>>) -> Self {
        self.docs = docs.map(DocString::new);
        self
    }

    /// Override the default source span
    #[inline]
    pub fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = span;
        self
    }

    /// Set the source span
    #[inline]
    pub fn set_span(&mut self, span: SourceSpan) {
        self.span = span;
    }

    /// Returns the documentation associated with this item.
    pub fn docs(&self) -> Option<Span<&str>> {
        self.docs.as_ref().map(|docstring| docstring.as_spanned_str())
    }

    /// Get the name of this type alias
    pub(crate) fn name(&self) -> &Ident {
        &self.name
    }

    /// Get the visibility of this type alias
    #[inline]
    pub(crate) const fn visibility(&self) -> Visibility {
        self.visibility
    }
}

impl Eq for TypeAlias {}

impl PartialEq for TypeAlias {
    fn eq(&self, other: &Self) -> bool {
        self.visibility == other.visibility
            && self.name == other.name
            && self.docs == other.docs
            && self.ty == other.ty
    }
}

impl core::hash::Hash for TypeAlias {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        let Self { span: _, docs, visibility, name, ty } = self;
        docs.hash(state);
        visibility.hash(state);
        name.hash(state);
        ty.hash(state);
    }
}

impl Spanned for TypeAlias {
    fn span(&self) -> SourceSpan {
        self.span
    }
}

impl crate::prettier::PrettyPrint for TypeAlias {
    fn render(&self) -> crate::prettier::Document {
        use crate::prettier::*;

        let mut doc = self.docs.as_ref().map(PrettyPrint::render).unwrap_or(Document::Empty);

        if self.visibility.is_public() {
            doc += display(self.visibility) + const_text(" ");
        }

        doc + const_text("type")
            + const_text(" ")
            + display(&self.name)
            + const_text(" = ")
            + self.ty.render()
    }
}

// ENUM TYPE
// ================================================================================================

/// A combined type alias and constant declaration corresponding to a C-like enumeration.
///
/// C-style enumerations are effectively a type alias for an integer type with a limited set of
/// valid values with associated names (referred to as _variants_ of the enum type).
///
/// In Miden Assembly, these provide a means for a procedure to declare that it expects an argument
/// of the underlying integral type, but that values other than those of the declared variants are
/// illegal/invalid. Currently, these are unchecked, and are only used to convey semantic
/// information. In the future, we may perform static analysis to try and identify invalid instances
/// of the enumeration when derived from a constant.
#[derive(Debug, Clone)]
pub struct EnumType {
    span: SourceSpan,
    /// The documentation string attached to this definition.
    docs: Option<DocString>,
    /// The visibility of this enum type
    visibility: Visibility,
    /// The enum name
    name: Ident,
    /// The type of the discriminant value used for this enum's variants
    ///
    /// NOTE: The type must be an integral value, and this is enforced by [`Self::new`].
    ty: Type,
    /// The enum variants
    variants: Vec<Variant>,
}

impl EnumType {
    /// Construct a new enum type with the given name and variants
    ///
    /// The caller is assumed to have already validated that `ty` is an integral type, and this
    /// function will assert that this is the case.
    pub fn new(
        visibility: Visibility,
        name: Ident,
        ty: Type,
        variants: impl IntoIterator<Item = Variant>,
    ) -> Self {
        assert!(ty.is_integer(), "only integer types are allowed in enum type definitions");
        Self {
            span: name.span(),
            docs: None,
            visibility,
            name,
            ty,
            variants: Vec::from_iter(variants),
        }
    }

    /// Adds documentation to this enum declaration.
    pub fn with_docs(mut self, docs: Option<Span<String>>) -> Self {
        self.docs = docs.map(DocString::new);
        self
    }

    /// Override the default source span
    pub fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = span;
        self
    }

    /// Returns true if this is a C-style enum where the discriminant is the value
    pub fn is_c_like(&self) -> bool {
        !self.variants.is_empty() && self.variants.iter().all(|v| v.value_ty.is_none())
    }

    /// Set the source span
    pub fn set_span(&mut self, span: SourceSpan) {
        self.span = span;
    }

    /// Get the name of this enum type
    pub fn name(&self) -> &Ident {
        &self.name
    }

    /// Get the visibility of this enum type
    pub const fn visibility(&self) -> Visibility {
        self.visibility
    }

    /// Returns the documentation associated with this item.
    pub fn docs(&self) -> Option<Span<&str>> {
        self.docs.as_ref().map(|docstring| docstring.as_spanned_str())
    }

    /// Get the concrete type of this enum's variants
    pub fn ty(&self) -> &Type {
        &self.ty
    }

    /// Get the variants of this enum type
    pub fn variants(&self) -> &[Variant] {
        &self.variants
    }

    /// Get the variants of this enum type, mutably
    pub fn variants_mut(&mut self) -> &mut Vec<Variant> {
        &mut self.variants
    }

    /// Split this definition into its type alias and variant parts
    pub fn into_parts(self) -> (TypeAlias, Vec<Variant>) {
        let Self {
            span,
            docs,
            visibility,
            name,
            ty,
            variants,
        } = self;
        let alias = TypeAlias {
            span,
            docs,
            visibility,
            name,
            ty: TypeExpr::Primitive(Span::new(span, ty)),
        };
        (alias, variants)
    }
}

impl Spanned for EnumType {
    fn span(&self) -> SourceSpan {
        self.span
    }
}

impl Eq for EnumType {}

impl PartialEq for EnumType {
    fn eq(&self, other: &Self) -> bool {
        self.visibility == other.visibility
            && self.name == other.name
            && self.docs == other.docs
            && self.ty == other.ty
            && self.variants == other.variants
    }
}

impl core::hash::Hash for EnumType {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        let Self {
            span: _,
            docs,
            visibility,
            name,
            ty,
            variants,
        } = self;
        docs.hash(state);
        visibility.hash(state);
        name.hash(state);
        ty.hash(state);
        variants.hash(state);
    }
}

impl crate::prettier::PrettyPrint for EnumType {
    fn render(&self) -> crate::prettier::Document {
        use crate::prettier::*;

        let mut doc = self.docs.as_ref().map(PrettyPrint::render).unwrap_or(Document::Empty);

        let variants = self
            .variants
            .iter()
            .map(PrettyPrint::render)
            .reduce(|acc, v| acc + const_text(",") + nl() + v)
            .unwrap_or(Document::Empty);

        if self.visibility.is_public() {
            doc += display(self.visibility) + const_text(" ");
        }

        doc + const_text("enum")
            + const_text(" ")
            + display(&self.name)
            + const_text(" : ")
            + self.ty.render()
            + const_text(" {")
            + nl()
            + variants
            + const_text("}")
    }
}

// ENUM VARIANT
// ================================================================================================

/// A variant of an [EnumType].
///
/// See the [EnumType] docs for more information.
#[derive(Debug, Clone)]
pub struct Variant {
    pub span: SourceSpan,
    /// The documentation string attached to the constant derived from this variant.
    pub docs: Option<DocString>,
    /// The name of this enum variant
    pub name: Ident,
    /// The payload value type of this variant
    ///
    /// NOTE: This is not supported in Miden Assembly text format yet, but can be set when lowering
    /// directly to the AST.
    pub value_ty: Option<TypeExpr>,
    /// The discriminant value associated with this variant
    pub discriminant: ConstantExpr,
}

impl Variant {
    /// Construct a new variant of an [EnumType], with the given name and discriminant value.
    pub fn new(name: Ident, discriminant: ConstantExpr, payload: Option<TypeExpr>) -> Self {
        Self {
            span: name.span(),
            docs: None,
            name,
            value_ty: payload,
            discriminant,
        }
    }

    /// Override the span for this variant
    pub fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = span;
        self
    }

    /// Adds documentation to this variant
    pub fn with_docs(mut self, docs: Option<Span<String>>) -> Self {
        self.docs = docs.map(DocString::new);
        self
    }

    /// Used to validate that this variant's discriminant value is an instance of `ty`,
    /// which must be a type valid for use as the underlying representation for an enum, i.e. an
    /// integer type up to 64 bits in size.
    ///
    /// It is expected that the discriminant expression has been folded to an integer value by the
    /// time this is called. If the discriminant has not been fully folded, then an error will be
    /// returned.
    pub fn assert_instance_of(&self, ty: &Type) -> Result<(), crate::SemanticAnalysisError> {
        use crate::{FIELD_MODULUS, SemanticAnalysisError};

        let value = match &self.discriminant {
            ConstantExpr::Int(value) => value.as_int(),
            _ => {
                return Err(SemanticAnalysisError::InvalidEnumDiscriminant {
                    span: self.discriminant.span(),
                    repr: ty.clone(),
                });
            },
        };

        match ty {
            Type::Felt if value >= FIELD_MODULUS => {
                Err(SemanticAnalysisError::InvalidEnumDiscriminant {
                    span: self.discriminant.span(),
                    repr: ty.clone(),
                })
            },
            // IntValue is represented as an unsigned integer, so negative discriminants
            // are rejected during constant evaluation.
            Type::Felt => Ok(()),
            Type::I1 if value > 1 => Err(SemanticAnalysisError::InvalidEnumDiscriminant {
                span: self.discriminant.span(),
                repr: ty.clone(),
            }),
            Type::I1 => Ok(()),
            Type::I8 | Type::U8 if value > u8::MAX as u64 => {
                Err(SemanticAnalysisError::InvalidEnumDiscriminant {
                    span: self.discriminant.span(),
                    repr: ty.clone(),
                })
            },
            Type::I8 | Type::U8 => Ok(()),
            Type::I16 | Type::U16 if value > u16::MAX as u64 => {
                Err(SemanticAnalysisError::InvalidEnumDiscriminant {
                    span: self.discriminant.span(),
                    repr: ty.clone(),
                })
            },
            Type::I16 | Type::U16 => Ok(()),
            Type::I32 | Type::U32 if value > u32::MAX as u64 => {
                Err(SemanticAnalysisError::InvalidEnumDiscriminant {
                    span: self.discriminant.span(),
                    repr: ty.clone(),
                })
            },
            Type::I32 | Type::U32 => Ok(()),
            Type::I64 | Type::U64 if value >= FIELD_MODULUS => {
                Err(SemanticAnalysisError::InvalidEnumDiscriminant {
                    span: self.discriminant.span(),
                    repr: ty.clone(),
                })
            },
            _ => Err(SemanticAnalysisError::InvalidEnumRepr { span: self.span }),
        }
    }
}

impl Spanned for Variant {
    fn span(&self) -> SourceSpan {
        self.span
    }
}

impl Eq for Variant {}

impl PartialEq for Variant {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.value_ty == other.value_ty
            && self.discriminant == other.discriminant
            && self.docs == other.docs
    }
}

impl core::hash::Hash for Variant {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        let Self {
            span: _,
            docs,
            name,
            value_ty,
            discriminant,
        } = self;
        docs.hash(state);
        name.hash(state);
        value_ty.hash(state);
        discriminant.hash(state);
    }
}

impl crate::prettier::PrettyPrint for Variant {
    fn render(&self) -> crate::prettier::Document {
        use crate::prettier::*;

        let doc = self.docs.as_ref().map(PrettyPrint::render).unwrap_or(Document::Empty);

        let name = display(&self.name);
        let name_and_payload = if let Some(value_ty) = self.value_ty.as_ref() {
            name + const_text("(") + value_ty.render() + const_text(")")
        } else {
            name
        };
        doc + name_and_payload + const_text(" = ") + self.discriminant.render()
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, sync::Arc};
    use core::str::FromStr;

    use super::*;
    use crate::{
        ast::Form,
        debuginfo::{DefaultSourceManager, SourceFile, SourceId, SourceLanguage, Uri},
        prettier::PrettyPrint,
    };

    struct DummyResolver {
        source_manager: Arc<dyn SourceManager>,
    }

    impl DummyResolver {
        fn new() -> Self {
            Self {
                source_manager: Arc::new(DefaultSourceManager::default()),
            }
        }
    }

    impl TypeResolver<SymbolResolutionError> for DummyResolver {
        fn source_manager(&self) -> Arc<dyn SourceManager> {
            self.source_manager.clone()
        }

        fn resolve_local_failed(&self, err: SymbolResolutionError) -> SymbolResolutionError {
            err
        }

        fn get_type(
            &mut self,
            context: SourceSpan,
            _gid: GlobalItemIndex,
            _depth: usize,
        ) -> Result<Option<TypeTemplate>, SymbolResolutionError> {
            Err(SymbolResolutionError::undefined(context, self.source_manager.as_ref()))
        }

        fn get_local_type(
            &mut self,
            _context: SourceSpan,
            _id: ItemIndex,
            _depth: usize,
        ) -> Result<Option<TypeTemplate>, SymbolResolutionError> {
            Ok(None)
        }

        fn resolve_type_ref(
            &mut self,
            ty: Span<&Path>,
        ) -> Result<SymbolResolution, SymbolResolutionError> {
            Err(SymbolResolutionError::undefined(ty.span(), self.source_manager.as_ref()))
        }

        fn finalize(
            &mut self,
            context: SourceSpan,
            template: TypeTemplate,
        ) -> Result<Type, SymbolResolutionError> {
            // This resolver never produces back-references, so closing can never fail on one.
            midenc_hir_type::close_template(&template, |_| None).map_err(|_| {
                SymbolResolutionError::undefined(context, self.source_manager.as_ref())
            })
        }
    }

    fn nested_type_expr(depth: usize) -> TypeExpr {
        let mut expr = TypeExpr::Primitive(Span::unknown(Type::Felt));
        for i in 0..depth {
            expr = match i % 3 {
                0 => TypeExpr::Ptr(PointerType::new(expr)),
                1 => TypeExpr::Array(ArrayType::new(expr, 1)),
                _ => {
                    let field = StructField {
                        span: SourceSpan::UNKNOWN,
                        name: Ident::from_str("field").expect("valid ident"),
                        ty: expr,
                    };
                    TypeExpr::Struct(StructType::new(None, [field]))
                },
            };
        }
        expr
    }

    fn test_source_file(source: &str) -> Arc<SourceFile> {
        Arc::new(SourceFile::new(
            SourceId::default(),
            SourceLanguage::Masm,
            Uri::new("memory:///type-expr-test.masm"),
            source.to_string().into_boxed_str(),
        ))
    }

    fn parse_type_alias_expr(source: &str) -> TypeExpr {
        let mut forms =
            crate::parser::parse_forms(test_source_file(source)).expect("type alias should parse");
        assert_eq!(forms.len(), 1, "expected exactly one parsed form");
        match forms.pop().expect("expected parsed form") {
            Form::Type(alias) => alias.ty,
            form => panic!("expected type alias form, got {form:?}"),
        }
    }

    fn repr_round_trip_struct(repr: TypeRepr) -> TypeExpr {
        TypeExpr::Struct(
            StructType::new(
                None,
                [
                    StructField {
                        span: SourceSpan::UNKNOWN,
                        name: Ident::from_str("prefix").expect("valid ident"),
                        ty: TypeExpr::Primitive(Span::unknown(Type::Felt)),
                    },
                    StructField {
                        span: SourceSpan::UNKNOWN,
                        name: Ident::from_str("suffix").expect("valid ident"),
                        ty: TypeExpr::Primitive(Span::unknown(Type::U32)),
                    },
                ],
            )
            .with_repr(Span::unknown(repr)),
        )
    }

    #[test]
    fn type_expr_depth_boundary() {
        let mut resolver = DummyResolver::new();

        let ok_expr = nested_type_expr(MAX_TYPE_EXPR_NESTING);
        assert!(ok_expr.resolve_template(&mut resolver).is_ok());

        let err_expr = nested_type_expr(MAX_TYPE_EXPR_NESTING + 1);
        let err = err_expr
            .resolve_template(&mut resolver)
            .expect_err("expected depth-exceeded error");
        assert!(
            matches!(err, SymbolResolutionError::TypeExpressionDepthExceeded { max_depth, .. }
                if max_depth == MAX_TYPE_EXPR_NESTING)
        );
    }

    #[test]
    fn struct_type_expr_render_round_trips_non_default_reprs() {
        for repr in [
            TypeRepr::align(16),
            TypeRepr::packed(1),
            TypeRepr::packed(2),
            TypeRepr::Transparent,
        ] {
            let rendered = repr_round_trip_struct(repr).to_pretty_string();
            assert!(
                rendered.starts_with("struct @"),
                "non-default struct repr should render after `struct`: {rendered}"
            );

            let parsed = parse_type_alias_expr(&format!("type RoundTrip = {rendered}\n"));
            let TypeExpr::Struct(parsed) = parsed else {
                panic!("expected rendered type to parse back as a struct");
            };
            assert_eq!(*parsed.repr, repr);
            assert_eq!(parsed.fields[0].name.as_str(), "prefix");
            assert_eq!(parsed.fields[1].name.as_str(), "suffix");
        }
    }

    #[test]
    fn type_expr_from_type_preserves_wide_integer_primitives() {
        for ty in [Type::I64, Type::U64, Type::I128, Type::U128] {
            let expr = TypeExpr::from(ty.clone());
            let TypeExpr::Primitive(actual) = expr else {
                panic!("expected primitive type expression for {ty}, got {expr:?}");
            };
            assert_eq!(actual.into_inner(), ty);
        }
    }

    #[test]
    fn type_expr_from_type_preserves_struct_metadata() {
        let ty = Type::from(Arc::new(types::StructType::from_parts(
            Some(Arc::from("miden:base/core-types@1.0.0/account-id")),
            TypeRepr::align(16),
            [
                (Arc::<str>::from("prefix"), Type::Felt),
                (Arc::<str>::from("suffix"), Type::Felt),
            ],
        )));

        let TypeExpr::Struct(actual) = TypeExpr::from(ty) else {
            panic!("expected struct type expression");
        };
        assert_eq!(
            actual.name.as_ref().map(Ident::as_str),
            Some("miden:base/core-types@1.0.0/account-id"),
        );
        assert_eq!(*actual.repr, TypeRepr::align(16));
        assert_eq!(actual.fields[0].name.as_str(), "prefix");
        assert_eq!(actual.fields[1].name.as_str(), "suffix");
    }

    #[test]
    fn type_expr_conversion_of_a_recursive_struct_terminates() {
        use midenc_hir_type::{RecursiveTypeBuilder, StructTemplate, TypeRepr, TypeTemplate};

        let mut builder = RecursiveTypeBuilder::new();
        builder.define_struct(
            "Node",
            StructTemplate::named(
                "Node",
                TypeRepr::Default,
                [("next", TypeTemplate::ptr(TypeTemplate::rec("Node")))],
            ),
        );
        let node = builder.build().unwrap().remove("Node").unwrap();

        // The backedge must come back as a reference by name, not as another copy of the body,
        // or the conversion never terminates.
        let TypeExpr::Struct(converted) = TypeExpr::from(node) else {
            panic!("expected a struct type expression");
        };
        let TypeExpr::Ptr(pointer) = &converted.fields[0].ty else {
            panic!("expected a pointer");
        };
        let TypeExpr::Ref(target) = pointer.pointee.as_ref() else {
            panic!("expected the pointee to be a reference, got {:?}", pointer.pointee);
        };
        assert_eq!(target.inner().to_string(), "Node");
    }

    #[test]
    fn parsed_struct_type_preserves_field_names_through_resolution() {
        let expr = parse_type_alias_expr(
            "type AccountId = struct @align(16) { prefix: felt, suffix: felt }\n",
        );

        let mut resolver = DummyResolver::new();
        let resolved = TypeResolver::resolve(&mut resolver, &expr)
            .expect("struct type should resolve")
            .expect("struct type should be concrete");
        let Type::Struct(resolved_struct) = &resolved else {
            panic!("expected resolved struct type, got {resolved:?}");
        };
        assert_eq!(resolved_struct.repr(), TypeRepr::align(16));
        let resolved_fields = resolved_struct.get();
        assert_eq!(resolved_fields.fields()[0].name.as_deref(), Some("prefix"));
        assert_eq!(resolved_fields.fields()[1].name.as_deref(), Some("suffix"));

        let TypeExpr::Struct(converted) = TypeExpr::from(resolved) else {
            panic!("expected concrete struct to convert back to struct type expression");
        };
        assert_eq!(*converted.repr, TypeRepr::align(16));
        assert_eq!(converted.fields[0].name.as_str(), "prefix");
        assert_eq!(converted.fields[1].name.as_str(), "suffix");
    }
}

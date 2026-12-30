// TYPE RESOLUTION
// ================================================================================================

use proptest::strategy::Strategy;

use super::*;

#[test]
fn pointer_address_spaces_survive_package_round_trip() -> TestResult {
    use crate::{
        ast::types::{AddressSpace, PointerType, Type},
        package::{Package, PackageExport},
    };

    let context = TestContext::new();
    let module = context.parse_module(source_file!(
        &context,
        r#"
        namespace lib::pointers

        pub proc write(
            explicit: ptr<u32, addrspace(felt)>,
            implicit: ptr<u32>,
            bytes: ptr<u32, addrspace(byte)>,
            nested: ptr<ptr<u32, addrspace(felt)>, addrspace(byte)>
        ) -> ptr<u32, addrspace(felt)>
            nop
        end
        "#
    ))?;

    let package = context.assemble_library("lib", None, module, [])?;
    let decoded = Package::read_from_bytes(&package.to_bytes()).expect("package should decode");
    let element_ptr =
        Type::Ptr(PointerType::new_with_address_space(Type::U32, AddressSpace::Element).into());
    let byte_ptr =
        Type::Ptr(PointerType::new_with_address_space(Type::U32, AddressSpace::Byte).into());
    let nested_ptr = Type::Ptr(
        PointerType::new_with_address_space(element_ptr.clone(), AddressSpace::Byte).into(),
    );

    for package in [&package, &decoded] {
        let signature = package
            .manifest
            .exports()
            .find_map(|export| match export {
                PackageExport::Procedure(proc) if proc.path.to_string().ends_with("write") => {
                    proc.signature.as_ref()
                },
                _ => None,
            })
            .expect("write should be exported with a signature");

        assert_eq!(
            signature.params(),
            &[element_ptr.clone(), element_ptr.clone(), byte_ptr.clone(), nested_ptr.clone()]
        );
        assert_eq!(signature.results(), core::slice::from_ref(&element_ptr));
    }
    Ok(())
}

#[test]
fn variadic_procedure_signatures_resolve() -> TestResult {
    use crate::{ast::types::Type, package::PackageExport};

    let context = TestContext::new();
    let module = context.parse_module(source_file!(
        &context,
        r#"
        namespace lib::variadic

        pub proc log(prefix: felt, ...)
            nop
        end
        "#
    ))?;

    let package = context.assemble_library("lib", None, module, [])?;

    let signature = package
        .manifest
        .exports()
        .find_map(|export| match export {
            PackageExport::Procedure(proc) if proc.path.to_string().ends_with("log") => {
                proc.signature.clone()
            },
            _ => None,
        })
        .expect("log should be exported with a signature");

    assert_eq!(signature.params(), &[Type::Felt, Type::Variadic]);
    Ok(())
}

#[test]
fn self_recursive_struct_through_a_pointer_resolves() -> TestResult {
    let context = TestContext::new();
    let module = context.parse_module(source_file!(
        &context,
        r#"
        namespace lib::list

        pub type Node = struct { value: u32, next: ptr<Node, addrspace(byte)> }

        pub proc entry(head: ptr<Node, addrspace(byte)>)
            nop
        end
        "#
    ))?;

    let package = context
        .assemble_library("lib", None, module, [])
        .expect("a struct recursing through a pointer should resolve");

    use crate::package::PackageExport;

    let node = package
        .manifest
        .exports()
        .find_map(|export| match export {
            PackageExport::Type(ty) if ty.path.to_string().ends_with("Node") => Some(ty.ty.clone()),
            _ => None,
        })
        .expect("Node should be exported");

    // The declaration is recursive, and descending through the backedge comes back to it.
    let crate::ast::types::Type::Struct(node_ref) = &node else {
        panic!("expected a struct, got {node:?}");
    };
    assert!(node_ref.is_recursive());
    assert_eq!(node.size_in_bytes(), 8);

    let body = node_ref.get();
    let crate::ast::types::Type::Ptr(next) = &body.fields()[1].ty else {
        panic!("expected `next` to be a pointer");
    };
    assert_eq!(next.pointee(), &node);
    Ok(())
}

#[test]
fn a_recursive_type_survives_a_full_package_round_trip() -> TestResult {
    use crate::package::{Package, PackageExport};

    let context = TestContext::new();
    let module = context.parse_module(source_file!(
        &context,
        r#"
        namespace lib::tree

        pub type Node = struct { value: u32, next: ptr<Node, addrspace(byte)> }

        pub proc entry(head: ptr<Node, addrspace(byte)>)
            nop
        end
        "#
    ))?;

    let package = context.assemble_library("lib", None, module, [])?;

    let mut bytes = Vec::new();
    package.write_into(&mut bytes);
    let decoded = Package::read_from_bytes(&bytes).expect("package should decode");

    let find = |package: &Package| {
        package
            .manifest
            .exports()
            .find_map(|export| match export {
                PackageExport::Type(ty) if ty.path.to_string().ends_with("Node") => {
                    Some(ty.ty.clone())
                },
                _ => None,
            })
            .expect("Node should be exported")
    };

    let original = find(&package);
    let recovered = find(&decoded);

    // The whole stack agrees: what assembly resolved, the wire format encoded, and decoding
    // rebuilt are the same type, backedge and all.
    assert_eq!(recovered, original);

    let crate::ast::types::Type::Struct(node_ref) = &recovered else {
        panic!("expected a struct");
    };
    assert!(node_ref.is_recursive());
    let body = node_ref.get();
    let crate::ast::types::Type::Ptr(next) = &body.fields()[1].ty else {
        panic!("expected a pointer");
    };
    assert_eq!(next.pointee(), &recovered);
    Ok(())
}

#[test]
fn mutually_recursive_structs_through_pointers_resolve() -> TestResult {
    let context = TestContext::new();
    let module = context.parse_module(source_file!(
        &context,
        r#"
        namespace lib::graph

        pub type A = struct { b: ptr<B, addrspace(byte)> }
        pub type B = struct { a: ptr<A, addrspace(byte)> }

        pub proc entry(node: ptr<A, addrspace(byte)>)
            nop
        end
        "#
    ))?;

    let package = context
        .assemble_library("lib", None, module, [])
        .expect("mutually recursive structs should resolve");

    use crate::package::PackageExport;

    let find = |suffix: &str| {
        package
            .manifest
            .exports()
            .find_map(|export| match export {
                PackageExport::Type(ty) if ty.path.to_string().ends_with(suffix) => {
                    Some(ty.ty.clone())
                },
                _ => None,
            })
            .unwrap_or_else(|| panic!("{suffix} should be exported"))
    };
    let a = find("A");
    let b = find("B");

    // A -> b -> B -> a must come back around to A.
    let crate::ast::types::Type::Struct(a_ref) = &a else {
        panic!("expected a struct");
    };
    let a_body = a_ref.get();
    let crate::ast::types::Type::Ptr(to_b) = &a_body.fields()[0].ty else {
        panic!("expected a pointer");
    };
    assert_eq!(to_b.pointee(), &b);

    let crate::ast::types::Type::Struct(b_ref) = &b else {
        panic!("expected a struct");
    };
    let b_body = b_ref.get();
    let crate::ast::types::Type::Ptr(to_a) = &b_body.fields()[0].ty else {
        panic!("expected a pointer");
    };
    assert_eq!(to_a.pointee(), &a);
    Ok(())
}

#[test]
fn directly_self_referential_type_alias_is_diagnosed() -> TestResult {
    let context = TestContext::new();
    let module = context.parse_module(source_file!(
        &context,
        r#"
        namespace lib::selfref

        pub type A = struct { inner: A }

        pub proc entry(value: A)
            nop
        end
        "#
    ))?;

    let err = context
        .assemble_library("lib", None, module, [])
        .expect_err("a self-referential type should be rejected");
    assert_diagnostic!(&err, "recursive");
    Ok(())
}

#[test]
fn a_finite_cycle_through_an_alias_resolves() -> TestResult {
    // `A` is an alias, not an aggregate, so it cannot itself carry the recursion. The cycle is
    // still finite, because it passes through `B`, whose field goes via a pointer. Declaration
    // order must not matter.
    for decls in [
        "pub type B = struct { a: A }
        pub type A = ptr<B, addrspace(byte)>",
        "pub type A = ptr<B, addrspace(byte)>
        pub type B = struct { a: A }",
    ] {
        let src = alloc::format!(
            "
        namespace lib::ord
        {decls}
        pub proc entry(x: A)
                         nop
        end
"
        );
        let context = TestContext::new();
        let module = context.parse_module(source_file!(&context, src))?;
        let package = context
            .assemble_library("lib", None, module, [])
            .expect("a finite cycle through an alias should resolve");

        use crate::package::PackageExport;
        let b = package
            .manifest
            .exports()
            .find_map(|export| match export {
                PackageExport::Type(ty) if ty.path.to_string().ends_with("B") => {
                    Some(ty.ty.clone())
                },
                _ => None,
            })
            .expect("B should be exported");
        assert_eq!(b.size_in_bytes(), 4);
    }
    Ok(())
}

#[test]
fn an_alias_used_twice_in_one_aggregate_resolves() -> TestResult {
    // Both fields go through the same alias, and the pointer guards the cycle in each. Re-opening
    // the alias once per resolution is too coarse: the second field is not a new cycle.
    let context = TestContext::new();
    let module = context.parse_module(source_file!(
        &context,
        r#"
        namespace lib::twice

        pub type A = ptr<B, addrspace(byte)>
        pub type B = struct { first: A, second: A }

        pub proc entry(x: A)
            nop
        end
        "#
    ))?;

    let package = context
        .assemble_library("lib", None, module, [])
        .expect("an alias used twice should resolve");

    use crate::package::PackageExport;
    let b = package
        .manifest
        .exports()
        .find_map(|export| match export {
            PackageExport::Type(ty) if ty.path.to_string().ends_with("B") => Some(ty.ty.clone()),
            _ => None,
        })
        .expect("B should be exported");
    assert_eq!(b.size_in_bytes(), 8);
    Ok(())
}

#[test]
fn recursive_type_alias_cycle_is_diagnosed() -> TestResult {
    let context = TestContext::new();
    let module = context.parse_module(source_file!(
        &context,
        r#"
        namespace lib::cyc

        pub type A = B
        pub type B = A

        pub proc entry(value: A)
            nop
        end
        "#
    ))?;

    let err = context
        .assemble_library("lib", None, module, [])
        .expect_err("an alias cycle should be rejected rather than recursing forever");
    assert_diagnostic!(&err, "recursive");
    Ok(())
}

fn type_alias_chain(len: usize) -> String {
    // Resolve the longest chain first, before the linker can cache its suffixes.
    let mut source = String::new();
    for i in (1..len).rev() {
        writeln!(source, "type T{i} = T{}", i - 1).unwrap();
    }
    source.push_str("type T0 = felt\n");
    writeln!(source, "proc p(v: T{}) nop end\nbegin exec.p end", len - 1).unwrap();
    source
}

#[test]
fn type_alias_chain_at_limit_resolves() -> TestResult {
    let context = TestContext::new();
    context.assemble(type_alias_chain(128))?;
    Ok(())
}

#[test]
fn type_alias_chain_over_limit_is_diagnosed() -> TestResult {
    for len in [129, 1_600] {
        let context = TestContext::new();
        let module = context.parse_module(source_file!(&context, type_alias_chain(len)))?;
        let err = context.assemble(module).expect_err("expected a depth diagnostic");
        assert_matches!(
            err.downcast_ref::<crate::linker::LinkerError>(),
            Some(crate::linker::LinkerError::TypeExpansionDepthExceeded { .. })
        );
    }
    Ok(())
}

#[test]
fn alias_expression_depth_is_cumulative() -> TestResult {
    // The signature reference to Outer and its reference to Base each add one level.
    for (outer_depth, should_resolve) in [(125, true), (126, true), (127, false)] {
        let outer = format!(
            "type Outer = {}Base{}\n",
            "[".repeat(outer_depth),
            "; 1]".repeat(outer_depth),
        );
        let base = format!("type Base = {}felt{}\n", "[".repeat(128), "; 1]".repeat(128));
        for declarations in [format!("{outer}{base}"), format!("{base}{outer}")] {
            let context = TestContext::new();
            let source = format!("{declarations}proc p(v: Outer) nop end\nbegin exec.p end");
            let result = context.assemble(source);
            if should_resolve {
                result?;
            } else {
                let error = result.expect_err("the combined expression exceeds depth 256");
                assert_matches!(
                    error.downcast_ref::<crate::linker::LinkerError>(),
                    Some(crate::linker::LinkerError::SymbolResolution(error))
                        if matches!(**error, crate::ast::SymbolResolutionError::TypeExpressionDepthExceeded { max_depth: 256, .. })
                );
            }
        }
    }
    Ok(())
}

fn resolve_uncached_type(
    context: &TestContext,
    mut root: Box<Module>,
    support: impl IntoIterator<Item = Box<Module>>,
    name: &str,
) -> Result<crate::ast::types::Type, crate::linker::LinkerError> {
    let mut linker = crate::linker::Linker::new(context.source_manager());
    let root_module = linker.link_module(&mut root)?;
    for mut module in support {
        linker.link_module(&mut module)?;
    }
    let item = linker[root_module]
        .symbols()
        .position(|symbol| symbol.name().as_str() == name)
        .expect("the requested type must be registered");
    linker.resolve_type(SourceSpan::UNKNOWN, root_module + crate::ast::ItemIndex::new(item))
}

fn singleton_array_element(
    mut ty: &crate::ast::types::Type,
    layers: usize,
) -> &crate::ast::types::Type {
    for layer in 0..layers {
        let crate::ast::types::Type::Array(array) = ty else {
            panic!("expected an array at layer {layer}, got {ty}");
        };
        assert_eq!(array.len(), 1);
        ty = array.element_type();
    }
    ty
}

#[test]
fn cross_module_expression_depth_is_cumulative() -> TestResult {
    use crate::ast::types::Type;

    // The reference between the 127/128 outer arrays and 128 base arrays adds one level.
    for (outer_depth, should_resolve) in [(127, true), (128, false)] {
        let context = TestContext::new();
        let definitions = context.parse_module(source_file!(
            &context,
            format!(
                "namespace lib::definitions\npub type Base = {}felt{}\n",
                "[".repeat(128),
                "; 1]".repeat(128),
            )
        ))?;
        let consumer = context.parse_module(source_file!(
            &context,
            format!(
                "namespace lib::consumer\nuse lib::definitions\npub type Outer = {}definitions::Base{}\n",
                "[".repeat(outer_depth),
                "; 1]".repeat(outer_depth),
            )
        ))?;
        let result = resolve_uncached_type(&context, consumer, [definitions], "Outer");
        if should_resolve {
            let ty = result?;
            assert_eq!(singleton_array_element(&ty, outer_depth + 128), &Type::Felt);
        } else {
            assert_type_expression_depth_exceeded(
                result.expect_err("cross-module expansion must retain depth 257"),
            );
        }
    }
    Ok(())
}

#[test]
fn recursive_alias_reexpansion_retains_expression_depth() -> TestResult {
    use crate::ast::types::Type;

    // Re-expanding A crosses its 125 arrays twice. The extra field array changes 256 to 257.
    for (field, should_resolve) in [("A", true), ("[A; 1]", false)] {
        let context = TestContext::new();
        let module = context.parse_module(source_file!(
            &context,
            format!(
                "namespace lib::recursive\npub type Outer = A\npub type A = {}ptr<B, addrspace(byte)>{}\npub type B = struct {{ next: {field} }}\n",
                "[".repeat(125),
                "; 1]".repeat(125),
            )
        ))?;
        let result = resolve_uncached_type(&context, module, [], "Outer");
        if should_resolve {
            let ty = result?;
            let Type::Ptr(pointer) = singleton_array_element(&ty, 125) else {
                panic!("the alias must retain its pointer");
            };
            assert_eq!(pointer.addrspace(), crate::ast::types::AddressSpace::Byte);
            let Type::Struct(record) = pointer.pointee() else {
                panic!("the pointer must target B");
            };
            assert!(record.is_recursive());
            assert_eq!(record.get().fields()[0].ty, ty);
        } else {
            assert_type_expression_depth_exceeded(
                result.expect_err("alias re-expansion must retain depth 257"),
            );
        }
    }
    Ok(())
}

#[test]
fn enum_payload_retains_expression_depth() -> TestResult {
    use crate::ast::{ArrayType, TypeDecl, TypeExpr, types::Type};

    // The reference to Choice adds one level before its AST-only payload's 128 arrays.
    for (outer_depth, should_resolve) in [(127, true), (128, false)] {
        let context = TestContext::new();
        let mut module = context.parse_module(source_file!(
            &context,
            format!(
                "namespace lib::payload\npub type Outer = {}Choice{}\npub enum Choice : u8 {{ VALUE = 0 }}\n",
                "[".repeat(outer_depth),
                "; 1]".repeat(outer_depth),
            )
        ))?;
        let mut payload = TypeExpr::Primitive(Span::unknown(Type::Felt));
        for _ in 0..128 {
            payload = TypeExpr::Array(ArrayType::new(payload, 1));
        }
        let TypeDecl::Enum(choice) = module
            .types_mut()
            .find(|ty| ty.name().as_str() == "Choice")
            .expect("Choice must be declared")
        else {
            panic!("Choice must be an enum");
        };
        choice.variants_mut()[0].value_ty = Some(payload);
        let result = resolve_uncached_type(&context, module, [], "Outer");
        if should_resolve {
            let ty = result?;
            let Type::Enum(choice) = singleton_array_element(&ty, outer_depth) else {
                panic!("the alias must retain its enum");
            };
            let body = choice.get();
            assert_eq!(body.discriminant(), &Type::U8);
            assert_eq!(body.variants().len(), 1);
            assert_eq!(body.variants()[0].discriminant_value, Some(0));
            let value = body.variants()[0].value.as_ref().expect("VALUE must retain its payload");
            assert_eq!(singleton_array_element(value, 128), &Type::Felt);
        } else {
            assert_type_expression_depth_exceeded(
                result.expect_err("enum payload expansion must retain depth 257"),
            );
        }
    }
    Ok(())
}

#[test]
fn payload_free_enum_retains_expression_depth() -> TestResult {
    for (outer_depth, should_resolve) in [(254, true), (255, false)] {
        let context = TestContext::new();
        let module = context.parse_module(source_file!(
            &context,
            format!(
                "namespace lib::empty_payload\npub type Outer = {}Inner{}\npub type Inner = Choice\npub enum Choice : u8 {{ VALUE = 0 }}\n",
                "[".repeat(outer_depth),
                "; 1]".repeat(outer_depth),
            )
        ))?;
        let result = resolve_uncached_type(&context, module, [], "Outer");
        if should_resolve {
            let ty = result?;
            assert_matches!(
                singleton_array_element(&ty, outer_depth),
                crate::ast::types::Type::Enum(_)
            );
        } else {
            let Err(error) = result else {
                panic!("entering the enum body must retain depth 257");
            };
            assert_type_expression_depth_exceeded(error);
        }
    }
    Ok(())
}

#[test]
fn cached_enum_can_be_reused_at_expression_depth_257() -> TestResult {
    let context = TestContext::new();
    let module = context.parse_module(source_file!(
        &context,
        format!(
            "namespace lib::cached_enum\npub enum Choice : u8 {{ VALUE = 0 }}\npub proc check(first: Choice, second: {}Choice{}) nop end\n",
            "[".repeat(256),
            "; 1]".repeat(256),
        )
    ))?;
    let package = context.assemble_library("lib", None, module, [])?;
    let signature = package
        .manifest
        .exports()
        .find_map(|export| match export {
            PackageExport::Procedure(proc) if proc.path.to_string().ends_with("check") => {
                proc.signature.as_ref()
            },
            _ => None,
        })
        .expect("check must retain its signature");
    assert_eq!(signature.params().len(), 2);
    assert_eq!(singleton_array_element(&signature.params()[1], 256), &signature.params()[0]);
    let crate::ast::types::Type::Enum(choice) = &signature.params()[0] else {
        panic!("the cached leaf must remain an enum");
    };
    let body = choice.get();
    assert_eq!(body.discriminant(), &crate::ast::types::Type::U8);
    assert_eq!(body.variants().len(), 1);
    assert_eq!(body.variants()[0].discriminant_value, Some(0));
    assert!(body.variants()[0].value.is_none());
    Ok(())
}

#[test]
fn recursive_enum_back_reference_can_enter_at_expression_depth_257() -> TestResult {
    use crate::ast::{TypeDecl, types::Type};

    let context = TestContext::new();
    let mut module = context.parse_module(source_file!(
        &context,
        format!(
            "namespace lib::enum_back_reference\npub enum Choice : u8 {{ VALUE = 0 }}\npub type Outer = {}Choice{}\npub type Payload = ptr<Outer>\n",
            "[".repeat(254),
            "; 1]".repeat(254),
        )
    ))?;
    let payload = module
        .types()
        .find_map(|ty| match ty {
            TypeDecl::Alias(alias) if alias.name.as_str() == "Payload" => Some(alias.ty.clone()),
            _ => None,
        })
        .expect("Payload must be declared");
    let TypeDecl::Enum(choice) = module
        .types_mut()
        .find(|ty| ty.name().as_str() == "Choice")
        .expect("Choice must be declared")
    else {
        panic!("Choice must be an enum");
    };
    choice.variants_mut()[0].value_ty = Some(payload);

    // The pointer, alias reference, arrays and final reference enter Choice at 1 + 1 + 254 + 1.
    let ty = resolve_uncached_type(&context, module, [], "Choice")?;
    let Type::Enum(choice) = &ty else {
        panic!("Choice must remain an enum");
    };
    assert!(choice.is_recursive());
    let body = choice.get();
    assert_eq!(body.discriminant(), &Type::U8);
    assert_eq!(body.variants().len(), 1);
    assert_eq!(body.variants()[0].discriminant_value, Some(0));
    let Type::Ptr(pointer) =
        body.variants()[0].value.as_ref().expect("VALUE must keep its payload")
    else {
        panic!("the recursive reference must remain behind a pointer");
    };
    assert_eq!(pointer.addrspace(), crate::ast::types::AddressSpace::Element);
    assert_eq!(singleton_array_element(pointer.pointee(), 254), &ty);
    Ok(())
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]

    #[test]
    fn mixed_type_expansion_depth_proptest(
        (layers, depth, enum_leaf, wrappers) in (4usize..9, proptest::prop_oneof![32usize..65, 248usize..264], proptest::bool::ANY)
            .prop_flat_map(|(layers, depth, enum_leaf)| {
                use proptest::strategy::Just;
                // Each alias boundary costs one level; an enum leaf adds one more.
                let count = depth - (layers - 1) - usize::from(enum_leaf);
                (Just(layers), Just(depth), Just(enum_leaf), proptest::collection::vec(0u8..3, count))
            })
    ) {
        let mut source = String::from("namespace lib::generated_depth\n");
        if enum_leaf {
            source.push_str("pub enum Leaf : u8 { VALUE = 0 }\n");
        }
        for index in 0..layers {
            let mut ty = if index > 0 {
                format!("T{}", index - 1)
            } else if enum_leaf {
                String::from("Leaf")
            } else {
                String::from("felt")
            };
            for wrapper in wrappers.iter().skip(index).step_by(layers) {
                ty = match wrapper {
                    0 => format!("[{ty}; 1]"),
                    1 => format!("ptr<{ty}>"),
                    2 => format!("struct {{ value: {ty} }}"),
                    _ => unreachable!(),
                };
            }
            writeln!(source, "pub type T{index} = {ty}").unwrap();
        }
        let context = TestContext::new();
        let module = context.parse_module(source_file!(&context, source)).unwrap();
        let result = resolve_uncached_type(&context, module, [], &format!("T{}", layers - 1));
        if depth <= 256 {
            let ty = result.unwrap_or_else(|error| panic!("depth {depth}: {error:?}"));
            let mut element = ty;
            for index in (0..layers).rev() {
                for wrapper in wrappers.iter().skip(index).step_by(layers).rev() {
                    element = match (wrapper, &element) {
                        (0, crate::ast::types::Type::Array(array)) => {
                            proptest::prop_assert_eq!(array.len(), 1);
                            array.element_type().clone()
                        },
                        (1, crate::ast::types::Type::Ptr(pointer)) => {
                            proptest::prop_assert_eq!(
                                pointer.addrspace(),
                                crate::ast::types::AddressSpace::Element
                            );
                            pointer.pointee().clone()
                        },
                        (2, crate::ast::types::Type::Struct(record)) => {
                            let body = record.get();
                            let fields = body.fields();
                            proptest::prop_assert_eq!(fields.len(), 1);
                            fields[0].ty.clone()
                        },
                        _ => {
                            proptest::prop_assert!(false, "wrapper {wrapper} was not preserved");
                            unreachable!();
                        },
                    };
                }
            }
            if enum_leaf {
                let crate::ast::types::Type::Enum(choice) = &element else {
                    proptest::prop_assert!(false, "enum leaf was not preserved");
                    unreachable!();
                };
                let body = choice.get();
                proptest::prop_assert_eq!(body.discriminant(), &crate::ast::types::Type::U8);
                proptest::prop_assert_eq!(body.variants().len(), 1);
                proptest::prop_assert_eq!(body.variants()[0].discriminant_value, Some(0));
                proptest::prop_assert!(body.variants()[0].value.is_none());
            } else {
                proptest::prop_assert_eq!(element, crate::ast::types::Type::Felt);
            }
        } else {
            let Err(error) = result else {
                proptest::prop_assert!(false, "expansion at depth {depth} must fail");
                unreachable!();
            };
            assert_type_expression_depth_exceeded(error);
        }
    }
}

fn assert_type_expression_depth_exceeded(error: crate::linker::LinkerError) {
    assert_matches!(
        error,
        crate::linker::LinkerError::SymbolResolution(error)
            if matches!(*error, crate::ast::SymbolResolutionError::TypeExpressionDepthExceeded { max_depth: 256, .. })
    );
}

#[test]
fn alias_chain_at_limit_can_reference_a_compiled_type() -> TestResult {
    let context = TestContext::new();
    let dependency = Assembler::new(context.source_manager()).assemble_library(
        "dep",
        "namespace dep\npub type Scalar = felt\npub proc marker nop end",
        None::<String>,
    )?;
    let mut source = String::from("use dep\n");
    for index in (1..128).rev() {
        writeln!(source, "type T{index} = T{}", index - 1).unwrap();
    }
    source.push_str("type T0 = dep::Scalar\nproc p(v: T127) nop end\nbegin exec.p end");
    Assembler::new(context.source_manager())
        .with_package(Arc::from(dependency), Linkage::Dynamic)?
        .assemble_program("test", source)?;
    Ok(())
}

#[test]
fn alias_chain_at_limit_can_reference_a_pending_aggregate() -> TestResult {
    let context = TestContext::new();
    let mut source = String::from("type Root = struct { first: Pending, second: T126 }\n");
    for index in (1..127).rev() {
        writeln!(source, "type T{index} = T{}", index - 1).unwrap();
    }
    source.push_str(
        "type T0 = Pending\ntype Pending = struct { value: felt }\nproc p(v: Root) nop end\nbegin exec.p end",
    );
    context.assemble(source)?;
    Ok(())
}

#[test]
fn alias_chain_at_limit_can_reuse_a_cached_aggregate() -> TestResult {
    let context = TestContext::new();
    let mut source = String::from("type Common = struct { value: felt }\n");
    for index in (1..128).rev() {
        writeln!(source, "type T{index} = T{}", index - 1).unwrap();
    }
    // Resolving the first parameter finalizes Common before the alias chain references it.
    source.push_str(
        "type T0 = Common\nproc p(first: Common, second: T127) nop end\nbegin exec.p end",
    );
    context.assemble(source)?;
    Ok(())
}

#[test]
fn imported_type_bodies_resolve_in_their_defining_module() -> TestResult {
    use crate::ast::types::Type;

    let context = TestContext::new();
    let definitions = context.parse_module(source_file!(
        &context,
        r#"
        namespace lib::definitions

        pub type Element = u32
        pub type Alias = Element
        pub type Record = struct { value: Alias }
        "#
    ))?;
    let consumer = context.parse_module(source_file!(
        &context,
        r#"
        namespace lib::consumer
        use lib::definitions

        pub type Element = felt
        pub type Alias = felt

        pub proc entry(record: definitions::Record, alias: definitions::Alias, local: Element)
            nop
        end
        "#
    ))?;
    let package = context.assemble_library("lib", None, consumer, [definitions])?;
    let signature = package
        .manifest
        .exports()
        .find_map(|export| match export {
            PackageExport::Procedure(proc) if proc.path.to_string().ends_with("entry") => {
                proc.signature.clone()
            },
            _ => None,
        })
        .expect("entry should be exported with its signature");

    let Type::Struct(record) = &signature.params()[0] else {
        panic!("expected the imported record");
    };
    assert_eq!(record.get().fields()[0].ty, Type::U32);
    assert_eq!(signature.params()[1..], [Type::U32, Type::Felt]);
    Ok(())
}

#[test]
fn struct_whose_fields_sum_past_u32_max_bytes_is_an_error() {
    // Each field is 2^31 bytes, which fits a struct size on its own, but together they need
    // 2^32 bytes. Both a bare declaration and one that a signature refers to must be rejected.
    for masm in [
        "type T = struct { a: [felt; 536870912], b: [felt; 536870912] }\nbegin\n    nop\nend\n",
        "type T = struct { a: [felt; 536870912], b: [felt; 536870912] }\n\
         proc f(x: T)\n    nop\nend\n\
         begin\n    exec.f\nend\n",
    ] {
        let err = Assembler::default()
            .assemble_program("program", masm)
            .expect_err("a struct larger than u32::MAX bytes should be rejected");
        assert_diagnostic!(&err, "invalid recursive type");
    }
}

#[test]
fn array_larger_than_u32_max_bytes_in_a_signature_is_an_error() {
    // `[felt; 2^30]` is 2^32 bytes. The decoder rejects it on its own, so a signature that
    // names it directly must be rejected too, not only one that wraps it in a struct.
    let err = Assembler::default()
        .assemble_program(
            "program",
            "proc f(x: [felt; 1073741824])\n    nop\nend\n\nbegin\n    exec.f\nend\n",
        )
        .expect_err("an array larger than u32::MAX bytes should be rejected");
    assert_diagnostic!(&err, "invalid recursive type");
}

#[test]
fn struct_with_a_field_larger_than_u32_max_bytes_is_an_error() {
    for masm in [
        "type T = struct { a: [felt; 1073741824] }\nbegin\n    nop\nend\n",
        "type T = struct { a: [felt; 1073741824] }\n\
         proc f(x: T)\n    nop\nend\n\
         begin\n    exec.f\nend\n",
    ] {
        let err = Assembler::default()
            .assemble_program("program", masm)
            .expect_err("a struct larger than u32::MAX bytes should be rejected");
        assert_diagnostic!(&err, "invalid recursive type");
    }
}

#[test]
fn struct_with_a_field_whose_size_overflows_usize_is_an_error() {
    // `[[felt; 2^30]; 2^29]` is 2^64 bits, so sizing it overflows a 64-bit `usize`.
    for masm in [
        "type T = struct { a: [[felt; 1073741824]; 536870912] }\nbegin\n    nop\nend\n",
        "type T = struct { a: [[felt; 1073741824]; 536870912] }\n\
         proc f(x: T)\n    nop\nend\n\
         begin\n    exec.f\nend\n",
    ] {
        let err = Assembler::default()
            .assemble_program("program", masm)
            .expect_err("a struct larger than u32::MAX bytes should be rejected");
        assert_diagnostic!(&err, "invalid recursive type");
    }
}

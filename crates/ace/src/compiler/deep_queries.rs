//! Authenticated DEEP query rows, specialized by each relation's generated parameters.

use std::{fmt::Write as _, string::String};

/// Renders authenticated row ingestion and Horner reduction in commitment-group order.
///
/// `parameters_module` supplies each group's positive count of eight-felt blocks and LMCS
/// initializer, plus the preprocessed tree depth and index mask. Relations supporting blinded
/// proofs also provide separate initializers for the salted main, auxiliary and quotient leaves.
/// The generic verifier initializes the query records and DEEP scratch before calling the hook.
pub fn render_masm_deep_queries(
    generated_by: &str,
    parameters_module: &str,
    supports_blinding: bool,
) -> String {
    let mut load_rows = String::new();
    let mut row_readers = String::new();
    for blinded in [false, true] {
        if blinded && !supports_blinding {
            break;
        }
        let prefix = if blinded { "blinded_" } else { "" };
        load_rows.push_str(
            &include_str!("templates/deep_query_load.masm")
                .replace("{{blinded}}", prefix)
                .replace("{{BLINDED}}", &prefix.to_ascii_uppercase()),
        );
        load_rows.push('\n');

        for group in ["preprocessed", "main", "aux", "quotient"] {
            let tail = match (blinded, group) {
                (true, "preprocessed") => continue, // Both layouts use the same setup tree.
                (true, "quotient") => "    exec.absorb_mask_and_salt\n",
                (true, _) => "    exec.absorb_salt\n",
                (false, _) => "",
            };
            row_readers.push_str(
                &include_str!("templates/deep_query_row.masm")
                    .replace("{{blinded}}", prefix)
                    .replace("{{group}}", group)
                    .replace("{{GROUP}}", &group.to_ascii_uppercase())
                    .replace("{{tail}}", tail),
            );
            row_readers.push('\n');
        }
    }

    let mut query_loop = String::new();
    let append_loop = |prefix: &str, output: &mut String| {
        let body = include_str!("templates/deep_query_loop.masm").replace("{{blinded}}", prefix);
        for line in body.lines() {
            if supports_blinding && !line.is_empty() {
                output.push_str("    ");
            }
            writeln!(output, "{line}").unwrap();
        }
    };
    let (constants, frames) = if supports_blinding {
        row_readers.push_str(include_str!("templates/deep_query_tails.masm"));
        query_loop.push_str("    mem_load.BLINDED_PTR\n    if.true\n");
        append_loop("blinded_", &mut query_loop);
        query_loop.push_str("    else\n");
        append_loop("", &mut query_loop);
        query_loop.push_str("    end\n");
        (
            "    BLINDED_PTR,\n    DEEP_MASK_PTR,\n",
            "    BLINDED_AUX_LMCS_INIT_CV,\n    BLINDED_MAIN_LMCS_INIT_CV,\n    BLINDED_QUOTIENT_LMCS_INIT_CV,\n",
        )
    } else {
        append_loop("", &mut query_loop);
        ("", "")
    };

    include_str!("templates/deep_queries.masm")
        .replace("{{generated_by}}", generated_by)
        .replace("{{parameters_module}}", parameters_module)
        .replace("{{blinded_constants}}", constants)
        .replace("{{blinded_frames}}", frames)
        .replace("{{query_loop}}", query_loop.trim_end())
        .replace("{{load_rows}}", load_rows.trim_end())
        .replace("{{row_readers}}", row_readers.trim_end())
}

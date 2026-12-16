//! Authenticated DEEP query rows, specialized by each relation's generated parameters.

use std::string::String;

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

    let loop_template = include_str!("templates/deep_query_loop.masm");
    let ordinary = loop_template.replace("{{blinded}}", "");
    let (constants, frames, query_loop) = if supports_blinding {
        row_readers.push_str(include_str!("templates/deep_query_tails.masm"));
        let blinded = loop_template.replace("{{blinded}}", "blinded_");
        let dispatch = include_str!("templates/deep_query_dispatch.masm")
            .replace("{{blinded_loop}}", &indent(&blinded))
            .replace("{{ordinary_loop}}", &indent(&ordinary));
        (
            "    BLINDED_PTR,\n    DEEP_MASK_PTR,\n",
            "    BLINDED_AUX_LMCS_INIT_CV,\n    BLINDED_MAIN_LMCS_INIT_CV,\n    BLINDED_QUOTIENT_LMCS_INIT_CV,\n",
            dispatch,
        )
    } else {
        ("", "", ordinary)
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

fn indent(body: &str) -> String {
    let mut out = String::new();
    for line in body.lines() {
        if !line.is_empty() {
            out.push_str("    ");
        }
        out.push_str(line);
        out.push('\n');
    }
    out.pop();
    out
}

#[cfg(test)]
mod tests {
    use super::render_masm_deep_queries;

    #[test]
    fn only_blinding_capable_relations_dispatch_before_the_query_loop() {
        let ordinary = render_masm_deep_queries("test", "test::parameters", false);
        assert!(!ordinary.contains("BLINDED_PTR"));
        assert!(!ordinary.contains("compute_blinded_deep_query"));

        let both = render_masm_deep_queries("test", "test::parameters", true);
        assert_eq!(both.matches("mem_load.BLINDED_PTR").count(), 1);
        let (before, after) = both.split_once("mem_load.BLINDED_PTR").unwrap();
        assert!(!before.contains("while.true"));
        assert_eq!(after.matches("while.true").count(), 2);
        assert!(after.contains("exec.deep_queries::compute_blinded_deep_query"));
        assert!(after.contains("exec.deep_queries::compute_deep_query"));
    }
}

//! Cross-file taint analysis infrastructure.
//!
//! Provides [`FunctionTaintSummary`] — a compact description of how a function
//! propagates taint from its parameters to sinks and return values. Summaries
//! are generated in pass 1 of the scanner (one per exported function) and
//! consumed in pass 2 by the per-file taint engines.
//!
//! The summary extraction reuses the existing single-file taint engine: each
//! parameter is treated as a synthetic taint source, and any findings or
//! return-taint that result are recorded in the summary.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Summary of a function's taint behavior for cross-file analysis.
/// Generated in pass 1, consumed in pass 2.
#[derive(Debug, Clone, PartialEq)]
pub struct FunctionTaintSummary {
    /// Function name as exported.
    pub name: String,
    /// Which parameter indices, when tainted, cause the return value to be tainted.
    pub params_to_return: Vec<usize>,
    /// Which parameter indices, when tainted, reach a sink.
    pub params_to_sink: Vec<ParamSinkFlow>,
}

impl FunctionTaintSummary {
    /// Merge newly-discovered flows from `other` (a re-analysis of the same
    /// function with cross-file resolution enabled) into `self`, unioning
    /// `params_to_return` and `params_to_sink`. A `params_to_sink` entry is
    /// considered a duplicate when it has the same `(param_index, sink_rule_id)`
    /// pair — the sink description is not part of the identity.
    ///
    /// Returns `true` if any new flow was added, which the scanner's bounded
    /// multi-hop fixpoint uses as its "changed" signal for early termination.
    pub fn merge_from(&mut self, other: &FunctionTaintSummary) -> bool {
        let mut changed = false;
        for &p in &other.params_to_return {
            if !self.params_to_return.contains(&p) {
                self.params_to_return.push(p);
                changed = true;
            }
        }
        for flow in &other.params_to_sink {
            let dup = self
                .params_to_sink
                .iter()
                .any(|f| f.param_index == flow.param_index && f.sink_rule_id == flow.sink_rule_id);
            if !dup {
                self.params_to_sink.push(flow.clone());
                changed = true;
            }
        }
        changed
    }
}

/// Records that when parameter at `param_index` is tainted, it reaches
/// a specific sink identified by the rule that would fire.
#[derive(Debug, Clone, PartialEq)]
pub struct ParamSinkFlow {
    pub param_index: usize,
    pub sink_rule_id: String,
    pub sink_description: String,
}

/// Map from file path to the summaries of all exported functions in that file.
pub type CrossFileSummaryMap = HashMap<PathBuf, Vec<FunctionTaintSummary>>;

/// Per-directory index from a summary name to the positions (in sibling order)
/// of the sibling files that currently define a summary of that name.
pub type SiblingNameIndex<'a> = HashMap<&'a str, Vec<usize>>;

/// Index which of `siblings` (the files of one same-package directory) define
/// which summary names in `summaries`.
pub fn build_sibling_name_index<'a>(
    siblings: &[PathBuf],
    summaries: &'a CrossFileSummaryMap,
) -> SiblingNameIndex<'a> {
    let mut by_name: SiblingNameIndex<'a> = HashMap::new();
    for (pos, sibling) in siblings.iter().enumerate() {
        if let Some(file_summaries) = summaries.get(sibling) {
            for s in file_summaries {
                by_name.entry(s.name.as_str()).or_default().push(pos);
            }
        }
    }
    by_name
}

/// The same-package dependencies of one file for multi-hop composition:
/// siblings (never the file itself) that define a summary whose name the file
/// references, returned in `siblings` order so first-match lookup is unchanged.
///
/// Cross-file resolution is name-based, so a sibling that defines none of the
/// names a file references can never be resolved by it and is not a dependency.
/// Shared by the Java, C#, Kotlin, Ruby and PHP compose loops.
pub fn name_referenced_siblings(
    siblings: &[PathBuf],
    by_name: &SiblingNameIndex<'_>,
    referenced: &HashSet<String>,
    file: &Path,
) -> Vec<PathBuf> {
    let mut positions: Vec<usize> = referenced
        .iter()
        .filter_map(|name| by_name.get(name.as_str()))
        .flatten()
        .copied()
        .collect();
    positions.sort_unstable();
    positions.dedup();
    positions
        .into_iter()
        .map(|pos| &siblings[pos])
        .filter(|p| p.as_path() != file)
        .cloned()
        .collect()
}

/// Every identifier-like leaf text in a tree (all named leaf nodes of at most
/// 128 bytes). A deliberate superset of the call names a language's
/// cross-file resolver can look up, so narrowing a file's dependencies by it
/// can drop only siblings the file cannot resolve against. Used by the C#,
/// Kotlin, Ruby and PHP compose loops; Java has the narrower
/// `java_taint::invoked_method_names`.
pub fn referenced_names(root: tree_sitter::Node<'_>, source: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    let mut cursor = root.walk();
    loop {
        let node = cursor.node();
        if node.child_count() == 0 && node.is_named() && node.byte_range().len() <= 128 {
            if let Some(text) = source.get(node.byte_range()) {
                names.insert(text.to_string());
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return names;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(idx: usize, rule: &str) -> ParamSinkFlow {
        ParamSinkFlow {
            param_index: idx,
            sink_rule_id: rule.to_string(),
            sink_description: "sink".to_string(),
        }
    }

    #[test]
    fn merge_from_unions_new_flows_and_reports_changed() {
        let mut base = FunctionTaintSummary {
            name: "f".into(),
            params_to_return: vec![0],
            params_to_sink: vec![flow(0, "r1")],
        };
        let other = FunctionTaintSummary {
            name: "f".into(),
            params_to_return: vec![0, 1], // 1 is new
            params_to_sink: vec![flow(0, "r1"), flow(1, "r2")], // (1,r2) is new
        };
        assert!(base.merge_from(&other), "new flows should report changed");
        assert_eq!(base.params_to_return, vec![0, 1]);
        assert_eq!(base.params_to_sink.len(), 2);
        assert!(base
            .params_to_sink
            .iter()
            .any(|f| f.param_index == 1 && f.sink_rule_id == "r2"));
    }

    #[test]
    fn merge_from_is_idempotent_when_nothing_new() {
        let mut base = FunctionTaintSummary {
            name: "f".into(),
            params_to_return: vec![0],
            params_to_sink: vec![flow(0, "r1")],
        };
        // Same (param_index, sink_rule_id) identity even if description differs.
        let dup = FunctionTaintSummary {
            name: "f".into(),
            params_to_return: vec![0],
            params_to_sink: vec![ParamSinkFlow {
                param_index: 0,
                sink_rule_id: "r1".into(),
                sink_description: "different-description".into(),
            }],
        };
        assert!(
            !base.merge_from(&dup),
            "no new flow should report unchanged"
        );
        assert_eq!(base.params_to_sink.len(), 1);
    }

    /// Many same-namespace files: the caller references `forward_a` (declared
    /// by one sibling) and nothing declared by the other siblings.
    fn assert_only_referenced_sibling_is_a_dependency(
        language: crate::Language,
        caller: &str,
        own_name: &str,
    ) {
        let tree = crate::engine::parser::parse_file(caller, language).expect("parse");
        let referenced = referenced_names(tree.root_node(), caller);
        assert!(referenced.contains("forward_a"), "{referenced:?}");

        let dir = PathBuf::from("/ns");
        let mut siblings = vec![dir.join("caller")];
        let mut summaries = CrossFileSummaryMap::new();
        let own = |name: &str| FunctionTaintSummary {
            name: name.to_string(),
            params_to_return: vec![],
            params_to_sink: vec![flow(0, "r")],
        };
        summaries.insert(siblings[0].clone(), vec![own(own_name)]);
        // 300 unrelated siblings, then the one the caller references.
        for i in 0..300 {
            let p = dir.join(format!("unrelated{i}"));
            summaries.insert(p.clone(), vec![own(&format!("unrelated_fn_{i}"))]);
            siblings.push(p);
        }
        let helper = dir.join("helper");
        summaries.insert(helper.clone(), vec![own("forward_a")]);
        siblings.push(helper.clone());

        let by_name = build_sibling_name_index(&siblings, &summaries);
        let deps = name_referenced_siblings(&siblings, &by_name, &referenced, &siblings[0]);
        assert_eq!(deps, vec![helper], "only the name-referenced sibling");
    }

    #[test]
    fn csharp_same_namespace_dependencies_are_name_referenced() {
        assert_only_referenced_sibling_is_a_dependency(
            crate::Language::CSharp,
            "class Caller { void Run(string x) { Helper.forward_a(x); } }",
            "Run",
        );
    }

    #[test]
    fn kotlin_same_package_dependencies_are_name_referenced() {
        assert_only_referenced_sibling_is_a_dependency(
            crate::Language::Kotlin,
            "fun run(x: String) {\n    forward_a(x)\n}\n",
            "run",
        );
    }

    #[test]
    fn ruby_same_directory_dependencies_are_name_referenced() {
        assert_only_referenced_sibling_is_a_dependency(
            crate::Language::Ruby,
            "class Caller\n  def run(x)\n    forward_a(x)\n  end\nend\n",
            "run",
        );
    }

    #[test]
    fn php_same_directory_dependencies_are_name_referenced() {
        assert_only_referenced_sibling_is_a_dependency(
            crate::Language::Php,
            "<?php\nfunction run($x) {\n    forward_a($x);\n}\n",
            "run",
        );
    }

    #[test]
    fn a_file_is_never_its_own_dependency() {
        let file = PathBuf::from("/ns/a");
        let siblings = vec![file.clone()];
        let mut summaries = CrossFileSummaryMap::new();
        summaries.insert(
            file.clone(),
            vec![FunctionTaintSummary {
                name: "f".to_string(),
                params_to_return: vec![],
                params_to_sink: vec![],
            }],
        );
        let by_name = build_sibling_name_index(&siblings, &summaries);
        let referenced: HashSet<String> = ["f".to_string()].into();
        assert!(name_referenced_siblings(&siblings, &by_name, &referenced, &file).is_empty());
    }
}

// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What the repository promises beyond its code: every source file names its author and its
//! license, and the fuzz targets, a Cargo workspace of their own, follow the same rules as
//! the crate.

use std::fs;
use std::path::{Path, PathBuf};

/// The first two lines of every source file.
const SOURCE_HEADER: &str = "\
// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0
";

/// Where the sources are; what a build writes is elsewhere.
const SOURCE_DIRECTORIES: [&str; 5] = ["src", "tests", "benches", "examples", "fuzz/fuzz_targets"];

fn crate_path(relative_path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative_path)
}

fn crate_file(relative_path: &str) -> String {
    fs::read_to_string(crate_path(relative_path)).unwrap()
}

/// Every `.rs` file under `directory`, however deep; none when it does not exist.
fn rust_files_under(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if !directory.exists() {
        return files;
    }
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(rust_files_under(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    files
}

/// The lines of one `[section]` of a TOML file, comments and blank lines left out.
fn toml_section_lines(toml_text: &str, section_header: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut is_inside_section = false;
    for line in toml_text.lines() {
        let trimmed = line.trim();
        let is_section_header = trimmed.starts_with('[') && trimmed.ends_with(']');
        if is_section_header {
            is_inside_section = trimmed == section_header;
            continue;
        }
        let is_meaningful = !trimmed.is_empty() && !trimmed.starts_with('#');
        if is_inside_section && is_meaningful {
            lines.push(trimmed.to_owned());
        }
    }
    lines
}

/// The dependencies that `manifest` holds at one exact version.
fn dependencies_held_at_one_version(manifest: &str) -> Vec<String> {
    let mut dependencies = toml_section_lines(manifest, "[dependencies]");
    dependencies.retain(|dependency| dependency.contains("\"="));
    dependencies
}

/// A library that asks for one exact version of another stops whoever needs a later one.
#[test]
fn derived_no_dependency_is_held_at_one_version() {
    let manifest = crate_file("Cargo.toml");
    assert_eq!(dependencies_held_at_one_version(&manifest), [""; 0]);

    // This crate has no dependency today: the rule is tried on one that has.
    let held = "[dependencies]\nfree = \"1\"\nheld = { version = \"=1.2.3\" }\n";
    assert_eq!(
        dependencies_held_at_one_version(held),
        ["held = { version = \"=1.2.3\" }"]
    );
}

#[test]
fn derived_every_source_file_names_its_author_and_its_license() {
    let mut file_count = 0;
    for directory in SOURCE_DIRECTORIES {
        for path in rust_files_under(&crate_path(directory)) {
            let source = fs::read_to_string(&path).unwrap();
            assert!(source.starts_with(SOURCE_HEADER), "{}", path.display());
            file_count += 1;
        }
    }
    assert_ne!(file_count, 0);
}

#[test]
fn derived_the_fuzz_targets_are_under_the_lints_of_the_crate() {
    let crate_manifest = crate_file("Cargo.toml");
    let fuzz_manifest = crate_file("fuzz/Cargo.toml");
    for section_header in ["[lints.rust]", "[lints.clippy]"] {
        let crate_lints = toml_section_lines(&crate_manifest, section_header);
        assert_ne!(crate_lints.len(), 0, "{section_header}");
        assert_eq!(
            toml_section_lines(&fuzz_manifest, section_header),
            crate_lints,
            "{section_header}"
        );
    }
}

/// `cargo deny check` runs in both workspaces, each with the policy beside its manifest.
#[test]
fn derived_the_fuzz_targets_have_the_dependency_policy_of_the_crate() {
    let crate_policy = crate_file("deny.toml");
    let fuzz_policy = crate_file("fuzz/deny.toml");
    for section_header in ["[graph]", "[advisories]", "[sources]"] {
        let crate_rules = toml_section_lines(&crate_policy, section_header);
        assert_ne!(crate_rules.len(), 0, "{section_header}");
        assert_eq!(
            toml_section_lines(&fuzz_policy, section_header),
            crate_rules,
            "{section_header}"
        );
    }
    // What one of the two meets twice is allowed there only: the rules are compared.
    let denials = |policy: &str| {
        let mut lines = toml_section_lines(policy, "[bans]");
        lines.retain(|line| line.ends_with("\"deny\""));
        lines
    };
    assert_ne!(denials(&crate_policy).len(), 0);
    assert_eq!(denials(&fuzz_policy), denials(&crate_policy));
}

/// The comparison with other crates is a Cargo workspace too: its files, its lints and its dependencies follow the same rules.
#[test]
fn derived_the_comparison_follows_the_rules_of_the_crate() {
    for directory in ["comparison/src", "comparison/tests"] {
        let files = rust_files_under(&crate_path(directory));
        assert_ne!(files.len(), 0, "{directory}");
        for path in files {
            let source = fs::read_to_string(&path).unwrap();
            assert!(source.starts_with(SOURCE_HEADER), "{}", path.display());
        }
    }
    let same_sections = [
        ("Cargo.toml", "[lints.rust]"),
        ("Cargo.toml", "[lints.clippy]"),
        ("deny.toml", "[graph]"),
        ("deny.toml", "[advisories]"),
        ("deny.toml", "[bans]"),
        ("deny.toml", "[sources]"),
    ];
    for (file, section_header) in same_sections {
        let of_the_crate = toml_section_lines(&crate_file(file), section_header);
        let of_the_comparison =
            toml_section_lines(&crate_file(&format!("comparison/{file}")), section_header);
        assert_ne!(of_the_crate.len(), 0, "{section_header}");
        assert_eq!(of_the_comparison, of_the_crate, "{section_header}");
    }
}

/// Whether `source` names the lint as an attribute does, on a line of its own or between parentheses: comments do
/// not count.
fn names_the_unsafe_lint(source: &str) -> bool {
    let mut code_lines = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"));
    code_lines.any(|line| {
        let mut words = line.split(['(', ')', ',', ' ']);
        words.any(|word| word == "unsafe_code")
    })
}

/// The modules that call the instructions of a processor to hash lift the ban, and no other: no test does, no measure and
/// no fuzz target.
#[test]
fn derived_the_ban_on_unsafe_code_is_lifted_in_three_files_alone() {
    let everywhere = SOURCE_DIRECTORIES
        .into_iter()
        .chain(["comparison/src", "comparison/tests"]);
    let mut lifting: Vec<PathBuf> = everywhere
        .flat_map(|directory| rust_files_under(&crate_path(directory)))
        .collect();
    lifting.retain(|path| names_the_unsafe_lint(&fs::read_to_string(path).unwrap()));
    lifting.sort();
    let hash_modules = [
        crate_path("src/sha256_arm.rs"),
        crate_path("src/sha256_avx2.rs"),
        crate_path("src/sha256_x86.rs"),
    ];
    assert_eq!(lifting, hash_modules);

    let ban = "unsafe_code = \"deny\"".to_owned();
    let lints = toml_section_lines(&crate_file("Cargo.toml"), "[lints.rust]");
    assert!(lints.contains(&ban));
}

/// The field is written where it is declared, where `detect` fills it and where it is taken apart.
/// Filled anywhere else, it would let a processor without the instructions run them.
#[test]
fn derived_the_proof_of_the_hash_instructions_is_made_by_their_detection_alone() {
    const PLACES_OF_THE_FIELD: usize = 3;
    for module in [
        "src/sha256_arm.rs",
        "src/sha256_avx2.rs",
        "src/sha256_x86.rs",
    ] {
        let field_count = crate_file(module).matches("proof_of_detection: ()").count();
        assert_eq!(field_count, PLACES_OF_THE_FIELD, "{module}");
    }
}

/// A target its manifest does not declare is never built, and nothing says so.
#[test]
fn derived_every_fuzz_target_is_declared() {
    let manifest = crate_file("fuzz/Cargo.toml");
    for target in rust_files_under(&crate_path("fuzz/fuzz_targets")) {
        let file_name = target.file_name().unwrap().to_str().unwrap();
        let declaration = format!("path = \"fuzz_targets/{file_name}\"");
        assert!(manifest.contains(&declaration), "{file_name}");
    }
}

/// The public functions of the hasher that take messages, by their names in the source: each has its own way to the
/// instructions of the processor.
fn ways_to_hash(source: &str) -> Vec<&str> {
    const HASHING_NAMES: [&str; 3] = ["digest", "double_sha256", "update"];
    source
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("pub fn "))
        .filter(|signature| HASHING_NAMES.iter().any(|name| signature.starts_with(name)))
        .filter_map(|signature| signature.split(['(', '<']).next())
        .collect()
}

/// Every fast path is compared with the portable reference by fuzzing too: a target that hashes with both constructors
/// calls each way to hash.
#[test]
fn derived_every_fast_path_has_a_differential_fuzz_target() {
    let mut differential_targets = String::new();
    for target in rust_files_under(&crate_path("fuzz/fuzz_targets")) {
        let target_source = fs::read_to_string(target).unwrap();
        let uses_both_backends = target_source.contains("Sha256::new_portable()")
            && target_source.contains("Sha256::new()");
        if uses_both_backends {
            differential_targets.push_str(&target_source);
        }
    }
    let mut way_count = 0;
    for file in ["src/hash.rs", "src/hash/batch.rs", "src/hash/many.rs"] {
        for way in ways_to_hash(&crate_file(file)) {
            let is_called = [".", "::"]
                .iter()
                .any(|path| differential_targets.contains(&format!("{path}{way}(")));
            assert!(is_called, "{way}, of {file}, is in no differential target");
            way_count += 1;
        }
    }
    assert!(way_count >= 8, "{way_count}");
}

/// A license that only the fuzz targets meet is let through for the one crate that has it, never for all.
#[test]
fn neutral_the_fuzz_targets_let_through_no_license_of_their_own() {
    let crate_licenses = toml_section_lines(&crate_file("deny.toml"), "[licenses]");
    let fuzz_licenses = toml_section_lines(&crate_file("fuzz/deny.toml"), "[licenses]");
    assert_ne!(fuzz_licenses.len(), 0);
    for line in fuzz_licenses {
        let is_for_the_fuzzer_alone = line.starts_with("{ crate = \"libfuzzer-sys\",");
        assert!(
            is_for_the_fuzzer_alone || crate_licenses.contains(&line),
            "not in the policy of the crate: {line}"
        );
    }
}

/// The version of a package in the text of a `Cargo.lock`.
fn locked_version(lock_text: &str, package_name: &str) -> Option<String> {
    let name_line = format!("name = \"{package_name}\"");
    let mut lines = lock_text.lines();
    lines.find(|line| *line == name_line)?;
    lines.next()?.strip_prefix("version = ").map(str::to_owned)
}

/// The tests and the fuzz targets compare with the same reference: two versions of it could disagree without either being wrong.
#[test]
fn inverse_the_fuzz_targets_and_the_tests_have_the_same_reference() {
    let of_the_tests = locked_version(&crate_file("Cargo.lock"), "bitcoin");
    let of_the_fuzz_targets = locked_version(&crate_file("fuzz/Cargo.lock"), "bitcoin");
    assert!(of_the_tests.is_some());
    assert_eq!(of_the_fuzz_targets, of_the_tests);
}

/// The amounts of a block that decodes are whatever its author wrote: an example that adds them in 64 bits stops the program
/// of whoever copies it, or counts wrong.
#[test]
fn breaking_no_example_adds_amounts_in_64_bits() {
    let examples = ["README.md", "src/lib.rs", "src/walk.rs", "src/view.rs"].map(crate_file);
    let mut sum_count = 0;
    for line in examples.iter().flat_map(|text| text.lines()) {
        let is_a_sum = ["+= ", "-= "].iter().any(|sign| line.contains(sign));
        if is_a_sum && line.contains("value.0") {
            assert!(line.contains("i128::from("), "{line}");
            sum_count += 1;
        }
    }
    assert!(sum_count >= 4, "{sum_count}");
}

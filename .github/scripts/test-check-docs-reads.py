#!/usr/bin/env python3
"""Run check-docs-reads.py against scratch workspaces and check each verdict.

With --mutations, run the controls instead: each disables one check in a scratch
copy, which must then accept a case that the original checker refuses.
"""

import argparse
import subprocess
import importlib.util
import os
import shutil
import sys
import tempfile
from pathlib import Path

from docs_paths import is_documentation, is_docs_only_path

SCRIPT = Path(__file__).with_name("check-docs-reads.py")
WORKSPACE = '[workspace]\nmembers = ["crates/*"]\nresolver = "2"\n'
PACKAGE = '[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n'
LIB_HEAD = "//! Fixture crate.\n\npub fn value() -> u32 {\n    1\n}\n"
COVERED_TEST = """
#[cfg(test)]
mod tests {
    #[test]
    fn guide_names_the_value() {
        let guide = include_str!("../../../docs/guide.md");
        assert!(guide.contains("value"));
    }
}
"""
UNCOVERED_TEST = """
#[cfg(test)]
mod more_tests {
    #[test]
    fn readme_is_present() {
        assert!(!include_str!("../../../README.md").is_empty());
    }
}
"""
CRATE_DOC = '#![doc = include_str!("../../../docs/guide.md")]\n'
NON_DOC = """
#[cfg(test)]
mod fixture_tests {
    #[test]
    fn fixture_parses() {
        assert!(include_str!("fixture.txt").contains("x"));
        assert!(include_str!("../NOTES.md").contains("x"));
    }
}
"""
HELPER_TEST = """
fn read_doc(relative: &str) -> String {
    std::fs::read_to_string(relative).unwrap()
}

fn changelog() -> String {
    read_doc("../../changelog.d/entry.added.md")
}

#[test]
fn changelog_has_an_entry() {
    assert!(changelog().starts_with("- "));
}

#[test]
fn unrelated() {
    assert_eq!(1, 1);
}
"""
CFG_TEST_FILE_PARENT = "#[cfg(test)]\nmod doc_tests;\n"
CFG_TEST_FILE = """
#[test]
fn skill_reference_exists() {
    assert!(std::path::Path::new("../../skills/stellar-agent-wallet/references/cli.md").exists());
}
"""
DIR_WALK = """
#[test]
fn every_page_has_a_title() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for entry in std::fs::read_dir(root.join("docs")).unwrap() {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        assert!(!text.is_empty());
    }
}
"""
FORMATTED = """
fn page(name: &str) -> String {
    std::fs::read_to_string(format!("../../docs/{name}.md")).unwrap()
}

#[test]
fn guide_page_reads() {
    assert!(page("guide").contains("value"));
}
"""
GLOBBED = """
#[test]
fn pages_match_the_glob() {
    let pattern = "../../docs/**/*.md";
    assert!(pattern.ends_with(".md"));
}
"""
JOINED_SKILL = """
#[test]
fn skill_reference_is_joined() {
    let path = std::path::Path::new("../..").join("skills").join("stellar-agent-wallet").join("references");
    assert!(path.join("cli.md").exists());
}
"""
PRODUCTION_INCLUDE = '\npub const GUIDE: &str = include_str!("../../../docs/guide.md");\n'
PRODUCTION_CONCAT = ('\npub const GUIDE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), '
                     '"/../../docs/guide.md"));\n')
TWO_HOP = """
fn raw_changelog() -> String {
    std::fs::read_to_string("../../changelog.d/entry.added.md").unwrap()
}

fn first_entry() -> String {
    raw_changelog().lines().next().unwrap().to_owned()
}

#[test]
fn first_entry_is_an_item() {
    assert!(first_entry().starts_with("- "));
}
"""
BYTES_TEST = """
#[cfg(test)]
mod byte_tests {
    #[test]
    fn guide_bytes_are_utf8() {
        assert!(std::str::from_utf8(include_bytes!("../../../docs/guide.md")).is_ok());
    }
}
"""
ITEM_DOC = '\n#[doc = include_str!("../../../docs/guide.md")]\npub struct Limits;\n'
MODULE_DOC = '#![doc = include_str!("../../../docs/guide.md")]\n'
PLACEHOLDER_FIRST = """
#[test]
fn guide_from_manifest_dir() {
    let path = format!("{}/../../docs/guide.md", env!("CARGO_MANIFEST_DIR"));
    assert!(std::fs::read_to_string(path).unwrap().contains("value"));
}

#[test]
fn page_from_root() {
    let (root, name) = (env!("CARGO_MANIFEST_DIR"), "guide");
    assert!(std::path::Path::new(&format!("{root}/../../docs/{name}.md")).exists());
}
"""
BUILD_SCRIPT = 'fn main() {\n    let text = include_str!("../../docs/guide.md");\n    println!("{}", text.len());\n}\n'
BUILD_SCRIPT_READ = """fn main() {
    let text = std::fs::read_to_string("../../docs/guide.md").unwrap();
    println!("cargo:rerun-if-changed=../../docs/guide.md");
    std::fs::write(std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("guide.txt"), text).unwrap();
}
"""
ROOT_AFTER_PLACEHOLDER = """
#[test]
fn readme_from_manifest_dir() {
    let path = format!("{}/../../README.md", env!("CARGO_MANIFEST_DIR"));
    assert!(std::fs::read_to_string(path).unwrap().starts_with('#'));
}

#[test]
fn changelog_from_root() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    assert!(std::path::Path::new(&format!("{root}/CHANGELOG.md")).exists());
}

#[test]
fn root_pages_by_glob() {
    let pattern = "../../*.md";
    assert!(pattern.ends_with(".md"));
}
"""
ARCHIVE_ENTRY = """
#[test]
fn archive_entry_names_the_manifest() {
    let package = "pay";
    assert_eq!(format!("{package}/TOOLSET.md"), "pay/TOOLSET.md");
}
"""
INLINE_MODULE_DOC = '\nmod inner {\n    #![doc = include_str!("../../../docs/guide.md")]\n}\n'
KEYED_BUILD = 'fn main() {\n    let _ = include_str!("../../../docs/guide.md");\n}\n'
PROSE_AFTER_PLACEHOLDER = """
#[cfg(test)]
mod listing_tests {
    #[test]
    fn page_list_is_complete() {
        let name = "guide";
        assert!(!name.is_empty(), "{name} must be listed in the /docs/ index");
    }
}
"""
PROSE = """
#[cfg(test)]
mod prose_tests {
    #[test]
    fn message_names_a_doc() {
        let hint = "see docs/guide.md for the steps";
        assert!(hint.len() > 3);
    }
}
"""


def workspace(tmp, lib_extra="", tests=None, files=None):
    root = Path(tempfile.mkdtemp(dir=tmp))
    write = {
        "Cargo.toml": WORKSPACE,
        "README.md": "# Fixture\n",
        "docs/guide.md": "The value is 1.\n",
        "changelog.d/entry.added.md": "- Entry.\n",
        "skills/stellar-agent-wallet/references/cli.md": "cli\n",
        "crates/alpha/Cargo.toml": PACKAGE.format(name="alpha"),
        "crates/alpha/NOTES.md": "x\n",
        "crates/alpha/src/fixture.txt": "x\n",
        "crates/alpha/src/lib.rs": LIB_HEAD + lib_extra,
    }
    for name, body in (tests or {}).items():
        write[f"crates/alpha/tests/{name}"] = body
    write.update(files or {})
    for relative, body in write.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8", newline="\n")
    return root


def run(root, registry, checker):
    path = root / "registry.tsv"
    path.write_text(registry if isinstance(registry, str) else
                    "".join("\t".join(row) + "\n" for row in registry), encoding="utf-8", newline="\n")
    result = subprocess.run([sys.executable, str(checker.resolve()), "--root", str(root), "--registry", str(path)],
                            capture_output=True, text=True, encoding="utf-8",
                            env={**os.environ, "PYTHONIOENCODING": "utf-8"}, check=False)
    return result.returncode, result.stdout + result.stderr


# label, lib.rs extra, tests/ files, other files, registry rows, expected exit, fragments the output holds.
CASES = [
    ("surplus row", COVERED_TEST, None, None,
     [("alpha", "lib", "tests::guide_names_the_value"), ("alpha", "lib", "unrelated")],
     1, ["registry.tsv:2: row has no scanned documentation read"]),
    ("surplus doc row", "", None, None, [("alpha", "doc", "-")],
     1, ["row has no scanned documentation read"]),
    ("duplicate row", COVERED_TEST, None, None,
     [("alpha", "lib", "tests::guide_names_the_value")] * 2, 1, ["registry.tsv:2: duplicate row"]),
    ("manual blind spot", '#[test] fn manual() {}', None, None,
     "# manual: walks the root and filters by extension\nalpha\tlib\tmanual\n", 0, ["1 registry rows"]),
    ("empty manual marker", "", None, None, "# manual: \nalpha\tlib\tmanual\n", 1, ["manual declaration needs a reason"]),
    ("orphan manual marker", "", None, None, "# manual: root walk\n", 1, ["orphan manual declaration"]),
    ("ambiguous manual markers", "", None, None,
     "# manual: root walk\n# manual: extension filter\nalpha\tlib\tmanual\n", 1, ["orphan manual declaration"]),
    ("separated manual marker", "", None, None,
     "# manual: root walk\n\nalpha\tlib\tmanual\n", 1, ["orphan manual declaration"]),
    ("manual applies once", "", None, None,
     "# manual: root walk\nalpha\tlib\tmanual\nalpha\tlib\tother\n", 1,
     ["registry.tsv:3: row has no scanned documentation read"]),
    ("manual retains target validation", "", None, None,
     "# manual: root walk\nalpha\tinvalid\tmanual\n", 1, ["unknown target invalid"]),
    ("manual retains package validation", "", None, None,
     "# manual: root walk\nmissing\tlib\tmanual\n", 1, ["missing is not a workspace member"]),
    ("manual malformed row", "", None, None,
     "# manual: root walk\nalpha\tlib\n", 1, ["expected package", "orphan manual declaration"]),
    ("manual malformed marker", "", None, None,
     "# manual root walk\nalpha\tlib\tmanual\n", 1, ["manual declaration needs a reason"]),
    ("manual preserves missing reads", COVERED_TEST, None, None,
     "# manual: root walk\nalpha\tlib\tunrelated\n", 1, ["has no registry row"]),
    ("shared source one variant", COVERED_TEST, None,
     {"crates/alpha/Cargo.toml": PACKAGE.format(name="alpha") + '\n[[bin]]\nname="other"\npath="src/lib.rs"\n'},
     [("alpha", "lib", "tests::guide_names_the_value")], 0, ["1 documentation reads covered"]),
    ("shared source every variant", COVERED_TEST, None,
     {"crates/alpha/Cargo.toml": PACKAGE.format(name="alpha") + '\n[[bin]]\nname="other"\npath="src/lib.rs"\n'},
     [("alpha", "lib", "tests::guide_names_the_value"), ("alpha", "bin:other", "tests::guide_names_the_value")],
     0, ["1 documentation reads covered by 2 registry rows"]),
    ("shared crate doc suggests one row", "", None,
     {"crates/alpha/Cargo.toml": PACKAGE.format(name="alpha") + '\n[[bin]]\nname="other"\npath="src/lib.rs"\n',
      "crates/alpha/src/lib.rs": CRATE_DOC + LIB_HEAD}, [], 1,
     ["crate docs include docs/guide.md; add: alpha\tdoc\t-\n"]),
    ("shared test suggestions keep target order", COVERED_TEST, None,
     {"crates/alpha/Cargo.toml": PACKAGE.format(name="alpha") + '\n[[bin]]\nname="other"\npath="src/lib.rs"\n'},
     [], 1, ["add: alpha\tlib\ttests::guide_names_the_value; alpha\tbin:other\ttests::guide_names_the_value\n"]),
    ("same-line reads suggest one test row", '#[test]\nfn repeated() { let _ = '
     '(include_str!("../../../docs/guide.md"), include_str!("../../../docs/guide.md")); }\n',
     None, None, [], 1, ["add: alpha\tlib\trepeated\n", "1 uncovered read(s)"]),
    ("conservative display literal", '#[test] fn display() { let hint = "docs/guide.md"; }', None, None,
     [("alpha", "lib", "display")], 0, ["1 documentation reads covered"]),
    ("covered read", COVERED_TEST, None, None,
     [("alpha", "lib", "tests::guide_names_the_value")], 0, ["1 documentation reads covered"]),
    ("uncovered read", COVERED_TEST + UNCOVERED_TEST, None, None,
     [("alpha", "lib", "tests::guide_names_the_value")], 1,
     ["crates/alpha/src/lib.rs:20: include_str! of README.md in test readme_is_present",
      "1 uncovered read(s)"]),
    ("read listed under the wrong target", COVERED_TEST, None, None,
     [("alpha", "test:guide", "tests::guide_names_the_value")], 1,
     ["crates/alpha/src/lib.rs:11: include_str! of docs/guide.md in test guide_names_the_value"]),
    ("crate-doc include without a doc row", "", None, {"crates/alpha/src/lib.rs": CRATE_DOC + LIB_HEAD}, [], 1,
     ["crates/alpha/src/lib.rs:1: crate docs include docs/guide.md; add: alpha\tdoc\t-"]),
    ("crate-doc include with a doc row", "", None, {"crates/alpha/src/lib.rs": CRATE_DOC + LIB_HEAD},
     [("alpha", "doc", "-")], 0, ["1 documentation reads covered"]),
    ("non-documentation include needs no entry", NON_DOC, None, None, [], 0,
     ["0 documentation reads covered by 0 registry rows"]),
    ("PR template stays outside read scope",
     '\npub const TEMPLATE: &str = include_str!("../../../.github/PULL_REQUEST_TEMPLATE.md");\n',
     None, {".github/PULL_REQUEST_TEMPLATE.md": "# Pull request\n"}, [], 0,
     ["0 documentation reads covered by 0 registry rows"]),
    ("helper read reached by a test", "", {"history.rs": HELPER_TEST}, None,
     [("alpha", "test:history", "changelog_has_an_entry")], 0, ["1 documentation reads covered"]),
    ("helper read without its test", "", {"history.rs": HELPER_TEST}, None,
     [("alpha", "test:history", "unrelated")], 1,
     ["crates/alpha/tests/history.rs:7: string literal of changelog.d/entry.added.md in test "
      "changelog_has_an_entry"]),
    ("cfg(test) module file", CFG_TEST_FILE_PARENT, None, {"crates/alpha/src/doc_tests.rs": CFG_TEST_FILE}, [], 1,
     ["crates/alpha/src/doc_tests.rs:4: string literal of skills/stellar-agent-wallet/references/cli.md"]),
    ("prose that names a doc is no read", PROSE, None, None, [], 0, ["0 documentation reads covered"]),
    ("read_dir walk of the docs directory", "", {"walk.rs": DIR_WALK}, None, [], 1,
     ["crates/alpha/tests/walk.rs:5: string literal of docs in test every_page_has_a_title",
      "add: alpha\ttest:walk\tevery_page_has_a_title"]),
    ("read_dir walk of the docs directory with its row", "", {"walk.rs": DIR_WALK}, None,
     [("alpha", "test:walk", "every_page_has_a_title")], 0, ["1 documentation reads covered"]),
    ("formatted path in a helper", "", {"pages.rs": FORMATTED}, None, [], 1,
     ["crates/alpha/tests/pages.rs:3: string literal of docs in test guide_page_reads"]),
    ("glob of the docs directory", "", {"glob.rs": GLOBBED}, None, [], 1,
     ["crates/alpha/tests/glob.rs:4: string literal of docs in test pages_match_the_glob"]),
    ("skill path joined from parts", "", {"skill.rs": JOINED_SKILL}, None, [], 1,
     ["crates/alpha/tests/skill.rs:4: string literal of skills in test skill_reference_is_joined"]),
    ("production include with a row for its package", PRODUCTION_INCLUDE + COVERED_TEST, None, None,
     [("alpha", "lib", "tests::guide_names_the_value")], 1,
     ["crates/alpha/src/lib.rs:7: include_str! of docs/guide.md outside test code"]),
    ("production concat! include", PRODUCTION_CONCAT, None, None, [], 1,
     ["crates/alpha/src/lib.rs:7: include_str! of docs/guide.md outside test code"]),
    ("test moved to another module", COVERED_TEST, None, None,
     [("alpha", "lib", "moved::guide_names_the_value")], 1,
     ["include_str! of docs/guide.md in test guide_names_the_value",
      "add: alpha\tlib\ttests::guide_names_the_value"]),
    ("test listed under another test target", "", {"history.rs": HELPER_TEST, "other.rs": "\n"}, None,
     [("alpha", "test:other", "changelog_has_an_entry")], 1,
     ["add: alpha\ttest:history\tchangelog_has_an_entry"]),
    ("two-hop helper reached by its test", "", {"entries.rs": TWO_HOP}, None,
     [("alpha", "test:entries", "first_entry_is_an_item")], 0, ["1 documentation reads covered"]),
    ("include_bytes! in a test without its row", BYTES_TEST, None, None, [], 1,
     ["crates/alpha/src/lib.rs:11: include_bytes! of docs/guide.md in test guide_bytes_are_utf8"]),
    ("item-level doc include with a doc row", ITEM_DOC, None, None, [("alpha", "doc", "-")], 1,
     ["crates/alpha/src/lib.rs:7: include_str! of docs/guide.md outside test code"]),
    ("module-level inner doc include with a doc row", "pub mod guide;\n", None,
     {"crates/alpha/src/guide.rs": MODULE_DOC}, [("alpha", "doc", "-")], 1,
     ["crates/alpha/src/guide.rs:1: include_str! of docs/guide.md outside test code"]),
    ("path literals that start with a placeholder", "", {"lead.rs": PLACEHOLDER_FIRST}, None, [], 1,
     ["crates/alpha/tests/lead.rs:4: string literal of docs/guide.md in test guide_from_manifest_dir",
      "crates/alpha/tests/lead.rs:11: string literal of docs in test page_from_root"]),
    ("build script include", "", None, {"crates/alpha/build.rs": BUILD_SCRIPT}, [], 1,
     ["crates/alpha/build.rs:2: include_str! of docs/guide.md outside test code"]),
    ("build script that reads a doc at run time", "", None, {"crates/alpha/build.rs": BUILD_SCRIPT_READ}, [], 1,
     ["crates/alpha/build.rs:2: build-script string literal of docs/guide.md outside test code",
      "crates/alpha/build.rs:3: build-script string literal of docs/guide.md outside test code"]),
    ("root documentation files after a placeholder or wildcard", "", {"root.rs": ROOT_AFTER_PLACEHOLDER},
     {"CHANGELOG.md": "# Changelog\n"}, [], 1,
     ["crates/alpha/tests/root.rs:4: string literal of README.md in test readme_from_manifest_dir",
      "crates/alpha/tests/root.rs:11: string literal of CHANGELOG.md in test changelog_from_root",
      "crates/alpha/tests/root.rs:16: string literal of *.md in test root_pages_by_glob"]),
    ("archive entry name after a placeholder is no read", "", {"archive.rs": ARCHIVE_ENTRY}, None, [], 0,
     ["0 documentation reads covered"]),
    ("inner doc include in an inline module with a doc row", INLINE_MODULE_DOC, None, None,
     [("alpha", "doc", "-")], 1, ["crates/alpha/src/lib.rs:8: include_str! of docs/guide.md outside test code"]),
    ("build script named by the build key", "", None,
     {"crates/alpha/Cargo.toml": PACKAGE.format(name="alpha") + 'build = "scripts/generate.rs"\n',
      "crates/alpha/scripts/generate.rs": KEYED_BUILD}, [], 1,
     ["crates/alpha/scripts/generate.rs:2: include_str! of docs/guide.md outside test code"]),
    ("prose after a placeholder is no read", PROSE_AFTER_PLACEHOLDER, None, None, [], 0,
     ["0 documentation reads covered"]),
    ("registry row for an absent package", COVERED_TEST, None, None,
     [("alpha", "lib", "tests::guide_names_the_value"), ("beta", "lib", "x")], 1,
     ["beta is not a workspace member"]),
    ("nested crates share reads covered by the second package", "", None,
     {"Cargo.toml": '[workspace]\nmembers = ["a", "a/b"]\nresolver = "2"\n',
      "a/Cargo.toml": PACKAGE.format(name="alpha") + '\n[lib]\npath = "b/src/lib.rs"\n',
      "a/b/Cargo.toml": PACKAGE.format(name="beta"),
      "a/b/src/lib.rs": CRATE_DOC + COVERED_TEST},
     [("beta", "doc", "-"), ("beta", "lib", "tests::guide_names_the_value")], 0,
     ["2 documentation reads covered by 2 registry rows"]),
]

# Path order pins first-seen suggestions and sorted diagnostic package names.
for label, source, fragment in (
        ("shared crate doc keeps package order", CRATE_DOC,
         "crate docs include docs/guide.md; add: zeta\tdoc\t-; alpha\tdoc\t-\n"),
        ("shared unreachable read names both packages", '#[cfg(test)]\nfn unused() { let path = "docs/guide.md"; }\n',
         "which no test of alpha, zeta reaches"),
        ("shared untested read names both packages", PRODUCTION_INCLUDE,
         "never change a built artifact (packages: alpha, zeta)")):
    CASES.append((label, "", None,
                  {"Cargo.toml": '[workspace]\nmembers = ["a", "a/b"]\nresolver = "2"\n',
                   "a/Cargo.toml": PACKAGE.format(name="zeta") + '\n[lib]\npath = "b/src/lib.rs"\n',
                   "a/b/Cargo.toml": PACKAGE.format(name="alpha"),
                   "a/b/src/lib.rs": source}, [], 1, [fragment, "1 uncovered read(s)"]))

# control: (case that the original checker refuses, checker source, replacement that disables the check).
MUTATIONS = {
    # The registry row check still refuses a non-manual row for an absent package, so only a manual row exits 0.
    "workspace-member": ("manual retains package validation", "if package not in names:", "if False:"),
    "crate-doc-row": ("crate-doc include without a doc row", "if not covered:", "if False:"),
    "production-read": ("production include with a row for its package",
                        """            uncovered.append(f"{where}: {kind} of {path} outside test code; a documentation change must "
                             f"never change a built artifact (packages: {packages})")
""", ""),
    "test-row": ("uncovered read", "if covered:", "if True:"),
}


def scratch_directory(prefix):
    scratch = Path(os.environ.get("TMPDIR") or SCRIPT.resolve().parents[2] / "target" / "tmp")
    scratch.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix=prefix, dir=scratch)


def run_case(tmp, case, checker):
    """Run one case. Return the exit status and the failure, or None when the case passes."""
    label, lib_extra, tests, files, registry, expected, fragments = case
    rc, output = run(workspace(tmp, lib_extra, tests, files), registry, checker)
    missing = [fragment for fragment in fragments if fragment not in output]
    if rc != expected or missing:
        return rc, f"{label}: exit {rc}, expected {expected}; missing {missing}; output:\n{output}"
    return rc, None


def control_failure(name):
    label, original, replacement = MUTATIONS[name]
    case = next((case for case in CASES if case[0] == label), None)
    if case is None:
        return f"no case is labelled {label}"
    try:
        source = SCRIPT.read_text(encoding="utf-8")
        count = source.count(original)
        if count != 1:
            return f"the replaced source occurs {count} times, expected once"
        with scratch_directory("check-docs-reads-mutation-") as tmp:
            checker = Path(tmp) / SCRIPT.name
            shutil.copy(SCRIPT.with_name("docs_paths.py"), tmp)
            shutil.copy(SCRIPT, checker)
            _, failure = run_case(tmp, case, checker)
            if failure:
                return f"the original checker fails {failure}"
            checker.write_text(source.replace(original, replacement), encoding="utf-8", newline="\n")
            rc, failure = run_case(tmp, case, checker)
            if rc != 0:
                return f"the mutant exits {rc}, expected 0: {failure or f'it still refuses {label}'}"
            if failure is None:
                return f"the mutant passes {label}, so the case does not prove the check"
    except OSError as err:
        return f"setup failed: {err}"
    return None


def run_mutations(selected):
    names = [selected] if isinstance(selected, str) else list(selected)
    failed = 0
    for name in names:
        failure = control_failure(name)
        if failure:
            failed += 1
            print(f"FAIL {name}: {failure}", file=sys.stderr)
        else:
            print(f"ok   {name}")
    print(f"documentation read mutation controls: {len(names) - failed} of {len(names)} passed")
    return 1 if failed else 0


def run_default(selected):
    failures = []
    for name, predicate in (("check-docs-reads.py", is_documentation),
                            ("classify-docs-only.py", is_docs_only_path)):
        spec = importlib.util.spec_from_file_location("docs_consumer", SCRIPT.with_name(name))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        if getattr(module, predicate.__name__, None) is not predicate:
            failures.append(f"{name} must import {predicate.__name__}")
    for path, expected in [("README.md", True), ("docs/deep/guide.md", True),
                           ("changelog.d/fix.fixed.md", True), ("changelog.d/deep/fix.md", False),
                           ("skills/stellar-agent-wallet/references/guide.md", True),
                           ("skills/other/guide.md", False), ("src/guide.md", False),
                           ("docs/code.rs", False), ("docs/../code.md", False),
                           (".github/PULL_REQUEST_TEMPLATE.md", False)]:
        if is_documentation(path) != expected:
            failures.append(f"shared documentation rule: {path}")
    with scratch_directory("check-docs-reads-") as tmp:
        for case in CASES:
            if selected is not None and case[0] != selected:
                continue
            _, failure = run_case(tmp, case, SCRIPT)
            if failure:
                failures.append(failure)
            else:
                print(f"ok   {case[0]}")
    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    if failures:
        return 1
    print("documentation read check tests passed")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--case", metavar="LABEL")
    mode.add_argument("--mutations", nargs="?", const=tuple(MUTATIONS), choices=list(MUTATIONS), metavar="CONTROL")
    args = parser.parse_args()
    return run_mutations(args.mutations) if args.mutations else run_default(args.case)


if __name__ == "__main__":
    sys.exit(main())

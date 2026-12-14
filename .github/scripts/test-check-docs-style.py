#!/usr/bin/env python3
"""Exercise the docs checker against scratch copies of tracked Markdown.

Usage: test-check-docs-style.py [ROOT] [--mutations [CONTROL]]

Each rule case checks every diagnostic line, hit count, and allowance.
Passing cases cover code, links, spelling, exclusions, and baseline allowances.
Explicit file cases cover untracked files, files outside the root by relative
and absolute path, and files without .md.
Scratch repositories use the system temp directory and are removed on exit.

With --mutations, run named controls instead of the default suite.
A control mutates one checker copy, then requires its pinning case to break.
A rule control replaces only the source span of its RULES value, and the
default suite checks that span edit.
An unknown control exits 2.
"""

from __future__ import annotations

import argparse
import ast
import sys

if sys.version_info < (3, 11):
    print(
        "test-check-docs-style.py needs Python 3.11 or later; "
        f"this is Python {sys.version.split()[0]}",
        file=sys.stderr,
    )
    sys.exit(2)

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Callable

HERE = pathlib.Path(__file__).resolve().parent
CHECK = HERE / "check-docs-style.py"
PROBE = "docs/style-probe.md"
BASELINE = pathlib.Path(".github/scripts/docs-style-baseline.json")
# SCRATCH in a case's args or path stands for the directory that holds the
# case's tree, so a case can name a file outside the root by absolute path.
SCRATCH = "<scratch>"
# The poison text hits every rule once, so its diagnostics list each rule.
POISON_RULES = (
    "british-authoris", "british-behaviour", "british-initialis", "british-licence",
    "british-recognis", "british-serialis", "curly-quotes", "em-dash", "emoji", "en-dash", "filler",
)
RULE_CONTROLS = {
    "em-dash": "em dash",
    "en-dash": "joined en dash",
    "curly-quotes": "left single quote",
    "filler": "lowercase filler",
    "emoji": "face emoji",
    "british-initialis": "initialization stem",
    "british-serialis": "serialization stem",
    "british-recognis": "recognition stem",
    "british-authoris": "authorization stem",
    "british-behaviour": "behavior stem",
    "british-licence": "license noun",
}
TEXT_CONTROLS = {
    "inline-mask": ("mask_links(mask_inline(part))", "mask_links(part)", "inline span"),
    "link-mask": ("mask_links(mask_inline(part))", "mask_inline(part)", "link license destination"),
    "allowance-boundary": ("if count > allowed:", "if count >= allowed:", "em-dash equals allowance"),
    "duplicate-key": (
        '        if key in result:\n            raise ValueError(f"duplicate baseline key: {key}")\n',
        "",
        "duplicate path",
    ),
}


def load_check(path: pathlib.Path | None = None):
    target = path or CHECK
    sys.dont_write_bytecode = True
    name = f"check_docs_style_{abs(hash(str(target)))}"
    spec = importlib.util.spec_from_file_location(name, target)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write(tree: pathlib.Path, path: str | pathlib.Path, text: str, tracked: bool = True) -> None:
    target = tree / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8", newline="\n")
    if tracked:
        subprocess.run(["git", "add", "--", str(path)], cwd=tree, check=True, capture_output=True)


def allowance(tree: pathlib.Path, path: str, counts: dict[str, int]) -> None:
    baseline = json.loads((tree / BASELINE).read_text(encoding="utf-8"))
    baseline[path] = counts
    write(tree, BASELINE, json.dumps(baseline))


@dataclass
class Case:
    name: str
    mutate: Callable[[pathlib.Path], None]
    code: int = 0
    rule: str | None = None
    rules: tuple[str, ...] = ()
    path: str = PROBE
    line: int = 3
    args: tuple[str, ...] = ()
    error: str | None = None
    hits: int = 1
    allowed: int = 0
    lines: tuple[int, ...] = ()


def cases() -> list[Case]:
    samples = [
        ("em-dash", "em dash", "Read\u2014write."),
        ("en-dash", "joined en dash", "Read\u2013write."),
        ("en-dash", "spaced en dash", "Read \u2013 write."),
        ("en-dash", "wrapped en dash", "Read \u2013\nwrite."),
        ("curly-quotes", "left single quote", "\u2018Read."),
        ("curly-quotes", "right single quote", "Reader\u2019s guide."),
        ("curly-quotes", "left double quote", "\u201cRead."),
        ("curly-quotes", "right double quote", "Read.\u201d"),
        ("curly-quotes", "low quote", "\u201eRead."),
        ("filler", "lowercase filler", "A comprehensive guide."),
        ("filler", "uppercase filler", "A COMPREHENSIVE guide."),
        ("emoji", "face emoji", "Read \U0001f600."),
        ("emoji", "symbol emoji", "Read \u2705."),
        ("emoji", "keycap emoji", "Read 1\ufe0f\u20e3."),
        ("emoji", "flag emoji", "Read \U0001f1fa\U0001f1f8."),
        ("emoji", "joined emoji", "Read \U0001f469\U0001f3fd\u200d\U0001f4bb."),
        ("emoji", "skin-tone emoji", "Read \U0001f44d\U0001f3fd."),
        ("emoji", "variation emoji", "Read \u00a9\ufe0f."),
        ("british-initialis", "initialization stem", "Initialise the client."),
        ("british-initialis", "prefixed initialization stem", "Reinitialisation finishes."),
        ("british-serialis", "serialization stem", "Serialise the value."),
        ("british-serialis", "prefixed serialization stem", "Deserialisation finishes."),
        ("british-recognis", "recognition stem", "Recognition is unrecognisable."),
        ("british-authoris", "authorization stem", "Authorization is unauthorised."),
        ("british-behaviour", "behavior stem", "A behavioural rule."),
        ("british-licence", "license noun", "A licence applies."),
        ("british-licence", "plural license noun", "Two LICENCES apply."),
    ]
    result = [Case("passing tree", lambda tree: None)]
    for rule, name, text in samples:
        result.append(Case(
            name, lambda tree, text=text: write(tree, PROBE, "# Probe\n\n" + text + "\n"),
            1, rule,
        ))

    poison = "Read\u2014write \u2013 prose \u2018 comprehensive \U0001f600 initialise serialise recognise authorise behaviour licence"
    accepted = [
        ("backtick fence", f"```text\n{poison}\n```\n"),
        ("tilde fence", f"~~~text\n{poison}\n~~~\n"),
        ("long fence with shorter inner fence", f"````\n```\n{poison}\n````\n"),
        ("unclosed fence", f"```\n{poison}\n"),
        ("indented list fence", f"- ```\n  {poison}\n  ```\n"),
        ("numbered list fence", f"1. ~~~\n   {poison}\n   ~~~\n"),
        ("blockquote fence", f"> ```\n> {poison}\n> ```\n"),
        ("inline span", f"Read `{poison}` now.\n"),
        ("long inline span", f"Read ``{poison} ` value`` now.\n"),
        ("multiline inline span", f"Read `value\n{poison}` now.\n"),
        ("triple inline span", f"```{poison}```\n"),
        ("escaped backtick inside span", f"Read `{poison}\\` now.\n"),
        ("even backslashes before span", f"Read \\\\`{poison}` now.\n"),
        ("American spelling and word boundaries",
         "Initialize and reinitialize. Serialize and deserialize. Recognize and authorize.\n"
         "Behavior and behavioral rules. A license, licensed code, and licensing terms.\n"
         "A licencee and a comprehensively indexed guide.\n"),
        ("numeric ranges and text symbols", "Read pages 1\u20133 and 1 \u2013 3. Use A-Z, x \u2192 y, \u00a9, and \u2122.\n"),
        ("initialism and serialism", "An initialism, two initialisms, and serialism.\n"),
        ("autolink license path", "Read <https://example.com/licence>.\n"),
        ("autolink en dash path", "Read <https://example.com/read\u2013write>.\n"),
        ("link license destination", "Read [terms](https://example.com/licence).\n"),
        ("link en dash destination", "Read [guide](docs/read\u2013write.md).\n"),
        ("nested link destination", "Read [guide](docs/(licence)/read\u2013write.md).\n"),
        ("escaped link destination", "Read [guide](docs/part\\)/licence).\n"),
        ("reference definition license destination", "[terms]: docs/licence.md\n"),
        ("escaped delimiter in a definition label", "[terms\\]]: docs/licence\n"),
        ("escaped delimiter in a definition title", '[terms]: docs/a "a \\"licence\\" title"\n'),
        ("escaped delimiter in a definition destination", "[terms]: docs/\\<licence\\>\n"),
        ("indented definition with a title", "   [guide]: docs/read\u2013write.md \"read\u2013write\"\n"),
        ("angle definition destination", "[guide]: <docs/read\u2013write.md> 'licence'\n"),
        ("angle URL definition with a title", "[terms]: <https://e.test/a> \"a licence\"\n"),
        ("backticks in a definition destination", "[terms]: docs/`part`/licence\n"),
        ("bare URL en dash path", "Read https://example.com/read\u2013write now.\n"),
        ("balanced parentheses in a plain URL", "See https://example.com/a(b)/licence today.\n"),
        ("scheme path without angle brackets", "Read ftp://example.com/licence.\n"),
        ("uppercase scheme path", "Read HTTPS://example.com/licence.\n"),
        ("link destination with a URL and parentheses", "Read [guide](https://example.com/a(b)/licence).\n"),
    ]
    for name, text in accepted:
        result.append(Case(name, lambda tree, text=text: write(tree, PROBE, text)))

    outside = [
        ("prose after closed fence", "```\nvalue\n```\nRead\u2014write.\n", 4),
        ("prose after closed tilde fence", "~~~\nvalue\n~~~\nRead\u2014write.\n", 4),
        ("prose beside inline span", "Read `value` then\u2014write.\n", 1),
        ("unmatched backtick", "Read `value\u2014write.\n", 1),
        ("escaped opening backtick", "Read \\`value\u2014write`.\n", 1),
        ("unequal inline delimiters", "Read ``value\u2014write`.\n", 1),
        ("span stops at paragraph", "Read `value\n\nRead\u2014write`.\n", 3),
        ("span stops at heading", "Read `value\n## Heading\nRead\u2014write`.\n", 3),
        ("fence info with backtick", "```value` Read\u2014write.\n", 1),
    ]
    for name, text, line in outside:
        result.append(Case(name, lambda tree, text=text: write(tree, PROBE, text), 1, "em-dash", line=line))

    for rule, name, text in [
        ("british-licence", "license prose beside link", "A licence applies beside [terms](https://example.com/licence).\n"),
        ("en-dash", "en dash prose beside link", "Read\u2013write beside [guide](docs/read\u2013write.md).\n"),
        ("british-licence", "license link label", "Read [licence](https://example.com/licence).\n"),
        ("british-licence", "license prose beside autolink", "A licence applies beside <https://example.com/licence>.\n"),
        ("british-licence", "unclosed link destination", "Read [terms](licence.\n"),
        ("british-licence", "reference definition license label", "[licence]: docs/licence.md\n"),
        ("british-licence", "unbalanced definition destination", "[terms]: docs/(licence\n"),
        ("british-licence", "empty definition label", "[ ]: docs/licence\n"),
        ("british-licence", "bare URL license prose", "A licence applies beside https://example.com/licence.\n"),
        ("british-licence", "prose after an angle URL definition", "[terms]: <https://e.test/a> licence\n"),
        ("british-licence", "prose after a code span in a definition", "[terms]: `code` licence\n"),
        ("british-licence", "tab before a definition", "\t[terms]: docs/licence\n"),
        ("british-licence", "four spaces before a definition", "    [terms]: docs/licence\n"),
        ("british-licence", "opening angle inside a destination", "[terms]: docs/<licence\n"),
        ("british-licence", "closing angle inside a destination", "[terms]: docs/licence>\n"),
        ("british-licence", "angle pair inside a destination", "[terms]: docs/<licence>\n"),
        ("british-licence", "nonbreaking space after a plain URL", "https://e.test/a\u00a0licence\n"),
        ("british-licence", "definition-like prose", "[word]: this licence applies.\n"),
        ("curly-quotes", "curly quote after a plain URL", "See https://example.com/path\u201d now.\n"),
        ("em-dash", "unmatched parenthesis after a plain URL", "(see https://example.com/path)\u2014 now.\n"),
    ]:
        result.append(Case(name, lambda tree, text=text: write(tree, PROBE, text), 1, rule, line=1))
    result.append(Case(
        "prose line after a definition",
        lambda tree: write(tree, PROBE, "[terms]: https://example.com/path\nA licence applies.\n"),
        1, "british-licence", line=2,
    ))

    for stem in ("initialis", "serialis"):
        text = "\n".join(stem + suffix for suffix in ("e", "es", "ed", "ing", "ation", "ations", "er", "ers"))
        result.append(Case(
            f"{stem} inflections", lambda tree, text=text: write(tree, PROBE, text + "\n"),
            1, f"british-{stem}", hits=8, lines=tuple(range(1, 9)),
        ))

    for path in ("CHANGELOG.md", "crates/sample/vendor/nested/probe.md"):
        result.append(Case(f"excluded {path}", lambda tree, path=path: write(tree, path, poison)))
        result.append(Case(
            f"explicit excluded {path}", lambda tree, path=path: write(tree, path, poison),
            2, args=(path,), error="not a scanned path",
        ))
    for path in ("docs/space name.md", "crates/sample/tests/fixtures/probe.md", "docs/CHANGELOG.md", "docs/vendor/probe.md"):
        result.append(Case(
            f"scanned {path}", lambda tree, path=path: write(tree, path, "Read\u2014write.\n"),
            1, "em-dash", path=path, line=1,
        ))
    result.append(Case("untracked file skipped", lambda tree: write(tree, PROBE, poison, tracked=False)))
    result.append(Case(
        "explicit untracked file", lambda tree: write(tree, PROBE, "Read\u2014write.\n", tracked=False),
        1, "em-dash", line=1, args=(PROBE,),
    ))
    result.append(Case("explicit clean file", lambda tree: write(tree, PROBE, "Read.\n", tracked=False), args=(PROBE,)))
    result.append(Case("missing explicit file", lambda tree: None, 2, args=(PROBE,), error="check-docs-style:"))
    result.append(Case(
        "explicit file outside root", lambda tree: (tree.parent / "outside.md").write_text("Read.\n", encoding="utf-8", newline="\n"),
        args=("../outside.md",),
    ))
    result.append(Case(
        "explicit file outside root with a violation",
        lambda tree: (tree.parent / "outside-poison.md").write_text(poison, encoding="utf-8", newline="\n"),
        1, rules=POISON_RULES, path="../outside-poison.md", line=1, args=("../outside-poison.md",),
    ))
    result.append(Case(
        "explicit absolute file outside root with a violation",
        lambda tree: (tree.parent / "outside-absolute.md").write_text("Read\u2014write.\n", encoding="utf-8", newline="\n"),
        1, "em-dash", path=f"{SCRATCH}/outside-absolute.md", line=1, args=(f"{SCRATCH}/outside-absolute.md",),
    ))

    def linked_outside(tree: pathlib.Path):
        outside = tree.parent / f"{tree.name}-linked"
        outside.mkdir()
        (outside / "draft.md").write_text("Read\u2014write.\n", encoding="utf-8", newline="\n")
        (tree / "docs").mkdir(exist_ok=True)
        (tree / "docs" / "linked").symlink_to(outside, target_is_directory=True)
        allowance(tree, "docs/linked/draft.md", {"em-dash": 1})

    result.append(Case(
        "explicit file outside root through a symlink has no allowance", linked_outside,
        1, "em-dash", path="docs/linked/draft.md", line=1, args=("docs/linked/draft.md",),
    ))
    result.append(Case(
        "explicit non-Markdown file", lambda tree: write(tree, "docs/probe.txt", poison),
        1, rules=POISON_RULES, path="docs/probe.txt", line=1, args=("docs/probe.txt",),
    ))
    result.append(Case("tracked non-Markdown file skipped", lambda tree: write(tree, "docs/probe.txt", poison)))

    for rule, _, text in samples:
        if any(case.name == f"{rule} exceeds allowance" for case in result):
            continue

        def baselined(tree: pathlib.Path, rule=rule, text=text, copies=2, limit=1):
            write(tree, PROBE, "# Probe\n\n" + (text + "\n") * copies)
            allowance(tree, PROBE, {rule: limit})

        result.extend([
            Case(f"{rule} exceeds allowance", baselined, 1, rule, hits=2, allowed=1, lines=(3, 4)),
            Case(f"{rule} equals allowance", lambda tree, edit=baselined: edit(tree, copies=1)),
            Case(f"{rule} below allowance", lambda tree, edit=baselined: edit(tree, copies=1, limit=2)),
        ])

    result.append(Case(
        "multiple hits on one line", lambda tree: write(tree, PROBE, "Read\u2014write\u2014save.\n"),
        1, "em-dash", line=1, hits=2,
    ))
    result.append(Case(
        "hits on separated lines", lambda tree: write(tree, PROBE, "Read\u2014write.\n\nRead\u2014save.\n\nRead\u2014close.\n"),
        1, "em-dash", hits=3, lines=(1, 3, 5),
    ))

    def different_rule(tree: pathlib.Path):
        write(tree, PROBE, "# Probe\n\nRead\u2014write.\n")
        allowance(tree, PROBE, {"emoji": 1})

    result.append(Case("allowance is per rule", different_rule, 1, "em-dash"))

    def different_path(tree: pathlib.Path):
        write(tree, PROBE, "# Probe\n\nRead\u2014write.\n")
        allowance(tree, "docs/another-file.md", {"em-dash": 1})

    result.append(Case("allowance is per file", different_path, 1, "em-dash"))

    def removed_entry(tree: pathlib.Path):
        write(tree, PROBE, "# Probe\n\nRead\u2014write.\n")
        allowance(tree, PROBE, {"em-dash": 1})
        baseline = json.loads((tree / BASELINE).read_text(encoding="utf-8"))
        del baseline[PROBE]
        write(tree, BASELINE, json.dumps(baseline))

    result.append(Case("removed allowance exposes hits", removed_entry, 1, "em-dash"))
    invalid = [
        ("invalid JSON", "{"),
        ("invalid root", "[]"),
        ("duplicate path", '{"a.md": {"em-dash": 1}, "a.md": {"em-dash": 1}}'),
        ("duplicate rule", '{"a.md": {"em-dash": 1, "em-dash": 1}}'),
        ("unknown rule", '{"a.md": {"unknown": 1}}'),
        ("negative count", '{"a.md": {"em-dash": -1}}'),
        ("boolean count", '{"a.md": {"em-dash": true}}'),
        ("fractional count", '{"a.md": {"em-dash": 1.5}}'),
        ("empty counts", '{"a.md": {}}'),
        ("parent path", '{"../a.md": {"em-dash": 1}}'),
        ("absolute path", '{"/a.md": {"em-dash": 1}}'),
        ("excluded baseline path", '{"CHANGELOG.md": {"em-dash": 1}}'),
    ]
    for name, text in invalid:
        result.append(Case(name, lambda tree, text=text: write(tree, BASELINE, text), 2, error="check-docs-style:"))
    result.append(Case("missing baseline", lambda tree: (tree / BASELINE).unlink(), 2, error="check-docs-style:"))
    return result


def prepare_pristine(root: pathlib.Path, check, scratch: str) -> pathlib.Path:
    pristine = pathlib.Path(scratch) / "pristine"
    for relative in [*check.scanned_files(root), str(BASELINE)]:
        target = pristine / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / relative, target)
    subprocess.run(["git", "init", "-q", str(pristine)], check=True, capture_output=True)
    subprocess.run(["git", "add", "-A"], cwd=pristine, check=True, capture_output=True)
    return pristine


def execute_case(check_path: pathlib.Path, tree: pathlib.Path, case: Case, scratch: str):
    result = None
    try:
        case.mutate(tree)
        args = [argument.replace(SCRATCH, scratch) for argument in case.args]
        result = subprocess.run(
            [sys.executable, str(check_path), "--root", str(tree), *args],
            capture_output=True, text=True, encoding="utf-8",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"}, check=False,
        )
        assert result.returncode == case.code, f"exit {result.returncode}, expected {case.code}"
        rules = case.rules or ((case.rule,) if case.rule else ())
        if rules:
            violations = result.stdout.splitlines()
            path = case.path.replace(SCRATCH, scratch)
            expected = [
                f"{path}:{line}: rule {rule}: {case.hits} hits exceed baseline {case.allowed}"
                for rule in rules
                for line in (case.lines or (case.line,))
            ]
            assert violations == expected, f"expected {expected}, got {violations}"
        if case.error:
            assert case.error in result.stderr, f"expected {case.error}"
        return True, [f"ok    {case.name}: exit {result.returncode}"], result
    except (AssertionError, OSError, subprocess.CalledProcessError) as error:
        lines = [f"FAIL  {case.name}: {error}"]
        if result is not None:
            lines.append(result.stdout + result.stderr)
        return False, lines, result
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def run_masks(check):
    masks = [
        (
            "punctuation after a plain URL",
            "https://e.test/licence.\u201d\n(https://e.test/licence)\n",
            " " * len("https://e.test/licence") + ".\u201d\n("
            + " " * len("https://e.test/licence") + ")\n",
        ),
        (
            "definition and URL source offsets",
            '[terms]: docs/licence "read\u2013write"\r\n'
            "See https://e.test/a(b)/licence.\nA licence applies.\n",
            "[terms]: " + " " * len('docs/licence "read\u2013write"\r') + "\n"
            "See " + " " * len("https://e.test/a(b)/licence") + ".\nA licence applies.\n",
        ),
        (
            "escaped definition source offsets",
            '[terms\\]]: docs/\\<licence\\> "a \\"licence\\" title"\r\n'
            "A licence applies.\n",
            "[terms\\]]: " + " " * len('docs/\\<licence\\> "a \\"licence\\" title"\r')
            + "\nA licence applies.\n",
        ),
        (
            "definition after a Unicode separator stays visible",
            "Read\u2028[terms]: docs/licence\n",
            "Read\u2028[terms]: docs/licence\n",
        ),
    ]
    lines = []
    failures = 0
    for name, text, expected in masks:
        try:
            masked = check.prose(text)
            assert masked == expected, f"expected {expected!r}, got {masked!r}"
            lines.append(f"ok    {name}")
        except AssertionError as error:
            failures += 1
            lines.append(f"FAIL  {name}: {error}")
    return lines, failures, len(masks)


def mutant_rule(source: str, control: str) -> str:
    # ast offsets count UTF-8 bytes, so the splice works on the encoded source.
    # Only the value span of the named RULES entry changes, together with any
    # comment inside a multiline value. Comments outside that span and
    # neighboring entries keep their bytes.
    rules = [
        node.value for node in ast.parse(source).body
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict)
        and any(isinstance(target, ast.Name) and target.id == "RULES" for target in node.targets)
    ]
    if len(rules) != 1:
        raise ValueError(f"RULES found {len(rules)} times, want 1")
    values = [
        value for key, value in zip(rules[0].keys, rules[0].values)
        if isinstance(key, ast.Constant) and key.value == control
    ]
    if len(values) != 1:
        raise ValueError(f"rule {control} found {len(values)} times, want 1")
    value = values[0]
    data = source.encode("utf-8")
    starts = [0]
    for line in data.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    begin = starts[value.lineno - 1] + value.col_offset
    end = starts[value.end_lineno - 1] + value.end_col_offset
    return (data[:begin] + b're.compile(r"(?!)")' + data[end:]).decode("utf-8")


def mutant_source(source: str, control: str) -> str:
    if control in RULE_CONTROLS:
        return mutant_rule(source, control)
    old, new, _ = TEXT_CONTROLS[control]
    found = source.count(old)
    if found != 1:
        raise ValueError(f"pattern found {found} times, want 1")
    return source.replace(old, new, 1)


def changed_rules(before: str, after: str) -> list[str]:
    def sources(text: str) -> dict[str, str]:
        node = next(
            item for item in ast.parse(text).body
            if isinstance(item, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id == "RULES" for target in item.targets
            )
        )
        return {
            key.value: ast.get_source_segment(text, value)
            for key, value in zip(node.value.keys, node.value.values)
        }

    old, new = sources(before), sources(after)
    return sorted(name for name in old.keys() | new.keys() if old.get(name) != new.get(name))


# A RULES source of the span checks' own, so the checks hold however the
# checker formats its entries: a trailing comment after one space, and a value
# split across lines with a comment inside it.
SPAN_FIXTURE = (
    "import re\n"
    "RULES = {\n"
    '    "em-dash": re.compile(r"\\u2014"), # U+2014\n'
    '    "en-dash": re.compile(\n'
    '        r"\\u2013",  # inside the value\n'
    "    ),\n"
    '    "filler": re.compile(r"\\bcomprehensive\\b", re.IGNORECASE),\n'
    "}\n"
)


def run_spans():
    source = CHECK.read_text(encoding="utf-8")
    inline = 'RULES = {"em-dash": re.compile("é"), "en-dash": re.compile("x")}\n'
    commented = SPAN_FIXTURE.replace('re.compile(r"\\u2014"), #', 're.compile(r"(?!)"), #', 1)
    checks = [
        ("rule mutation keeps a trailing comment", lambda: mutant_rule(SPAN_FIXTURE, "em-dash"), commented),
        (
            "rule mutation with a trailing comment leaves every other rule unchanged",
            lambda: changed_rules(SPAN_FIXTURE, mutant_rule(SPAN_FIXTURE, "em-dash")),
            ["em-dash"],
        ),
        (
            "rule mutation replaces a multiline value with its inner comment",
            lambda: mutant_rule(SPAN_FIXTURE, "en-dash"),
            SPAN_FIXTURE.replace('re.compile(\n        r"\\u2013",  # inside the value\n    )', 're.compile(r"(?!)")', 1),
        ),
        ("mutant source sends a rule control to the span edit", lambda: mutant_source(SPAN_FIXTURE, "em-dash"), commented),
        (
            "rule mutation counts bytes on a line with a non-ASCII value",
            lambda: mutant_rule(inline, "em-dash"),
            'RULES = {"em-dash": re.compile(r"(?!)"), "en-dash": re.compile("x")}\n',
        ),
        ("rule mutation rejects a missing rule", lambda: mutant_rule(source, "absent"), "rule absent found 0 times, want 1"),
        (
            "rule mutation rejects a duplicate rule",
            lambda: mutant_rule('RULES = {"a": 1, "a": 2}\n', "a"),
            "rule a found 2 times, want 1",
        ),
        (
            "rule mutation skips a dict unpacking entry",
            lambda: mutant_rule('RULES = {**OTHER, "a": 1}\n', "a"),
            'RULES = {**OTHER, "a": re.compile(r"(?!)")}\n',
        ),
        ("rule mutation rejects a missing RULES", lambda: mutant_rule("OTHER = {}\n", "a"), "RULES found 0 times, want 1"),
        ("rule mutation rejects a RULES list", lambda: mutant_rule('RULES = ["a"]\n', "a"), "RULES found 0 times, want 1"),
        (
            "rule mutation rejects an attribute named RULES",
            lambda: mutant_rule('OTHER.RULES = {"a": 1}\n', "a"),
            "RULES found 0 times, want 1",
        ),
        (
            "rule mutation rejects two RULES",
            lambda: mutant_rule('RULES = {"a": 1}\nRULES = {"a": 1}\n', "a"),
            "RULES found 2 times, want 1",
        ),
    ]
    lines = []
    failures = 0
    for name, run, expected in checks:
        try:
            try:
                actual = run()
            # An exception message becomes the actual value: a rejection check
            # expects that message, and any other check fails on it.
            except Exception as error:
                actual = str(error)
            assert actual == expected, f"expected {expected!r}, got {actual!r}"
            lines.append(f"ok    {name}")
        except AssertionError as error:
            failures += 1
            lines.append(f"FAIL  {name}: {error}")
    return lines, failures, len(checks)


def mutant_detected(control: str, result) -> bool:
    if result is None:
        return False
    if control in RULE_CONTROLS:
        return result.returncode == 0 and "docs style:" in result.stdout
    if control == "inline-mask":
        expected = {f"{PROBE}:1: rule {rule}: 1 hits exceed baseline 0" for rule in POISON_RULES}
        return result.returncode == 1 and expected.issubset(result.stdout.splitlines())
    if control == "link-mask":
        expected = {f"{PROBE}:1: rule british-licence: 1 hits exceed baseline 0"}
        return result.returncode == 1 and expected.issubset(result.stdout.splitlines())
    if control == "allowance-boundary":
        expected = {f"{PROBE}:3: rule em-dash: 1 hits exceed baseline 1"}
        return result.returncode == 1 and expected.issubset(result.stdout.splitlines())
    if control == "duplicate-key":
        passed = "docs style:" in result.stdout or (
            result.returncode == 1 and result.stdout.strip() and "docs style:" not in result.stdout
        )
        return passed and "Traceback" not in result.stderr and "duplicate baseline key" not in result.stderr
    return False


def run_control(name: str, pristine: pathlib.Path, scratch: str):
    pins = {**RULE_CONTROLS, **{key: value[2] for key, value in TEXT_CONTROLS.items()}}
    case = next((item for item in cases() if item.name == pins[name]), None)
    if case is None:
        return False, [f"FAIL  control {name}: pinning case {pins[name]} is missing"]
    original = pathlib.Path(scratch) / f"control-{name}-original"
    shutil.copytree(pristine, original)
    ok, lines, _ = execute_case(CHECK, original, case, scratch)
    if not ok:
        return False, [f"FAIL  control {name}: pinning case fails on the original checker"] + lines
    try:
        source = CHECK.read_text(encoding="utf-8")
        mutant_path = pathlib.Path(scratch) / f"check-{name}.py"
        mutant_path.write_text(mutant_source(source, name), encoding="utf-8", newline="\n")
    except (OSError, ValueError) as error:
        return False, [f"FAIL  control {name}: {error}"]
    tree = pathlib.Path(scratch) / f"control-{name}-mutant"
    shutil.copytree(pristine, tree)
    passed, lines, result = execute_case(mutant_path, tree, case, scratch)
    if passed or not mutant_detected(name, result):
        return False, [f"FAIL  control {name}: mutant did not fail as predicted"] + lines
    return True, [f"ok    control {name}: exit {result.returncode}; {pins[name]} broke"]


def run_mutations(root: pathlib.Path, selected: str | None) -> int:
    controls = [*RULE_CONTROLS, *TEXT_CONTROLS]
    if selected is not None and selected not in controls:
        print(f"test-check-docs-style: unknown mutation control: {selected}", file=sys.stderr)
        return 2
    wanted = [selected] if selected is not None else controls
    failures = 0
    with tempfile.TemporaryDirectory(prefix="docs-style-mutations-") as scratch:
        pristine = prepare_pristine(root, load_check(), scratch)
        for name in wanted:
            ok, lines = run_control(name, pristine, scratch)
            for line in lines:
                print(line)
            failures += not ok
    print(f"docs style mutation controls: {len(wanted) - failures} of {len(wanted)} passed")
    return 1 if failures else 0


def run_default(root: pathlib.Path) -> int:
    failures = 0
    with tempfile.TemporaryDirectory(prefix="docs-style-") as scratch:
        check = load_check()
        tests = cases()
        pristine = prepare_pristine(root, check, scratch)
        for index, case in enumerate(tests):
            tree = pathlib.Path(scratch) / f"case-{index:03d}"
            shutil.copytree(pristine, tree)
            ok, lines, _ = execute_case(CHECK, tree, case, scratch)
            for line in lines:
                print(line)
            failures += not ok
        mask_lines, mask_failures, mask_total = run_masks(check)
        span_lines, span_failures, span_total = run_spans()
        for line in mask_lines + span_lines:
            print(line)
        failures += mask_failures + span_failures
    total = len(tests) + mask_total + span_total
    print(f"docs style self-test: {total - failures} of {total} passed")
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    rest = argv[1:]
    if rest and not rest[0].startswith("-"):
        root = pathlib.Path(rest[0]).resolve()
        rest = rest[1:]
    else:
        root = pathlib.Path(HERE.parents[1]).resolve()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mutations", nargs="?", const="all", default=None, metavar="CONTROL")
    args = parser.parse_args(rest)
    if args.mutations is not None:
        return run_mutations(root, None if args.mutations == "all" else args.mutations)
    return run_default(root)


if __name__ == "__main__":
    sys.exit(main(sys.argv))

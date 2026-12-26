#!/usr/bin/env python3
"""Check the consolidation inventory: the change manifest and the gate inventory.

Usage: check-consolidation.py tree | base REV | event

consolidation-donors.toml records the baseline commit, the change keys in
merge order with their dependencies, the landed change keys, the donor rows
and the source-scanning suites.
feature-gates.toml records the mainnet-write gate counts of every workspace
member, the gate owners and the retained, ungated and moved identities.
tree checks the working tree; base checks each first-parent pair from
merge-base(REV, HEAD) to HEAD, then HEAD against a dirty working tree; event
selects the pairs from the CI event: a pull request into next checks its
merge result against its base and, when the landed keys at
merge-base(BASE_SHA, HEAD_SHA) differ from those at HEAD_SHA, every
first-parent pair from that merge base to HEAD_SHA;
an unforced push into next checks every
first-parent pair it adds; any other event checks the working tree. Other
commits are read through git ls-tree, git show, git diff and git cat-file only.

Sites are cfg and cfg_attr attributes, outer or inner, cfg! calls and
required-features entries whose predicate names the feature, read after the
feature-discipline lexer blanks comments. Polarity comes from every
assignment of the predicate's atoms: positive is false whenever the feature
is off, negative false whenever it is on, mixed otherwise. A cfg_attr doc
string holding compile_fail is a doctest. Any other use of the feature
string, and CARGO_FEATURE_MAINNET_WRITE, is an unrecognized gate. An
identity is crate:file-stem::chain::kind name; a statement, expression,
parameter or cfg! site belongs to its enclosing named item. An enum body
splits into variants at its top-level commas: each unit, tuple or
struct-like variant has its own identity, and each field of a struct-like
variant its own under the variant. A test site is in a test file, in a
module or item whose cfg is false whenever test is false, under such a
predicate, or on an item that carries such a cfg before or after the site.
Routes start at each member's targets: lib, main and bin files and build.rs
are production roots, top-level tests/, benches/ and examples/ files test
roots, and a file that any production target names stays production.
Module forms are read from the whole lexed file of every member file,
reached or not: every out-of-line mod item (raw identifiers included), every
path or cfg_attr attribute (a raw r#path or r#cfg_attr name included) with
any spacing, and every include macro with
any spacing and delimiter is a candidate, and a candidate that no exact form
holds is unresolved. A use item that imports include, include_str or
include_bytes, renamed or not, is unresolved too. All attributes of a mod item count before an exact
path is chosen. Exact forms resolve by Rust's rules in every reached file: a
file-level mod line by its default path, a file-level #[path] module and a
literal include! relative to the declaring file. Any other form (a cfg_attr
path, a non-literal include!, a mod line or #[path] inside a block) fails as
an unresolved module form unless a module_form row declares its target and
class. A row names its form by file and line; a plain mod item, one without
a path or cfg_attr path attribute whose enclosing blocks are all inline
modules, it may name by file and module path instead, so the row survives
line shifts. A file is a test file when a route reaches it and no production
root reaches it through routes that are not test-gated.

Tree rules: both files exist and hold exactly their known keys with the
right types; change and landed keys are unique, landed and depends keys are
known, dependencies of landed changes have landed; counts per crate and class
equal the measured counts; the literal
#[cfg(feature = "mainnet-write")] counts under src/ at the baseline commit
equal BASELINE_LITERALS; each owner span lies in its baseline file and
covers a baseline site; unassigned counts the production sites whose
identity no owner span, retained row or moved destination covers, and is 0 in every
crate once CLOSURE landed; once every change of a migrate owner row landed,
no production site keeps an identity that row covered, apart from a retained
one; retained, ungated and moved rows name known changes, and a retained row
may name a merged commit SHA instead; a change row's optional
doctests_removed table maps members of feature-gates.toml to positive
integers; each module_form row holds exactly one of line and module, the
module path being the inline module names from the file root and the
declared name joined by ::, and matches exactly one found unresolved form,
a module row only a plain mod item; each unresolved form has exactly one
row, a form with two rows enters no lookup, the target exists and the class
is test or production, and rows are validated before the lookup that
classifies files is built.

Donor rules (B5): donor keys are unique, owner and deletes are known change
keys, kind is remove or retain, a retain row has reason, retain and
delegates_to, each span lies in its baseline file and overlaps no span of
another row, a symbol belongs to one row, and pending_expansion goes once
the owner lands. Production code is every file that a production route
reaches, #[path] targets outside src/ included, with comments, strings and
test items blanked. Patterns match on tokens: source and pattern reduce to
identifiers, numbers and punctuation, :: as one token, whitespace ignored;
a pattern that holds a comment or a numeric literal, read by the source
lexer, is refused. Once a remove
row's deletes landed, no absent pattern stays in the production code of its
scope. Once its owner landed, single has exactly one production definition
(fn, const, static, static mut, struct, enum, union, type, trait, mod or
macro_rules! item) in that code, no production function body of the scope
but single holds a sequence in order, and each retained adapter exists and
its body names delegates_to. A function body is the first { group after
its name at depth zero of (), [] and <> (the > of -> closes nothing), with
() and [] groups and { groups inside <> skipped whole, and nested fn items
excluded; the same span keys C7 allowlists. A function whose signature holds
a macro invocation (a name, ! and a group) is refused by these checks as a
macro in a function signature, naming the file and the function; the never
type of -> ! is no macro.
Scanner rules (C7): suites are unique, and the scanner
rows equal the member src/ and tests/ files that read Rust source, with
their reads (an include_str! of one literal .rs file, any spacing around
its !, or a .rs path literal with a slash outside a path attribute) and
their allowlist constants with element counts, each keyed by its name
under its innermost enclosing function; two functions of one name in one
suite that declare the same constant fail as ambiguous, naming both lines;
an include_str! of any other argument fails as an unresolved source read.

Pair rules (parent to child) cover the members of both trees and the
declared ones; a member that leaves the workspace or is renamed falls to
zero in every class and keeps an all-zero crate row: schema and baseline stay; landed and change
keys cannot be removed, and ungated and moved are append-only; each class
count except doctest, and each unassigned count, only falls; an identity
whose gates fall to zero needs an ungated row or a moved row from it; a
new moved row stays in its crate and moves a gated identity or the target of
an earlier row that the pair adds; no gate site but a
doctest lands on an ungated identity or inside one; a newly gated identity
needs a retained row that the pair adds, at any position, of any change
the pair lands, or a new moved row to it; R6: a member's doctest count may
fall only when the changes the pair lands declare doctests_removed for it
with exactly the number removed, and a declaration for a member whose count
did not fall fails too; a rise is allowed. B6: a donor row is never
removed, changes or is added only when its owner or deletes is among the
keys the pair lands, and after its deletes landed only by a rename; the pair that
adds the first donor rows adds them freely. A rename changes scope paths and
the identifiers of absent, single, sequences, retain and delegates_to, and
nothing else of the row: each old name is defined in the production code of
the parent and nowhere in that of the child, each new name the other way
round, git finds each Rust file at or under an old path, at least one, renamed to
its place under the new path, and paths and names each pair one to one across the
rows. No scanner allowlist count rises; a suite the parent lacks counts from zero.
"""
import bisect
import fnmatch
import itertools
import os
import pathlib
import posixpath
import re
import subprocess
import sys
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
FD = {'__name__': 'feature_discipline'}
exec(compile((HERE / 'check-feature-discipline.py').read_bytes(), 'check-feature-discipline.py', 'exec',
             dont_inherit=True), FD)
FEATURE = 'mainnet-write'
ATOM = 'feature=' + FEATURE
DONORS, GATES = '.github/scripts/consolidation-donors.toml', '.github/scripts/feature-gates.toml'
CLASSES = ('positive', 'negative', 'mixed', 'cfg_attr', 'cfg_macro', 'required_features', 'doctest')
RATCHET = CLASSES[:-1]
CLOSURE = 'adapter-removal-donor-closure'
LITERAL = '#[cfg(feature = "mainnet-write")]'
BASELINE_LITERALS = {'stellar-agent-network': 196, 'stellar-agent-x402': 42, 'stellar-agent-x402-identity': 21,
                     'stellar-agent-sep10': 10, 'stellar-agent-sep43': 6, 'stellar-agent-mcp': 73}
SHA = re.compile(r'[0-9a-f]{40}')
ZERO = '0' * 40
S, I = (lambda v: isinstance(v, str)), (lambda v: isinstance(v, int) and not isinstance(v, bool))
L = lambda v: isinstance(v, list) and all(map(S, v))
T = lambda v: isinstance(v, list) and all(isinstance(r, dict) for r in v)
LL = lambda v: isinstance(v, list) and all(map(L, v))
D = lambda v: isinstance(v, dict) and all(map(I, v.values()))
SPECS = {
    'donors': {'schema': (I, 1), 'baseline': (S, 1), 'landed': (L, 1), 'change': (T, 1), 'module_form': (T, 0),
               'donor': (T, 0), 'scanner': (T, 0)},
    'donor': {'key': (S, 1), 'summary': (S, 1), 'owner': (S, 1), 'deletes': (S, 1), 'kind': (S, 1),
              'spans': (L, 1), 'symbols': (L, 1), 'scope': (L, 1), 'absent': (L, 0), 'sequences': (LL, 0),
              'single': (S, 0), 'retain': (L, 0), 'delegates_to': (S, 0), 'reason': (S, 0),
              'pending_expansion': (S, 0)},
    'scanner': {'suite': (S, 1), 'reads': (L, 1), 'allowlists': (D, 1)},
    'module_form': {'file': (S, 1), 'line': (I, 0), 'module': (S, 0), 'target': (S, 1), 'class': (S, 1)},
    'change': {'key': (S, 1), 'change': (S, 1), 'depends': (L, 1), 'doctests_removed': (lambda v: isinstance(v, dict), 0)},
    'gates': {'schema': (I, 1), 'feature': (S, 1), 'crate': (T, 1), 'owner': (T, 0), 'retained': (T, 0),
              'ungated': (T, 0), 'moved': (T, 0)},
    'crate': {'name': (S, 1), 'unassigned': (I, 1), **{c: (I, 1) for c in CLASSES}},
    'owner': {'change': (S, 0), 'changes': (L, 0), 'spans': (L, 1), 'treatment': (S, 1)},
    'retained': {'crate': (S, 1), 'identity': (S, 1), 'change': (S, 1), 'reason': (S, 1)},
    'ungated': {'crate': (S, 1), 'identity': (S, 1), 'change': (S, 1)},
    'moved': {'crate': (S, 1), 'from': (S, 1), 'to': (S, 1), 'change': (S, 1)},
}
VIS = r'(?:pub\s*(?:\([^)]*\)\s*)?)?'
ITEM = re.compile(r'\s*' + VIS + r'(?:(?:const|async|unsafe|safe|default|auto|extern\s*(?:"\s*")?)\s+)*'
                  r'(fn|struct|enum|union|trait|type|const|static|mod|use|impl|macro_rules\s*!)(?!\w)'
                  r'\s*(?:mut\s+)?(?:r#)?(\w*)')
TOKEN = re.compile(r'#\s*!?\s*\[|\bcfg!\s*\(|[{};]')
# Loose candidates of forms that can bring a file into the build: an
# out-of-line mod item, a path or cfg_attr attribute and an include macro.
INCLUDE = r'\binclude\s*!\s*[(\[{]'
PATH_ARG = re.compile(r'\bpath\s*=')  # A cfg_attr that carries path.
CANDIDATE = re.compile(r'(?<![\w$])mod\s+(?:r#)?\w+\s*;|#\s*!?\s*\[\s*(?:r#)?(path|cfg_attr)\b|' + INCLUDE)
# A source read of a scanner suite: include_str! of a file, any spacing and delimiter.
READ = re.compile(r'\binclude_str\s*!\s*[(\[{]')
PLAIN_READ = re.compile(r'include_str\s*!\s*[(\[{]\s*"[^"]*"\s*[)\]}]')  # One string literal argument.
# A use item that imports an include macro, renamed or not.
INCLUDE_USE = re.compile(r'\buse\b[^;]*\binclude(?:_str|_bytes)?\b')
# Removal-check tokens of blanked code: :: as one token, an identifier (r#name as name) or number, one punctuation mark.
LEX = re.compile(r'::|(?:r#)?\w+|\S')
DEFINES = ('fn', 'const', 'static', 'static mut', 'struct', 'enum', 'union', 'type', 'trait', 'mod', 'macro_rules !')
# The donor row fields that name code, which a rename may change after the deletion landed.
RENAMED = ('scope', 'absent', 'single', 'sequences', 'retain', 'delegates_to')
ALLOWLIST = re.compile(r'\b(?:const|static)\s+([A-Z][A-Z0-9_]*)\s*:[^=;]*=\s*&?\s*\[')
ALLOW_NAME = re.compile(r'ALLOW|EXEMPT|PERMIT|EXCEPT|ACCEPT|KNOWN|IGNORE|SKIP')
PRED = re.compile(r'\s*(?:(?P<word>[A-Za-z_]\w*)|(?P<string>"[^"]*")|(?P<punct>[(),=]))')
SPAN = re.compile(r'([^:\s]+):(\d+)(?:-(\d+))?')
ANALYSES, LEXED = {}, {}


def git(*args, check=True, answers=(0,)):
    """The output of git; with check, an exit code outside answers raises git's error text."""
    result = subprocess.run(['git', *args], capture_output=True, text=True, encoding='utf-8')
    if check and result.returncode not in answers:
        raise ValueError(f'git {" ".join(args)}: {result.stderr.strip()}')
    return result.stdout if check else (result.returncode, result.stdout.strip())


def close(code, start, opening, closing):
    depth = 0
    for index in range(start, len(code)):
        depth += (code[index] == opening) - (code[index] == closing)
        if depth == 0:
            return index + 1
    raise ValueError(f'unbalanced {opening}')


def blank(text):
    """Comments and string contents blanked, char literals emptied; string values by start."""
    code, strings = FD['rust_code'](text)
    chars, values = list(code), {}
    for start, end, value in strings:
        values[start] = value
        chars[start:end] = ['"'] + [c if c == '\n' else ' ' for c in chars[start + 1:end - 1]] + ['"']
    for match in FD['RUST_TOKEN'].finditer(''.join(chars)):
        if match['char']:
            chars[match.start() + 1:match.end() - 1] = ' ' * (match.end() - match.start() - 2)
    return ''.join(chars), values


def parse_predicate(code, values, start, end):
    tokens, pos = [], start
    while code[pos:end].strip():
        match = PRED.match(code, pos)
        if match is None or match.end() > end:
            raise ValueError(f'unparsed cfg predicate: {code[start:end].strip()}')
        tokens.append(('s', values[match.start('string')]) if match['string'] else match[0].strip())
        pos = match.end()
    if tokens[-1:] == [',']:
        tokens.pop()  # The terminal comma that cfg, cfg_attr and cfg! accept.
    def node(i):
        word = tokens[i]
        if word in ('all', 'any', 'not') and tokens[i + 1:i + 2] == ['(']:
            items, i = [], i + 2
            while tokens[i] != ')':
                item, i = node(i)
                items.append(item)
                i += tokens[i] == ','
            return (word, items), i + 1
        if tokens[i + 1:i + 2] == ['=']:
            return ('atom', f'{word}={tokens[i + 2][1]}'), i + 3
        return ('atom', word), i + 1
    try:
        tree, used = node(0)
    except (IndexError, TypeError):
        raise ValueError(f'unparsed cfg predicate: {code[start:end].strip()}') from None
    if used != len(tokens):
        raise ValueError(f'unparsed cfg predicate: {code[start:end].strip()}')
    return tree


def atoms(node):
    return {node[1]} if node[0] == 'atom' else set().union(*map(atoms, node[1]))


def holds(node, env):
    if node[0] == 'atom':
        return env[node[1]]
    results = [holds(item, env) for item in node[1]]
    return all(results) if node[0] == 'all' else any(results) if node[0] == 'any' else not results[0]


def never(node, fixed):
    free = sorted(atoms(node) - fixed.keys())
    return not any(holds(node, {**fixed, **dict(zip(free, bits))})
                   for bits in itertools.product((False, True), repeat=len(free)))


def polarity(node):
    if never(node, {ATOM: False}):
        return 'positive'
    return 'negative' if never(node, {ATOM: True}) else 'mixed'


def test_only(node):
    return node is not None and never(node, {'test': False})


def scope_name(code, start, end):
    item = ITEM.match(code, start, end)
    if item is None:
        return None
    kind = 'macro' if item[1].startswith('macro') else item[1]
    if kind == 'impl':
        rest = code[item.start(1) + 4:end]
        if rest.lstrip().startswith('<'):
            rest = rest.lstrip()
            rest = rest[close(rest, 0, '<', '>'):]
        return kind, ' '.join(re.split(r'\bwhere\b', rest)[0].split())
    if kind == 'use':
        return kind, ' '.join(code[item.end(1):code.find(';', item.end(1))].split())
    return kind, item[2]


def functions(code, tests):
    """Each fn item of code: its name, the offset of fn, its body span and whether a test range holds it.

    The body is the first { group after the name at depth zero of (), [] and
    <>, where the > of -> closes nothing; () and [] groups, and { groups
    inside <>, are skipped whole. An item that reaches ; first has no body.
    macro marks a signature that holds a macro invocation: a name, ! and a
    group, or a name and ! just before the chosen body."""
    found = []
    for m in re.finditer(r'(?<![\w$])fn\s+(?:r#)?(\w+)', code):
        pos, depth = m.end(), 0
        while pos < len(code):
            if code[pos] in '([' or code[pos] == '{' and depth:
                pos = close(code, pos, code[pos], {'(': ')', '[': ']', '{': '}'}[code[pos]])
                continue
            if code[pos] in '{;':
                break
            depth += (code[pos] == '<') - (code[pos] == '>' and code[pos - 1] != '-')
            pos += 1
        if code[pos:pos + 1] == '{':
            found.append({'name': m[1], 'start': m.start(), 'body': pos, 'end': close(code, pos, '{', '}'),
                          'test': any(a <= m.start() < b for a, b in tests),
                          'macro': bool(re.compile(r'\w\s*!\s*(?:[(\[{]|$)').search(code, m.end(), pos))})
    return found


def scanner_reads(out, code, values, line):
    """The .rs files one file reads as source, and its allowlists.

    A read is an include_str! of one string literal naming a .rs file, any
    spacing around its !, or a string literal naming a .rs path with a slash
    outside a #[path] attribute. An include_str! of any other argument is
    recorded by line as unread, so the scanner rule refuses it instead of
    dropping it. An allowlist is keyed by its name, under the name of its
    innermost enclosing function when it has one."""
    reads, out['unread'] = set(), []
    for m in READ.finditer(code):
        if PLAIN_READ.match(code, m.start()):
            value = values[code.index('"', m.start())]
            reads |= {value} if value.endswith('.rs') else set()
        else:
            out['unread'].append(line(m.start()))
    reads |= {v for s, v in values.items() if v.endswith('.rs') and '/' in v and s not in out['paths']
              and re.fullmatch(r'[\w./-]+', v)}
    out['reads'], out['allowlists'], out['ambiguous'], owners = sorted(reads), {}, [], {}
    for m in ALLOWLIST.finditer(code):
        if ALLOW_NAME.search(m[1]):
            depth, parts = 0, ['']
            for c in code[m.end():close(code, m.end() - 1, '[', ']') - 1]:
                depth += (c in '([{') - (c in ')]}')
                parts[-1:] = [parts[-1], ''] if c == ',' and depth == 0 else [parts[-1] + c]
            inner = max((f for f in out['fns'] if f['body'] <= m.start() < f['end']), key=lambda f: f['start'], default=None)
            name = f'{inner["name"]}::{m[1]}' if inner else m[1]
            # Two functions of one name that declare the constant make its key ambiguous.
            other = owners.setdefault(name, (inner and inner['start'], line(m.start())))
            if other[0] != (inner and inner['start']):
                out['ambiguous'].append((other[1], line(m.start()), name))
            out['allowlists'][name] = out['allowlists'].get(name, 0) + sum(1 for part in parts if part.strip())


def analyse(text):
    """Gate sites, test ranges, module declarations and includes of one Rust file."""
    code, values = blank(text)
    starts = [0] + [m.end() for m in re.finditer('\n', code)]
    line = lambda pos: bisect.bisect_right(starts, pos)
    stack = [['file', 'self', False, 0]]
    pending, boundary, pos = [], 0, 0
    out, held = {'sites': [], 'tests': [], 'claimed': set(), 'forms': [], 'paths': set()}, set()
    def chain(frames):
        return [f'{k} {n}' for k, n, _, _ in frames[1:] if k != 'block']
    def site(start, end, cls, pred, tail, later=False):
        # The frames are kept by reference: an inner #![cfg(test)] later in a
        # scope still marks the sites before it.
        test = later or test_only(pred) or any(test_only(p[2]) for p in pending)
        out['sites'].append({'line': line(start), 'end': line(end - 1), 'cls': cls,
                             'tail': '::'.join(tail or ['mod self']), 'test': test, 'frames': list(stack),
                             'literal': text[start:end] == LITERAL})
    def target(end):
        """The identity tail of the item after an outer attribute, and whether
        a later cfg attribute of the same item limits it to test."""
        pos, later = end, False
        while (attr := re.compile(r'\s*#\[').match(code, pos)):
            cfg = re.compile(r'\s*(?:r#)?cfg\s*\(').match(code, attr.end())
            if cfg:
                later |= test_only(parse_predicate(code, values, cfg.end(), close(code, cfg.end() - 1, '(', ')') - 1))
            pos = close(code, attr.end() - 1, '[', ']')
        stop = min([i for i in (code.find('{', pos), code.find(';', pos)) if i >= 0] or [len(code)])
        named = scope_name(code, pos, stop)
        if named:
            return chain(stack) + [f'{named[0]} {named[1]}'], later
        top = stack[-1][0]
        member = re.compile(r'\s*' + VIS + r'(\w+)\s*(:(?!:))?').match(code, pos)
        if top in ('struct', 'enum', 'union', 'variant') and member:
            return chain(stack) + [f'{"field" if member[2] else "variant"} {member[1]}'], later
        macro = re.compile(r'\s*([\w:]+)\s*!').match(code, pos)
        if top not in ('fn', 'block') and macro:
            return chain(stack) + [f'macro {macro[1]}'], later
        segment = code[boundary:end]
        owner = re.findall(r'\bfn\s+(\w+)', segment) if segment.count('(') > segment.count(')') else []
        return chain(stack) + [f'fn {owner[-1]}' for _ in owner[-1:]], later
    while (match := TOKEN.search(code, pos)) is not None:
        token = match[0]
        if token[0] == '#':
            token = '#![' if '!' in token else '#['
            end = close(code, match.end() - 1, '[', ']')
            head = re.compile(r'\s*(?:r#)?(\w+)\s*(\(|=)?').match(code, match.end())  # A raw name counts as its plain one.
            name, pred = (head[1], head[2]) if head else ('', None)
            if name == 'path' and pred == '=':
                literal = re.compile(r'\s*"[^"]*"\s*\]').match(code, head.end())
                quote = head.end() + literal[0].index('"') if literal else None
                out['paths'].add(quote)
                pending.append((match.start(), end, None, ('path', values[quote] if literal else None)))
            elif name in ('cfg', 'cfg_attr') and pred == '(':
                opening = head.end() - 1
                closing = close(code, opening, '(', ')') - 1
                split, depth = closing, 0
                for i in range(opening + 1, closing):
                    depth += (code[i] == '(') - (code[i] == ')')
                    if code[i] == ',' and depth == 0 and name == 'cfg_attr':
                        split = i
                        break
                node = parse_predicate(code, values, opening + 1, split)
                # A cfg_attr that carries path leaves its module's file unresolved.
                unresolved = name == 'cfg_attr' and PATH_ARG.search(code[split:closing])
                if unresolved:  # Its path value names a module file, not a source read.
                    out['paths'].update(s for s in values if split < s < closing)
                pending.append((match.start(), end, node if name == 'cfg' else None, ('cfg_attr', None) if unresolved else None))
                if token == '#![' and name == 'cfg' and test_only(node):
                    stack[-1][2] = True
                if ATOM in atoms(node):
                    out['claimed'].update(s for s in values if opening < s < split)
                    rest = code[split + 1:closing]
                    doc = re.match(r'\s*doc\s*=\s*"', rest)
                    value = values.get(split + 1 + doc.end() - 1, '') if doc else ''
                    cls = (polarity(node) if name == 'cfg' else 'doctest' if 'compile_fail' in value
                           else 'cfg_attr')
                    tail, later = (chain(stack), False) if token == '#![' else target(end)
                    site(match.start(), end, cls, node, tail, later)
            else:
                pending.append((match.start(), end, None, None))
            segment = code[boundary:match.start()]
            if segment.count('(') > segment.count(')'):
                pending.pop()  # A parameter attribute leaves the item header intact.
            pos = end
            continue
        if token[0] == 'c':
            closing = close(code, match.end() - 1, '(', ')')
            node = parse_predicate(code, values, match.end(), closing - 1)
            if ATOM in atoms(node):
                out['claimed'].update(s for s in values if match.end() <= s < closing)
                site(match.start(), closing, 'cfg_macro', None, chain(stack))
            pos = closing
            continue
        start = max([boundary] + [p[1] for p in pending])
        first = pending[0][0] if pending else start
        test = stack[-1][2] or any(test_only(p[2]) for p in pending)
        pos = match.end()
        if token == '{':
            if re.compile(r'\s*' + VIS + r'use\b').match(code, start):
                pos = close(code, match.start(), '{', '}')
                continue
            named = scope_name(code, start, match.start()) or ('block', None)
            if stack[-1][0] == 'enum':
                # An enum body splits into variants at its top-level commas;
                # the comma before a variant's name is always top-level.
                head = code[start:match.start()]
                variant = re.fullmatch(r'\s*(\w+)\s*', head[head.rfind(',') + 1:])
                named = ('variant', variant[1]) if variant else ('block', None)
            stack.append([named[0], named[1], test, first])
        elif token == '}':
            if len(stack) > 1:
                kind, name, test, begin = stack.pop()
                if test:
                    out['tests'].append((begin, match.end()))
        else:
            segment = code[boundary:match.start()]
            if segment.count('(') > segment.count(')') or segment.count('[') > segment.count(']'):
                continue
            if test:
                out['tests'].append((first, match.end()))
            mod = re.compile(r'\s*' + VIS + r'(mod)\s+(?:r#)?(\w+)\s*$').match(code, start, match.start())
            if mod:
                # Every attribute of the item counts before an exact path is chosen:
                # a cfg_attr carrying path, a non-literal or second path, or a
                # block around the item leaves it unresolved.
                marks = [p for p in pending if p[3] is not None]
                held.update([mod.start(1)] + [p[0] for p in marks])
                paths = [p[3][1] for p in marks if p[3][0] == 'path']
                where = line(next((p[0] for p in marks if p[3][0] == 'cfg_attr'), mod.start(1)))
                if len(paths) < len(marks) or len(stack) > 1 or len(paths) > 1 or None in paths:
                    # Unmarked, the item is unresolved only inside a block; when every
                    # enclosing block is an inline module, its module path names it.
                    plain = not marks and all(frame[0] == 'mod' for frame in stack[1:])
                    module = '::'.join([frame[1] for frame in stack[1:]] + [mod[2]]) if plain else None
                    out['forms'].append(('unresolved', module, test, where))
                else:
                    out['forms'].append(('path', paths[0], test, where) if paths else ('mod', mod[2], test, where))
        pending, boundary = [], match.end()
    for found in out['sites']:
        found['test'] = found['test'] or any(f[2] for f in found.pop('frames'))
    for m in re.finditer(INCLUDE, code):
        test = any(a <= m.start() < b for a, b in out['tests'])
        exact = re.compile(r'include!\s*\(\s*"[^"]*"\s*\)').match(code, m.start())
        held.add(m.start())
        out['forms'].append(('include', values[code.index('"', m.start())], test, line(m.start())) if exact
                            else ('unresolved', None, test, line(m.start())))
    for m in INCLUDE_USE.finditer(code):  # An imported include macro is a form no exact rule resolves.
        out['forms'].append(('unresolved', None, False, line(m.start())))
    # Any candidate that no form above holds is an unresolved form.
    for m in CANDIDATE.finditer(code):
        carries = m[1] != 'cfg_attr' or PATH_ARG.search(code[m.start():close(code, code.index('[', m.start()), '[', ']')])
        if carries and m.start() not in held:
            out['forms'].append(('unresolved', None, False, line(m.start())))
    out['fns'] = functions(code, out['tests'])
    scanner_reads(out, code, values, line)
    out['free'] = [(line(s), v) for s, v in values.items()
                   if (v == FEATURE and s not in out['claimed']) or 'CARGO_FEATURE_MAINNET_WRITE' in v]
    return out


def form_rows(tree, unresolved):
    """The module_form rows of a tree that pass validation, by the unresolved
    form (file, line, module path) each declares, and the errors of the others.

    A row holds exactly one of line and module and matches exactly one of the
    unresolved forms; a module row matches only a plain mod item, whose module
    path is set. A form that two rows match enters no lookup."""
    try:
        rows = tomllib.loads(tree.read(DONORS) or '').get('module_form', [])
    except tomllib.TOMLDecodeError:
        return {}, []
    rows = [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []
    checked, errors = [], []
    for row in rows:
        file, by_line = row.get('file'), 'line' in row
        key = f':{row["line"]}' if by_line else f' module {row["module"]}' if 'module' in row else ''
        where = f'{DONORS}: module_form {file}{key}'
        bad, form = [], None
        if by_line == ('module' in row):
            bad.append(f'{where}: needs exactly one of line and module')
        elif not (S(file) and (I(row['line']) if by_line else S(row['module']))
                  and S(row.get('target')) and S(row.get('class'))):
            bad.append(f'{where}: needs a file, a line or module, a target and a class')
        else:
            matches = [found for found in unresolved if found[0] == file
                       and (found[1] == row['line'] if by_line else found[2] == row['module'])]
            if not matches:
                bad.append(f'{where} matches no unresolved module form')
            elif len(matches) > 1 and by_line:
                bad.append(f'{where} matches {len(matches)} unresolved module forms on one line; '
                           'put each form on its own line')
            elif len(matches) > 1:
                lines = ', '.join(str(found[1]) for found in matches)
                bad.append(f'{where} matches unresolved module forms at lines {lines}; declare each by line')
            else:
                form = matches[0]
            bad += [f'{where}: target {row["target"]} is absent'] * (row['target'] not in tree.blobs)
            bad += [f'{where}: class must be test or production'] * (row['class'] not in ('test', 'production'))
        checked.append((row, where, form, bad))
    claimed = [form for _, _, form, _ in checked if form is not None]
    lookup = {}
    for row, where, form, bad in checked:
        if form is not None and claimed.count(form) > 1:
            bad.append(f'{where}: form {form[0]}:{form[1]} is declared twice')
        errors += bad
        if not bad:
            lookup[form] = row
    return lookup, list(dict.fromkeys(errors))


class Tree:
    """One commit, or the working tree when rev is None."""

    def __init__(self, rev=None):
        self.rev, self.texts, self.cache = rev, {}, {}
        if rev is None:
            listed = git('ls-files', '-z', '--cached', '--others', '--exclude-standard').split('\0')
            self.blobs = {path: None for path in listed if path and os.path.isfile(path)}
        else:
            self.blobs = {}
            for entry in git('ls-tree', '-r', '-z', rev).split('\0'):
                if entry:
                    meta, path = entry.split('\t', 1)
                    if meta.split()[1] == 'blob':
                        self.blobs[path] = meta.split()[2]

    def read(self, path):
        if path not in self.blobs:
            return None
        if path not in self.texts:
            self.texts[path] = (pathlib.Path(path).read_text(encoding='utf-8') if self.rev is None
                                else git('cat-file', 'blob', self.blobs[path]))
        return self.texts[path]

    def preload(self, paths):
        """Reads the blobs of paths with one git cat-file --batch."""
        wanted = [p for p in paths if self.rev and p in self.blobs and p not in self.texts]
        batch = subprocess.run(['git', 'cat-file', '--batch'], input=''.join(self.blobs[p] + '\n' for p in wanted).encode(),
                               capture_output=True, check=True).stdout if wanted else b''
        pos = 0
        for path in wanted:
            header = batch.index(b'\n', pos)
            size = int(batch[pos:header].split()[2])
            self.texts[path], pos = batch[header + 1:header + 1 + size].decode(), header + 2 + size

    def grep(self, *patterns):
        args = [arg for pattern in patterns for arg in ('-e', pattern)]
        output = git('grep', '-l', '-I', *(['--untracked'] if self.rev is None else []), *args,
                     *([self.rev] if self.rev else []), '--', '*.rs', answers=(0, 1))  # 1 is no match.
        return sorted(line.split(':', 1)[1] if self.rev else line for line in output.splitlines() if line)

    def analysis(self, path):
        key = self.read(path)  # Equal contents share one analysis across trees.
        if key not in ANALYSES:
            try:
                ANALYSES[key] = analyse(self.read(path))
            except ValueError as error:
                raise ValueError(f'{path}: {error}') from None
        return ANALYSES[key]

    def members(self):
        if 'members' not in self.cache:
            found = {}
            for pattern in tomllib.loads(self.read('Cargo.toml'))['workspace']['members']:
                for path in sorted(self.blobs):
                    if path.endswith('/Cargo.toml') and fnmatch.fnmatchcase(path[:-11], pattern):
                        found[tomllib.loads(self.read(path))['package']['name']] = path[:-11]
            self.cache['members'] = found
        return self.cache['members']

    def crate_of(self, path):
        hits = [(len(d), c, d) for c, d in self.members().items() if path.startswith(d + '/')]
        return max(hits)[1:] if hits else (None, None)

    def routes(self):
        """The test-only files, the unresolved module forms, the declared rows, their
        errors and the files that a production route reaches.

        Roots are each member's targets: lib, main and bin files and build.rs
        are production; top-level tests/, benches/ and examples/ files are
        test. From each reached file, a file-level mod line resolves by Rust's
        default path (beside a mod.rs-like file, under its stem otherwise), a
        file-level #[path] module and a literal include! relative to the file;
        a module_form row stands for an unresolved form. A file is test-only
        when a route reaches it and no production root reaches it through
        routes that are not test-gated."""
        if 'routes' in self.cache:
            return self.cache['routes']
        roots, edges, unresolved = {}, {}, []
        self.preload([p for p in self.blobs if p.endswith(('.rs', 'Cargo.toml'))])
        def root(path, test):
            roots[path] = roots.get(path, test) and test  # A production target keeps its root production.
        for path in self.blobs:
            crate, directory = self.crate_of(path) if path.endswith('.rs') else (None, None)
            parts = path[len(directory) + 1:].split('/') if crate else []
            if crate:  # Every member file's unresolved forms count, reached or not.
                unresolved += [(path, line, module) for kind, module, _, line in self.analysis(path)['forms']
                               if kind == 'unresolved']
            if parts in (['src', 'lib.rs'], ['src', 'main.rs'], ['build.rs']) or parts[:2] == ['src', 'bin'] \
                    and (len(parts) == 3 or parts[3:] == ['main.rs']):
                root(path, False)
            elif parts[:1] in (['tests'], ['benches'], ['examples']) and (len(parts) == 2 or parts[2:] == ['main.rs']):
                root(path, True)
        for crate, directory in self.members().items():
            manifest = tomllib.loads(self.read(directory + '/Cargo.toml'))
            for kind in ('lib', 'bin', 'test', 'bench', 'example'):
                for entry in manifest.get(kind, []) if kind != 'lib' else [manifest.get('lib', {})]:
                    if 'path' in entry:
                        root(posixpath.normpath(f'{directory}/{entry["path"]}'.replace('\\', '/')), kind not in ('lib', 'bin'))
        declared, row_errors = form_rows(self, unresolved)
        queue = [(path, True) for path in roots if path in self.blobs]
        seen = set(queue)
        while queue:
            path, mod_rs = queue.pop()
            here = posixpath.dirname(path) if mod_rs else path[:-3]
            for kind, value, test, line in self.analysis(path)['forms']:
                if kind == 'unresolved':
                    row = declared.get((path, line, value))
                    found = [(row['target'], row.get('class') == 'test', True)] if row else []
                elif kind == 'mod':
                    found = [(f'{here}/{value}.rs', test, False), (f'{here}/{value}/mod.rs', test, True)]
                else:
                    found = [(posixpath.normpath(posixpath.join(posixpath.dirname(path), value.replace('\\', '/'))), test, True)]
                for target, gated, child_rs in found:
                    if target in self.blobs:
                        # Edges join (file, mod.rs mode) nodes: each way of loading a
                        # file resolves its own mod lines.
                        edges.setdefault((path, mod_rs), []).append(((target, child_rs), gated))
                        if (target, child_rs) not in seen:
                            seen.add((target, child_rs))
                            queue.append((target, child_rs))
        reached = {path for path, _ in seen}
        production = [(path, True) for path, test in roots.items() if not test and path in self.blobs]
        closed = set(production)
        while production:
            for node, gated in edges.get(production.pop(), []):
                if not gated and node not in closed:
                    closed.add(node)
                    production.append(node)
        production = {path for path, _ in closed}
        self.cache['routes'] = reached - production, unresolved, declared, row_errors, production
        return self.cache['routes']

    def test_file(self, path):
        return path in self.routes()[0]

    def production(self, path):
        """The code of a file, comments, strings and test items blanked."""
        code = list(blank(self.read(path))[0])
        for start, end in self.analysis(path)['tests']:
            code[start:end] = [c if c == '\n' else ' ' for c in code[start:end]]
        return ''.join(code)

    def sites(self):
        """Every gate site of every member, and the unrecognized uses."""
        if 'sites' in self.cache:
            return self.cache['sites']
        sites, free = [], []
        for crate, directory in self.members().items():
            manifest = tomllib.loads(self.read(directory + '/Cargo.toml'))
            for kind in ('bin', 'test', 'example', 'bench'):
                for entry in manifest.get(kind, []):
                    if FEATURE in entry.get('required-features', []):
                        sites.append({'crate': crate, 'path': directory + '/Cargo.toml', 'line': 0, 'end': 0,
                                      'cls': 'required_features',
                                      'identity': f'{crate}:Cargo.toml::{kind} {entry.get("name")}',
                                      'test': kind != 'bin', 'literal': False})
        for path in self.grep(FEATURE, 'MAINNET_WRITE'):
            crate, directory = self.crate_of(path)
            relative = path[len(directory or '') + 1:]
            if crate is None or not relative.startswith(('src/', 'tests/')):
                continue
            result = self.analysis(path)
            test = self.test_file(path)
            for found in result['sites']:
                sites.append({**found, 'crate': crate, 'path': path, 'test': found['test'] or test,
                              'identity': f'{crate}:{relative[:-3]}::{found["tail"]}'})
            free += [f'{path}:{number}: unrecognized gate {value!r}' for number, value in result['free']]
        self.cache['sites'] = sites, free
        return sites, free


def fields(where, row, spec, errors):
    for key in sorted(row.keys() - spec.keys()):
        errors.append(f'{where}: unknown key {key}')
    for key, (kind, required) in spec.items():
        if key not in row:
            if required:
                errors.append(f'{where}: missing key {key}')
        elif not kind(row[key]):
            errors.append(f'{where}: {key} has the wrong type')


def load(tree, path, spec, errors):
    text = tree.read(path)
    if text is None:
        return None
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        errors.append(f'{path}: {error}')
        return None
    before = len(errors)
    fields(path, data, SPECS[spec], errors)
    for table, (kind, _) in SPECS[spec].items():
        if kind is T:
            for index, row in enumerate(data.get(table, []) if T(data.get(table, [])) else []):
                fields(f'{path}: {table} {row.get("key", row.get("name", index + 1))}', row, SPECS[table], errors)
    if data.get('schema') != 1:
        errors.append(f'{path}: schema must be 1')
    return data if len(errors) == before else None


def spans(texts):
    result = []
    for text in texts:
        match = SPAN.fullmatch(text)
        if match is None or int(match[2]) > int(match[3] or match[2]) or int(match[2]) < 1:
            raise ValueError(f'malformed span {text!r}')
        result.append((match[1], int(match[2]), int(match[3] or match[2])))
    return result


def baseline_spans(base, texts, where, errors):
    """The spans of texts, none when one is malformed, with an error for each span outside its baseline file."""
    try:
        found = spans(texts)
    except ValueError as error:
        errors.append(f'{where}: {error}')
        return []
    for path, first, last in found:
        text = base.read(path)
        if text is None or last > text.count('\n') + (not text.endswith('\n')):
            errors.append(f'{where}: span {path}:{first}-{last} is absent at the baseline')
    return found


def check_tree(tree, errors, baselines={}):
    donors = load(tree, DONORS, 'donors', errors)
    gates = load(tree, GATES, 'gates', errors)
    for name, data in ((DONORS, donors), (GATES, gates)):
        if tree.read(name) is None:
            errors.append(f'{name}: missing')
    if donors is None or gates is None:
        return donors, gates
    if gates['feature'] != FEATURE:
        errors.append(f'{GATES}: feature must be {FEATURE}')
    keys = [row['key'] for row in donors['change']]
    known, landed = set(keys), set(donors['landed'])
    if not SHA.fullmatch(donors['baseline']) or git('cat-file', '-t', donors['baseline'], check=False)[1] != 'commit':
        errors.append(f'{DONORS}: baseline commit {donors["baseline"]} is missing')
        return donors, gates
    if donors['baseline'] not in baselines:
        baselines[donors['baseline']] = Tree(donors['baseline'])
    base = baselines[donors['baseline']]
    for kind, rows in (('change', keys), ('landed', donors['landed']), ('donor', [r['key'] for r in donors.get('donor', [])]),
                       ('scanner', [r['suite'] for r in donors.get('scanner', [])])):
        for key in sorted({k for k in rows if rows.count(k) > 1}):
            errors.append(f'{DONORS}: duplicate {kind} key {key}')
    for key in sorted(landed - known):
        errors.append(f'{DONORS}: unknown landed key {key}')
    for row in donors['change']:
        for key in row['depends']:
            if key not in known:
                errors.append(f'{DONORS}: change {row["key"]}: unknown depends key {key}')
        members = {crate['name'] for crate in gates['crate']}
        for member, count in row.get('doctests_removed', {}).items():
            if member not in members:
                errors.append(f'{DONORS}: change {row["key"]}: doctests_removed names unknown member {member}')
            elif not I(count) or count < 1:
                errors.append(f'{DONORS}: change {row["key"]}: doctests_removed for {member} must be a positive integer')
    for key, depends in sorted((row['key'], row['depends']) for row in donors['change'] if row['key'] in landed):
        for dep in sorted(dep for dep in depends if dep in known and dep not in landed):
            errors.append(f'{DONORS}: landed {key} depends on unlanded {dep}')
    sites, free = tree.sites()
    errors.extend(free)
    unresolved, declared, row_errors = tree.routes()[1:4]
    errors.extend(row_errors)
    for path, number, module in sorted({form for form in unresolved if form not in declared},
                                       key=lambda form: (form[0], form[1], form[2] or '')):
        hint = f' (module = "{module}")' if module else ''
        errors.append(f'{path}:{number}: unresolved module form; declare it with a module_form row{hint}')
    check_donor_rows(tree, donors, known, landed, base, errors)
    measured = {crate: dict.fromkeys(CLASSES, 0) for crate in tree.members()}
    for site in sites:
        measured[site['crate']][site['cls']] += 1
    base_sites = base.sites()[0]
    literals = {crate: sum(1 for s in base_sites if s['crate'] == crate and s['literal']
                           and s['path'].startswith(f'{base.members().get(crate)}/src/')) for crate in BASELINE_LITERALS}
    if literals != BASELINE_LITERALS:
        errors.append(f'{GATES}: baseline literal counts {literals} differ from {BASELINE_LITERALS}')
    covered = set()
    for row in gates.get('owner', []):
        changes = row.get('changes', [row['change']] if 'change' in row else [])
        where = f'{GATES}: owner {",".join(changes)}'
        if ('change' in row) == ('changes' in row) or not changes or set(changes) - known:
            errors.append(f'{where}: needs exactly one of change or changes with known keys')
        if row['treatment'] not in ('migrate', 'retain'):
            errors.append(f'{where}: treatment must be migrate or retain')
        found = baseline_spans(base, row['spans'], where, errors)
        hit = {s['identity'] for path, first, last in found for s in base_sites
               if s['path'] == path and s['line'] <= last and first <= s['end']}
        for path, first, last in found:
            if not any(s['path'] == path and s['line'] <= last and first <= s['end'] for s in base_sites):
                errors.append(f'{where}: span {path}:{first}-{last} covers no baseline gate site')
        covered |= hit
        if row['treatment'] == 'migrate' and set(changes) <= landed:
            kept = {r['identity'] for r in gates.get('retained', [])}
            for site in sites:
                if site['identity'] in hit - kept and not site['test'] and site['cls'] != 'doctest':
                    errors.append(f'{site["path"]}:{site["line"]}: migrated identity {site["identity"]} keeps a gate')
    for row in gates.get('retained', []):
        if row['change'] not in known and not SHA.fullmatch(row['change']):
            errors.append(f'{GATES}: retained {row["identity"]}: unknown change {row["change"]}')
        covered.add(row['identity'])
    for row in [*gates.get('ungated', []), *gates.get('moved', [])]:
        if row['change'] not in known:
            errors.append(f'{GATES}: {row.get("identity", row.get("from"))}: unknown change {row["change"]}')
    for row in gates.get('moved', []):
        covered.add(row['to'])
    recorded = {row['name']: row for row in gates['crate']}
    for crate in sorted(measured.keys() | recorded.keys()):
        row = recorded.get(crate)
        unassigned = sum(1 for s in sites if s['crate'] == crate and not s['test'] and s['cls'] != 'doctest'
                         and s['identity'] not in covered)
        counts = {**measured.get(crate, dict.fromkeys(CLASSES, 0)), 'unassigned': unassigned}
        actual = {key: row[key] for key in counts} if row else None
        if actual != counts:  # A departed member keeps an all-zero row.
            errors.append(f'{GATES}: crate {crate}: recorded {actual} differ from measured {counts}')
        if CLOSURE in landed and unassigned:
            errors.append(f'{GATES}: crate {crate}: {unassigned} unassigned sites remain after {CLOSURE}')
    return donors, gates


def lexed(code):
    """The tokens of code, each led by a NUL and the last closed by one, and the
    source offset of each token by the offset of its leading NUL."""
    if code not in LEXED:
        words, where, at = [(m[0].removeprefix('r#'), m.start()) for m in LEX.finditer(code)], {}, 0
        for word, start in words:
            where[at], at = start, at + len(word) + 1
        LEXED[code] = '\0' + ''.join(word + '\0' for word, _ in words), where
    return LEXED[code]


def find(pattern, code, start=0):
    """The source offset and the lexed end of the first token run of code at or
    after lexed offset start that spells the tokens of pattern, or None."""
    joined, where = lexed(code)
    needle = lexed(pattern)[0]
    at = joined.find(needle, start)
    return None if at < 0 else (where[at], at + len(needle) - 1)


def check_donor_rows(tree, donors, known, landed, base, errors):
    """B5: the donor rows of a tree, and C7: its scanner rows."""
    claimed, ranges = {}, []
    for row in donors.get('donor', []):
        where = f'{DONORS}: donor {row["key"]}'
        for name in ('owner', 'deletes'):
            if row[name] not in known:
                errors.append(f'{where}: unknown {name} key {row[name]}')
        if row['kind'] not in ('remove', 'retain'):
            errors.append(f'{where}: kind must be remove or retain')
        if row['kind'] == 'retain' and not all(name in row for name in ('reason', 'retain', 'delegates_to')):
            errors.append(f'{where}: a retain row needs reason, retain and delegates_to')
        if 'pending_expansion' in row and row['owner'] in landed:
            errors.append(f'{where}: pending_expansion after its owner landed')
        patterns = row.get('absent', []) + [row.get('single', '')] + sum(row.get('sequences', []), [])
        for pattern in patterns:  # Read by the source lexer: a // inside a string literal is no comment.
            if FD['rust_code'](pattern)[0] != pattern:
                errors.append(f'{where}: pattern {pattern!r} holds a comment')
            if any(word[0].isdigit() for word in LEX.findall(blank(pattern)[0])):
                errors.append(f'{where}: pattern {pattern!r} holds a numeric literal')
        for symbol in row['symbols']:
            if claimed.setdefault(symbol, row['key']) != row['key']:
                errors.append(f'{where}: symbol {symbol} is reserved by {claimed[symbol]}')
        for path, first, last in baseline_spans(base, row['spans'], where, errors):
            for other, path2, first2, last2 in ranges:
                if other != row['key'] and path2 == path and first <= last2 and first2 <= last:
                    errors.append(f'{where}: span {path}:{first}-{last} overlaps donor {other}')
            ranges.append((row['key'], path, first, last))
        check_donor(tree, row, landed, where, errors)
    check_scanners(tree, donors, errors)


def in_scope(path, scope):
    return path.endswith('.rs') and any(path == s or path.startswith(s.rstrip('/') + '/') for s in scope)


def check_donor(tree, row, landed, where, errors):
    """The closure checks of one donor row once its deleting change or its owner landed."""
    scope = row['scope'] or sorted(tree.members().values())
    removal = row['kind'] == 'remove' and row['deletes'] in landed
    if not removal and row['owner'] not in landed:
        return
    # Every file a production route reaches, #[path] targets outside src/ included.
    files = [(path, tree.production(path)) for path in sorted(tree.routes()[4]) if in_scope(path, scope)]
    if removal:
        for path, code in files:
            for pattern in row.get('absent', []):
                if (found := find(pattern, code)):
                    errors.append(f'{where}: {pattern} remains at {path}:{code.count(chr(10), 0, found[0]) + 1}')
    if row['owner'] not in landed:
        return
    if 'single' in row:
        count = sum(definitions(code, row['single']) for _, code in files)
        if count != 1:
            errors.append(f'{where}: single {row["single"]} has {count} production definitions')
    adapters, found = {spec.split()[-1] for spec in row.get('retain', [])}, set()
    for path, code in files:
        fns = tree.analysis(path)['fns']
        for fn in fns:
            # The body block from its opening brace, nested fn items blanked.
            body = list(code[fn['body']:fn['end']])
            for inner in (f for f in fns if fn['body'] < f['start'] and f['end'] <= fn['end']):
                body[inner['start'] - fn['body']:inner['end'] - fn['body']] = ' ' * (inner['end'] - inner['start'])
            body = ''.join(body)
            if fn['test']:
                continue
            if fn['macro'] and (fn['name'] in adapters or row.get('sequences')):
                errors.append(f'{where}: {path} fn {fn["name"]}: macro in a function signature')
                found.add(fn['name'])
                continue
            if fn['name'] in adapters:
                found.add(fn['name'])
                if not find(row['delegates_to'], body):
                    errors.append(f'{where}: adapter {fn["name"]} at {path} does not reference {row["delegates_to"]}')
            for sequence in row.get('sequences', []) if fn['name'] != row.get('single') else []:
                if holds_sequence(sequence, body):
                    errors.append(f'{where}: {path} fn {fn["name"]} holds the sequence {" -> ".join(sequence)}')
    for name in sorted(adapters - found):
        errors.append(f'{where}: retained adapter {name} is missing')


def definitions(code, name):
    """The number of items of code that define name, by the tokens of each item form."""
    count = 0
    for kind in DEFINES:
        pos = 0
        while (found := find(f'{kind} {name}', code, pos)):
            count, pos = count + 1, found[1]
    return count


def holds_sequence(sequence, body):
    """Whether the tokens of body spell every name of sequence in order."""
    pos = 0
    for name in sequence:
        if (found := find(name, body, pos)) is None:
            return False
        pos = found[1]
    return True


def measured_scanners(tree):
    """C7: every member src/ or tests/ file that reads Rust source, and every unresolved read."""
    found, unread = {}, []
    for path in sorted(tree.blobs):
        crate, directory = tree.crate_of(path) if path.endswith('.rs') else (None, None)
        if crate and path[len(directory) + 1:].startswith(('src/', 'tests/')):
            result = tree.analysis(path)
            unread += [f'{path}:{number}: unresolved source read; include_str! needs one string literal'
                       for number in result['unread']]
            unread += [f'{path}:{first} and {path}:{second}: ambiguous allowlist {name}; two functions of one name declare it'
                       for first, second, name in result['ambiguous'] if result['reads']]
            if result['reads']:
                found[path] = {'suite': path, 'reads': result['reads'], 'allowlists': result['allowlists']}
    return found, unread


def check_scanners(tree, donors, errors):
    found, unread = measured_scanners(tree)
    errors.extend(unread)
    rows = {row['suite']: row for row in donors.get('scanner', [])}
    for suite in sorted(found.keys() - rows.keys()):
        errors.append(f'{DONORS}: scanner {suite} has no row')
    for suite in sorted(rows.keys() - found.keys()):
        errors.append(f'{DONORS}: scanner row {suite} names no scanner')
    for suite in sorted(found.keys() & rows.keys()):
        if sorted(rows[suite]['reads']) != found[suite]['reads']:
            errors.append(f'{DONORS}: scanner {suite}: reads differ from the measured {found[suite]["reads"]}')
        if rows[suite]['allowlists'] != found[suite]['allowlists']:
            errors.append(f'{DONORS}: scanner {suite}: allowlists differ from the measured {found[suite]["allowlists"]}')


def flat(value):
    """The strings of a donor row field in order, each list led by its length."""
    return [value] if S(value) else [len(value), *itertools.chain.from_iterable(map(flat, value))]


def row_renames(old, new):
    """The (scoped, old, new) paths of scope and names by which two donor rows differ; ValueError for any other difference."""
    if old.keys() != new.keys():
        raise ValueError('a field appears or disappears')
    pairs = set()
    for field in sorted(new):
        if old[field] == new[field]:
            continue
        if field not in RENAMED:
            raise ValueError(f'{field} differs')
        for before, after in zip(flat(old[field]), flat(new[field])):
            if I(before):
                if before != after:
                    raise ValueError(f'a list of {field} has {after} entries, not {before}')
                continue
            words, others = ([text] if field == 'scope' else lexed(text)[0].split('\0') for text in (before, after))
            if len(words) != len(others):
                raise ValueError(f'{before!r} and {after!r} differ in their token count')
            pairs.update((field == 'scope', *pair) for pair in zip(words, others) if pair[0] != pair[1])
    return pairs


def exists(tree, name):
    """Whether the production code of tree defines the identifier name."""
    return name.isidentifier() and any(name in tree.read(path) and definitions(tree.production(path), name)
                                       for path in tree.routes()[4])


def rename_faults(parent, child, changed):
    """Why each changed donor row, (old, new) by key, is more than a rename; a mere rename has no entry."""
    renames, faults = {}, {}
    for key, (old, new) in changed.items():
        try:
            renames[key] = row_renames(old, new)
        except ValueError as error:
            faults[key] = str(error)
    moved = git('diff', '-M', '-l0', '--name-status', '--diff-filter=R', '-z', parent.rev, *filter(None, [child.rev])).split('\0')
    moved = dict(zip(moved[1::3], moved[2::3]))
    every = set().union(*renames.values())
    for key, scoped, old, new in sorted((key, *pair) for key, pairs in renames.items() for pair in pairs):
        if sum(scoped == s and (old == a or new == b) for s, a, b in every) > 1:
            faults.setdefault(key, f'{old} -> {new} is not one to one')
        if scoped and {moved.get(path) == new.rstrip('/') + path[len(old.rstrip('/')):]
                       for path in parent.blobs if in_scope(path, [old])} != {True}:
            faults.setdefault(key, f'git finds no rename of {old} to {new}')
        for name, side, tree, other in () if scoped else ((old, 'parent', parent, child), (new, 'child', child, parent)):
            if not exists(tree, name):
                faults.setdefault(key, f'the {side} does not define {name}')
            elif exists(other, name):
                faults.setdefault(key, f'{name} is defined on both sides')
    return faults


def check_donor_pair(parent, child, old_donors, donors, changes, errors):
    """B6: donor rows are never deleted, change only with their owner or deletion, and after it only by a rename; no allowlist grows."""
    old, rows = ({row['key']: row for row in data.get('donor', [])} for data in (old_donors, donors))
    closed = {}
    # The pair that adds the first donor rows initializes them; after it, an added row is a change too.
    for key in sorted(old.keys() | (rows.keys() if old else set())):
        row, verb = old.get(key, rows.get(key)), 'changed' if key in old else 'added'
        if key not in rows:
            errors.append(f'pair: donor row {key} removed')
        elif rows[key] != old.get(key):
            if row['deletes'] in old_donors['landed']:
                closed[key] = old.get(key, {}), rows[key]
            elif row['owner'] not in changes and row['deletes'] not in changes:
                errors.append(f'pair: donor row {key} {verb} without landing its owner or deletion')
    for key, fault in rename_faults(parent, child, closed).items():
        errors.append(f'pair: donor row {key} changed after its deletion landed: {fault}')
    old_scan = measured_scanners(parent)[0]
    for suite, row in measured_scanners(child)[0].items():
        before = old_scan.get(suite, {}).get('allowlists', {})  # A suite the parent lacks starts empty.
        for name, count in row['allowlists'].items():
            if count > before.get(name, 0):
                errors.append(f'pair: {suite} allowlist {name} rose to {count}')


def gated(sites):
    counts = {}
    for site in sites:
        if site['cls'] != 'doctest':
            counts[(site['crate'], site['identity'])] = counts.get((site['crate'], site['identity']), 0) + 1
    return counts


def check_pair(parent, child, errors):
    before = len(errors)
    donors, gates = check_tree(child, errors)
    if donors is None or gates is None:
        return
    quiet = []
    old_donors = load(parent, DONORS, 'donors', quiet) if parent.read(DONORS) else None
    old_gates = load(parent, GATES, 'gates', quiet) if parent.read(GATES) else None
    if quiet or (parent.read(DONORS) is None) != (parent.read(GATES) is None):
        errors.append(f'{parent.rev}: the parent inventory does not load')
        return
    added = [key for key in donors['landed'] if key not in (old_donors or {}).get('landed', [])]
    changes = set(added)
    if old_donors:
        if (old_donors['schema'], old_donors['baseline']) != (donors['schema'], donors['baseline']) \
                or old_gates['schema'] != gates['schema']:
            errors.append('pair: schema or baseline changed')
        for key in old_donors['landed']:
            if key not in donors['landed']:
                errors.append(f'pair: landed lost {key}')
        for key in sorted({r['key'] for r in old_donors['change']} - {r['key'] for r in donors['change']}):
            errors.append(f'pair: change row {key} removed')
        check_donor_pair(parent, child, old_donors, donors, changes, errors)
    old_gates = old_gates or {}
    for table in ('ungated', 'moved'):
        old, new = old_gates.get(table, []), gates.get(table, [])
        if new[:len(old)] != old:
            errors.append(f'pair: {table} is not append-only')
    old_sites, new_sites = parent.sites()[0], child.sites()[0]
    for crate in sorted(child.members()):
        for cls in RATCHET:
            was = sum(1 for s in old_sites if s['crate'] == crate and s['cls'] == cls)
            now = sum(1 for s in new_sites if s['crate'] == crate and s['cls'] == cls)
            if now > was:
                errors.append(f'R2: {crate} {cls} rose from {was} to {now}')
    old_rows = {r['name']: r['unassigned'] for r in old_gates.get('crate', [])}
    for row in gates['crate']:
        if row['unassigned'] > old_rows.get(row['name'], row['unassigned']):
            errors.append(f'pair: {row["name"]} unassigned rose to {row["unassigned"]}')
    was, now = gated(old_sites), gated(new_sites)
    ungated = {(r['crate'], r['identity']) for r in gates.get('ungated', [])}
    new_moves = gates.get('moved', [])[len(old_gates.get('moved', [])):]
    moved = {(r['crate'], r['from']) for r in gates.get('moved', [])}
    movable = set(was)
    for row in new_moves:
        if not (row['from'].startswith(row['crate'] + ':') and row['to'].startswith(row['crate'] + ':')):
            errors.append(f'R3: moved {row["from"]} -> {row["to"]} crosses crates')
        if (row['crate'], row['from']) not in movable:
            errors.append(f'R3: moved {row["from"]} was not gated')
        movable.add((row['crate'], row['to']))
    for key in sorted(was.keys() - now.keys()):
        if key not in ungated and key not in moved:
            errors.append(f'R3: {key[1]} lost its gates without an ungated row')
    for site in new_sites:
        if site['cls'] != 'doctest' and any(site['crate'] == c and (site['identity'] == i or site['identity'].startswith(i + '::'))
                                            for c, i in ungated):
            errors.append(f'R4: {site["path"]}:{site["line"]}: gate on ungated identity {site["identity"]}')
    retained = [r for r in gates.get('retained', []) if r not in old_gates.get('retained', [])]
    justified = {(r['crate'], r['identity']) for r in retained if r['change'] in changes}
    justified |= {(r['crate'], r['to']) for r in new_moves}
    for key in sorted(now.keys() - was.keys()):
        if key not in justified:
            errors.append(f'R5: {key[1]} is newly gated without a retained row of {", ".join(added) or None}')
    # R6: a member's doctest count falls only by the number that the changes
    # the pair lands declare in doctests_removed.
    declared = {}
    for row in donors['change']:
        for member, count in row.get('doctests_removed', {}).items() if row['key'] in added else ():
            declared[member] = declared.get(member, 0) + count
    commit = child.rev or 'the working tree'
    for crate in sorted(parent.members().keys() | child.members().keys() | declared.keys()):
        was = sum(1 for s in old_sites if s['crate'] == crate and s['cls'] == 'doctest')
        now = sum(1 for s in new_sites if s['crate'] == crate and s['cls'] == 'doctest')
        if was > now and crate not in declared:
            errors.append(f'R6: {crate} doctest count fell from {was} to {now} in {commit}; '
                          'the commit declares no doctests_removed for it')
        elif was > now and declared[crate] != was - now:
            errors.append(f'R6: {crate} doctest count fell from {was} to {now} in {commit}; '
                          f'the commit declares {declared[crate]}')
        elif was <= now and crate in declared:
            errors.append(f'R6: {crate} doctest count went from {was} to {now} in {commit}; '
                          f'the commit declares {declared[crate]} removed')
    if len(errors) > before:
        errors.insert(before, f'pair {parent.rev} -> {child.rev or "working tree"}:')


def first_parent(base, head):
    commits = git('rev-list', '--first-parent', '--reverse', f'{base}..{head}').split()
    return list(zip([base] + commits, commits))


def landed(rev):
    """The landed key set; layout and order do not change revision comparisons."""
    text = git('show', f'{rev}:{DONORS}', check=False)
    if text[0]:
        return set()
    try:
        value = tomllib.loads(text[1]).get('landed', [])
    except tomllib.TOMLDecodeError:
        raise ValueError(f'{rev}: {DONORS} does not parse') from None
    return set(value) if L(value) else set()


def main(argv):
    errors, env = [], os.environ
    try:
        if argv[1:] == ['tree']:
            check_tree(Tree(), errors)
        elif argv[1:2] == ['base'] and len(argv) == 3:
            base = git('merge-base', argv[2], 'HEAD').strip()
            pairs = [(Tree(a), Tree(b)) for a, b in first_parent(base, 'HEAD')]
            if git('status', '--porcelain').strip():
                pairs.append((Tree('HEAD'), Tree()))
            for parent, child in pairs:
                check_pair(parent, child, errors)
            if not pairs:
                check_tree(Tree(), errors)
        elif argv[1:] == ['event']:
            pairs = []
            if env.get('EVENT_NAME') == 'pull_request' and env.get('BASE_REF') == 'next':
                pairs = [('HEAD^1', 'HEAD')]
                base = git('merge-base', env['BASE_SHA'], env['HEAD_SHA']).strip()
                if landed(base) != landed(env['HEAD_SHA']):
                    pairs += first_parent(base, env['HEAD_SHA'])
            elif (env.get('EVENT_NAME') == 'push' and env.get('REF') == 'refs/heads/next'
                  and env.get('FORCED') == 'false' and env.get('BEFORE_SHA', ZERO) != ZERO):
                pairs = first_parent(env['BEFORE_SHA'], env['AFTER_SHA'])
            for parent, child in pairs:
                check_pair(Tree(git('rev-parse', parent).strip()), Tree(git('rev-parse', child).strip()), errors)
            if not pairs:
                check_tree(Tree(), errors)
        else:
            print(__doc__.split('\n\n')[1], file=sys.stderr)
            return 2
    except (ValueError, OSError, KeyError) as error:
        errors.append(f'error: {error}')
    for error in errors:
        print(error, file=sys.stderr)
    if not errors:
        print('consolidation inventory holds')
    return int(bool(errors))


if __name__ == '__main__':
    sys.exit(main(sys.argv))

#!/usr/bin/env python3
"""Check test serial keys per binary: keyring > mainnet_clock > default.

Every test body naming the ClassicRun token holds mainnet_clock. Comments,
literals and non-test helpers create no such obligation. Other keys must have
a consistent order within each binary. Module, path and include edges retain
the owning binary, including inline tests and macro-generated functions.
"""

import argparse
import pathlib
import re
import runpy
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
RUST = runpy.run_path(str(HERE / 'check-consolidation.py'))
ORDER = ('keyring', 'mainnet_clock', 'default')
MINT_PATH = 'crates/stellar-agent-network/src/policy_state/approvals/mint_tests.rs'
MINT_NAMES = {'mint_caps_at_the_record_execution_expiry', 'consent_keeps_waiting_until_first_mint'}
TOKEN = re.compile(r'"[^"]*"|\' +\'|(?:r#)?[A-Za-z_]\w*|::|\S')


def parse(text):
    code, strings = RUST['blank'](text)
    tokens = [(m[0].removeprefix('r#'), m.start()) for m in TOKEN.finditer(code)]
    pairs, stack = {}, []
    for i, (word, _) in enumerate(tokens):
        if word in ('(', '[', '{'):
            stack.append(i)
        elif word in (')', ']', '}'):
            if not stack or tokens[stack[-1]][0] != {')': '(', ']': '[', '}': '{'}[word]:
                raise ValueError('unbalanced Rust group')
            pairs[stack.pop()] = i
    if stack:
        raise ValueError('unclosed Rust group')
    return tokens, pairs, strings


def attributes(tokens):
    words = [word for word, _ in tokens]
    keys, test = [], False
    for i, word in enumerate(words):
        # Test paths and comma-prefixed test tokens conservatively mark tests,
        # including test inside cfg(all(..., test)); plain cfg(test) does not.
        if word == 'test' and (i == 0 or words[i - 1] in ('::', ',')):
            test = True
        serial_path = i == 0 or words[i - 1] == ',' or (
            i >= 2 and words[i - 2:i] == ['serial_test', '::'])
        if word == 'serial' and serial_path:
            if words[i + 1:i + 2] == ['(']:
                end = words.index(')', i + 2)
                keys.extend([word for word in words[i + 2:end] if word != ','] or ['default'])
            else:
                keys.append('default')
    return test, keys


def inspect(path, text):
    tokens, pairs, strings = parse(text)
    tests, edges = [], []

    def walk(first, last, modules=()):
        pending, i = [], first
        while i < last:
            word, offset = tokens[i]
            if word == '#' and i + 1 < last and tokens[i + 1][0] == '[':
                end = pairs[i + 1]
                pending.append(tokens[i + 2:end])
                i = end + 1
                continue
            if word == 'fn':
                j = i + 1 + (tokens[i + 1][0] == '$')
                name = tokens[j][0]
                j += 1
                while j < last and tokens[j][0] not in ('{', ';'):
                    j = pairs.get(j, j) + 1
                if j < last and tokens[j][0] == '{':
                    is_test = False
                    keys = []
                    for attr in pending:
                        marked, held = attributes(attr)
                        is_test |= marked
                        keys.extend(held)
                    if is_test:
                        body = {w for w, _ in tokens[j + 1:pairs[j]]}
                        tests.append((name, text.count('\n', 0, offset) + 1, keys, body))
                    i = pairs[j] + 1
                else:
                    i = j + 1
                pending = []
                continue
            if word == 'mod' and i + 2 < last:
                name, tail = tokens[i + 1][0], tokens[i + 2][0]
                if tail == '{':
                    walk(i + 3, pairs[i + 2], modules + (name,))
                    i = pairs[i + 2] + 1
                elif tail == ';':
                    literal = next((strings.get(off) for attr in pending
                                    if attr and attr[0][0] == 'path' for w, off in attr if w.startswith('"')), None)
                    edges.append(('path' if literal is not None else 'mod', literal or name, modules))
                    i += 3
                else:
                    i += 1
                pending = []
                continue
            if word == 'include' and i + 3 < last and tokens[i + 1][0] == '!':
                literal = strings.get(tokens[i + 3][1])
                if literal is not None:
                    edges.append(('include', literal, ()))
            if word == 'pub' and i + 1 < last and tokens[i + 1][0] == '(':
                i = pairs[i + 1] + 1
                continue
            if word in ('{', '(', '['):
                walk(i + 1, pairs[i], modules)
                i = pairs[i] + 1
                pending = []
            else:
                if word in (';', '}'):
                    pending = []
                i += 1
    walk(0, len(tokens))
    return tests, edges


def roots(root):
    found = set()
    for manifest in [root / 'Cargo.toml', *sorted((root / 'crates').glob('*/Cargo.toml'))]:
        if not manifest.exists():
            continue
        directory = manifest.parent
        doc = tomllib.loads(manifest.read_text(encoding='utf-8'))
        for pattern in ('src/lib.rs', 'src/main.rs', 'src/bin/*.rs', 'src/bin/*/main.rs',
                        'tests/*.rs', 'tests/*/main.rs', 'examples/*.rs', 'examples/*/main.rs'):
            found.update(directory.glob(pattern))
        for kind in ('lib', 'bin', 'test', 'example', 'bench'):
            for entry in [doc.get(kind, {})] if kind == 'lib' else doc.get(kind, []):
                if 'path' in entry:
                    found.add(directory / entry['path'])
    return found


def check(root):
    root = root.resolve()
    parsed, errors, reached = {}, [], set()
    all_files = {p for prefix in ('crates', 'tests', 'examples') for p in (root / prefix).rglob('*.rs')}
    binaries = roots(root)
    for binary in [*sorted(binaries), *sorted(all_files - binaries)]:
        # Reached modules already belong to their roots; otherwise inspect them independently.
        if binary in reached and binary not in binaries:
            continue
        graph = {ORDER[i]: {ORDER[i + 1]} for i in range(len(ORDER) - 1)}
        queue, seen = [(binary, binary.parent)], set()
        while queue:
            path, module_dir = queue.pop()
            path = path.resolve()
            if (path, module_dir) in seen or not path.is_file():
                continue
            seen.add((path, module_dir))
            reached.add(path)
            relative = path.relative_to(root).as_posix()
            if path not in parsed:
                parsed[path] = inspect(relative, path.read_text(encoding='utf-8'))
            tests, edges = parsed[path]
            for name, line, keys, body in tests:
                needs_clock = 'ClassicRun' in body or relative == MINT_PATH and name in MINT_NAMES
                if needs_clock and 'mainnet_clock' not in keys:
                    errors.append(f'{relative}:{line}: {name} requires mainnet_clock')
                for a, b in zip(keys, keys[1:]):
                    graph.setdefault(a, set()).add(b)
                known = [ORDER.index(key) for key in keys if key in ORDER]
                if known != sorted(known):
                    errors.append(f'{relative}:{line}: serial keys must follow keyring > mainnet_clock > default')
            for kind, value, modules in edges:
                if kind == 'mod':
                    here = module_dir.joinpath(*modules)
                    queue.extend([(here / (value + '.rs'), here / value),
                                  (here / value / 'mod.rs', here / value)])
                else:
                    target = path.parent.joinpath(*modules, value).resolve()
                    queue.append((target, target.parent))
        def cycle(key, active, done):
            if key in active:
                return True
            if key in done:
                return False
            active.add(key)
            if any(cycle(other, active, done) for other in graph.get(key, ())):
                return True
            active.remove(key)
            done.add(key)
            return False
        if any(cycle(key, set(), set()) for key in graph):
            errors.append(f'{binary.relative_to(root).as_posix()}: contradictory serial key order in test binary')
    return sorted(set(errors))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=pathlib.Path, default=HERE.parents[1])
    args = parser.parse_args()
    errors = check(args.root)
    mint_path = args.root / MINT_PATH
    if not mint_path.is_file():
        errors.append(f'{MINT_PATH}: required mint test file is missing')
    else:
        tests, _ = inspect(MINT_PATH, mint_path.read_text(encoding='utf-8'))
        names = {name for name, _, _, _ in tests}
        for name in sorted(MINT_NAMES - names):
            errors.append(f'{MINT_PATH}: required mint test {name} is missing')
    print('\n'.join(errors) if errors else 'serial order checks passed')
    return bool(errors)


if __name__ == '__main__':
    raise SystemExit(main())

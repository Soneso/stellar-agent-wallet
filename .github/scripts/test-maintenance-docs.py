#!/usr/bin/env python3
"""Check operational documentation anchors."""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
PREREQUISITES = (r'mainnet write context', r'verified policy', r'enablement record',
                 r'explicit profiles directory', r'build support', r'halt', r'freshness')
CHECKS = {
    'skills/stellar-agent-wallet/references/troubleshooting.md': (
        r'detail sub-code', r'`profile rotate-audit-key` reports `internal\.unexpected_state`',
        r'`approve serve`.*?non-draining `approve --id` report `audit\.chain_key_unavailable`',
        r'drains the outbox.*?`approve --id` queues'),
    'docs/maintainers/building.md': (
        r'failed or uncertain classification attempts measurement',
        r'failed classifier.*?fails.*?`coverage`.*?`changes`.*?did not succeed',
        r'Outside documentation-only mode, missing or malformed `rust_inputs` runs the fourteen jobs\.',
        r'In the no-Rust class, the aggregate requires those fourteen jobs to skip and every other job, '
        r'including `docs-tests`, to succeed\.',
        r'The `windows-storage` job uses `check-test-results\.py` for identity,\s+'
        r'audit-log, persistence, and MPP\. The `windows-libraries` job uses it for\s+'
        r'smart-account and the MCP rule tools\. `windows-storage` checks the DPAPI\s+'
        r'command with grep\. `windows-console` checks four console commands with grep and test, two per\s+'
        r'feature state\. Each compile step precedes its timed execution and result\s+'
        r'check in the same job\.',
        r'`windows-storage` tests the audit-log.*?`windows-libraries` runs the smart-account.*?'
        r'`windows-console` tests the MCP console events',
        r'eight prebuilds and eleven timed commands: storage four and\s+five, libraries two and two, '
        r'console two and four',
        r'Each measurement runs instrumented nextest over the whole workspace selection,\s+unpartitioned',
        r'report is a summary export',
        r'Branch protection requires `coverage` on `main` only'),
    'docs/maintainers/releasing.md': (
        r'runs instrumented nextest over the whole workspace,\s+unpartitioned under the CI profile',
        r'Branch protection requires `coverage` on `main` only'),
    'docs/mcp.md': PREREQUISITES,
    'skills/stellar-agent-wallet/references/mcp-tools.md': PREREQUISITES,
    'crates/stellar-agent-mcp/src/tools/transaction_status.rs': PREREQUISITES,
    'crates/stellar-agent-approval-remote/Cargo.toml': (
        r'explicit `ring`.*?`rustls` and `tokio-rustls`',
        r'`rustls-pki-types` supplies certificate and key types'),
    'README.md': (r'reviewing changes', r'handling review feedback', r'your own approval before publication'),
    'changelog.d/maintenance-validation-and-tooling.fixed.md': (
        r'nested criteria.*?count overflow', r'Repeated rejection.*?tombstone and expiry',
        r'Invalid profile passphrases.*?no direct-store side effects',
        r'SEP-7 amounts receive complete input validation\.', r'Extreme deadlines refuse',
        r'Audit codes, prerequisites', r'polling versus.*?durable-recording deadlines'),
}

NEGATIVE_CASES = {
    'docs/maintainers/building.md': (
        ('fallback twelve jobs', 'runs the fourteen jobs.', 'runs the twelve jobs.'),
        ('fallback thirteen jobs', 'runs the fourteen jobs.', 'runs the thirteen jobs.'),
        ('aggregate twelve jobs', 'requires those fourteen jobs', 'requires those twelve jobs'),
        ('aggregate thirteen jobs', 'requires those fourteen jobs', 'requires those thirteen jobs'),
        ('console guard owner', '`windows-console` checks four console commands',
         '`windows-storage` checks four console commands')),
}


def section(path, text):
    if path.endswith('transaction_status.rs'):
        text = text[text.index('//! On mainnet the lookup reconciles'):]
        text = text[:text.index('//!\n')]
    if path.endswith('troubleshooting.md'):
        return next(line for line in text.splitlines() if line.startswith('| `audit.writer_locked`'))
    if path in ('docs/mcp.md', 'skills/stellar-agent-wallet/references/mcp-tools.md'):
        return next(line for line in text.splitlines() if line.startswith('| `stellar_transaction_status`'))
    return text.replace('//! ', '').replace('# ', '')


def missing(text, patterns):
    return [pattern for pattern in patterns if not re.search(pattern, text, re.S)]


def main():
    for path, patterns in CHECKS.items():
        text = section(path, (ROOT / path).read_text())
        assert not missing(text, patterns), f'{path}: missing {missing(text, patterns)}'
        print(f'ok {path}: {len(patterns)} anchors')
        for name, old, new in NEGATIVE_CASES.get(path, ()):
            assert text.count(old) == 1, f'{path}: {name}: mutation target differs'
            assert missing(text.replace(old, new), patterns), f'{path}: {name}: mutant accepted'
            print(f'ok {path}: rejects {name}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

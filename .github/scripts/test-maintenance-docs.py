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
        r'failed classifier.*?fails.*?`coverage`.*?`changes`.*?did not succeed'),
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
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

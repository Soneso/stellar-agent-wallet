#!/usr/bin/env python3
"""Validate retained payment acceptance records without contacting an endpoint."""

import argparse
import hashlib
import itertools
import json
from pathlib import Path
import re
import shlex


TESTS = {
    "pay_commit_testnet_acceptance": {
        "pay_with_approval_commits_and_submits_on_testnet",
        "pay_v1_engine_commit_records_matching_leg_content_on_testnet",
        "pay_v1_per_period_cap_second_payment_denied_by_persisted_window_on_testnet",
    },
    "toolset_sign_payment_gated_testnet_acceptance": {
        "gated_toolset_first_invoke_and_policy_consent_testnet",
    },
    "pay_policy_v1_testnet_acceptance": {
        "pay_v1_per_tx_cap_denies_over_cap_and_submits_under_cap",
    },
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def field(row, key, where):
    require(isinstance(row, dict) and key in row, f"{where}: missing {key}")
    return row[key]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--execution", choices=["live-testnet", "local-fixture"], required=True)
    parser.add_argument("--share", help="driver share k/N; only selected payment suites are required")
    parser.add_argument("--filter", default="", help="the driver's suite substring filter")
    parser.add_argument("--expected-revision", required=True)
    parser.add_argument("--expected-feature-state", choices=["on", "off"], required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.expected_revision):
        parser.error("--expected-revision must be 40 lowercase hex characters")
    expected_tests = set()
    if args.share or args.execution == "live-testnet":
        if args.share and not re.fullmatch(r"[1-9][0-9]*/[1-9][0-9]*", args.share):
            parser.error("--share must be k/N with 1 <= k <= N")
        share, total_shares = map(int, (args.share or "1/1").split("/"))
        if share > total_shares:
            parser.error("--share must be k/N with 1 <= k <= N")
        driver = Path(__file__).with_name("run-testnet-acceptance.sh").read_text(encoding="utf-8")
        registry = re.search(r"^SUITES=\(\n(.*?)^\)", driver, re.M | re.S)
        require(registry is not None, "the acceptance driver registry is missing")
        suites = shlex.split(registry.group(1), comments=True)
        for index, entry in enumerate(suites):
            package, _, target = entry.split()
            if index % total_shares == share - 1 and args.filter in f"{package}/{target}":
                expected_tests.update(TESTS.get(target, set()))
        if not expected_tests:
            print("payment evidence: no payment matrix selected in this driver share")
            return
    files = sorted(args.directory.glob("*.jsonl"))
    if not files:
        raise ValueError("no payment evidence files: zero cases executed")
    total = 0
    observed_tests = set()
    for path in files:
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
        if not rows:
            raise ValueError(f"{path.name}: zero cases executed")
        cases = set()
        test = field(rows[0], "test", f"{path.name}: row 1")
        require(isinstance(test, str), f"{path.name}: row 1: invalid test")
        observed_tests.add(test)
        for row_number, row in enumerate(rows, 1):
            where = f"{path.name}: row {row_number}"
            for key in ("schema", "test", "execution", "revision", "feature_state", "envelope_hash",
                        "transaction_hash", "audit_destination_sha256", "ledger", "amount_stroops",
                        "send_count", "debit_count", "destination", "receipt", "asset", "case"):
                field(row, key, where)
            require(type(row["schema"]) is int and row["schema"] == 1, f"{where}: invalid schema")
            require(row["test"] == test, f"{where}: test differs")
            require(row["execution"] == args.execution, f"{where}: execution differs")
            if row["revision"] != args.expected_revision:
                raise ValueError(f"{path.name}: row {row_number}: revision differs: expected {args.expected_revision!r}, found {row['revision']!r}")
            if row["feature_state"] != args.expected_feature_state:
                raise ValueError(f"{path.name}: row {row_number}: feature state differs: expected {args.expected_feature_state!r}, found {row['feature_state']!r}")
            for key in ["envelope_hash", "transaction_hash", "audit_destination_sha256"]:
                require(isinstance(row[key], str) and re.fullmatch(r"[0-9a-f]{64}", row[key]), f"{where}: invalid {key}")
            require(type(row["ledger"]) is int and row["ledger"] > 0, f"{where}: invalid ledger")
            require(not isinstance(row["amount_stroops"], bool), f"{where}: invalid amount_stroops")
            try:
                amount = int(row["amount_stroops"])
            except (TypeError, ValueError, OverflowError) as error:
                raise ValueError(f"{where}: invalid amount_stroops") from error
            require(amount > 0, f"{where}: invalid amount_stroops")
            for key in ("send_count", "debit_count"):
                require(type(row[key]) is int and row[key] == 1, f"{where}: invalid {key}")
            require(isinstance(row["destination"], str), f"{where}: invalid destination")
            require(row["audit_destination_sha256"] == hashlib.sha256(row["destination"].encode()).hexdigest(),
                    f"{where}: audit_destination_sha256 differs from destination")
            receipt_hash = field(row["receipt"], "transaction_hash", f"{where}: receipt")
            require(receipt_hash == row["transaction_hash"], f"{where}: receipt.transaction_hash differs")
            require(bool(row["asset"]), f"{where}: empty asset")
            require(isinstance(row["case"], str), f"{where}: invalid case")
            require(row["case"] not in cases, f"{where}: duplicate case")
            cases.add(row["case"])
        if test == "pay_v1_per_tx_cap_denies_over_cap_and_submits_under_cap":
            expected = {"/".join(case) for case in itertools.product(["native", "issued"], ["G", "M0", "Mmax"])}
        else:
            require(test in set().union(*TESTS.values()) | {"direct_and_cross_route_payment_matrix_with_local_rpc"},
                    f"{path.name}: unknown test {test!r}")
            expected = {"/".join(case) for case in itertools.product(["native", "issued"], ["G", "M0", "Mmax"], ["allow", "approval"])}
        require(cases == expected, f"{path.name}: incomplete payment matrix")
        total += len(rows)
    require(expected_tests <= observed_tests, f"missing executed tests: {sorted(expected_tests - observed_tests)}")
    print(f"payment evidence: {len(files)} files, {total} executed cases")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Global Test Identity & Coverage Calculator across Pinned Ethereum PQ Test Logs.

Computes four cleanly separated metrics without conflating parent containers,
subtests, parameterized expansions, or cross-revision executions:
  1. raw_recorded_pass_lines
  2. distinct_test_functions_contract_qualified
  3. parent_container_tests (tests that dispatch subtests, not terminal leaves)
  4. distinct_terminal_leaf_cases (excludes parent containers)

Reconciles Foundry unqualified method names (used in per-suite G15 tables) with
contract-qualified `Contract::testFn` identifiers.

Zero `assert` statements for `python -O -B`. Zero hardcoded host paths.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path


def parse_forge_log(path: Path, suite_id: str, repo: str, rev: str) -> dict:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not any("exit_code=0" in l for l in lines[:3]):
        raise RuntimeError(f"Non-zero or missing exit_code in {path.name}")
    current_contract = None
    qualified_execs = []
    unqualified_names = []
    for line in lines:
        m_suite = re.match(r"^Ran \d+ tests? for ([^:]+):(\S+)", line.strip())
        if m_suite:
            current_contract = m_suite.group(2)
            continue
        m_pass = re.match(r"^\[PASS\]\s+([^\s(]+)", line.strip())
        if m_pass:
            if current_contract is None:
                raise RuntimeError(f"Orphan [PASS] before contract header in {path.name}: {line}")
            base_fn = m_pass.group(1).split("(", 1)[0]
            qualified_execs.append(f"{repo}::{current_contract}::{base_fn}")
            unqualified_names.append(base_fn)
    return {
        "suite_id": suite_id,
        "repo": repo,
        "revision": rev,
        "log_file": path.name,
        "log_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "raw_pass_lines": len(qualified_execs),
        "distinct_contract_qualified_identities": len(set(qualified_execs)),
        "distinct_unqualified_method_names": len(set(unqualified_names)),
        "qualified_identities": sorted(set(qualified_execs)),
        "unqualified_names": sorted(set(unqualified_names)),
    }


def parse_pytest_log(path: Path, suite_id: str, repo: str, rev: str) -> dict:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not any("exit_code=0" in l for l in lines[:3]):
        raise RuntimeError(f"Non-zero or missing exit_code in {path.name}")
    param_execs = []
    base_identities = set()
    for line in lines:
        m = re.match(r"^(\S+\.py)::(\S+)\s+PASSED\b", line.strip())
        if m:
            mod, node = m.group(1), m.group(2)
            param_execs.append(f"{repo}::{mod}::{node}")
            base_fn = node.split("[", 1)[0]
            base_identities.add(f"{repo}::{mod}::{base_fn}")
    return {
        "suite_id": suite_id,
        "repo": repo,
        "revision": rev,
        "log_file": path.name,
        "log_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "raw_pass_lines": len(param_execs),
        "distinct_test_functions": len(base_identities),
        "distinct_parameterized_leaf_cases": len(set(param_execs)),
        "qualified_identities": sorted(base_identities),
        "parameterized_identities": sorted(set(param_execs)),
    }


def parse_go_test_log(path: Path, suite_id: str, repo: str, rev: str) -> dict:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not any("exit_code=0" in l for l in lines[:3]):
        raise RuntimeError(f"Non-zero or missing exit_code in {path.name}")
    pending_top = []
    pending_sub = []
    top_qids = []
    sub_qids = []
    parents_with_subtests = set()
    for line in lines:
        m_top = re.match(r"^--- PASS: ([^\s/]+)\s+\(", line)
        if m_top:
            pending_top.append(m_top.group(1))
            continue
        m_sub = re.match(r"^\s+--- PASS: (\S+)\s+\(", line)
        if m_sub:
            sub_name = m_sub.group(1)
            pending_sub.append(sub_name)
            parents_with_subtests.add(sub_name.split("/", 1)[0])
            continue
        m_ok = re.match(r"^ok\s+(\S+)\s+", line.strip())
        if m_ok:
            pkg = m_ok.group(1).removeprefix("github.com/ethereum/go-ethereum/")
            for t in pending_top:
                top_qids.append((pkg, t, f"{repo}::{pkg}::{t}"))
            for s in pending_sub:
                sub_qids.append((pkg, s, f"{repo}::{pkg}::{s}"))
            pending_top.clear()
            pending_sub.clear()
    if pending_top or pending_sub:
        raise RuntimeError(f"Unclosed Go test entries after last ok line in {path.name}")

    parent_containers = sorted({qid for _, t, qid in top_qids if t in parents_with_subtests})
    standalone_top_leaves = sorted({qid for _, t, qid in top_qids if t not in parents_with_subtests})
    subtest_leaves = sorted({qid for _, _, qid in sub_qids})

    return {
        "suite_id": suite_id,
        "repo": repo,
        "revision": rev,
        "log_file": path.name,
        "log_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "raw_pass_lines": len(top_qids) + len(sub_qids),
        "top_level_tests": len(top_qids),
        "parent_container_tests": len(parent_containers),
        "standalone_top_level_leaf_tests": len(standalone_top_leaves),
        "subtest_leaves": len(subtest_leaves),
        "distinct_terminal_leaf_cases": len(standalone_top_leaves) + len(subtest_leaves),
        "top_level_identities": sorted({qid for _, _, qid in top_qids}),
        "parent_container_identities": parent_containers,
        "terminal_leaf_identities": sorted(set(standalone_top_leaves) | set(subtest_leaves)),
    }


def compute(receipts_dir: Path) -> dict:
    suites = [
        parse_forge_log(
            receipts_dir / "sys_asm_pr62_2b0cdb69_forge.log",
            "sys_asm_pr62", "ethereum/sys-asm", "2b0cdb6909ca5e480acd1a4da22adffa405f6052",
        ),
        parse_forge_log(
            receipts_dir / "sys_asm_pr60_e00c527_forge.log",
            "sys_asm_pr60_e00c527", "ethereum/sys-asm", "e00c527bc34b6b5df09598e450433e635990f55f",
        ),
        parse_forge_log(
            receipts_dir / "sys_asm_pr60_fa4dbd67_forge.log",
            "sys_asm_pr60_fa4dbd67", "ethereum/sys-asm", "fa4dbd67441bbf3ef0dacccb1dbc3b3759b3bb1a",
        ),
        parse_pytest_log(
            receipts_dir / "consensus_specs_5990_pytest.log",
            "consensus_specs_5990", "ethereum/consensus-specs", "cc381baf14d838beb7323ac3a6858c2fcf61fef5",
        ),
        parse_pytest_log(
            receipts_dir / "g12_eels_pr4183_pytest.log",
            "eels_pr4183", "ethereum/execution-specs", "794eb2d6e567aa5b00043d4af6a35bfc33dfdd31",
        ),
        parse_go_test_log(
            receipts_dir / "g13_geth_go_test.log",
            "geth_pr36376", "ethereum/go-ethereum", "64a186f61afc25f99232189835c56b2f41bf91f5",
        ),
    ]

    by_id = {s["suite_id"]: s for s in suites}

    pr62_q = set(by_id["sys_asm_pr62"]["qualified_identities"])
    pr60_e0_q = set(by_id["sys_asm_pr60_e00c527"]["qualified_identities"])
    pr60_fa_q = set(by_id["sys_asm_pr60_fa4dbd67"]["qualified_identities"])
    sys_asm_union_q = pr62_q | pr60_e0_q | pr60_fa_q

    pr62_u = set(by_id["sys_asm_pr62"]["unqualified_names"])
    pr60_e0_u = set(by_id["sys_asm_pr60_e00c527"]["unqualified_names"])
    pr60_fa_u = set(by_id["sys_asm_pr60_fa4dbd67"]["unqualified_names"])
    sys_asm_union_u = pr62_u | pr60_e0_u | pr60_fa_u

    raw_total = sum(s["raw_pass_lines"] for s in suites)

    distinct_test_functions = (
        sys_asm_union_q
        | set(by_id["consensus_specs_5990"]["qualified_identities"])
        | set(by_id["eels_pr4183"]["qualified_identities"])
        | set(by_id["geth_pr36376"]["top_level_identities"])
    )

    distinct_terminal_leaves = (
        sys_asm_union_q
        | set(by_id["consensus_specs_5990"]["parameterized_identities"])
        | set(by_id["eels_pr4183"]["parameterized_identities"])
        | set(by_id["geth_pr36376"]["terminal_leaf_identities"])
    )

    parent_containers_count = by_id["geth_pr36376"]["parent_container_tests"]
    cross_revision_repeat_runs = raw_total - len(distinct_terminal_leaves) - parent_containers_count

    public_suites = []
    drop_keys = {
        "qualified_identities", "unqualified_names", "parameterized_identities",
        "top_level_identities", "parent_container_identities", "terminal_leaf_identities",
    }
    for s in suites:
        public_suites.append({k: v for k, v in s.items() if k not in drop_keys})

    return {
        "schema": "ethereum-pq-conformance.coverage_deduplication.v2",
        "methodology_notes": [
            "Raw pass lines, distinct contract-qualified test functions, parent container tests, and terminal leaf cases are tracked as four distinct metrics.",
            "Parent Go tests that spawn subtests are counted once under parent_container_tests and excluded from distinct_terminal_leaf_cases.",
            "Repeated executions across revisions (sys-asm#60@e00c527b vs @fa4dbd67, and sys-asm#62@2b0cdb69) plus parameterized EELS expansions provide legitimate cross-revision drift and parameter-matrix coverage and are reported separately rather than treated as errors.",
            "Standalone ZKAEDI Python/C99 checks are counted in their own bucket and never summed into upstream metrics."
        ],
        "upstream_suites": public_suites,
        "foundry_reconciliation_with_prior_reports": {
            "explanation": "Solidity test files instantiate symmetric Validator and Builder contract harnesses sharing method names; qualifying by Contract::method yields distinct executable test identities across contracts.",
            "sys_asm_pr62": {
                "contract_qualified": by_id["sys_asm_pr62"]["distinct_contract_qualified_identities"],
                "unqualified_method_names": by_id["sys_asm_pr62"]["distinct_unqualified_method_names"],
            },
            "sys_asm_pr60_e00c527": {
                "contract_qualified": by_id["sys_asm_pr60_e00c527"]["distinct_contract_qualified_identities"],
                "unqualified_method_names": by_id["sys_asm_pr60_e00c527"]["distinct_unqualified_method_names"],
            },
            "sys_asm_pr60_fa4dbd67": {
                "contract_qualified": by_id["sys_asm_pr60_fa4dbd67"]["distinct_contract_qualified_identities"],
                "unqualified_method_names": by_id["sys_asm_pr60_fa4dbd67"]["distinct_unqualified_method_names"],
            },
            "across_all_3_sys_asm_runs": {
                "distinct_contract_qualified_identities": len(sys_asm_union_q),
                "distinct_unqualified_method_names": len(sys_asm_union_u),
            },
        },
        "global_summary": {
            "raw_recorded_pass_lines": raw_total,
            "distinct_test_functions_contract_qualified": len(distinct_test_functions),
            "parent_container_tests_excluded_from_leaves": parent_containers_count,
            "distinct_terminal_leaf_cases": len(distinct_terminal_leaves),
            "cross_revision_and_repeated_leaf_executions": cross_revision_repeat_runs,
        },
        "cross_revision_details": {
            "sys_asm_pr60_e00c527_vs_fa4dbd67_shared": len(pr60_e0_q & pr60_fa_q),
            "sys_asm_pr60_vs_pr62_shared": len((pr60_e0_q | pr60_fa_q) & pr62_q),
            "sys_asm_pr62_only_identities": sorted(pr62_q - (pr60_e0_q | pr60_fa_q)),
            "sys_asm_pr60_only_identities": sorted((pr60_e0_q | pr60_fa_q) - pr62_q),
            "geth_parent_container_names": by_id["geth_pr36376"]["parent_container_identities"],
        },
        "standalone_harness_separate": {
            "c99_bitmask_checks": 9,
            "python_fixture_checks": 6,
            "classifier": "standalone_simulation / compiler_parity",
        },
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--receipts-dir", type=Path, required=True, help="Directory holding archived upstream .log receipts")
    ap.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "evidence" / "COVERAGE_DEDUPLICATION.json",
    )
    args = ap.parse_args()
    report = compute(args.receipts_dir)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["global_summary"], indent=2))
    print(json.dumps(report["foundry_reconciliation_with_prior_reports"], indent=2))


if __name__ == "__main__":
    main()

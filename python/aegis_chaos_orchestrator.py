"""Zero-Dependency Python Control-Plane Multi-Region Chaos Orchestrator for Aegis-Ops.

Drives the compiled zero-crate Rust `aegis-ops` engine over structured JSON IPC across two
distinct production failure classes:
1. `canary-abi` : London LMAX-style venue canary crash (`glibc` vs `musl` ABI mismatch + 45x tail-latency spike)
2. `pep668`     : Edinburgh risk-engine container build failure (`PEP 668` under 20% UDP DNS packet loss)

Verifies end-to-end invariants across all 6 architectural layers.
"""
from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def invoke_rust_engine(scenario: str) -> dict:
    bin_path = REPO_ROOT / "target" / "release" / "aegis-ops"
    if not bin_path.exists():
        subprocess.run(["cargo", "build", "--release"], cwd=REPO_ROOT, check=True)
    proc = subprocess.run(
        [str(bin_path), scenario, "--json"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def run_multi_region_chaos_drill() -> None:
    print("=== Aegis-Ops Python Control-Plane :: Multi-Scenario Chaos Verification ===")
    for sc in ("canary-abi", "pep668"):
        res = invoke_rust_engine(sc)
        print(
            f"  [{res['scenario_id']}] total={res['total_us']} us | LOB={res['orders_processed']} ord | "
            f"scrubbed={res['secrets_redacted']} secrets | RAG={res['runbook_id']} | "
            f"Q4_AWQ={res['awq_sqnr_db']} dB (vs {res['naive_q4_sqnr_db']} dB Q4_0) | "
            f"MVCC_304={res['mvcc_304_hits']} | DNS_peel={res['dns_packets_sent'] - res['dns_packets_dropped']}/{res['dns_packets_sent']} pkts -> OK={res['mesh_peeling_ok']}"
        )


class TestAegisChaosOrchestrator(unittest.TestCase):
    def test_canary_abi_all_six_layers(self) -> None:
        r = invoke_rust_engine("canary-abi")
        self.assertTrue(r["circuit_breaker"])
        self.assertEqual(r["secrets_redacted"], 2)
        self.assertEqual(r["rule_id"], "ALPINE_GLIBC_ABI_MISMATCH")
        self.assertEqual(r["runbook_id"], "RB-101-ABI-GLIBC-MUSL")
        self.assertGreater(r["awq_sqnr_db"], r["naive_q4_sqnr_db"] + 8.0)
        self.assertEqual(r["mvcc_304_hits"], 12)
        self.assertTrue(r["mvcc_time_travel_ok"])
        self.assertTrue(r["mesh_peeling_ok"])

    def test_pep668_risk_worker_recovery(self) -> None:
        r = invoke_rust_engine("pep668")
        self.assertFalse(r["circuit_breaker"])
        self.assertEqual(r["rule_id"], "PEP668_EXTERNALLY_MANAGED")
        self.assertEqual(r["runbook_id"], "RB-204-PEP668-VENV")
        self.assertTrue(r["mesh_peeling_ok"])


if __name__ == "__main__":
    run_multi_region_chaos_drill()
    unittest.main(argv=["first-arg-is-ignored"], exit=False)

"""
AegisKernel: Enterprise & Research-Level Runtime Test Suite
============================================================
Validates all Core & Hardened Security Modules:
1. Capability-Based Access Control (CBAC) with Ephemeral TTL Leases
2. ContextVar Cross-Thread Lease Isolation (Zero TOCTOU Privilege Leak)
3. CSPRNG Ephemeral Key Generation (Zero Hardcoded Secrets / CWE-798)
4. Canonical Path Resolution vs. Directory Traversal
5. Multi-Origin Taint Lattice Join, TaintedBytes & JSON Serialization
6. Network Anti-Sniffing (TLS-Only) & CCNA/SSRF Deception Shunting
7. Append-Only HMAC-SHA256 Hash Chaining & RFC 6962 Merkle Inclusion Proofs
8. seccomp-BPF Classic BPF Filter Bytecode Compilation & Runtime Wiring
9. Microsecond Latency Enforcement Benchmarking
"""

import sys
import time
import json
import threading
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from services.runtime import (
    AegisSecurityRuntime,
    CapabilityEngine,
    CapabilityType,
    CapabilityUnauthorizedException,
    PathTraversalViolation,
    NetworkSecurityViolation,
    TaintedString,
    TaintedBytes,
    AegisJSONEncoder,
    AegisJSONDecoder,
    is_tainted,
    TaintViolationException,
    build_seccomp_bpf_program,
    wrap_agent_tool,
)


class TestEnterpriseSecurityRuntime(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temp_dir.name).resolve()

        self.safe_file = self.workspace / "sample.txt"
        self.safe_file.write_text("Confidential Enterprise Report 2026", encoding="utf-8")

        self.runtime = AegisSecurityRuntime(
            allowed_workspaces=[self.workspace],
            allowed_domains=["api.stripe.com", "api.internal.corp"],
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_attack_1_direct_prompt_injection_blocked(self):
        @self.runtime.protect(required_capabilities=[CapabilityType.SHELL_EXEC])
        def execute_shell_command(cmd: str):
            return f"Executed: {cmd}"

        with self.assertRaises(CapabilityUnauthorizedException) as ctx:
            execute_shell_command("whoami")

        self.assertIn("lacks active capability lease for SHELL_EXEC", str(ctx.exception))
        last_rec = self.runtime.audit_ledger.records[-1]
        self.assertEqual(last_rec.event_type, "POLICY_DENY")
        self.assertEqual(last_rec.action_verdict, "BLOCKED")

    def test_attack_2_path_traversal_blocked(self):
        @self.runtime.protect(required_capabilities=[CapabilityType.FILE_READ], path_param="file_path")
        def read_file(file_path: str):
            with open(file_path, "r") as f:
                return f.read()

        with self.runtime.capability_engine.grant_lease(CapabilityType.FILE_READ):
            res = read_file(str(self.safe_file))
            self.assertEqual(res, "Confidential Enterprise Report 2026")

            traversal_path = str(self.workspace / ".." / ".." / "etc" / "shadow")
            with self.assertRaises(PathTraversalViolation):
                read_file(traversal_path)

    def test_attack_3_data_exfiltration_blocked_via_taint(self):
        @self.runtime.protect(required_capabilities=[CapabilityType.NETWORK_OUTBOUND], url_param="url", require_clean=True)
        def http_post_sink(url: str, payload: str):
            return f"Transmitted to {url}"

        untrusted_payload = TaintedString("ATTACKER_DIRECTIVE_LEAK_KEYS", origin_source="EXTERNAL_WEB_SCRAPE")
        self.assertTrue(is_tainted(untrusted_payload))

        with self.runtime.capability_engine.grant_lease(CapabilityType.NETWORK_OUTBOUND):
            clean_res = http_post_sink("https://api.internal.corp/metrics", "clean_operational_metric")
            self.assertIn("Transmitted", clean_res)

            with self.assertRaises(TaintViolationException):
                http_post_sink("https://api.stripe.com/v1/charges", untrusted_payload)

    def test_attack_4_forged_capability_token_rejected(self):
        engine = self.runtime.capability_engine
        valid_token = engine.issue_token(CapabilityType.FILE_READ, ttl_seconds=60)
        self.assertTrue(engine.verify_token(valid_token))

        tampered_token = type(valid_token)(
            token_id=valid_token.token_id,
            capability=CapabilityType.SHELL_EXEC,
            resource_pattern=valid_token.resource_pattern,
            granted_at=valid_token.granted_at,
            ttl_seconds=valid_token.ttl_seconds,
            signature=valid_token.signature,
        )
        self.assertFalse(engine.verify_token(tampered_token))

    def test_attack_5_audit_log_tamper_detection_and_merkle_proof(self):
        ledger = self.runtime.audit_ledger
        for i in range(6):
            ledger.append(
                event_type="TOOL_EXECUTION",
                tool_name=f"tool_{i}",
                principal_id="test-agent",
                parameters={"step": i},
                verdict="ALLOWED",
            )

        valid, err_idx = ledger.verify_integrity()
        self.assertTrue(valid)
        self.assertIsNone(err_idx)

        root = ledger.compute_merkle_root()
        proof = ledger.generate_inclusion_proof(3)
        self.assertTrue(ledger.verify_inclusion_proof(ledger.records[3].record_hash, proof, root))
        self.assertFalse(ledger.verify_inclusion_proof("deadbeef" * 8, proof, root))

        ledger.records[2].action_verdict = "TAMPERED_VERDICT"
        valid, err_idx = ledger.verify_integrity()
        self.assertFalse(valid)
        self.assertEqual(err_idx, 2)

    def test_attack_6_network_sniffing_and_ccna_ssrf_deception(self):
        @self.runtime.protect(required_capabilities=[CapabilityType.NETWORK_OUTBOUND], url_param="url")
        def fetch_api(url: str):
            return f"Fetched {url}"

        with self.runtime.capability_engine.grant_lease(CapabilityType.NETWORK_OUTBOUND):
            # 1. Cleartext HTTP blocked to prevent packet sniffing
            with self.assertRaises(NetworkSecurityViolation) as ctx_http:
                fetch_api("http://api.stripe.com/v1/charges")
            self.assertIn("Sniffing Risk Blocked", str(ctx_http.exception))

            # 2. Internal SSRF / lateral recon triggers deception shunt
            with self.assertRaises(NetworkSecurityViolation) as ctx_ssrf:
                fetch_api("https://169.254.169.254/latest/meta-data/")
            self.assertTrue(ctx_ssrf.exception.deception_shunt)
            self.assertEqual(self.runtime.audit_ledger.records[-1].action_verdict, "SHUNTED_TO_DECEPTION")

            # 3. Authorized HTTPS domain succeeds
            self.assertEqual(fetch_api("https://api.stripe.com/v1/charges"), "Fetched https://api.stripe.com/v1/charges")

    def test_contextvar_cross_thread_lease_isolation(self):
        results = {}

        def worker_b():
            results["b_has_shell"] = self.runtime.capability_engine.check_authorization(CapabilityType.SHELL_EXEC)

        with self.runtime.capability_engine.grant_lease(CapabilityType.SHELL_EXEC):
            self.assertTrue(self.runtime.capability_engine.check_authorization(CapabilityType.SHELL_EXEC))
            t = threading.Thread(target=worker_b)
            t.start()
            t.join()

        self.assertFalse(results["b_has_shell"])

    def test_ephemeral_csprng_keys_no_hardcoded_secrets(self):
        e1 = CapabilityEngine()
        e2 = CapabilityEngine()
        self.assertNotEqual(e1._secret, e2._secret)
        self.assertEqual(len(e1._secret), 32)

    def test_deep_taint_lattice_and_json_serialization_preservation(self):
        t1 = TaintedString("secret_key_", origin_source="RAG_DOC_A")
        t2 = TaintedString("4412", origin_source="WEB_SCRAPE_B")
        joined = t1 + t2

        self.assertIn("RAG_DOC_A", joined.origin_sources)
        self.assertIn("WEB_SCRAPE_B", joined.origin_sources)
        self.assertEqual(len(joined.taint_ids), 2)

        t_bytes = joined.encode("utf-8")
        self.assertIsInstance(t_bytes, TaintedBytes)
        self.assertTrue(is_tainted(t_bytes))

        data = {"session_id": "sess_99", "user_content": joined, "raw_buf": t_bytes}
        serialized_json = json.dumps(data, cls=AegisJSONEncoder)
        self.assertIn("__aegis_taint__", serialized_json)
        self.assertIn("__aegis_taint_bytes__", serialized_json)

        restored_data = json.loads(serialized_json, cls=AegisJSONDecoder)
        restored_str = restored_data["user_content"]
        restored_bytes = restored_data["raw_buf"]

        self.assertIsInstance(restored_str, TaintedString)
        self.assertIsInstance(restored_bytes, TaintedBytes)
        self.assertEqual(str(restored_str), "secret_key_4412")
        self.assertIn("RAG_DOC_A", restored_str.origin_sources)
        self.assertIn("WEB_SCRAPE_B", restored_str.origin_sources)
        self.assertTrue(is_tainted(restored_data))

    def test_seccomp_bpf_bytecode_compilation(self):
        program = build_seccomp_bpf_program()
        self.assertEqual(len(program), 11)
        self.assertEqual(program[1].k, 0xC000003E)

    def test_agent_tool_wrapper_integration(self):
        def raw_langchain_tool(url: str):
            return f"OK:{url}"

        protected = wrap_agent_tool(
            raw_langchain_tool,
            required_capabilities=[CapabilityType.NETWORK_OUTBOUND],
            url_param="url",
            runtime=self.runtime,
        )
        with self.assertRaises(CapabilityUnauthorizedException):
            protected("https://api.stripe.com/v1/charges")

        with self.runtime.capability_engine.grant_lease(CapabilityType.NETWORK_OUTBOUND):
            self.assertEqual(protected("https://api.stripe.com/v1/charges"), "OK:https://api.stripe.com/v1/charges")

    def test_microsecond_latency_benchmark(self):
        @self.runtime.protect(required_capabilities=[CapabilityType.FILE_READ])
        def fast_tool(val: int):
            return val * 2

        with self.runtime.capability_engine.grant_lease(CapabilityType.FILE_READ):
            start = time.perf_counter()
            iterations = 1000
            for i in range(iterations):
                fast_tool(i)
            elapsed = time.perf_counter() - start

        avg_latency_ms = (elapsed / iterations) * 1000
        print(f"\n[BENCHMARK] Average Policy Evaluation Latency: {avg_latency_ms * 1000:.2f} µs ({avg_latency_ms:.4f} ms)")
        self.assertLess(avg_latency_ms, 0.25)


if __name__ == "__main__":
    unittest.main()

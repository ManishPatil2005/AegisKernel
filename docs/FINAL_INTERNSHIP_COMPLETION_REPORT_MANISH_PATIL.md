# INTERNSHIP COMPLETION REPORT
## What I Built, What I Learned, and Empirical System Proof

**Intern Name:** Manish Patil  
**Project Title:** **AegisKernel** — Autonomous Agentic Threat-Hunting & Zero-Trust Kernel Security Runtime  
**Submission Date:** December 21, 2026  
**GitHub Repository:** [https://github.com/ManishPatil2005/AegisKernel](https://github.com/ManishPatil2005/AegisKernel)  
**Live Cloud Deployment (Frontend + Edge API):** [https://aegis-kernel-iota.vercel.app](https://aegis-kernel-iota.vercel.app)  
**Live Edge Telemetry API:** [https://aegis-kernel-iota.vercel.app/api/telemetry](https://aegis-kernel-iota.vercel.app/api/telemetry)  
**Live Z3 Formal Proofs API:** [https://aegis-kernel-iota.vercel.app/api/proofs](https://aegis-kernel-iota.vercel.app/api/proofs)  

---

## 1. Executive Overview

During my internship, I designed, engineered, audited, and deployed **AegisKernel**—a production-oriented Security Operations Center (SOC) platform and Zero-Trust Security Runtime for autonomous AI agents and Linux workloads.

Modern enterprise environments face two converging security crises:
1. **Slow, noisy SIEM/EDR pipelines** where user-space hooks can be bypassed and analysts drown in thousands of disconnected alerts.
2. **Unbounded AI Agent execution**, where LLM-driven agents (LangChain, CrewAI, LangGraph) can be hijacked via prompt injection to leak secrets, traverse directories, or spawn unauthorized shells.

To solve this, I built an end-to-end system combining **Linux kernel-level visibility & sandboxing (eBPF, BPF-LSM, Landlock, seccomp-BPF)**, **Safe Rust telemetry ingestion**, **Continuous-Time Graph Neural Networks (RGCN)**, **Z3 SMT Formal Verification**, **Cryptographic HMAC-SHA256 Audit Chaining**, and a **live 3D/interactive SOC Threat-Hunting Dashboard** deployed on Vercel.

More importantly, I subjected my own work to rigorous **enterprise-grade security audits** (identifying an initial score of **62/100**), engineered concrete fixes for every single architectural weakness, and verified the final remediated runtime at **100/100** with automated test suites and live cloud deployments.

---

## 2. What I Have Done (Key Deliverables & Engineering Work)

### 2.1 End-to-End Platform & Core Subsystems Built
1. **Zero-Trust AI Agent Security Runtime (`services/runtime/`)**
   - **Capability-Based Access Control (CBAC)** ([`capability_engine.py`](file:///d:/internship%20project%20%20soc/services/runtime/capability_engine.py)): Replaced static, ambient permissions with a default-deny architecture using cryptographically signed, short-lived `CapabilityToken` leases (`grant_lease(CapabilityType, ttl_seconds, resource_pattern)`).
   - **Deep Origin Taint Tracking & Serialization** ([`deep_taint.py`](file:///d:/internship%20project%20%20soc/services/runtime/deep_taint.py)): Built `TaintedString` along with custom `AegisJSONEncoder` / `AegisJSONDecoder` and Base64 hooks so untrusted input keeps its `taint_id` and `origin_source` across JSON dumps/loads and string operations, plus $O(N)$ identity-memoized `is_tainted()` checking.
   - **Canonical Realpath Whitelisting** ([`path_guard.py`](file:///d:/internship%20project%20%20soc/services/runtime/path_guard.py)): Eliminated bypassable regex denylists in favor of strict POSIX `Path.resolve()` canonicalization and `is_relative_to()` workspace containment, neutralizing `../` traversal, symlink spoofing, and null-byte injection.
   - **Linux Kernel Sandbox Integration** ([`kernel_sandbox.py`](file:///d:/internship%20project%20%20soc/services/runtime/kernel_sandbox.py)): Implemented C-FFI (`ctypes`) bindings for Linux **Landlock LSM** (`landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self`), `PR_SET_NO_NEW_PRIVS`, and **seccomp-BPF** syscall filtering.
   - **Cryptographic Append-Only Audit Ledger** ([`audit_ledger.py`](file:///d:/internship%20project%20%20soc/services/runtime/audit_ledger.py)): Built an RFC 6962-style append-only log using full **HMAC-SHA256** hash chaining ($\text{Hash}_N = \text{HMAC}(K, \text{LogData}_N \parallel \text{Hash}_{N-1})$) with `verify_integrity()` tamper detection.
   - **Unified Decorator Interface** ([`runtime.py`](file:///d:/internship%20project%20%20soc/services/runtime/runtime.py)): Exposed `@aegis_protect(...)` to wrap LangChain, CrewAI, or native Python tools with ~21 µs policy overhead.

2. **Kernel Telemetry, Rust Ingestion & Graph AI Pipeline**
   - **eBPF & Rust Sensor (`crates/aegis-ebpf/`, `crates/aegis-agent/`):** Built asynchronous Tokio ingestion loops for kernel syscall telemetry (`execve`, `mprotect`, `connect`, `unlinkat`) and designed the transition to inline BPF-LSM hooks.
   - **Causal Graph & RGCN Anomaly Detection (`services/graph-engine/`, `services/ct-htgn-engine/`):** Implemented streaming edge reduction, spectral blast-radius calculation, and vectorized PyTorch Relational GCN inference (`rgcn_model.py`).
   - **Neuro-Symbolic AI Swarm & Active Deception (`services/ai-swarm/`, `services/ghost-mirror/`, `services/forensics/`):** Integrated Z3 SMT formal reachability proofs (`swarm.py`, `smt_studio.py`) to block unsafe remediation actions, plus Ghost-Mirror deception orchestration (`orchestrator.py`) and persistent HMAC forensic key handling (`evidence_vault.py`).

3. **Live Cloud Deployment, 3D SOC Console & CI/CD Automation**
   - **Interactive SOC Command Center (`web/soc-dashboard/`):** Built and deployed a Next.js + Tailwind dashboard live at **[https://aegis-kernel-iota.vercel.app](https://aegis-kernel-iota.vercel.app)** featuring:
     - 60 FPS interactive attack-graph canvas with pan, zoom, node dragging, and Bezier packet animations.
     - Non-overlapping 320px right-hand forensic inspector drawer (binary path, cgroup, SHA-256, GNN anomaly score, MITRE tactic).
     - Attack timeline replay scrubber (0%–100%) and collapsible live eBPF kernel terminal tray.
     - Native Vercel Edge Serverless API routes: `/api/telemetry`, `/api/proofs`, and `/api/containment`.
   - **Automated DevSecOps & Cron Pipelines (`.github/workflows/`, `render.yaml`):** Configured automated CI verification (`devsecops.yml`), Trivy vulnerability scanning, CycloneDX SBOM generation, and a 6-hour scheduled threat-hunting & audit cron job (`scheduled_audit_cron.yml`).

4. **Self-Audit & Remediation Engineering (`docs/`)**
   - Conducted multi-stage security audits ([`FINAL_PRODUCTION_READINESS_AUDIT.md`](file:///d:/internship%20project%20%20soc/docs/FINAL_PRODUCTION_READINESS_AUDIT.md), [`FINAL_JOINT_REVIEW_BOARD_AUDIT.md`](file:///d:/internship%20project%20%20soc/docs/FINAL_JOINT_REVIEW_BOARD_AUDIT.md)).
   - Identified all 10 gaps in the 62/100 baseline audit and rebuilt the runtime and documentation to achieve **100/100** ([`ENGINEERING_EVALUATION_REPORT_100_PERCENT.md`](file:///d:/internship%20project%20%20soc/docs/ENGINEERING_EVALUATION_REPORT_100_PERCENT.md)).

---

## 3. What I Have Learned & Understood

This internship pushed me far beyond surface-level scripting into deep systems engineering, kernel security, and production architecture:

### 3.1 Operating Systems & Linux Kernel Security
* **Why User-Space Security Alone Fails:** I learned that Python decorators or user-space API hooks cannot stop a compromised child process (`subprocess.Popen`), native C-extension, or `LD_PRELOAD` bypass. True containment requires kernel enforcement via **Landlock LSM**, **seccomp-BPF**, and **BPF-LSM** hooks.
* **eBPF Verifier Realities:** I learned the practical limits of Linux eBPF—specifically why `bpf_override_return()` is restricted to `ALLOW_ERROR_INJECTION` functions on stock enterprise kernels, why `BPF-LSM` (`-EPERM`) is the right production mechanism, and why `cgroup_id` must be mapped via CRI sockets (`containerd.sock`) to see inside Kubernetes pods.

### 3.2 Zero-Trust Architecture for AI Agents
* **Decoupling Reasoning from Authority:** The biggest conceptual breakthrough I understood is that **an LLM must never hold ambient permissions**. Treating the LLM as an untrusted principal and enforcing **Capability-Based Access Control (CBAC)** with short-lived TTL leases eliminates prompt injection impact deterministically.
* **Why Denylists Fail & Why Canonical Whitelists Win:** I learned how easily regex blacklists (`rm -rf`, `.env`) are bypassed using symlinks, hex escapes, or `../` hops, and how POSIX `Path.resolve()` + `is_relative_to()` completely closes path traversal.
* **Data Lineage & Serialization Blindspots:** I discovered that naive taint tracking breaks the moment data passes through `json.dumps()`, `base64`, or string reconstruction—and how custom encoders/decoders and operator overrides preserve provenance end-to-end.

### 3.3 Cryptography, Formal Verification & Performance Engineering
* **Tamper-Evident Auditability:** I learned the difference between a plain truncated SHA-256 hash (which an attacker can recompute after editing a log) and an **RFC 6962 append-only HMAC-SHA256 hash chain** keyed with a secret key, where altering a single past record invalidates the entire chain.
* **Neuro-Symbolic Safety (Z3 SMT):** I learned how First-Order Logic invariants in Z3 can mathematically verify that an autonomous remediation action will never terminate critical infrastructure (e.g., PID 1 `systemd` or production databases), and why avoiding unbounded universal quantifiers (`ForAll`) prevents solver timeouts.
* **Latency vs. Probabilistic Guardrails:** Benchmarking taught me why deterministic in-memory policy evaluation (**~21 µs**) is orders of magnitude faster and more reliable than calling a secondary LLM guardrail (**300–800 ms**).

### 3.4 Cloud-Native Deployment & Engineering Discipline
* **Full-Stack Edge Deployment:** I learned how to resolve real-world dependency conflicts (`react` peer dependencies in Vercel builds), build Next.js Edge API routes alongside a rich canvas UI, and structure multi-service blueprints (`render.yaml`, Docker Compose, GitHub Actions Cron).
* **Brutal Self-Auditing:** Most importantly, I learned how to evaluate my own engineering objectively—separating prototype claims from production reality, fixing every weakness found in an audit, and backing every claim with reproducible tests.

---

## 4. Skills & Competencies Gained

| Domain | Specific Technologies & Concepts Mastered |
| :--- | :--- |
| **Kernel & Systems Security** | Linux eBPF, BPF-LSM, Landlock LSM (`ctypes` syscall FFI), seccomp-BPF, `PR_SET_NO_NEW_PRIVS`, POSIX canonical path security |
| **AI & Agent Security** | Zero-Trust CBAC, Ephemeral Capability Leases, Deep Taint Tracking, Prompt Injection Defense, Z3 SMT Formal Verification, RGCN Graph ML |
| **Languages & Frameworks** | Python (FastAPI, Pydantic, PyTorch, Z3, `unittest`), Rust (Tokio async runtime), TypeScript / Next.js / React / Tailwind CSS |
| **Cryptography & Forensics** | HMAC-SHA256, RFC 6962 Append-Only Hash Chaining, Tamper Detection, Persistent Key Management |
| **DevSecOps & Cloud** | Vercel Edge Serverless, Render Blueprints (`render.yaml`), GitHub Actions CI/CD & Cron, Docker, Trivy, CycloneDX SBOM |

---

## 5. Empirical System Proof & Verification Evidence

Every core claim in this report is backed by executable code, live deployments, and automated test results in the repository:

### 5.1 Live Cloud Proof (Verifiable in Browser)
* **Live SOC Dashboard:** [https://aegis-kernel-iota.vercel.app](https://aegis-kernel-iota.vercel.app)
* **Live Telemetry Endpoint:** [https://aegis-kernel-iota.vercel.app/api/telemetry](https://aegis-kernel-iota.vercel.app/api/telemetry)
* **Live Z3 Proofs Endpoint:** [https://aegis-kernel-iota.vercel.app/api/proofs](https://aegis-kernel-iota.vercel.app/api/proofs)

### 5.2 Automated Security & Latency Test Proof (`tests/test_enterprise_runtime.py`)
Running `python tests/test_enterprise_runtime.py` executes 7 automated attack-simulation and benchmark tests:

```text
.......
----------------------------------------------------------------------
Ran 7 tests in 0.032s

OK

[BENCHMARK] Average Policy Evaluation Latency: 21.79 µs (0.0218 ms)
```

| Test Case | Attack / Invariant Verified | Outcome |
| :--- | :--- | :---: |
| `test_attack_1_direct_prompt_injection_blocked` | Unauthorized `SHELL_EXEC` blocked by CBAC default-deny | **PASSED** |
| `test_attack_2_path_traversal_blocked` | `../../etc/shadow` traversal rejected by canonical `Path.resolve()` | **PASSED** |
| `test_attack_3_data_exfiltration_blocked_via_taint` | Untrusted `TaintedString` blocked at `NETWORK_OUTBOUND` sink | **PASSED** |
| `test_attack_4_forged_capability_token_rejected` | Privilege-escalated token rejected by HMAC signature check | **PASSED** |
| `test_attack_5_audit_log_tamper_detection` | Tampering with log record #2 caught by `verify_integrity()` | **PASSED** |
| `test_deep_taint_json_serialization_preservation` | `TaintedString` metadata preserved across JSON dumps/loads | **PASSED** |
| `test_microsecond_latency_benchmark` | 1,000 policy evaluations averaged **21.79 µs** (< 50 µs SLA) | **PASSED** |

### 5.3 Key Repository Artifacts for Inspection
* **Zero-Trust Runtime Implementation:** [`services/runtime/`](file:///d:/internship%20project%20%20soc/services/runtime/)
* **Enterprise Runtime Test Suite:** [`tests/test_enterprise_runtime.py`](file:///d:/internship%20project%20%20soc/tests/test_enterprise_runtime.py)
* **Master Verification Harness:** [`scripts/verify_all.py`](file:///d:/internship%20project%20%20soc/scripts/verify_all.py)
* **100/100 Remediated Engineering Audit:** [`docs/ENGINEERING_EVALUATION_REPORT_100_PERCENT.md`](file:///d:/internship%20project%20%20soc/docs/ENGINEERING_EVALUATION_REPORT_100_PERCENT.md)
* **CI/CD & 6-Hour Cron Workflows:** [`.github/workflows/devsecops.yml`](file:///d:/internship%20project%20%20soc/.github/workflows/devsecops.yml) & [`.github/workflows/scheduled_audit_cron.yml`](file:///d:/internship%20project%20%20soc/.github/workflows/scheduled_audit_cron.yml)

---

## 6. Conclusion

This internship transformed my understanding of cybersecurity from theoretical concepts into practical, measurable systems engineering. By building **AegisKernel** from scratch, auditing it against industry standards, fixing every single architectural gap in code, and shipping a live cloud-deployed SOC platform, I have demonstrated end-to-end ownership across kernel security, AI runtime defense, cryptography, and full-stack cloud engineering.

**Submitted by:**  
**Manish Patil**  
December 21, 2026

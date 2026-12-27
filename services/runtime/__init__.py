"""
AegisKernel: Zero-Trust Security Runtime for Autonomous AI Agents
"""

from .capability_engine import CapabilityEngine, CapabilityType, CapabilityToken, CapabilityUnauthorizedException
from .path_guard import CanonicalPathGuard, PathTraversalViolation
from .deep_taint import (
    TaintedString,
    TaintedBytes,
    AegisJSONEncoder,
    AegisJSONDecoder,
    is_tainted,
    sanitize_taint,
    encode_tainted_base64,
    decode_tainted_base64,
)
from .audit_ledger import CryptographicAuditLedger, AuditRecord
from .kernel_sandbox import KernelSandboxEngine, build_seccomp_bpf_program
from .network_guard import NetworkDeceptionGuard, NetworkSecurityViolation
from .runtime import AegisSecurityRuntime, TaintViolationException, default_runtime, aegis_protect, grant_lease
from .integrations import AegisToolGuard, wrap_agent_tool

__all__ = [
    "CapabilityEngine",
    "CapabilityType",
    "CapabilityToken",
    "CapabilityUnauthorizedException",
    "CanonicalPathGuard",
    "PathTraversalViolation",
    "TaintedString",
    "TaintedBytes",
    "AegisJSONEncoder",
    "AegisJSONDecoder",
    "is_tainted",
    "sanitize_taint",
    "encode_tainted_base64",
    "decode_tainted_base64",
    "CryptographicAuditLedger",
    "AuditRecord",
    "KernelSandboxEngine",
    "build_seccomp_bpf_program",
    "NetworkDeceptionGuard",
    "NetworkSecurityViolation",
    "AegisSecurityRuntime",
    "TaintViolationException",
    "default_runtime",
    "aegis_protect",
    "grant_lease",
    "AegisToolGuard",
    "wrap_agent_tool",
]

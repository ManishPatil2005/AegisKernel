"""
AegisKernel: Capability-Based Access Control (CBAC) Engine
==========================================================
Eliminates static, ambient permissions by enforcing fine-grained,
unforgeable, context-isolated ephemeral capability leases:
- Default-deny architecture (zero ambient permissions).
- CSPRNG-generated 256-bit signing key when AEGIS_CBAC_KEY is unset (no hardcoded secrets).
- contextvars.ContextVar lease isolation preventing cross-thread / async TOCTOU leaks.
- Constant-time HMAC-SHA256 verification and strict resource_pattern scoping.
"""

import os
import time
import uuid
import hmac
import hashlib
import secrets
import contextvars
from enum import Enum
from dataclasses import dataclass
from typing import Optional, Dict, List
from contextlib import contextmanager


class CapabilityType(Enum):
    FILE_READ = "FILE_READ"
    FILE_WRITE = "FILE_WRITE"
    SHELL_EXEC = "SHELL_EXEC"
    NETWORK_OUTBOUND = "NETWORK_OUTBOUND"
    DATABASE_MODIFY = "DATABASE_MODIFY"
    ENVIRONMENT_ACCESS = "ENVIRONMENT_ACCESS"


class CapabilityUnauthorizedException(PermissionError):
    """Raised when an agent attempts an action without a valid capability lease."""
    pass


@dataclass(frozen=True)
class CapabilityToken:
    token_id: str
    capability: CapabilityType
    resource_pattern: str
    granted_at: float
    ttl_seconds: float
    signature: str

    def is_expired(self) -> bool:
        return time.time() > (self.granted_at + self.ttl_seconds)

    def is_resource_authorized(self, target_resource: str) -> bool:
        if self.resource_pattern == "*" or self.resource_pattern == target_resource:
            return True
        if self.resource_pattern.endswith("*") and target_resource.startswith(self.resource_pattern[:-1]):
            return True
        return False


class CapabilityEngine:
    """
    Manages generation, signing, context-isolated leasing, and verification
    of ephemeral capability tokens.
    """
    def __init__(self, signing_secret: Optional[bytes] = None):
        env_secret = os.environ.get("AEGIS_CBAC_KEY")
        if signing_secret is not None:
            self._secret = signing_secret
        elif env_secret:
            self._secret = env_secret.encode("utf-8")
        else:
            # Ephemeral 256-bit CSPRNG secret per engine instance (eliminates CWE-798)
            self._secret = secrets.token_bytes(32)

        # Context-isolated active leases (thread-safe and async-coroutine-safe)
        self._leases_var: contextvars.ContextVar[Optional[Dict[CapabilityType, List[CapabilityToken]]]] = (
            contextvars.ContextVar(f"aegis_cbac_leases_{id(self)}", default=None)
        )

    def _get_context_leases(self) -> Dict[CapabilityType, List[CapabilityToken]]:
        leases = self._leases_var.get()
        if leases is None:
            leases = {cap: [] for cap in CapabilityType}
            self._leases_var.set(leases)
        return leases

    def _sign_token(self, token_id: str, cap: CapabilityType, resource: str, granted_at: float, ttl: float) -> str:
        payload = f"{token_id}|{cap.value}|{resource}|{granted_at}|{ttl}".encode("utf-8")
        return hmac.new(self._secret, payload, hashlib.sha256).hexdigest()

    def issue_token(self, capability: CapabilityType, ttl_seconds: float = 30.0, resource_pattern: str = "*") -> CapabilityToken:
        """Issues an unforgeable cryptographically signed capability token."""
        t_id = str(uuid.uuid4())
        now = time.time()
        sig = self._sign_token(t_id, capability, resource_pattern, now, ttl_seconds)
        return CapabilityToken(
            token_id=t_id,
            capability=capability,
            resource_pattern=resource_pattern,
            granted_at=now,
            ttl_seconds=ttl_seconds,
            signature=sig,
        )

    def verify_token(self, token: CapabilityToken) -> bool:
        """Verifies signature authenticity in constant time and checks TTL expiration."""
        expected_sig = self._sign_token(
            token.token_id,
            token.capability,
            token.resource_pattern,
            token.granted_at,
            token.ttl_seconds,
        )
        if not hmac.compare_digest(token.signature, expected_sig):
            return False
        if token.is_expired():
            return False
        return True

    def check_authorization(self, capability: CapabilityType, target_resource: str = "*") -> bool:
        """
        Validates if an active, unexpired lease exists in the current execution
        context for the requested capability and resource scope.
        """
        leases = self._get_context_leases()
        active_list = leases.get(capability, [])
        valid_leases: List[CapabilityToken] = []
        authorized = False

        for tok in active_list:
            if self.verify_token(tok) and tok.is_resource_authorized(target_resource):
                authorized = True
                valid_leases.append(tok)
            elif not tok.is_expired():
                valid_leases.append(tok)

        leases[capability] = valid_leases
        return authorized

    @contextmanager
    def grant_lease(self, capability: CapabilityType, ttl_seconds: float = 30.0, resource_pattern: str = "*"):
        """
        Context manager providing context-isolated ephemeral capability leases
        with automatic revocation on exit.
        """
        leases = self._get_context_leases()
        token = self.issue_token(capability, ttl_seconds, resource_pattern)
        leases[capability].append(token)
        try:
            yield token
        finally:
            if token in leases[capability]:
                leases[capability].remove(token)

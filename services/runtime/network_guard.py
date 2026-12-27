"""
AegisKernel: Network, CCNA-Attack & Sniffing-Safe Deception Guard
===================================================================
Protects autonomous AI agents and hosts against network-layer attacks:
1. Sniffing Prevention: Enforces TLS/HTTPS-only outbound egress; blocks plaintext
   http://, ftp://, telnet://, and cleartext credential transport.
2. SSRF & Lateral Movement Defense (CCNA / Internal Recon): Blocks RFC 1918
   private subnets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), link-local/cloud
   metadata endpoints (169.254.169.254), and loopback targets unless explicitly
   whitelisted.
3. Active Deception Shunt: When an attacker probes restricted internal IPs,
   redirects/tags the event for Ghost-Mirror decoy honeypot engagement.
"""

import ipaddress
from urllib.parse import urlparse
from typing import List, Optional, Set, Tuple


class NetworkSecurityViolation(PermissionError):
    """Raised when an outbound network request violates TLS, SSRF, or sniffing policies."""
    def __init__(self, message: str, deception_shunt: bool = False, decoy_target: Optional[str] = None):
        super().__init__(message)
        self.deception_shunt = deception_shunt
        self.decoy_target = decoy_target


# Restricted internal/metadata networks (SSRF & lateral movement targets)
RESTRICTED_CIDRS: Tuple[ipaddress._BaseNetwork, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # AWS/GCP/Azure Cloud Metadata
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)

# Cleartext schemes vulnerable to passive packet sniffing
CLEARTEXT_SCHEMES: Set[str] = {"http", "ftp", "telnet", "ws"}


class NetworkDeceptionGuard:
    """
    Deterministic network egress policy + deception shunting guard.
    """
    def __init__(
        self,
        allowed_domains: Optional[List[str]] = None,
        require_tls: bool = True,
        enable_deception_shunt: bool = True,
        decoy_endpoint: str = "firecracker://honeypot-net-01.internal",
    ):
        self.allowed_domains: Set[str] = set(d.lower() for d in (allowed_domains or []))
        self.require_tls = require_tls
        self.enable_deception_shunt = enable_deception_shunt
        self.decoy_endpoint = decoy_endpoint

    def validate_egress_url(self, raw_url: str) -> str:
        """
        Validates an outbound URL against:
        - Cleartext / sniffing schemes (http, ftp, telnet)
        - Private / metadata IP SSRF & lateral movement
        - Optional explicit domain whitelist
        """
        parsed = urlparse(str(raw_url).strip())
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()

        if not scheme or not host:
            raise NetworkSecurityViolation(f"Malformed outbound network target: {raw_url}")

        # 1. Anti-Sniffing: Reject plaintext protocols
        if self.require_tls and scheme in CLEARTEXT_SCHEMES:
            raise NetworkSecurityViolation(
                f"Sniffing Risk Blocked: Cleartext protocol '{scheme}://' is forbidden; TLS (https/wss) required."
            )

        if scheme not in {"https", "wss"}:
            raise NetworkSecurityViolation(f"Unsupported network scheme '{scheme}://'.")

        # 2. Check if host is a literal IP in restricted SSRF / lateral-movement CIDRs
        try:
            ip_obj = ipaddress.ip_address(host)
            for net in RESTRICTED_CIDRS:
                if ip_obj in net:
                    raise NetworkSecurityViolation(
                        f"Lateral Movement / SSRF Blocked: Target IP '{host}' lies in restricted CIDR {net}.",
                        deception_shunt=self.enable_deception_shunt,
                        decoy_target=self.decoy_endpoint if self.enable_deception_shunt else None,
                    )
        except ValueError:
            # Host is a domain name; block localhost aliases
            if host in {"localhost", "metadata.google.internal"} or host.endswith(".internal"):
                raise NetworkSecurityViolation(
                    f"Internal Host Recon Blocked: '{host}' is a restricted internal target.",
                    deception_shunt=self.enable_deception_shunt,
                    decoy_target=self.decoy_endpoint if self.enable_deception_shunt else None,
                )

        # 3. Domain Whitelist Check (if configured)
        if self.allowed_domains and host not in self.allowed_domains:
            raise NetworkSecurityViolation(
                f"Egress Domain Denied: '{host}' is not in authorized domain whitelist."
            )

        return str(raw_url).strip()

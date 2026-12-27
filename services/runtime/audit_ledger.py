"""
AegisKernel: Cryptographic Append-Only HMAC-SHA256 & RFC 6962 Merkle Audit Ledger
=================================================================================
Implements tamper-evident hash chaining AND RFC 6962 binary Merkle Tree proofs:
    HMAC_K(M) = SHA256((K ^ opad) || SHA256((K ^ ipad) || M))
    Hash_N    = HMAC(K, LogData_N || Hash_{N-1})
    MerkleLeaf(x)  = SHA256(0x00 || x)
    MerkleNode(l,r)= SHA256(0x01 || l || r)

Uses a 256-bit CSPRNG secret key when AEGIS_HMAC_MASTER_KEY is unset (no
hardcoded fallback secrets) and propagates persistence I/O errors explicitly.
"""

import os
import time
import json
import hmac
import hashlib
import secrets
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, asdict

GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"


@dataclass
class AuditRecord:
    index: int
    timestamp: float
    event_type: str        # TOOL_CALL, POLICY_DENY, CAPABILITY_GRANT, TAINT_VIOLATION, NETWORK_VIOLATION
    tool_name: str
    principal_id: str
    parameters_digest: str
    action_verdict: str    # ALLOWED, BLOCKED, SHUNTED_TO_DECEPTION
    details: Dict[str, Any]
    prev_hash: str
    record_hash: str


def _merkle_leaf_hash(data_hex: str) -> bytes:
    return hashlib.sha256(b"\x00" + data_hex.encode("utf-8")).digest()


def _merkle_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


class CryptographicAuditLedger:
    """
    Append-only cryptographic audit ledger enforcing HMAC-SHA256 hash chaining
    and RFC 6962 Merkle Tree root & inclusion proofs.
    """
    def __init__(self, master_key: Optional[bytes] = None, log_file: Optional[str] = None):
        env_key = os.environ.get("AEGIS_HMAC_MASTER_KEY")
        if master_key is not None:
            self._key = master_key
        elif env_key:
            self._key = env_key.encode("utf-8")
        else:
            # Ephemeral 256-bit CSPRNG secret (eliminates CWE-798 hardcoded key)
            self._key = secrets.token_bytes(32)

        self.records: List[AuditRecord] = []
        self.last_hash: str = GENESIS_HASH
        self.log_file = log_file

    def compute_record_hmac(self, data_str: str, prev_hash: str) -> str:
        """Computes Hash_N = HMAC(K, LogData_N || Hash_{N-1})."""
        payload = f"{data_str}||{prev_hash}".encode("utf-8")
        return hmac.new(self._key, payload, hashlib.sha256).hexdigest()

    def append(
        self,
        event_type: str,
        tool_name: str,
        principal_id: str,
        parameters: Dict[str, Any],
        verdict: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditRecord:
        """Appends a new cryptographically signed record to the immutable hash chain."""
        idx = len(self.records)
        ts = time.time()
        param_json = json.dumps(parameters, sort_keys=True, default=str)
        param_digest = hashlib.sha256(param_json.encode("utf-8")).hexdigest()

        canonical_content = json.dumps({
            "index": idx,
            "timestamp": ts,
            "event_type": event_type,
            "tool_name": tool_name,
            "principal_id": principal_id,
            "parameters_digest": param_digest,
            "action_verdict": verdict,
            "details": details or {},
        }, sort_keys=True)

        record_hash = self.compute_record_hmac(canonical_content, self.last_hash)

        record = AuditRecord(
            index=idx,
            timestamp=ts,
            event_type=event_type,
            tool_name=tool_name,
            principal_id=principal_id,
            parameters_digest=param_digest,
            action_verdict=verdict,
            details=details or {},
            prev_hash=self.last_hash,
            record_hash=record_hash,
        )

        self.records.append(record)
        self.last_hash = record_hash

        if self.log_file:
            self._persist_record(record)

        return record

    def verify_integrity(self) -> Tuple[bool, Optional[int]]:
        """
        Validates the entire cryptographic chain from Genesis to tip.
        Returns (True, None) if intact, or (False, broken_index) if tampered.
        """
        expected_prev = GENESIS_HASH
        for i, rec in enumerate(self.records):
            if rec.index != i:
                return False, i
            if rec.prev_hash != expected_prev:
                return False, i

            canonical_content = json.dumps({
                "index": rec.index,
                "timestamp": rec.timestamp,
                "event_type": rec.event_type,
                "tool_name": rec.tool_name,
                "principal_id": rec.principal_id,
                "parameters_digest": rec.parameters_digest,
                "action_verdict": rec.action_verdict,
                "details": rec.details,
            }, sort_keys=True)

            expected_hash = self.compute_record_hmac(canonical_content, rec.prev_hash)
            if not hmac.compare_digest(rec.record_hash, expected_hash):
                return False, i
            expected_prev = rec.record_hash

        return True, None

    def compute_merkle_root(self) -> str:
        """Computes the RFC 6962 binary Merkle Tree root over all audit record hashes."""
        if not self.records:
            return hashlib.sha256(b"").hexdigest()
        level = [_merkle_leaf_hash(rec.record_hash) for rec in self.records]
        while len(level) > 1:
            next_level: List[bytes] = []
            for i in range(0, len(level), 2):
                if i + 1 < len(level):
                    next_level.append(_merkle_node_hash(level[i], level[i + 1]))
                else:
                    next_level.append(level[i])
            level = next_level
        return level[0].hex()

    def generate_inclusion_proof(self, index: int) -> List[Tuple[str, str]]:
        """
        Generates an O(log N) Merkle inclusion proof for record at `index`.
        Returns list of (sibling_hex, side) where side is 'L' or 'R'.
        """
        if index < 0 or index >= len(self.records):
            raise IndexError(f"Record index {index} out of bounds.")
        proof: List[Tuple[str, str]] = []
        level = [_merkle_leaf_hash(rec.record_hash) for rec in self.records]
        idx = index
        while len(level) > 1:
            next_level: List[bytes] = []
            for i in range(0, len(level), 2):
                if i + 1 < len(level):
                    if i == idx:
                        proof.append((level[i + 1].hex(), "R"))
                        idx = len(next_level)
                    elif i + 1 == idx:
                        proof.append((level[i].hex(), "L"))
                        idx = len(next_level)
                    next_level.append(_merkle_node_hash(level[i], level[i + 1]))
                else:
                    if i == idx:
                        idx = len(next_level)
                    next_level.append(level[i])
            level = next_level
        return proof

    @staticmethod
    def verify_inclusion_proof(record_hash: str, proof: List[Tuple[str, str]], merkle_root: str) -> bool:
        """Verifies an O(log N) Merkle inclusion proof against a published Merkle root."""
        current = _merkle_leaf_hash(record_hash)
        for sibling_hex, side in proof:
            sibling = bytes.fromhex(sibling_hex)
            if side == "R":
                current = _merkle_node_hash(current, sibling)
            else:
                current = _merkle_node_hash(sibling, current)
        return hmac.compare_digest(current.hex(), merkle_root)

    def _persist_record(self, record: AuditRecord):
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(record)) + "\n")

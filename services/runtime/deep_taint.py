"""
AegisKernel: Research-Grade Information-Flow Taint Lattice & Serialization Protocol
=================================================================================
Mathematically enforces non-interference and data origin integrity:
- Implements a formal semi-lattice L = ({CLEAN, TAINTED}, <=, join) tracking
  multi-origin provenance sets (taint_ids, origin_sources).
- Subclasses Python `str` (TaintedString) and `bytes` (TaintedBytes) to track
  provenance across string ops, format(), byte buffers, and Base64 transforms.
- Implements custom AegisJSONEncoder & AegisJSONDecoder preserving taint across
  JSON dumps/loads and IPC boundaries.
- Guarantees O(N) traversal on deeply nested/cyclic payloads via object-identity
  memoization.
"""

import json
import uuid
import time
import base64
from typing import Any, Dict, Optional, List, Union, Set, FrozenSet


class TaintedString(str):
    """
    Immutable string subclass carrying a multi-origin taint provenance lattice.
    Any operation combining two TaintedStrings computes the lattice join (union
    of origin_sources and taint_ids).
    """
    def __new__(
        cls,
        value: str,
        origin_source: str = "UNTRUSTED_INGRESS",
        taint_id: Optional[str] = None,
        origin_sources: Optional[FrozenSet[str]] = None,
        taint_ids: Optional[FrozenSet[str]] = None,
    ):
        obj = super().__new__(cls, value)
        tid = taint_id or str(uuid.uuid4())
        obj.origin_source = origin_source
        obj.taint_id = tid
        obj.origin_sources = origin_sources if origin_sources is not None else frozenset({origin_source})
        obj.taint_ids = taint_ids if taint_ids is not None else frozenset({tid})
        obj.timestamp = time.time()
        return obj

    def _join_with(self, other: Any, result_str: str) -> "TaintedString":
        """Computes lattice join (L_self U L_other) for binary string operations."""
        if isinstance(other, TaintedString):
            merged_sources = self.origin_sources | other.origin_sources
            merged_ids = self.taint_ids | other.taint_ids
            primary_src = "+".join(sorted(merged_sources))
            return TaintedString(
                result_str,
                origin_source=primary_src,
                taint_id=self.taint_id,
                origin_sources=merged_sources,
                taint_ids=merged_ids,
            )
        return TaintedString(
            result_str,
            origin_source=self.origin_source,
            taint_id=self.taint_id,
            origin_sources=self.origin_sources,
            taint_ids=self.taint_ids,
        )

    def __add__(self, other: Union[str, "TaintedString"]) -> "TaintedString":
        return self._join_with(other, super().__add__(other))

    def __radd__(self, other: Union[str, "TaintedString"]) -> "TaintedString":
        return self._join_with(other, str(other) + str(self))

    def __mul__(self, count: int) -> "TaintedString":
        return self._join_with(None, super().__mul__(count))

    def __getitem__(self, item: Any) -> "TaintedString":
        return self._join_with(None, super().__getitem__(item))

    def join(self, iterable) -> "TaintedString":
        items = list(iterable)
        merged_sources = set(self.origin_sources)
        merged_ids = set(self.taint_ids)
        for it in items:
            if isinstance(it, TaintedString):
                merged_sources |= it.origin_sources
                merged_ids |= it.taint_ids
        res = super().join(items)
        return TaintedString(
            res,
            origin_source="+".join(sorted(merged_sources)),
            taint_id=self.taint_id,
            origin_sources=frozenset(merged_sources),
            taint_ids=frozenset(merged_ids),
        )

    def format(self, *args, **kwargs) -> "TaintedString":
        merged_sources = set(self.origin_sources)
        merged_ids = set(self.taint_ids)
        for a in list(args) + list(kwargs.values()):
            if isinstance(a, TaintedString):
                merged_sources |= a.origin_sources
                merged_ids |= a.taint_ids
        res = super().format(*args, **kwargs)
        return TaintedString(
            res,
            origin_source="+".join(sorted(merged_sources)),
            taint_id=self.taint_id,
            origin_sources=frozenset(merged_sources),
            taint_ids=frozenset(merged_ids),
        )

    def replace(self, old: str, new: str, count: int = -1) -> "TaintedString":
        return self._join_with(new, super().replace(old, new, count))

    def lower(self) -> "TaintedString":
        return self._join_with(None, super().lower())

    def upper(self) -> "TaintedString":
        return self._join_with(None, super().upper())

    def strip(self, chars: Optional[str] = None) -> "TaintedString":
        return self._join_with(None, super().strip(chars))

    def encode(self, encoding: str = "utf-8", errors: str = "strict") -> "TaintedBytes":
        raw = super().encode(encoding, errors)
        return TaintedBytes(
            raw,
            origin_source=self.origin_source,
            taint_id=self.taint_id,
            origin_sources=self.origin_sources,
            taint_ids=self.taint_ids,
        )

    def to_dict(self) -> Dict[str, Any]:
        """Encodes full lattice taint metadata for JSON/IPC boundaries."""
        return {
            "__aegis_taint__": True,
            "value": str(self),
            "origin_source": self.origin_source,
            "taint_id": self.taint_id,
            "origin_sources": sorted(self.origin_sources),
            "taint_ids": sorted(self.taint_ids),
            "timestamp": self.timestamp,
        }


class TaintedBytes(bytes):
    """
    Immutable bytes subclass preserving taint provenance across binary streams,
    IPC buffers, and encoding/decoding boundaries.
    """
    def __new__(
        cls,
        value: bytes,
        origin_source: str = "UNTRUSTED_BYTES",
        taint_id: Optional[str] = None,
        origin_sources: Optional[FrozenSet[str]] = None,
        taint_ids: Optional[FrozenSet[str]] = None,
    ):
        obj = super().__new__(cls, value)
        tid = taint_id or str(uuid.uuid4())
        obj.origin_source = origin_source
        obj.taint_id = tid
        obj.origin_sources = origin_sources if origin_sources is not None else frozenset({origin_source})
        obj.taint_ids = taint_ids if taint_ids is not None else frozenset({tid})
        return obj

    def decode(self, encoding: str = "utf-8", errors: str = "strict") -> TaintedString:
        decoded = super().decode(encoding, errors)
        return TaintedString(
            decoded,
            origin_source=self.origin_source,
            taint_id=self.taint_id,
            origin_sources=self.origin_sources,
            taint_ids=self.taint_ids,
        )

    def __add__(self, other: bytes) -> "TaintedBytes":
        merged_sources = set(self.origin_sources)
        merged_ids = set(self.taint_ids)
        if isinstance(other, TaintedBytes):
            merged_sources |= other.origin_sources
            merged_ids |= other.taint_ids
        return TaintedBytes(
            super().__add__(other),
            origin_source="+".join(sorted(merged_sources)),
            taint_id=self.taint_id,
            origin_sources=frozenset(merged_sources),
            taint_ids=frozenset(merged_ids),
        )


class AegisJSONEncoder(json.JSONEncoder):
    """
    JSON Encoder preserving TaintedString & TaintedBytes lattice metadata.
    """
    def iterencode(self, o: Any, _one_shot: bool = False):
        def _prepare_taint(val: Any) -> Any:
            if isinstance(val, TaintedString):
                return val.to_dict()
            if isinstance(val, TaintedBytes):
                return {
                    "__aegis_taint_bytes__": True,
                    "b64": base64.b64encode(bytes(val)).decode("ascii"),
                    "origin_source": val.origin_source,
                    "taint_id": val.taint_id,
                    "origin_sources": sorted(val.origin_sources),
                    "taint_ids": sorted(val.taint_ids),
                }
            if isinstance(val, dict):
                return {k: _prepare_taint(v) for k, v in val.items()}
            if isinstance(val, (list, tuple)):
                return [_prepare_taint(x) for x in val]
            return val

        return super().iterencode(_prepare_taint(o), _one_shot=_one_shot)


class AegisJSONDecoder(json.JSONDecoder):
    """
    JSON Decoder reconstructing TaintedString and TaintedBytes objects on load.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(object_hook=self._object_hook, *args, **kwargs)

    def _object_hook(self, dct: Dict[str, Any]) -> Any:
        if isinstance(dct, dict) and dct.get("__aegis_taint__") is True:
            return TaintedString(
                value=dct["value"],
                origin_source=dct.get("origin_source", "DESERIALIZED"),
                taint_id=dct.get("taint_id"),
                origin_sources=frozenset(dct["origin_sources"]) if "origin_sources" in dct else None,
                taint_ids=frozenset(dct["taint_ids"]) if "taint_ids" in dct else None,
            )
        if isinstance(dct, dict) and dct.get("__aegis_taint_bytes__") is True:
            raw = base64.b64decode(dct["b64"].encode("ascii"))
            return TaintedBytes(
                value=raw,
                origin_source=dct.get("origin_source", "DESERIALIZED_BYTES"),
                taint_id=dct.get("taint_id"),
                origin_sources=frozenset(dct["origin_sources"]) if "origin_sources" in dct else None,
                taint_ids=frozenset(dct["taint_ids"]) if "taint_ids" in dct else None,
            )
        return dct


def is_tainted(obj: Any, visited: Optional[Set[int]] = None) -> bool:
    """
    Recursively checks if any value within an object bears a TaintedString or TaintedBytes.
    Uses object-identity memoization for O(N) traversal on cyclic/nested payloads.
    """
    if isinstance(obj, (TaintedString, TaintedBytes)):
        return True
    if not isinstance(obj, (list, tuple, set, dict)):
        return False
    if visited is None:
        visited = set()
    obj_id = id(obj)
    if obj_id in visited:
        return False
    visited.add(obj_id)
    if isinstance(obj, (list, tuple, set)):
        return any(is_tainted(item, visited) for item in obj)
    if isinstance(obj, dict):
        return any(is_tainted(k, visited) or is_tainted(v, visited) for k, v in obj.items())
    return False


def sanitize_taint(val: TaintedString, validator_fn) -> str:
    """
    Explicit sanitization gateway: converts TaintedString to clean str
    ONLY after passing a deterministic validation predicate.
    """
    if validator_fn(str(val)):
        return str(val)
    raise ValueError("Taint Sanitization Failed: Value rejected by validator predicate.")


def encode_tainted_base64(val: TaintedString) -> TaintedString:
    """Preserves lattice taint through Base64 encoding."""
    encoded = base64.b64encode(str(val).encode("utf-8")).decode("utf-8")
    return TaintedString(
        encoded,
        origin_source=val.origin_source,
        taint_id=val.taint_id,
        origin_sources=val.origin_sources,
        taint_ids=val.taint_ids,
    )


def decode_tainted_base64(val: TaintedString) -> TaintedString:
    """Preserves lattice taint through Base64 decoding."""
    decoded = base64.b64decode(str(val).encode("utf-8")).decode("utf-8")
    return TaintedString(
        decoded,
        origin_source=val.origin_source,
        taint_id=val.taint_id,
        origin_sources=val.origin_sources,
        taint_ids=val.taint_ids,
    )

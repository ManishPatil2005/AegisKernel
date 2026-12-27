"""
AegisKernel: Drop-In Agent Framework Integration Adapters
=========================================================
Provides 1-line zero-trust wrapping for LangChain, CrewAI, AutoGen,
and OpenAI tool-calling functions without modifying framework internals.
"""

from typing import Callable, List, Optional, Any
from .runtime import AegisSecurityRuntime, default_runtime
from .capability_engine import CapabilityType


class AegisToolGuard:
    """
    Framework-agnostic adapter wrapping arbitrary agent tools with AegisKernel's
    CBAC, multi-origin taint lattice, canonical path, network, and kernel checks.
    """
    def __init__(self, runtime: Optional[AegisSecurityRuntime] = None):
        self.runtime = runtime or default_runtime

    def wrap(
        self,
        tool_fn: Callable,
        required_capabilities: Optional[List[CapabilityType]] = None,
        path_param: Optional[str] = None,
        url_param: Optional[str] = None,
        require_clean: bool = True,
        enforce_seccomp: bool = False,
        principal_id: str = "agent-tool-runner",
    ) -> Callable:
        """Wraps a callable tool or LangChain/CrewAI run method with zero-trust policy."""
        return self.runtime.protect(
            required_capabilities=required_capabilities,
            path_param=path_param,
            url_param=url_param,
            require_clean=require_clean,
            enforce_seccomp=enforce_seccomp,
            principal_id=principal_id,
        )(tool_fn)


def wrap_agent_tool(
    tool_fn: Callable,
    required_capabilities: Optional[List[CapabilityType]] = None,
    path_param: Optional[str] = None,
    url_param: Optional[str] = None,
    require_clean: bool = True,
    runtime: Optional[AegisSecurityRuntime] = None,
) -> Callable:
    """Convenience 1-line wrapper for securing any Python/LangChain/CrewAI tool."""
    guard = AegisToolGuard(runtime=runtime)
    return guard.wrap(
        tool_fn=tool_fn,
        required_capabilities=required_capabilities,
        path_param=path_param,
        url_param=url_param,
        require_clean=require_clean,
    )

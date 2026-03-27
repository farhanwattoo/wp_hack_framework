"""
Base module and result types for all security assessment modules.
Every assessment module inherits from BaseModule and returns ModuleResult.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class ModuleResult:
    """
    Holds the result of a single module run.
    Attributes: module_id, target, ok (success flag), status, data dict, optional error/duration.
    """
    module_id: str
    target: str
    ok: bool
    status: str  # "ok", "error", "skipped", "warning"
    data: Dict[str, Any]
    error: Optional[str] = None
    duration: Optional[float] = None


class BaseModule:
    """
    Base class for all assessment modules. Subclasses must set module_id, name, description
    and implement run(target, context) returning a ModuleResult.
    """

    module_id: str = "base_module"
    name: str = "Base Module"
    description: str = "Base module description"
    enabled_by_default: bool = True
    config_key: Optional[str] = None

    def __init__(self) -> None:
        """Initialize the module; no arguments required."""
        pass

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        """
        Run this module against one target. Subclasses must implement.
        :param target: Target URL or hostname to assess.
        :param context: Shared context (config, session, base_path, etc.).
        :return: ModuleResult with ok, status, and data.
        """
        raise NotImplementedError("Subclasses must implement run()")

    def get_config(self, config_manager: Any) -> Dict[str, Any]:
        """Return module-specific config from config_manager using config_key."""
        if self.config_key:
            return config_manager.get(self.config_key, {})
        return {}

    def validate_target(self, target: str) -> bool:
        """Return True if this target is suitable for the module (override as needed)."""
        return True

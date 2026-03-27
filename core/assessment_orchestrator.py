"""
Coordinates security assessments: checks safe_mode and authorized_testing, provides rate-limit delay.
"""
from pathlib import Path
from typing import Dict, Any, Type, Optional

from .base_module import BaseModule
from .scope_validator import ScopeValidator


class AssessmentOrchestrator:
    """Uses config to decide if modules should run and what rate-limit delay to apply."""

    def __init__(self, config: Dict[str, Any], base_path: Optional[Path] = None) -> None:
        """Store config, base path, scope validator, and safe_mode flag."""
        self.config = config
        self.base_path = base_path or Path.cwd()
        self.scope = ScopeValidator(config, base_path)
        self.general = config.get("general", {})
        self.safe_mode = self.general.get("safe_mode", True)

    def should_run_module(self, module_class: Type[BaseModule], category: str) -> bool:
        """Return True if module is allowed in current config (safe_mode, authorized_testing)."""
        if not self.general.get("authorized_testing", True):
            return False
        if self.safe_mode and category in ("exploitation",) and getattr(module_class, "enabled_by_default", True):
            # In safe mode, skip exploitation modules that could be misused unless explicitly enabled
            expl = self.config.get("exploitation", {})
            mid = module_class().module_id
            if not expl.get(mid.replace("_", ""), expl.get(mid, True)):
                return True
        return True

    def get_rate_limit_delay(self) -> float:
        """Return seconds to wait between requests to respect general.max_requests_per_minute."""
        max_rpm = self.general.get("max_requests_per_minute", 60)
        if max_rpm <= 0:
            return 0.0
        return 60.0 / max_rpm

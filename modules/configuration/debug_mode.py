"""
Detect debug/development mode exposure. Detection only.
"""

from typing import Dict, Any

import requests
from core.base_module import BaseModule, ModuleResult


class DebugMode(BaseModule):
    module_id = "debug_mode"
    name = "Debug Mode"
    description = "Detect debug or development mode exposure"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "debug_indicators": [], "risk": "Low"}

        try:
            r = session.get(base, timeout=timeout)
            text = r.text.lower()
            if "wp_debug" in text or "debug mode" in text or "deprecated:" in text:
                data["debug_indicators"].append("Possible WP_DEBUG or deprecation notices in output")
                data["risk"] = "Medium"
            if "stack trace" in text or "fatal error" in text:
                data["debug_indicators"].append("Stack trace or fatal error visible")
                data["risk"] = "High"
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)

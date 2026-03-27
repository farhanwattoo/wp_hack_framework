"""
Analyze security headers. Detection only - no modification.
"""

from pathlib import Path
from typing import Dict, Any, List

import requests
from core.base_module import BaseModule, ModuleResult

RECOMMENDED_HEADERS = [
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Content-Security-Policy",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
]


class SecurityHeaders(BaseModule):
    module_id = "security_headers"
    name = "Security Headers"
    description = "Check for missing security headers"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "present": [], "missing": [], "risk": "Low"}

        try:
            r = session.get(base, timeout=timeout)
            for h in RECOMMENDED_HEADERS:
                if h in r.headers:
                    data["present"].append(h)
                else:
                    data["missing"].append(h)
            if len(data["missing"]) > 4:
                data["risk"] = "Medium"
            if "Strict-Transport-Security" in data["missing"] or "X-Content-Type-Options" in data["missing"]:
                data["risk"] = "Medium"
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)

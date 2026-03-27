"""
Identify potential XSS vectors. Detection only - no payload execution.
"""

import re
from typing import Dict, Any

import requests
from core.base_module import BaseModule, ModuleResult


class XssDetector(BaseModule):
    module_id = "xss_detector"
    name = "XSS Detector"
    description = "Identify potential XSS vectors (no payload execution)"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "potential_vectors": [], "reflected_params": []}

        # Check common params that echo back (reflected XSS indicator)
        params_to_check = ["s", "q", "search", "query", "id", "page", "redirect", "url"]
        try:
            for param in params_to_check[:5]:
                r = session.get(base, params={param: "XSS_TEST_SAFE"}, timeout=timeout)
                if r.status_code == 200 and "XSS_TEST_SAFE" in r.text:
                    data["reflected_params"].append(param)
            if data["reflected_params"]:
                data["potential_vectors"].append("Reflected input in response - manual XSS testing recommended")
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)

"""
Test for CSRF on login/forms. Detection only - no state change.
"""

from typing import Dict, Any

import requests
from core.base_module import BaseModule, ModuleResult


class CsrfTester(BaseModule):
    module_id = "csrf_tester"
    name = "CSRF Tester"
    description = "Check for CSRF protections on forms (no state change)"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "login_form_has_nonce": False, "recommendation": ""}

        try:
            r = session.get(f"{base}/wp-login.php", timeout=timeout)
            if r.status_code != 200:
                return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
            text = r.text
            if "wp-login.php" not in text:
                return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
            if "log" in text and "pwd" in text:
                if "_wpnonce" in text or "nonce" in text.lower():
                    data["login_form_has_nonce"] = True
                    data["recommendation"] = "Login form appears to use nonce."
                else:
                    data["recommendation"] = "Verify CSRF token on wp-login form for state-changing actions."
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)

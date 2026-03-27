"""
Authentication testing: default credentials, XML-RPC availability, wp-login checks.
For authorized penetration testing only.
"""
from __future__ import annotations

import requests
import urllib3
from typing import Dict, Any
from core.base_module import BaseModule, ModuleResult

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# Common default credential pairs (user, pass) - for authorized testing only
DEFAULT_CREDS = [
    ("admin", "admin"),
    ("administrator", "administrator"),
    ("admin", "password"),
    ("admin", "123456"),
    ("admin", "wordpress"),
    ("admin", ""),
    ("root", "root"),
    ("test", "test"),
]


class AuthTester(BaseModule):
    """Test for default credentials and XML-RPC / wp-login availability."""

    module_id = "auth_tester"
    name = "Authentication Tester"
    description = "Default credential check and XML-RPC / wp-login availability (authorized testing only)"
    enabled_by_default = False

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"

        timeout = context.get("module_config", {}).get("timeout", 15)
        max_attempts = context.get("module_config", {}).get("max_default_attempts", 5)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {
            "target": base,
            "wp_login_accessible": False,
            "xmlrpc_accessible": False,
            "default_creds_tested": 0,
            "default_creds_found": None,
        }

        try:
            # wp-login.php
            try:
                r = session.get(f"{base}/wp-login.php", timeout=timeout)
                data["wp_login_accessible"] = r.status_code == 200 and ("wp-login" in r.text or "log" in r.text.lower())
            except Exception:
                pass

            # XML-RPC
            try:
                r = session.get(f"{base}/xmlrpc.php", timeout=timeout)
                data["xmlrpc_accessible"] = r.status_code == 200 and "XML-RPC" in r.text
            except Exception:
                pass

            # Optional: try a few default creds (no brute force - limited attempts)
            if data["wp_login_accessible"]:
                for i, (user, pwd) in enumerate(DEFAULT_CREDS):
                    if i >= max_attempts:
                        break
                    data["default_creds_tested"] += 1
                    try:
                        r = session.post(
                            f"{base}/wp-login.php",
                            data={"log": user, "pwd": pwd, "wp-submit": "Log In"},
                            timeout=timeout,
                            allow_redirects=False,
                        )
                        if r.status_code == 302 and "wp-admin" in (r.headers.get("Location") or ""):
                            data["default_creds_found"] = [user, "(redacted)"]
                            break
                    except Exception:
                        pass

            return ModuleResult(
                module_id=self.module_id,
                target=target,
                ok=True,
                status="ok",
                data=data,
            )
        except Exception as e:
            return ModuleResult(
                module_id=self.module_id,
                target=target,
                ok=False,
                status="error",
                error=str(e),
                data=data,
            )

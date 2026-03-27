"""
Admin access testing: detect admin users, password reset exposure, user enumeration.
For authorized penetration testing only.
"""
from __future__ import annotations

import re
import requests
import urllib3
from typing import Dict, Any, List
from core.base_module import BaseModule, ModuleResult

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class AdminAccess(BaseModule):
    """Check admin user enumeration and password reset / author archive exposure."""

    module_id = "admin_access"
    name = "Admin Access Tester"
    description = "User enumeration and admin/password-reset endpoint checks (authorized testing only)"
    enabled_by_default = False

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"

        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {
            "target": base,
            "author_archives": [],
            "rest_user_available": False,
            "wp_json_users": False,
            "findings": [],
        }

        try:
            # Author archive enumeration (?author=1, ?author=2, ...)
            for author_id in [1, 2]:
                try:
                    r = session.get(f"{base}/?author={author_id}", timeout=timeout, allow_redirects=True)
                    if r.status_code == 200:
                        data["author_archives"].append({"author_id": author_id, "url": r.url})
                except Exception:
                    pass

            # REST API user list (often restricted)
            try:
                r = session.get(f"{base}/wp-json/wp/v2/users", timeout=timeout)
                data["rest_user_available"] = r.status_code == 200 and "slug" in r.text
                if data["rest_user_available"]:
                    data["findings"].append({"type": "rest_user_enum", "url": f"{base}/wp-json/wp/v2/users"})
            except Exception:
                pass

            # wp-login.php?action=lostpassword
            try:
                r = session.get(f"{base}/wp-login.php?action=lostpassword", timeout=timeout)
                if r.status_code == 200 and ("lostpassword" in r.text or "password" in r.text.lower()):
                    data["findings"].append({"type": "password_reset_exposed", "url": f"{base}/wp-login.php?action=lostpassword"})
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

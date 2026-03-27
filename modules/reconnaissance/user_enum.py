"""
User enumeration: author archives, REST API users, oembed, etc.
"""
from __future__ import annotations

from typing import Dict, Any, List

import requests
from core.base_module import BaseModule, ModuleResult


class UserEnum(BaseModule):
    module_id = "user_enum"
    name = "User Enum"
    description = "Enumerate users via author archives and REST API"
    enabled_by_default = False

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "authors": [], "rest_users": False}

        try:
            for i in range(1, 5):
                try:
                    r = session.get(f"{base}/?author={i}", timeout=timeout, allow_redirects=True)
                    if r.status_code == 200 and r.url != base.rstrip("/") + "/":
                        data["authors"].append({"id": i, "redirect": r.url})
                except Exception:
                    pass
            try:
                r = session.get(f"{base}/wp-json/wp/v2/users", timeout=timeout)
                if r.status_code == 200 and "slug" in r.text:
                    data["rest_users"] = True
            except Exception:
                pass
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)

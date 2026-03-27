"""
Test default WordPress credentials (admin/admin, etc.). Authorized testing only.
"""
from __future__ import annotations

from pathlib import Path
from typing import Dict, Any, List

import requests
from core.base_module import BaseModule, ModuleResult


def _load_credentials(base_path: Path, max_pairs: int = 20) -> List[tuple]:
    out = []
    p = base_path / "data" / "credentials.txt"
    if p.exists():
        with open(p, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(":", 1)
                if len(parts) >= 2:
                    out.append((parts[0].strip(), parts[1].strip()))
                if len(out) >= max_pairs:
                    break
    if not out:
        out = [("admin", "admin"), ("administrator", "password"), ("admin", "123456"), ("admin", "wordpress")]
    return out


class DefaultCreds(BaseModule):
    module_id = "default_creds"
    name = "Default Credentials"
    description = "Test common default WordPress logins (authorized only)"
    enabled_by_default = False
    config_key = "authentication"

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        cfg = context.get("module_config", {}) or context.get("config", {}).get("authentication", {})
        if not cfg.get("default_creds", True):
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="skipped", data={"target": base, "skipped": "disabled"})
        timeout = context.get("module_config", {}).get("timeout", 15)
        base_path = context.get("base_path") or Path.cwd()
        creds = _load_credentials(base_path, max_pairs=cfg.get("max_default_attempts", 10))
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "tested": 0, "found": None}

        try:
            login_url = f"{base}/wp-login.php"
            for user, pwd in creds:
                data["tested"] += 1
                try:
                    r = session.post(
                        login_url,
                        data={"log": user, "pwd": pwd, "wp-submit": "Log In"},
                        timeout=timeout,
                        allow_redirects=False,
                    )
                    if r.status_code == 302 and "wp-admin" in (r.headers.get("Location") or ""):
                        data["found"] = [user, "(redacted)"]
                        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
                except Exception:
                    continue
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)

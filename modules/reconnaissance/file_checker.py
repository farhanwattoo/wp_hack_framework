"""
Check exposed WordPress files (wp-config, xmlrpc, uploads, etc.) from data/wp_files.txt.
"""
from __future__ import annotations

from pathlib import Path
from typing import Dict, Any, List

import requests
from core.base_module import BaseModule, ModuleResult


def _load_wp_files(base_path: Path) -> List[str]:
    p = base_path / "data" / "wp_files.txt"
    if not p.exists():
        return [
            "/wp-login.php", "/wp-admin/", "/xmlrpc.php", "/wp-content/uploads/",
            "/wp-config.php", "/readme.html", "/license.txt", "/wp-includes/version.php",
        ]
    out = []
    with open(p, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(line if line.startswith("/") else "/" + line)
    return out or ["/wp-login.php", "/xmlrpc.php"]


class FileChecker(BaseModule):
    module_id = "file_checker"
    name = "File Checker"
    description = "Check WordPress file accessibility from wp_files.txt"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 10)
        base_path = context.get("base_path") or Path.cwd()
        paths = _load_wp_files(base_path)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "accessible_files": [], "wordpress_detected": False}

        for path in paths[:30]:
            try:
                r = session.get(base + path, timeout=timeout)
                if r.status_code < 400:
                    data["accessible_files"].append({"path": path, "status": r.status_code})
                    if "wp-login" in path and ("wp-login" in r.text or "WordPress" in r.text):
                        data["wordpress_detected"] = True
            except Exception:
                continue
        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)

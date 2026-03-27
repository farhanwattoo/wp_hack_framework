"""
Check for exposed sensitive files (wp-config.php, readme, etc.). Detection only.
"""

from pathlib import Path
from typing import Dict, Any, List

import requests
from core.base_module import BaseModule, ModuleResult


def _default_paths() -> List[str]:
    return [
        "/wp-config.php", "/wp-config.php.bak", "/readme.html", "/license.txt",
        "/.env", "/wp-includes/version.php", "/xmlrpc.php",
    ]


class FileExposure(BaseModule):
    module_id = "file_exposure"
    name = "File Exposure"
    description = "Identify exposed sensitive files (no data read)"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False
        base_path = context.get("base_path") or Path.cwd()
        paths = _default_paths()
        custom = base_path / "data" / "wp_files.txt"
        if custom.exists():
            with open(custom, "r", encoding="utf-8") as f:
                paths = [p.strip() for p in f if p.strip() and not p.startswith("#")]
                paths = [p if p.startswith("/") else "/" + p for p in paths] or _default_paths()

        data = {"target": base, "exposed": [], "checked": len(paths)}

        for path in paths[:40]:
            try:
                r = session.get(base + path, timeout=timeout)
                if r.status_code == 200:
                    # Only record that the path is accessible, not content
                    data["exposed"].append({"path": path, "status": r.status_code})
            except Exception:
                continue
        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)

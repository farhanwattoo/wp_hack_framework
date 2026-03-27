"""
Check for directory listing enabled on sensitive paths. Detection only.
"""

from typing import Dict, Any

import requests
from core.base_module import BaseModule, ModuleResult


class DirectoryListing(BaseModule):
    module_id = "directory_listing"
    name = "Directory Listing"
    description = "Detect enabled directory listing on WordPress paths"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        paths = ["/wp-content/", "/wp-content/uploads/", "/wp-includes/", "/wp-content/plugins/"]
        data = {"target": base, "listing_enabled": []}

        for path in paths:
            try:
                r = session.get(base + path, timeout=timeout)
                if r.status_code == 200 and ("Index of" in r.text or "<title>Index of" in r.text):
                    data["listing_enabled"].append(path)
            except Exception:
                continue
        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)

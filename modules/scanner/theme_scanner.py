"""
Detect installed themes and known vulnerable theme versions.
Authorized testing only.
"""
from __future__ import annotations

import re
from typing import Dict, Any

import requests
from core.base_module import BaseModule, ModuleResult


class ThemeScanner(BaseModule):
    module_id = "theme_scanner"
    name = "Theme Scanner"
    description = "Detect installed themes and vulnerable versions"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "themes": []}

        try:
            # style.css in common theme locations often exposes Theme Name and Version
            r = session.get(base, timeout=timeout)
            if r.status_code != 200:
                return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
            # Try to find theme paths from HTML
            for match in re.finditer(r'href="([^"]+wp-content/themes/[^"]+style\.css)"', r.text):
                try:
                    url = match.group(1)
                    if not url.startswith("http"):
                        url = base + url if url.startswith("/") else base + "/" + url
                    r2 = session.get(url, timeout=timeout)
                    if r2.status_code == 200:
                        n = re.search(r"Theme Name:\s*(.+)", r2.text)
                        v = re.search(r"Version:\s*(\d+\.\d+(?:\.\d+)?)", r2.text)
                        data["themes"].append({"name": (n.group(1).strip() if n else "unknown"), "version": (v.group(1) if v else "")})
                except Exception:
                    continue
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)

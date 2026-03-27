"""
WordPress version detection from generator meta, readme, RDF, etc.
"""
from __future__ import annotations

import re
from typing import Dict, Any

import requests
from core.base_module import BaseModule, ModuleResult


class VersionDetector(BaseModule):
    module_id = "version_detector"
    name = "Version Detector"
    description = "Detect WordPress version from multiple sources"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "version": None, "sources": []}

        try:
            # Generator meta
            for url in [f"{base}/wp-login.php", base, f"{base}/?p=1"]:
                try:
                    r = session.get(url, timeout=timeout)
                    if r.status_code == 200:
                        m = re.search(r'<meta name="generator" content="WordPress (\d+\.\d+(?:\.\d+)?)', r.text)
                        if m:
                            data["version"] = m.group(1)
                            data["sources"].append({"url": url, "method": "generator_meta"})
                            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
                except Exception:
                    continue

            # readme.html
            try:
                r = session.get(f"{base}/readme.html", timeout=timeout)
                if r.status_code == 200:
                    m = re.search(r"Version (\d+\.\d+(?:\.\d+)?)", r.text)
                    if m:
                        data["version"] = m.group(1)
                        data["sources"].append({"url": f"{base}/readme.html", "method": "readme"})
            except Exception:
                pass

            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)

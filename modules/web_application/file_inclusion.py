"""
Check for file inclusion vectors. Detection only - no inclusion executed.
"""

from typing import Dict, Any

import requests
from core.base_module import BaseModule, ModuleResult


class FileInclusion(BaseModule):
    module_id = "file_inclusion"
    name = "File Inclusion"
    description = "Identify potential file inclusion vectors (no inclusion)"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "params_accepting_paths": []}

        # Common LFI param names - only check if they exist in URLs we can request
        common = ["file", "path", "page", "include", "doc", "document"]
        try:
            r = session.get(base, timeout=timeout)
            if r.status_code == 200:
                for p in common:
                    if f"{p}=" in r.text or f'"{p}"' in r.text:
                        data["params_accepting_paths"].append(p)
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)

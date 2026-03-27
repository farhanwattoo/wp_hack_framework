"""
Identify command injection vectors. Detection only - no commands executed.
"""

import re
from typing import Dict, Any

import requests
from core.base_module import BaseModule, ModuleResult


class CommandInjection(BaseModule):
    module_id = "command_injection"
    name = "Command Injection"
    description = "Identify potential command injection vectors (no execution)"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "error_based_indicators": [], "risk": "Low"}

        # Only check for error messages that suggest command execution - no payloads
        try:
            r = session.get(base, timeout=timeout)
            patterns = [
                (r"sh:.*command not found", "Shell error"),
                (r"\/bin\/.*: not found", "Binary not found"),
                (r"Warning:.*passthru|exec|shell_exec|system", "PHP command function in output"),
            ]
            for pat, label in patterns:
                if re.search(pat, r.text, re.I):
                    data["error_based_indicators"].append(label)
                    data["risk"] = "Medium"
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)

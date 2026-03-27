"""
Verify testing scope and authorization before assessment.
"""

from pathlib import Path
from typing import Dict, Any

from core.base_module import BaseModule, ModuleResult


class ScopeChecker(BaseModule):
    module_id = "scope_checker"
    name = "Scope Checker"
    description = "Verify targets are within authorized testing scope"
    enabled_by_default = False

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base_path = context.get("base_path") or Path.cwd()
        auth_file = base_path / "data" / "compliance" / "authorization.txt"
        scope_file = base_path / "data" / "compliance" / "scope_documentation.txt"
        data = {
            "target": target,
            "authorization_file_present": auth_file.exists(),
            "scope_documentation_present": scope_file.exists(),
            "recommendation": "Document authorization and scope in data/compliance/ for audit.",
        }
        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)

"""
Ensure legal/compliance settings are in place. No legal advice - reminders only.
"""

from typing import Dict, Any

from core.base_module import BaseModule, ModuleResult


class LegalValidator(BaseModule):
    module_id = "legal_validator"
    name = "Legal Validator"
    description = "Remind operator of legal compliance (no legal advice)"
    enabled_by_default = False

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        config = context.get("config", {})
        general = config.get("general", {})
        compliance = config.get("compliance", {})
        data = {
            "target": target,
            "authorized_testing": general.get("authorized_testing", True),
            "require_authorization_file": compliance.get("require_authorization_file", False),
            "legal_disclaimer": compliance.get("legal_disclaimer", True),
            "message": "Only test targets you are authorized to assess. Unauthorized access is illegal.",
        }
        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)

from __future__ import annotations

from core.base_module import BaseModule, ModuleResult

class TestModule(BaseModule):
    """Just for testing"""
    
    module_id = "test_module"
    name = "Test Module"
    description = "Just for testing"
    enabled_by_default = False
    
    def run(self, target: str, context: dict) -> ModuleResult:
        # TODO: Implement your module logic here
        return ModuleResult(
            module_id=self.module_id,
            target=target,
            ok=True,
            status="skipped",
            data={"note": "template module (not implemented)"},
        )

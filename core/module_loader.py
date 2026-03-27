"""
Discover and load assessment modules from modules/ and category subdirs (scanner, auth, etc.).
Resolves category names (e.g. 'scanner') or module IDs to module classes.
"""
import importlib
from pathlib import Path
from typing import Dict, Type, List

from .base_module import BaseModule

# Category subdirs under modules/ to scan for .py files
MODULE_CATEGORIES = [
    "scanner", "auth", "exploitation", "reconnaissance", "stealth",
    "configuration", "web_application", "reporting", "compliance",
]


class ModuleLoader:
    """Loads all BaseModule subclasses from modules/ and category subdirs; maps module_id to category."""

    def __init__(self) -> None:
        """Set modules base directory and category map."""
        self.base_dir = Path(__file__).parent.parent / "modules"
        self._module_categories: Dict[str, str] = {}

    def load_modules(self, quiet: bool = False) -> Dict[str, Type[BaseModule]]:
        """Import all .py files in category subdirs and top-level modules; return module_id -> class."""
        modules: Dict[str, Type[BaseModule]] = {}
        self._module_categories.clear()

        # 1) Category subdirs first (so e.g. reconnaissance/file_checker overrides top-level)
        for category in MODULE_CATEGORIES:
            subdir = self.base_dir / category
            if subdir.is_dir():
                self._load_from_dir(subdir, f"modules.{category}", category, modules, quiet)

        # 2) Top-level modules/*.py (backward compat; skip if module_id already loaded)
        self._load_from_dir(self.base_dir, "modules", "reconnaissance", modules, quiet)

        if not quiet:
            print(f"[*] Total modules loaded: {len(modules)}")
        return modules

    def _load_from_dir(
        self,
        dir_path: Path,
        import_prefix: str,
        category: str,
        modules: Dict[str, Type[BaseModule]],
        quiet: bool,
    ) -> None:
        """Import each .py in dir_path; register BaseModule subclasses under their module_id and category."""
        for file_path in sorted(dir_path.glob("*.py")):
            if file_path.name.startswith("_"):
                continue
            module_name = file_path.stem
            if "_obfuscated" in module_name or "_safe" in module_name:
                continue
            full_module = f"{import_prefix}.{module_name}"
            try:
                mod = importlib.import_module(full_module)
            except Exception as e:
                if not quiet:
                    print(f"[X] Failed to load {full_module}: {e}")
                continue
            for attr_name in dir(mod):
                attr = getattr(mod, attr_name)
                if (
                    isinstance(attr, type)
                    and issubclass(attr, BaseModule)
                    and attr != BaseModule
                ):
                    try:
                        instance = attr()
                        mid = instance.module_id
                        if mid in modules:
                            if not quiet:
                                print(f"[!] Duplicate module_id: {mid}")
                        else:
                            modules[mid] = attr
                            self._module_categories[mid] = category
                            if not quiet:
                                print(f"[+] Loaded module: {mid} ({category})")
                    except Exception as e:
                        if not quiet:
                            print(f"[X] Init error {full_module}.{attr_name}: {e}")

    def get_module(self, module_id: str) -> Type[BaseModule] | None:
        """Return the module class for the given module_id, or None if not found."""
        return self.load_modules(quiet=True).get(module_id)

    def resolve_module_names(self, names: str) -> List[Type[BaseModule]]:
        """Parse names (e.g. 'scanner auth' or 'cve_scanner,file_checker' or 'all') into list of module classes."""
        all_modules = self.load_modules(quiet=True)
        if not names or names.strip().lower() == "all":
            return [m for m in all_modules.values() if m().enabled_by_default]
        # Normalize: allow "scanner auth" or "cve_scanner,file_checker"
        parts = [p.strip().lower() for p in names.replace(",", " ").split() if p.strip()]
        result = []
        for part in parts:
            if part in all_modules:
                result.append(all_modules[part])
                continue
            # Category name (scanner, auth, recon, scanning -> scanner, etc.)
            cat = "reconnaissance" if part == "recon" else part
            if part == "scanning":
                cat = "scanner"
            for mid, cls in all_modules.items():
                if self._module_categories.get(mid) == cat and cls not in result:
                    result.append(cls)
        return result

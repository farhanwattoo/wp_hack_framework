#!/usr/bin/env python3
"""
WordPress Security Toolkit - Main Entry Point
Authorized penetration testing only.
"""

import argparse
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

# Ensure project root is absolute and on path (fixes ModuleNotFoundError)
project_root = Path(__file__).resolve().parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))
os.chdir(project_root)

from core.module_loader import ModuleLoader
from core.config_manager import ConfigManager
from core.results_manager import ResultsManager
from core.target_manager import TargetManager
from core.logger import setup_logging, get_logger
from core.stealth_engine import build_session, apply_delay
from core.scope_validator import ScopeValidator


def _save_checkpoint(path: Path, all_targets: list, results: Any, base_path: Path) -> None:
    """Write processed target URLs to checkpoint JSON so run can resume after interrupt."""
    import json
    path.parent.mkdir(parents=True, exist_ok=True)
    processed = getattr(_save_checkpoint, "processed_set", None) or set()
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"processed_targets": list(processed), "total_targets": len(all_targets)}, f, indent=0)
    except Exception:
        pass


def main() -> None:
    """Parse CLI and dispatch to list, run, assess, report, export, validate-scope, check-compliance, or create."""
    parser = argparse.ArgumentParser(description="WordPress Security Assessment Framework - Authorized testing only")
    subparsers = parser.add_subparsers(dest="command", help="Commands")
    
    list_parser = subparsers.add_parser("list", help="List available security assessment modules")
    
    run_parser = subparsers.add_parser("run", help="Run assessment modules on targets")
    run_parser.add_argument("--modules", help="Categories (scanner, auth, recon) or module IDs (file_checker,cve_scanner) or 'all'", required=True)
    run_parser.add_argument("--max-targets", type=int, default=10, help="Maximum targets to process")
    run_parser.add_argument("--threads", type=int, default=1, help="Number of worker threads (1 = sequential)")
    run_parser.add_argument("--output", help="Output file (default: data/results/results.jsonl)")
    run_parser.add_argument("--progress", action="store_true", help="Show progress bar")
    run_parser.add_argument("--stealth", action="store_true", help="Use TOR/proxy and delays from config")
    run_parser.add_argument("--use-tor", action="store_true", help="Use TOR proxy (overrides config)")
    run_parser.add_argument("--use-proxies", action="store_true", help="Rotate proxies from proxies.txt")
    
    assess_parser = subparsers.add_parser("assess", help="Run security assessment (with scope validation)")
    assess_parser.add_argument("--modules", help="Categories or module IDs (e.g. scanning, configuration)", required=True)
    assess_parser.add_argument("--max-targets", type=int, default=10, help="Maximum targets")
    assess_parser.add_argument("--threads", type=int, default=1, help="Worker threads")
    assess_parser.add_argument("--progress", action="store_true", help="Show progress bar")
    
    report_parser = subparsers.add_parser("report", help="Generate professional security report")
    report_parser.add_argument("--format", default="html", choices=["html"], help="Report format")
    report_parser.add_argument("--output", help="Output file path")
    
    export_parser = subparsers.add_parser("export", help="Export findings")
    export_parser.add_argument("--format", default="csv", choices=["csv", "json"], help="Export format")
    export_parser.add_argument("--output", help="Output directory")
    
    validate_scope_parser = subparsers.add_parser("validate-scope", help="Validate testing scope and authorization")
    validate_scope_parser.add_argument("--targets", default="data/targets.txt", help="Targets file")
    
    check_compliance_parser = subparsers.add_parser("check-compliance", help="Check compliance settings")
    check_compliance_parser.add_argument("--verbose", action="store_true", help="Verbose output")
    
    # Create module command
    create_parser = subparsers.add_parser("create", help="Create a new module")
    create_parser.add_argument("module_id", help="Module ID (e.g., my_module)")
    create_parser.add_argument("--name", help="Module display name")
    create_parser.add_argument("--description", help="Module description")
    
    args = parser.parse_args()
    
    if args.command == "list":
        list_modules()
    elif args.command == "run":
        run_modules(args)
    elif args.command == "assess":
        cmd_assess(args)
    elif args.command == "report":
        cmd_report(args)
    elif args.command == "export":
        cmd_export(args)
    elif args.command == "validate-scope":
        cmd_validate_scope(args)
    elif args.command == "check-compliance":
        cmd_check_compliance(args)
    elif args.command == "create":
        create_module(args)
    else:
        parser.print_help()


def list_modules() -> None:
    """Print all loaded assessment modules with id, name, description, and enabled-by-default flag."""
    print("[*] Available Modules:")
    print("=" * 50)
    
    module_loader = ModuleLoader()
    modules = module_loader.load_modules()
    
    if not modules:
        print("No modules found!")
        return
    
    for module_id, module_class in modules.items():
        module = module_class()
        enabled = "[+]" if module.enabled_by_default else "[-]"
        print(f"{enabled} {module_id:20} - {module.name}")
        print(f"    {module.description}")
        print()


def cmd_assess(args: argparse.Namespace) -> None:
    """Print legal disclaimer, validate scope, then run_modules with same args (assess = run + compliance)."""
    config = ConfigManager.load_config(base_path=project_root)
    scope = ScopeValidator(config, project_root)
    print(scope.get_legal_disclaimer())
    print()
    target_manager = TargetManager(config, project_root)
    targets = target_manager.load_targets()
    if not targets:
        print("[!] No targets in data/targets.txt")
        return
    targets = targets[: getattr(args, "max_targets", 10)]
    valid, messages = scope.validate_targets(targets)
    for m in messages:
        print(f"[*] {m}")
    if not valid and config.get("general", {}).get("require_scope_validation", True):
        print("[!] Scope validation failed. Document authorization in data/compliance/ or set require_scope_validation: false")
        return
    run_modules(args)

def run_modules(args: argparse.Namespace) -> None:
    """Load config and targets, resolve modules, run each target through selected modules; save results and checkpoint."""
    print(f"[*] Running modules: {args.modules}")
    
    config = ConfigManager.load_config(base_path=project_root)
    if getattr(args, "use_tor", False):
        config.setdefault("stealth", {})["use_tor"] = True
    if getattr(args, "use_proxies", False):
        config.setdefault("stealth", {})["use_proxies"] = True
    
    log_cfg = config.get("output", {})
    log_path = project_root / log_cfg.get("log_file", "logs/wpscan.log")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    setup_logging(level=log_cfg.get("log_level", "INFO"), log_file=log_path)
    get_logger()
    
    target_manager = TargetManager(config, project_root)
    targets = target_manager.load_targets()
    if not targets:
        print("[!] No targets found in data/targets.txt")
        return
    
    targets = targets[:args.max_targets]
    bulk_cfg = config.get("bulk", {})
    checkpoint_path = project_root / bulk_cfg.get("checkpoint_path", "data/results/checkpoint.json")
    if bulk_cfg.get("resume", True) and checkpoint_path.exists():
        try:
            import json as _json
            with open(checkpoint_path, "r", encoding="utf-8") as f:
                cp = _json.load(f)
            done = set(cp.get("processed_targets", []))
            targets = [t for t in targets if t not in done]
            if done:
                print(f"[*] Resuming: {len(done)} already done, {len(targets)} remaining")
        except Exception:
            pass
    
    if not targets:
        print("[*] No targets left to process.")
        return
    print(f"[*] Processing {len(targets)} targets")
    
    module_loader = ModuleLoader()
    modules_to_run = module_loader.resolve_module_names(args.modules)
    if not modules_to_run:
        print("[!] No valid modules. Use 'scanner', 'auth', or module IDs like file_checker,cve_scanner")
        return
    
    results_manager = ResultsManager(config, project_root)
    save_lock = threading.Lock()
    use_stealth = getattr(args, "stealth", False) or config.get("stealth", {}).get("use_tor") or config.get("stealth", {}).get("use_proxies")
    session = build_session(config, project_root) if use_stealth else None
    checkpoint_every = bulk_cfg.get("checkpoint_every", 100)
    _save_checkpoint.processed_set = set()

    def run_one_target(target: str):
        out = []
        for module_class in modules_to_run:
            module = module_class()
            ctx = {
                "config": config,
                "module_config": config.get("modules", {}).get(module.module_id, {}),
                "base_path": project_root,
            }
            if session is not None:
                ctx["session"] = session
            try:
                if use_stealth:
                    apply_delay(config)
                result = module.run(target, ctx)
                with save_lock:
                    results_manager.save_result(result)
                    if checkpoint_every and (len(_save_checkpoint.processed_set) + 1) % checkpoint_every == 0:
                        _save_checkpoint(checkpoint_path, target_manager.load_targets()[:args.max_targets], results_manager.get_results(), project_root)
                out.append((module.name, result))
            except Exception as e:
                out.append((module.name, e))
        with save_lock:
            _save_checkpoint.processed_set.add(target)
            if checkpoint_every and len(_save_checkpoint.processed_set) % checkpoint_every == 0:
                _save_checkpoint(checkpoint_path, target_manager.load_targets()[:args.max_targets], results_manager.get_results(), project_root)
        return target, out
    
    total = len(targets) * len(modules_to_run)
    use_threads = args.threads > 1
    show_progress = getattr(args, "progress", False)
    
    if use_threads:
        with ThreadPoolExecutor(max_workers=args.threads) as ex:
            futures = {ex.submit(run_one_target, t): t for t in targets}
            try:
                from tqdm import tqdm
                iterator = tqdm(as_completed(futures), total=len(futures), desc="Targets", unit="target") if show_progress else as_completed(futures)
            except ImportError:
                iterator = as_completed(futures)
            for fut in iterator:
                fut.result()
        if show_progress:
            print()
    else:
        for i, target in enumerate(targets, 1):
            print(f"\n[{i}/{len(targets)}] Target: {target}")
            print("-" * 50)
            _, results = run_one_target(target)
            for name, r in results:
                if isinstance(r, Exception):
                    print(f"  [X] {name}: {r}")
                else:
                    status = "[OK]" if r.ok else "[FAIL]"
                    print(f"  {status} {name}: {r.status}")
                    if r.error:
                        print(f"       {r.error[:100]}...")
    
    # Final checkpoint
    try:
        _save_checkpoint(checkpoint_path, target_manager.load_targets()[:args.max_targets], results_manager.get_results(), project_root)
    except Exception:
        pass
    print(f"\n[+] Done! Results saved to: {results_manager.get_output_path()}")


def cmd_report(args: argparse.Namespace) -> None:
    """Generate HTML security report from JSONL or in-memory results; optional --output path."""
    config = ConfigManager.load_config(base_path=project_root)
    results_manager = ResultsManager(config, project_root)
    out = getattr(args, "output", None)
    path = results_manager.generate_report_html(Path(out) if out else None)
    print(f"[+] Report saved to: {path}")


def cmd_export(args: argparse.Namespace) -> None:
    """Print path to CSV or JSONL findings file (actual export path from config)."""
    config = ConfigManager.load_config(base_path=project_root)
    results_manager = ResultsManager(config, project_root)
    out_cfg = config.get("output", {})
    if args.format == "csv":
        path = project_root / out_cfg.get("csv_path", "data/results/results.csv")
        print(f"[+] CSV: {path}")
    else:
        path = project_root / out_cfg.get("json_path", "data/results/results.jsonl")
        print(f"[+] JSONL: {path}")
    print("[*] Run 'assess' or 'run' to generate results; 'report' for HTML.")

def cmd_validate_scope(args: argparse.Namespace) -> None:
    """Check authorization and scope files, validate targets file, print disclaimer and PASS/REVIEW."""
    config = ConfigManager.load_config(base_path=project_root)
    scope = ScopeValidator(config, project_root)
    print(scope.get_legal_disclaimer())
    print()
    targets_file = project_root / getattr(args, "targets", "data/targets.txt")
    targets = []
    if targets_file.exists():
        with open(targets_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)
    valid, messages = scope.validate_targets(targets)
    checks = scope.check_authorization_files()
    print("[*] Authorization file present:", checks.get("authorization_file_exists", False))
    print("[*] Scope documentation present:", checks.get("scope_documentation_exists", False))
    for m in messages:
        print(f"    {m}")
    print("[+] Scope validation:", "PASS" if valid else "REVIEW REQUIRED")

def cmd_check_compliance(args: argparse.Namespace) -> None:
    """Print current compliance and safe-testing settings from config and scope files."""
    config = ConfigManager.load_config(base_path=project_root)
    general = config.get("general", {})
    compliance = config.get("compliance", {})
    print("[*] Compliance check:")
    print("    authorized_testing:", general.get("authorized_testing", True))
    print("    require_scope_validation:", general.get("require_scope_validation", True))
    print("    safe_mode:", general.get("safe_mode", True))
    print("    log_all_actions:", compliance.get("log_all_actions", True))
    print("    respect_rate_limits:", compliance.get("respect_rate_limits", True))
    print("    legal_disclaimer:", compliance.get("legal_disclaimer", True))
    scope = ScopeValidator(config, project_root)
    checks = scope.check_authorization_files()
    print("    authorization_file:", checks.get("authorization_file_exists", False))
    print("    scope_documentation:", checks.get("scope_documentation_exists", False))
    print("[+] Compliance check complete.")


def create_module(args: argparse.Namespace) -> None:
    """Create a new Python module file under modules/ from template with given module_id, name, description."""
    module_id = args.module_id.lower()
    module_name = args.name or module_id.replace('_', ' ').title()
    description = args.description or f"Module for {module_name}"
    
    template = f'''from __future__ import annotations

from typing import Dict, Any
from core.base_module import BaseModule, ModuleResult


class {module_id.title().replace('_', '')}(BaseModule):
    """{description}"""
    
    module_id = "{module_id}"
    name = "{module_name}"
    description = "{description}"
    enabled_by_default = True
    
    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        """Run module on target."""
        
        results = {{
            "target": target,
            "tested": True,
            "message": "Module executed successfully"
        }}
        
        try:
            # Your module logic here
            print(f"  [{self.name}] Testing {{target}}")
            
            return ModuleResult(
                module_id=self.module_id,
                target=target,
                ok=True,
                status="ok",
                data=results
            )
            
        except Exception as e:
            return ModuleResult(
                module_id=self.module_id,
                target=target,
                ok=False,
                status="error",
                error=str(e),
                data=results
            )
'''
    
    # Create module file
    modules_dir = Path(__file__).parent / "modules"
    module_file = modules_dir / f"{module_id}.py"
    
    with open(module_file, 'w') as f:
        f.write(template)
    
    print(f"[+] Module created: {module_file}")
    print("[*] Edit the file to add your functionality")


if __name__ == "__main__":
    main()

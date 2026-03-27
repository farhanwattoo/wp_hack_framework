# WordPress Security Assessment Framework – Feature List & Project Structure

**Authorized security testing only. Detection and verification only – no exploitation or payload execution.**

---

## Project structure (current files)

```
wp_hack_framework/
├── main.py                    # CLI entry: list, run, assess, report, export, validate-scope, check-compliance, create
├── requirements.txt
├── README.md
├── LICENSE
├── FEATURES.md                # This file
├── run_framework.bat          # Windows launcher
├── run_all.bat
├── config/
│   ├── main_config.json
│   └── fingerprints.json
├── core/
│   ├── __init__.py
│   ├── base_module.py         # BaseModule, ModuleResult
│   ├── module_loader.py       # Load modules from modules/ and category subdirs
│   ├── config_manager.py      # JSON config load/save, get/set by key
│   ├── target_manager.py     # Load/save targets from data/targets.txt
│   ├── results_manager.py    # Save results to JSONL/CSV, generate HTML report
│   ├── logger.py             # Setup file + console logging
│   ├── stealth_engine.py      # TOR, proxy, user-agent rotation, delays
│   ├── scope_validator.py    # Validate scope and authorization files
│   └── assessment_orchestrator.py  # Safe mode, rate-limit delay
├── modules/
│   ├── __init__.py
│   ├── scanner/               # CVE, plugin, theme, version, WAF
│   ├── auth/                  # default_creds, xmlrpc_brute, login_brute, password_spray
│   ├── exploitation/          # shell_upload, admin_creator, sql_injection, rce_exploits
│   ├── reconnaissance/       # file_checker, wp_info, user_enum, plugin_detector + legacy
│   ├── stealth/              # proxy_rotator, tor_manager, fingerprint_rotator, request_delayer
│   ├── configuration/       # file_exposure, security_headers, directory_listing, debug_mode
│   ├── web_application/     # xss_detector, csrf_tester, file_inclusion, command_injection
│   ├── reporting/           # risk_assessor, remediation_guide
│   ├── compliance/          # scope_checker, audit_logger, consent_verifier, legal_validator
│   └── [legacy top-level]    # admin_access, auth_tester, vuln_scanner, stealth_scanner, etc.
└── data/
    ├── config.json
    ├── targets.txt
    ├── credentials.txt
    ├── user_agents.txt
    ├── cves.txt
    ├── wp_files.txt
    ├── proxies.txt
    ├── security_headers.txt
    ├── compliance/
    │   ├── authorization.txt
    │   └── scope_documentation.txt
    ├── results/              # results.jsonl, results.csv, report.html, checkpoint.json
    └── shells/               # Optional shell templates (empty)
```

---

## Feature list by category

### Vulnerability detection (assessment only)

| Feature        | Module          | Description |
|----------------|-----------------|-------------|
| CVE detection  | cve_scanner     | Check for known CVEs; no exploitation |
| Plugin scan    | plugin_scanner  | Detect plugin versions from readme paths |
| Theme scan     | theme_scanner   | Detect theme versions |
| Version        | version_detector| WordPress version from generator/readme |
| WAF detection  | waf_detector    | Identify WAF presence |

### Configuration assessment

| Feature           | Module            | Description |
|-------------------|-------------------|-------------|
| File exposure     | file_exposure     | Identify exposed sensitive files (no data read) |
| Security headers  | security_headers  | Check for missing security headers |
| Directory listing | directory_listing | Detect enabled directory listing |
| Debug mode        | debug_mode        | Detect debug/development mode exposure |

### Web application (vectors only)

| Feature    | Module           | Description |
|-----------|------------------|-------------|
| XSS        | xss_detector     | Identify potential XSS vectors (no payloads) |
| CSRF       | csrf_tester      | Check for CSRF protections on forms |
| SQLi       | sql_injection    | Detect SQLi indicators (no data extraction) |
| File incl. | file_inclusion   | Identify potential LFI/RFI parameters |
| Cmd inj.   | command_injection| Identify command injection indicators |

### Authentication (authorized only)

| Feature   | Module        | Description |
|----------|---------------|-------------|
| Default  | default_creds | Test common default logins (limited attempts) |
| XML-RPC  | xmlrpc_brute  | XML-RPC brute with rate limiting |
| Login    | login_brute   | wp-login brute with rate limiting |
| Spray    | password_spray| One password, multiple users |

### Reconnaissance

| Feature  | Module         | Description |
|----------|----------------|-------------|
| Files    | file_checker   | Check paths from wp_files.txt |
| WP info  | wp_info        | Version, theme, plugin hints |
| User enum| user_enum      | Author archives, REST API user disclosure |
| Plugins  | plugin_detector| Detect installed plugins |

### Reporting

| Feature    | Description |
|------------|-------------|
| HTML report| Executive summary, risk levels, remediation table |
| Risk score | Infer Critical/High/Medium/Low from findings |
| Remediation| Per-finding fix recommendations in report |
| CSV/JSONL | Append results for tracking |

### Compliance & scope

| Feature   | Description |
|-----------|-------------|
| validate-scope | Check targets and authorization/scope files |
| check-compliance | Print compliance and safe-testing settings |
| Legal disclaimer | Shown with assess and validate-scope |
| Audit logging | Configurable log file for all actions |

### CLI commands

| Command   | Description |
|-----------|-------------|
| list      | List all assessment modules |
| run       | Run modules on targets (categories or IDs) |
| assess    | Run with scope validation and legal disclaimer |
| report    | Generate HTML security report |
| export    | Show path to CSV/JSONL findings |
| validate-scope | Validate authorization and scope |
| check-compliance | Show compliance settings |
| create    | Create new module from template |

---

## What this framework does not do

- No exploitation or payload execution  
- No unauthorized access or data exfiltration  
- No persistence mechanisms or backdoors  
- No modification or deletion of target data  
- No monetization or abuse features  

All testing is **detection and verification only**, for **authorized security assessments**.

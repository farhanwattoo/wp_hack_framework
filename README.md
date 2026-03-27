# WordPress Security Assessment Framework

**AUTHORIZED SECURITY TESTING ONLY.** Use only on systems you own or have explicit written authorization to test. Unauthorized access to computer systems is illegal.

## Legal Notice

This framework is for **legitimate security professionals** conducting **authorized penetration tests and vulnerability assessments** only. You must:

- Have **written authorization** before testing any target
- Document scope in `data/compliance/scope_documentation.txt`
- Use **non-destructive** testing methods only (detection and verification, no exploitation or data modification)
- Respect rate limits to avoid denial of service
- Keep **audit logs** of all testing activities

**The developers assume no liability for misuse.** Unauthorized access is illegal in most jurisdictions.

## Features

- **Vulnerability detection**: CVE checks, plugin/theme/version detection, WAF detection (no exploitation)
- **Configuration assessment**: File exposure, security headers, directory listing, debug mode
- **Web application testing**: XSS/CSRF/SQLi vector identification, file inclusion and command injection indicators (detection only)
- **Authentication testing**: Default credentials check, weak auth detection (authorized testing only)
- **Reconnaissance**: File checker, WP info, user enumeration, plugin detector
- **Reporting**: Professional HTML reports with executive summary, risk scoring, and remediation
- **Compliance**: Scope validation, audit logging, consent verification reminders
- **Bulk processing**: Multi-threading, resume from checkpoint, progress bar

## How to use (quick start)

1. **Install dependencies** (see [Kali Linux setup](#kali-linux-setup) below for full setup):
   ```bash
   cd wp_hack_framework
   pip install -r requirements.txt
   ```

2. **Add your authorized targets** to `data/targets.txt` (one URL per line):
   ```
   https://example.com
   https://testsite.local
   ```

3. **Optional:** Document scope in `data/compliance/authorization.txt` and `data/compliance/scope_documentation.txt` for audit.

4. **List modules:**
   ```bash
   python main.py list
   ```

5. **Run an assessment** (with scope validation and disclaimer):
   ```bash
   python main.py assess --modules "scanning configuration" --max-targets 5
   ```
   Or run without scope prompt:
   ```bash
   python main.py run --modules scanner configuration --max-targets 5
   ```

6. **Generate report:**
   ```bash
   python main.py report --format html
   ```
   Open `data/results/report.html` in a browser.

7. **Export findings:** Results are also in `data/results/results.csv` and `data/results/results.jsonl`.

---

## Kali Linux setup

### Required software

You need **Python 3** and **pip**. On Kali these are usually already installed.

```bash
# Check Python (need 3.8+)
python3 --version

# Install pip if missing
sudo apt update
sudo apt install -y python3-pip python3-venv
```

### Install the framework

```bash
cd /path/to/wp_hack_framework

# Optional: use a virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Optional software (for stealth features)

| Software | Purpose | Install |
|----------|---------|--------|
| **TOR** | Use `--use-tor` or config `stealth.use_tor: true` | `sudo apt install tor` then start: `sudo systemctl start tor` |
| **PySocks** | Required for TOR/socks5h in Python | `pip install PySocks` |
| **Proxies** | Rotate HTTP proxies from `data/proxies.txt` | Add proxy list to `data/proxies.txt`, set `stealth.use_proxies: true` in config |

```bash
# Optional: TOR support
sudo apt install tor
sudo systemctl enable tor
sudo systemctl start tor
pip install PySocks
```

### Run on Kali

```bash
# From project directory (with venv activated if you use it)
python3 main.py list
python3 main.py validate-scope
python3 main.py assess --modules "scanning configuration" --max-targets 10
python3 main.py report --format html
```

### No extra software needed for basic use

- **Basic scanning** (CVE, version, headers, file exposure, etc.) works with only Python 3 and the packages in `requirements.txt` (`requests`, `tqdm`, etc.).
- **TOR and proxies** are optional; install only if you need stealth.

---

## Configuration

- **Targets**: `data/targets.txt` (one URL or hostname per line)
- **Config**: `data/config.json` — set `authorized_testing`, `require_scope_validation`, `safe_mode`, and compliance options
- **Compliance**: Document authorization in `data/compliance/authorization.txt` and scope in `data/compliance/scope_documentation.txt`
- **Data**: `data/credentials.txt`, `data/user_agents.txt`, `data/cves.txt`, `data/wp_files.txt`, `data/security_headers.txt`

## Commands

```bash
# List all security assessment modules
python main.py list

# Validate testing scope before running (recommended)
python main.py validate-scope --targets data/targets.txt

# Run security assessment (with scope validation and legal disclaimer)
python main.py assess --modules scanning configuration --max-targets 10

# Run by category: scanner, auth, configuration, web_application, reconnaissance
python main.py run --modules scanner configuration --max-targets 100

# Generate professional security report (executive summary, risk, remediation)
python main.py report --format html --output data/reports/security_assessment.html

# Check compliance settings
python main.py check-compliance --verbose

# Export findings
python main.py export --format csv
```

## Module Categories

| Category         | Description |
|------------------|-------------|
| scanner          | CVE, plugin, theme, version, WAF detection |
| configuration    | File exposure, security headers, directory listing, debug mode |
| web_application  | XSS, CSRF, SQLi, file inclusion, command injection (vectors only) |
| auth             | Default creds, weak auth (authorized only) |
| reconnaissance   | File checker, WP info, user enum, plugin detector |
| reporting        | Risk assessor, remediation guide (for reports) |
| compliance       | Scope checker, audit logger, consent verifier |

## Output

- **Results**: `data/results/results.csv`, `data/results/results.jsonl`
- **Report**: `data/results/report.html` (executive summary, risk levels, remediation)
- **Log**: `logs/wpscan.log`
- **Checkpoint**: `data/results/checkpoint.json` (resume)

## Ethical Guidelines

- **Authorization required**: Only test targets you are authorized to assess
- **Non-destructive**: No exploitation, no data modification or exfiltration
- **Confidentiality**: Protect all findings and data
- **Disclosure**: Report findings only to authorized parties
- **Compliance**: Follow applicable laws and regulations

## License

See LICENSE file.

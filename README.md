# grok-ethhck

**MITRE ATT&CK Linux Binary Analyzer & Attack Toolchain Builder**

A static analysis tool that reads Linux ELF binaries and maps observed characteristics, imports, strings, and structural features to MITRE ATT&CK techniques. It then constructs a plausible attack tool chain (kill-chain style sequence) based on the binary's capabilities.

Designed for ethical hacking labs, malware triage, defensive research, and understanding how Linux binaries map to adversary tactics.

## Features

- ELF header, section, and dynamic symbol parsing (via `readelf` or pure-Python fallback)
- String extraction and entropy analysis (with size and memory bounds)
- Rule-based mapping of indicators → ATT&CK techniques with reduced false positives (word-boundary + exact symbol matching)
- Scored attack tool chain generation
- JSON and human-readable reports
- Early ELF magic and regular-file checks
- Non-zero exit on error for scripting
- No heavy external dependencies beyond standard Linux tools (`readelf`, `strings`)

## Usage

```bash
# Basic analysis
python3 mitre_linux_analyzer.py /path/to/binary

# JSON output
python3 mitre_linux_analyzer.py /path/to/binary --json

# Full report with suggested tool chain
python3 mitre_linux_analyzer.py /path/to/binary --chain
```

## Installation

No install required. Requires Python 3.8+ and standard `binutils` tools.

```bash
git clone https://github.com/evalrjcom/grok-ethhck.git
cd grok-ethhck
python3 mitre_linux_analyzer.py $(which bash) --chain
```

## Ethical Use

This tool is for defensive analysis, security research, and authorized labs only. Do not use against systems you do not own or have explicit permission to test.

## MITRE ATT&CK

Mappings are derived from the [Linux Matrix](https://attack.mitre.org/matrices/enterprise/linux/). Technique IDs and names follow official ATT&CK nomenclature.

## Changelog

- **Production audit (2026-12-30)**: Word-boundary + exact-symbol matching to cut false positives; early ELF magic and regular-file gates; tighter bounds on strings/evidence; non-zero exit on error; exposed readelf availability in results.
- **Audit hardening (2026-12-02)**: 100 MiB file size limit, bounded string extraction, improved ELF header parsing, fixed setuid/setgid scoring, absolute path resolution.

## License

MIT

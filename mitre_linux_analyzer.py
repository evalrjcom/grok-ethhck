#!/usr/bin/env python3
"""
mitre_linux_analyzer.py
MITRE ATT&CK Linux Binary Analyzer & Attack Toolchain Builder

Production-hardened static analysis tool for Linux ELF binaries.
Maps structural, import, and string indicators to ATT&CK techniques
and builds a scored attack tool chain.

For defensive analysis, malware triage, and authorized security research.
"""

import argparse
import json
import math
import os
import re
import stat
import struct
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Set

# ---------------------------------------------------------------------------
# ATT&CK Technique Catalog (Linux-relevant subset)
# ---------------------------------------------------------------------------
TECHNIQUES = {
    "T1027": {
        "name": "Obfuscated Files or Information",
        "tactics": ["Defense Evasion"],
        "indicators": ["high_entropy", "packed", "stripped", "upx", "encrypted_strings"],
    },
    "T1027.004": {
        "name": "Compile After Delivery",
        "tactics": ["Defense Evasion"],
        "indicators": ["gcc", "clang", "compiler"],
    },
    "T1059.004": {
        "name": "Unix Shell",
        "tactics": ["Execution"],
        "indicators": ["execve", "system", "popen", "shell", "/bin/sh", "/bin/bash"],
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactics": ["Command and Control"],
        "indicators": ["curl", "wget", "socket", "connect", "download"],
    },
    "T1543.002": {
        "name": "Systemd Service",
        "tactics": ["Persistence", "Privilege Escalation"],
        "indicators": ["systemd", ".service", "/etc/systemd"],
    },
    "T1574.006": {
        "name": "Dynamic Linker Hijacking",
        "tactics": ["Persistence", "Privilege Escalation", "Defense Evasion"],
        "indicators": ["ld.so.preload", "LD_PRELOAD", "dlopen", "dlsym"],
    },
    "T1622": {
        "name": "Debugger Evasion",
        "tactics": ["Defense Evasion", "Discovery"],
        "indicators": ["ptrace", "TracerPid", "/proc/self/status", "PTRACE_TRACEME"],
    },
    "T1082": {
        "name": "System Information Discovery",
        "tactics": ["Discovery"],
        "indicators": ["uname", "getuid", "gethostname", "/proc/"],
    },
    "T1070.004": {
        "name": "File Deletion",
        "tactics": ["Defense Evasion"],
        "indicators": ["unlink", "remove", "shred", "rm -rf"],
    },
    "T1573": {
        "name": "Encrypted Channel",
        "tactics": ["Command and Control"],
        "indicators": ["ssl", "tls", "openssl", "aes", "encrypt", "decrypt"],
    },
    "T1055": {
        "name": "Process Injection",
        "tactics": ["Defense Evasion", "Privilege Escalation"],
        "indicators": ["ptrace", "process_vm_writev", "memfd_create"],
    },
    "T1547.006": {
        "name": "Kernel Modules and Extensions",
        "tactics": ["Persistence", "Privilege Escalation"],
        "indicators": ["insmod", "modprobe", ".ko", "kernel module"],
    },
    "T1222.002": {
        "name": "Linux and Mac File and Directory Permissions Modification",
        "tactics": ["Defense Evasion"],
        "indicators": ["chmod", "chown", "setuid", "setgid"],
    },
    "T1014": {
        "name": "Rootkit",
        "tactics": ["Defense Evasion"],
        "indicators": ["rootkit", "hide", "syscall hook", "lkm"],
    },
    "T1053.003": {
        "name": "Cron",
        "tactics": ["Persistence", "Privilege Escalation"],
        "indicators": ["cron", "crontab", "/etc/cron"],
    },
}

CHAIN_ORDER = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

MAX_FILE_SIZE = 100 * 1024 * 1024  # hard cap to prevent OOM
MAX_STRINGS = 20000                # tighter bound
MAX_EVIDENCE = 8                   # bound evidence lists


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    ent = 0.0
    length = len(data)
    for c in freq:
        if c:
            p = c / length
            ent -= p * math.log2(p)
    return round(ent, 3)


def run_cmd(cmd: List[str], timeout: int = 30) -> str:
    """Run external tool with timeout. Returns empty string on failure."""
    try:
        return subprocess.check_output(
            cmd, stderr=subprocess.DEVNULL, text=True, timeout=timeout
        )
    except (subprocess.SubprocessError, FileNotFoundError, OSError):
        return ""


def is_elf(path: str) -> bool:
    """Early magic check before any heavy work."""
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def parse_elf_header_pure(path: str) -> dict:
    """Minimal pure-Python ELF header parser (fallback)."""
    info = {"valid": False, "arch": "unknown", "type": "unknown", "entry": 0, "class": "unknown"}
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
            if magic != b"\x7fELF":
                return info
            info["valid"] = True
            ei_class = f.read(1)
            if not ei_class:
                return info
            ei_class = ei_class[0]
            info["class"] = "ELF64" if ei_class == 2 else "ELF32" if ei_class == 1 else "unknown"
            f.seek(16)
            raw = f.read(2)
            if len(raw) < 2:
                return info
            e_type = struct.unpack("<H", raw)[0]
            info["type"] = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}.get(e_type, str(e_type))
            f.seek(18)
            raw = f.read(2)
            if len(raw) < 2:
                return info
            e_machine = struct.unpack("<H", raw)[0]
            machines = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 8: "MIPS"}
            info["arch"] = machines.get(e_machine, f"machine_{e_machine}")
            if ei_class == 2:
                f.seek(24)
                raw = f.read(8)
                if len(raw) == 8:
                    info["entry"] = struct.unpack("<Q", raw)[0]
            else:
                f.seek(24)
                raw = f.read(4)
                if len(raw) == 4:
                    info["entry"] = struct.unpack("<I", raw)[0]
    except (OSError, struct.error, ValueError) as e:
        info["parse_error"] = str(e)
    return info


def extract_with_readelf(path: str) -> dict:
    """Use readelf when available for richer data."""
    result = {
        "symbols": [],
        "dynamic": [],
        "sections": [],
        "needed": [],
        "readelf_available": False,
    }
    out = run_cmd(["readelf", "-h", path])
    if not out:
        return result
    result["readelf_available"] = True

    dyn = run_cmd(["readelf", "-d", path])
    for line in dyn.splitlines():
        if "NEEDED" in line:
            m = re.search(r"\[(.+?)\]", line)
            if m:
                result["needed"].append(m.group(1))
        if "RPATH" in line or "RUNPATH" in line:
            result["dynamic"].append(line.strip())

    syms = run_cmd(["readelf", "-s", "--dyn-syms", path])
    for line in syms.splitlines():
        if "FUNC" in line or "UND" in line:
            parts = line.split()
            if len(parts) >= 8:
                name = parts[-1]
                if name and name != "Name":
                    result["symbols"].append(name)

    secs = run_cmd(["readelf", "-S", path])
    for line in secs.splitlines():
        if line.strip().startswith("[") and "]" in line:
            result["sections"].append(line.strip())

    return result


def extract_strings(path: str, min_len: int = 5) -> List[str]:
    out = run_cmd(["strings", "-n", str(min_len), path])
    if not out:
        return []
    lines = [s.strip() for s in out.splitlines() if s.strip()]
    return lines[:MAX_STRINGS]


def analyze_file_entropy(path: str) -> dict:
    """Compute overall entropy with size guard."""
    try:
        size = os.path.getsize(path)
        if size > MAX_FILE_SIZE:
            return {"size": size, "entropy": 0.0, "high_entropy": False, "skipped": "too_large"}
        with open(path, "rb") as f:
            data = f.read(min(size, MAX_FILE_SIZE))
        ent = entropy(data)
        return {
            "size": size,
            "entropy": ent,
            "high_entropy": ent > 7.0,
        }
    except OSError as e:
        return {"size": 0, "entropy": 0.0, "high_entropy": False, "error": str(e)}


def _word_match(indicator: str, symbol_set: Set[str], string_blob: str) -> bool:
    """Prefer exact symbol match; fall back to word-boundary string match to reduce FPs."""
    ind_l = indicator.lower()
    if ind_l in symbol_set:
        return True
    if not string_blob:
        return False
    pattern = r"\b" + re.escape(ind_l) + r"\b"
    return bool(re.search(pattern, string_blob))


def map_indicators(symbols: List[str], strings: List[str], entropy_info: dict) -> Dict:
    """Map indicators to techniques with reduced false-positive matching."""
    found = defaultdict(list)
    symbol_set = {s.lower() for s in symbols}
    string_blob = " ".join(strings).lower() if strings else ""

    for tid, tech in TECHNIQUES.items():
        for ind in tech["indicators"]:
            if _word_match(ind, symbol_set, string_blob):
                found[tid].append(ind)
        if tid == "T1027" and entropy_info.get("high_entropy"):
            found[tid].append("high_entropy_section")

    mapped = {}
    for tid, evidence in found.items():
        if evidence:
            unique = sorted(set(evidence))[:MAX_EVIDENCE]
            mapped[tid] = {
                "name": TECHNIQUES[tid]["name"],
                "tactics": TECHNIQUES[tid]["tactics"],
                "evidence": unique,
                "score": min(len(unique) * 2, 10),
            }
    return mapped


def build_toolchain(mapped: dict) -> list:
    by_tactic = defaultdict(list)
    for tid, info in mapped.items():
        for tactic in info["tactics"]:
            by_tactic[tactic].append({
                "id": tid,
                "name": info["name"],
                "score": info["score"],
                "evidence": info["evidence"],
            })

    chain = []
    for tactic in CHAIN_ORDER:
        if tactic in by_tactic:
            techs = sorted(by_tactic[tactic], key=lambda x: -x["score"])
            for t in techs:
                chain.append({
                    "stage": tactic,
                    "technique": t["id"],
                    "name": t["name"],
                    "score": t["score"],
                    "evidence": t["evidence"],
                })
    return chain


def analyze(path: str) -> dict:
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        return {"error": f"File not found: {path}"}
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return {"error": "Not a regular file"}
        if st.st_size > MAX_FILE_SIZE:
            return {"error": f"File exceeds {MAX_FILE_SIZE} byte limit"}
        setuid = bool(st.st_mode & 0o4000)
        setgid = bool(st.st_mode & 0o2000)
    except OSError as e:
        return {"error": f"Cannot stat file: {e}"}

    if not is_elf(path):
        return {"error": "Not an ELF binary (missing magic)"}

    elf = parse_elf_header_pure(path)
    readelf_data = extract_with_readelf(path)
    strings = extract_strings(path)
    ent = analyze_file_entropy(path)

    symbols = readelf_data.get("symbols", [])
    needed = readelf_data.get("needed", [])

    mapped = map_indicators(symbols + needed, strings, ent)

    if setuid or setgid:
        evidence = ["setuid" if setuid else "setgid"]
        if "T1222.002" in mapped:
            mapped["T1222.002"]["evidence"] = sorted(set(mapped["T1222.002"]["evidence"] + evidence))[:MAX_EVIDENCE]
            mapped["T1222.002"]["score"] = max(mapped["T1222.002"]["score"], 6)
        else:
            mapped["T1222.002"] = {
                "name": TECHNIQUES["T1222.002"]["name"],
                "tactics": TECHNIQUES["T1222.002"]["tactics"],
                "evidence": evidence,
                "score": 6,
            }

    chain = build_toolchain(mapped)

    return {
        "file": path,
        "size": ent.get("size", 0),
        "entropy": ent.get("entropy", 0.0),
        "high_entropy": ent.get("high_entropy", False),
        "elf": elf,
        "needed_libs": needed,
        "symbol_count": len(symbols),
        "string_count": len(strings),
        "setuid": setuid,
        "setgid": setgid,
        "readelf_available": readelf_data.get("readelf_available", False),
        "mapped_techniques": mapped,
        "attack_toolchain": chain,
        "summary": {
            "technique_count": len(mapped),
            "highest_score": max((m["score"] for m in mapped.values()), default=0),
            "primary_tactics": sorted({t for m in mapped.values() for t in m["tactics"]}),
        },
    }


def print_report(result: dict, show_chain: bool = True):
    if "error" in result:
        print(f"[!] {result['error']}", file=sys.stderr)
        return

    print(f"\n{'='*60}")
    print(f" MITRE ATT&CK Linux Binary Analyzer")
    print(f"{'='*60}")
    print(f" File          : {result['file']}")
    print(f" Size          : {result['size']} bytes")
    print(f" Entropy       : {result['entropy']} {'(HIGH)' if result['high_entropy'] else ''}")
    print(f" ELF Class     : {result['elf'].get('class', 'n/a')}")
    print(f" Architecture  : {result['elf'].get('arch', 'n/a')}")
    print(f" Type          : {result['elf'].get('type', 'n/a')}")
    print(f" Entry Point   : {hex(result['elf'].get('entry', 0))}")
    print(f" SetUID/SetGID : {result['setuid']}/{result['setgid']}")
    print(f" readelf       : {'yes' if result.get('readelf_available') else 'no (fallback)'}")
    print(f" Needed libs   : {', '.join(result['needed_libs'][:8]) or 'none'}")
    print(f" Symbols       : {result['symbol_count']}")
    print(f" Strings       : {result['string_count']}")

    print(f"\n[+] Mapped ATT&CK Techniques ({result['summary']['technique_count']}):")
    if not result["mapped_techniques"]:
        print("    None detected (benign or insufficient indicators)")
    for tid, info in sorted(result["mapped_techniques"].items()):
        print(f"    {tid:12} {info['name']}")
        print(f"               Tactics: {', '.join(info['tactics'])}")
        print(f"               Score: {info['score']}/10 | Evidence: {', '.join(info['evidence'][:5])}")

    if show_chain and result["attack_toolchain"]:
        print(f"\n[+] Suggested Attack Tool Chain:")
        stage = None
        for step in result["attack_toolchain"]:
            if step["stage"] != stage:
                stage = step["stage"]
                print(f"\n  --- {stage} ---")
            print(f"    {step['technique']}  {step['name']}  (score {step['score']})")
            print(f"             evidence: {', '.join(step['evidence'][:4])}")

    print(f"\n[+] Summary: {result['summary']['technique_count']} techniques | "
          f"max score {result['summary']['highest_score']} | "
          f"tactics: {', '.join(result['summary']['primary_tactics'])}")
    print("="*60 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="MITRE ATT&CK Linux Binary Analyzer & Attack Toolchain Builder"
    )
    parser.add_argument("binary", help="Path to Linux ELF binary")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    parser.add_argument("--chain", action="store_true", help="Include full attack tool chain (default)")
    parser.add_argument("--no-chain", action="store_true", help="Suppress tool chain")
    args = parser.parse_args()

    result = analyze(args.binary)

    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        print_report(result, show_chain=not args.no_chain)
    if "error" in result:
        sys.exit(1)


if __name__ == "__main__":
    main()

# brain.py

import hashlib
import json
import os
import shlex
import subprocess
from pathlib import Path

BASELINE_PATH = Path("./rk_baseline.json")

def run(cmd: str) -> str:
    """Executes a shell command and returns its output."""
    try:
        out = subprocess.check_output(shlex.split(cmd), stderr=subprocess.DEVNULL)
        return out.decode(errors="replace")
    except Exception:
        return ""

def get_syscall_addresses() -> dict:
    syscalls_to_check = ['sys_open', 'sys_close', 'sys_read', 'sys_kill', '__x64_sys_getdents64', 'tcp_v4_rcv', 'udp_rcv']
    syscall_addrs = {}
    try:
        with open('/proc/kallsyms', 'r') as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 3 and parts[2] in syscalls_to_check:
                    syscall_addrs[parts[2]] = parts[0]
    except (FileNotFoundError, Exception):
        pass
    return syscall_addrs

def get_critical_file_hashes() -> dict:
    critical_files = [
        '/proc/modules', '/proc/kallsyms', '/proc/version', '/bin/ls', '/bin/ps', '/bin/ss', 
        '/bin/netstat', '/sbin/insmod', '/sbin/rmmod', '/sbin/ifconfig', '/usr/bin/find', '/usr/bin/top'
    ]
    hashes = {}
    for path in critical_files:
        if not os.path.exists(path): continue
        try:
            with open(path, 'rb') as f:
                hashes[path] = hashlib.sha256(f.read()).hexdigest()
        except Exception:
            continue
    return hashes

def capture_baseline_data() -> dict:
    """Captures the full system state for the baseline and returns it."""
    uname_r = run("uname -r").strip()
    uname_a = run("uname -a").strip()
    mods = []
    try:
        with open("/proc/modules", "r") as f:
            mods = [line.split()[0] for line in f if line.split()]
    except Exception:
        pass
    data = {
        "kernel": {"uname_r": uname_r, "uname_a": uname_a},
        "modules": sorted(mods),
        "critical_file_hashes": get_critical_file_hashes(),
        "syscall_addresses": get_syscall_addresses()
    }
    return data

def save_baseline_data(data: dict) -> None:
    """Saves the captured data to the baseline JSON file."""
    with open(BASELINE_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)

def load_baseline_data() -> dict:
    """Loads the baseline data from the JSON file."""
    if not BASELINE_PATH.exists():
        return None
    with open(BASELINE_PATH, "r", encoding='utf-8') as f:
        return json.load(f)

# --- All check functions now return their findings as strings ---

def check_kernel_version(baseline, current):
    base_kernel, curr_kernel = baseline['kernel']['uname_r'], current['kernel']['uname_r']
    if curr_kernel != base_kernel:
        return ("ALERT", f"Mismatch Detected: Baseline was '{base_kernel}', current is '{curr_kernel}'.")
    return ("OK", "Kernel version matches baseline.")

def check_kernel_modules(baseline, current):
    curModules, ogModules = set(current['modules']), set(baseline['modules'])
    newModules, missingModules = curModules - ogModules, ogModules - curModules
    if newModules or missingModules:
        details = ""
        if newModules: details += f"Suspicious new modules: {', '.join(newModules)}. "
        if missingModules: details += f"Baseline modules removed: {', '.join(missingModules)}."
        return ("ALERT", details.strip())
    return ("OK", "Kernel modules match baseline.")
    
def check_file_hashes(baseline, current):
    currHashes = current.get("critical_file_hashes", {})
    ogHashes = baseline.get("critical_file_hashes", {})
    mismatched_files = [path for path, h in currHashes.items() if ogHashes.get(path) and ogHashes[path] != h]
    if mismatched_files:
        return ("ALERT", f"Hash mismatch found in: {', '.join(mismatched_files)}")
    return ("OK", "All critical file hashes match.")

def check_syscalls(baseline, current):
    base_syscalls = baseline.get("syscall_addresses", {})
    curr_syscalls = current.get("syscall_addresses", {})
    hooked_syscalls = [name for name, addr in base_syscalls.items() if curr_syscalls.get(name) != addr]
    if hooked_syscalls:
        return ("ALERT", f"Potential hooks detected in: {', '.join(hooked_syscalls)}")
    return ("OK", "Syscall addresses match baseline.")

def check_hidden_processes():
    try:
        ps_pids = set(p.strip() for p in run("ps -eo pid").splitlines()[1:] if p.strip().isdigit())
        proc_pids = set(d for d in os.listdir('/proc') if d.isdigit())
        hidden_pids = proc_pids - ps_pids
        if hidden_pids:
            findings = []
            for pid in hidden_pids:
                try:
                    with open(f'/proc/{pid}/cmdline', 'r', errors='replace') as f:
                        cmd = f.read().replace('\x00', ' ').strip()
                        findings.append(f"Hidden Process Found! PID: {pid}, Command: '{cmd or 'N/A'}'")
                except Exception:
                    findings.append(f"Hidden Process Found! PID: {pid} (could not read cmdline)")
            return ("ALERT", "\n   ".join(findings))
        return ("OK", "No discrepancy between /proc and ps output.")
    except Exception as e:
        return ("FAILED", f"Could not perform check: {e}")

def check_promiscuous_mode():
    ip_output = run("ip addr")
    if "PROMISC" in ip_output:
        findings = []
        for line in ip_output.splitlines():
            if "<" in line and "PROMISC" in line:
                try:
                    interface_name = line.split(':')[1].strip()
                    findings.append(f"Promiscuous mode enabled on interface: '{interface_name}'")
                except IndexError:
                    continue
        if findings:
            return ("ALERT", "\n   ".join(findings))
    return ("OK", "No interfaces in promiscuous mode.")

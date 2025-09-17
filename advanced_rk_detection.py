#!/usr/bin/env python3
'''
rootkit detection system [professional interface v2.2]

3 modes :

1. baseline - takes snapshot of system
2. scan - scan for changes
3. show - display baseline

author : 24mca21 (with enhancements)
'''

import argparse
import hashlib
import json
import os
import subprocess
import shlex
from pathlib import Path
from time import sleep

# Import rich for a professional UI
from rich.console import Console
from rich.panel import Panel
from rich.json import JSON
from rich.align import Align

# Initialize the console for printing
console = Console()

BASELINE_PATH = Path("./rk_baseline.json")

# --- UI Helper Functions ---

def print_banner():
    """Prints the tool's startup banner."""
    # MODIFIED: Banner changed to "Warden"
    banner_text = """
██╗    ██╗ █████╗ ██████╗ ██████╗ ███████╗███╗   ██╗
██║    ██║██╔══██╗██╔══██╗██╔══ ██╗██╔════████╗  ██║
██║ █╗ ██║███████║██████╔╝██║   ██║█████╗ ██╔██╗ ██║
██║███╗██║██╔══██║██╔══██╗██║   ██║██╔══╝ ██║╚██╗██║
╚███╔███╔╝██║  ██║██║  ██║██████╔╝███████╗██║ ╚████║
 ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═══╝
    Rootkit Detection & System Integrity Scanner
"""
    console.print(Panel(Align.center(banner_text, vertical="middle"), style="bold bright_blue", title="[ Warden v1.0 ]"))


# --- Core Helper Functions ---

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

def capture_baseline() -> dict:
    """Captures the full system state for the baseline."""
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

def save_baseline(data: dict, path: Path = BASELINE_PATH) -> None:
    """Saves the captured data to the baseline JSON file."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)

# --- Dynamic Check Functions ---

def check_for_hidden_processes() -> int:
    """Compares PIDs from `ps` with /proc and returns number of hidden processes found."""
    threat_count = 0
    console.print(f" [white]>[/white] [white]Searching for Hidden Processes...[/white]", end="")
    try:
        ps_pids = set(p.strip() for p in run("ps -eo pid").splitlines()[1:] if p.strip().isdigit())
        proc_pids = set(d for d in os.listdir('/proc') if d.isdigit())
        hidden_pids = proc_pids - ps_pids
        
        if hidden_pids:
            console.print(f"\r [bold red]>[/bold red] [white]Searching for Hidden Processes...[/white] [bold red][ ALERT ][/bold red]")
            for pid in hidden_pids:
                threat_count += 1
                try:
                    with open(f'/proc/{pid}/cmdline', 'r', errors='replace') as f:
                        cmd = f.read().replace('\x00', ' ').strip()
                        console.print(f"   [yellow]Hidden Process Found! PID: {pid}, Command: '{cmd or 'N/A'}'[/yellow]")
                except Exception:
                    console.print(f"   [yellow]Hidden Process Found! PID: {pid} (could not read cmdline)[/yellow]")
        else:
            console.print(f"\r [bold green]>[/bold green] [white]Searching for Hidden Processes...[/white] [bold green][ OK ][/bold green]")
    except Exception as e:
        console.print(f"\r [bold red]>[/bold red] [white]Searching for Hidden Processes...[/white] [bold red][ FAILED ][/bold red]")
        console.print(f"   [yellow]Could not perform check: {e}[/yellow]")
    return threat_count

def check_promiscuous_mode() -> int:
    """Checks network interfaces for PROMISC flag and returns number of findings."""
    threat_count = 0
    console.print(f" [white]>[/white] [white]Checking Network Interfaces...[/white]", end="")
    ip_output = run("ip addr")
    found_promisc = False
    if "PROMISC" in ip_output:
        for line in ip_output.splitlines():
            if "<" in line and "PROMISC" in line:
                if not found_promisc: # Print the header only once
                    console.print(f"\r [bold red]>[/bold red] [white]Checking Network Interfaces...[/white] [bold red][ ALERT ][/bold red]")
                found_promisc = True
                threat_count += 1
                try:
                    interface_name = line.split(':')[1].strip()
                    console.print(f"   [yellow]Promiscuous mode enabled on interface: '{interface_name}'[/yellow]")
                except IndexError:
                    continue
    if not found_promisc:
        console.print(f"\r [bold green]>[/bold green] [white]Checking Network Interfaces...[/white] [bold green][ OK ][/bold green]")
    return threat_count

# --- Main Command Functions ---

def cmd_baseline(args):
    """Handler for the 'baseline' command."""
    print_banner()
    with console.status("[bold yellow]Capturing system baseline...", spinner="earth"):
        data = capture_baseline()
        sleep(1) # Simulate work
        save_baseline(data)
    console.print(f"\n[bold green][+] Baseline saved successfully to [cyan]{BASELINE_PATH}[/cyan].[/bold green]")

def cmd_scan(args):
    """Handler for the 'scan' command."""
    print_banner()
    if not BASELINE_PATH.exists():
        console.print(f"[bold red][!] FATAL: Baseline file not found at '{BASELINE_PATH}'. Run 'baseline' mode first.[/bold red]")
        return
        
    console.print(Panel.fit("[bold yellow]-- INITIALIZING SYSTEM SCAN --[/bold yellow]"))
    
    threats_found = 0

    with console.status("[bold yellow]Analyzing system state...", spinner="dots"):
        with open(BASELINE_PATH, "r", encoding='utf-8') as f:
            baseline = json.load(f)
        sleep(1) # Simulate work
        curState = capture_baseline()
    console.print("[bold green][+] System state analysis complete.[/bold green]\n")

    console.print("[bold]--- Performing Integrity Checks ---[/bold]")
    
    # 1. Kernel Version Check
    base_kernel, curr_kernel = baseline['kernel']['uname_r'], curState['kernel']['uname_r']
    if curr_kernel != base_kernel:
        console.print(f" [bold red]>[/bold red] [white]Checking Kernel Version...[/white] [bold red][ ALERT ][/bold red]")
        console.print(f"   [yellow]Mismatch Detected: Baseline was '{base_kernel}', current is '{curr_kernel}'.[/yellow]")
        threats_found += 1
    else:
        console.print(f" [bold green]>[/bold green] [white]Checking Kernel Version...[/white] [bold green][ OK ][/bold green]")

    # 2. Kernel Modules Check
    curModules, ogModules = set(curState['modules']), set(baseline['modules'])
    newModules, missingModules = curModules - ogModules, ogModules - curModules
    if newModules or missingModules:
        console.print(f" [bold red]>[/bold red] [white]Checking Kernel Modules...[/white] [bold red][ ALERT ][/bold red]")
        if newModules: console.print(f"   [yellow]Suspicious new modules loaded: {', '.join(newModules)}[/yellow]")
        if missingModules: console.print(f"   [yellow]Baseline modules removed: {', '.join(missingModules)}[/yellow]")
        threats_found += 1
    else:
        console.print(f" [bold green]>[/bold green] [white]Checking Kernel Modules...[/white] [bold green][ OK ][/bold green]")

    # 3. Critical File Hashes Check
    currHashes, ogHashes = curState.get("critical_file_hashes", {}), baseline.get("critical_file_hashes", {})
    mismatched_files = [path for path, h in currHashes.items() if ogHashes.get(path) and ogHashes[path] != h]
    if mismatched_files:
        console.print(f" [bold red]>[/bold red] [white]Validating File Integrity...[/white] [bold red][ ALERT ][/bold red]")
        console.print(f"   [yellow]Hash mismatch found in: {', '.join(mismatched_files)}[/yellow]")
        threats_found += 1
    else:
        console.print(f" [bold green]>[/bold green] [white]Validating File Integrity...[/white] [bold green][ OK ][/bold green]")
        
    # 4. Syscall Table Check
    base_syscalls, curr_syscalls = baseline.get("syscall_addresses", {}), curState.get("syscall_addresses", {})
    hooked_syscalls = [name for name, addr in base_syscalls.items() if curr_syscalls.get(name) != addr]
    if hooked_syscalls:
        console.print(f" [bold red]>[/bold red] [white]Analyzing Syscall Table...[/white] [bold red][ ALERT ][/bold red]")
        console.print(f"   [yellow]Potential hooks detected in: {', '.join(hooked_syscalls)}[/yellow]")
        threats_found += 1
    else:
        console.print(f" [bold green]>[/bold green] [white]Analyzing Syscall Table...[/white] [bold green][ OK ][/bold green]")

    console.print("\n[bold]--- Performing Dynamic Analysis ---[/bold]")
    threats_found += check_for_hidden_processes()
    threats_found += check_promiscuous_mode()

    console.print("\n")
    if threats_found > 0:
        summary_panel = Panel(Align.center(f"[bold]Scan Complete. {threats_found} potential threats detected.[/bold]"), style="bold red", title="[ FINAL VERDICT ]")
    else:
        summary_panel = Panel(Align.center("[bold]Scan Complete. System appears to be clean.[/bold]"), style="bold green", title="[ FINAL VERDICT ]")
    console.print(summary_panel)

def cmd_show(args):
    """Displays the baseline file with syntax highlighting."""
    print_banner()
    if not BASELINE_PATH.exists():
        console.print("[bold red][!] No baseline file to show![/bold red]")
        return
    with open(BASELINE_PATH, "r", encoding='utf-8') as f:
        json_data = json.load(f)
        console.print(Panel(JSON.from_data(json_data), title="Baseline Data", border_style="cyan"))

def main():
    if os.geteuid() != 0:
        console.print("[yellow][WARNING] Script not running as root. Some checks may fail or be inaccurate.[/yellow]\n")

    ap = argparse.ArgumentParser(description="Advanced Kernel Rootkit Detection Tool", formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    
    baselineParser = sub.add_parser(name='baseline', description='Take a snapshot of the current system state.')
    baselineParser.set_defaults(func=cmd_baseline)
    
    scanParser = sub.add_parser(name='scan', description='Scan the system and compare it with the saved baseline.')
    scanParser.set_defaults(func=cmd_scan)
    
    showParser = sub.add_parser(name='show', description='Display the raw contents of the baseline file.')
    showParser.set_defaults(func=cmd_show)
    
    args = ap.parse_args()
    args.func(args)
    
if __name__ == "__main__":
    main()

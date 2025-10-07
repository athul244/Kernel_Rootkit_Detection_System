import argparse
from time import sleep
from rich.console import Console
from rich.panel import Panel
from rich.json import JSON
from rich.align import Align

# Import all the functions from your logic file
import brain as logic

console = Console()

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

def cmd_baseline(args):
    """Handler for the 'baseline' command."""
    print_banner()
    with console.status("[bold yellow]Capturing system baseline...", spinner="earth"):
        data = logic.capture_baseline_data()
        sleep(1)
        logic.save_baseline_data(data)
    console.print(f"\n[bold green][+] Baseline saved successfully to [cyan]{logic.BASELINE_PATH}[/cyan].[/bold green]")

def cmd_scan(args):
    """Handler for the 'scan' command."""
    print_banner()
    baseline = logic.load_baseline_data()
    if not baseline:
        console.print(f"[bold red][!] FATAL: Baseline file not found at '{logic.BASELINE_PATH}'. Run 'baseline' mode first.[/bold red]")
        return
        
    console.print(Panel.fit("[bold yellow]-- INITIALIZING SYSTEM SCAN --[/bold yellow]"))
    
    threats_found = 0

    with console.status("[bold yellow]Analyzing system state...", spinner="dots"):
        current_state = logic.capture_baseline_data()
        sleep(1)
    console.print("[bold green][+] System state analysis complete.[/bold green]\n")

    console.print("[bold]--- Performing Integrity Checks ---[/bold]")
    
    # Define all checks
    checks = [
        ("Checking Kernel Version...", logic.check_kernel_version, (baseline, current_state)),
        ("Checking Kernel Modules...", logic.check_kernel_modules, (baseline, current_state)),
        ("Validating File Integrity...", logic.check_file_hashes, (baseline, current_state)),
        ("Analyzing Syscall Table...", logic.check_syscalls, (baseline, current_state)),
    ]

    for (desc, func, args) in checks:
        status, message = func(*args)
        if status == "ALERT":
            console.print(f" [bold red]>[/bold red] [white]{desc}[/white] [bold red][ ALERT ][/bold red]")
            console.print(f"   [yellow]{message}[/yellow]")
            threats_found += 1
        else:
            console.print(f" [bold green]>[/bold green] [white]{desc}[/white] [bold green][ OK ][/bold green]")
    
    console.print("\n[bold]--- Performing Dynamic Analysis ---[/bold]")
    
    dynamic_checks = [
        ("Searching for Hidden Processes...", logic.check_hidden_processes, ()),
        ("Checking Network Interfaces...", logic.check_promiscuous_mode, ()),
    ]

    for (desc, func, args) in dynamic_checks:
        status, message = func(*args)
        if status == "ALERT":
            console.print(f" [bold red]>[/bold red] [white]{desc}[/white] [bold red][ ALERT ][/bold red]")
            console.print(f"   [yellow]{message}[/yellow]")
            threats_found += 1
        else:
            console.print(f" [bold green]>[/bold green] [white]{desc}[/white] [bold green][ OK ][/bold green]")

    console.print("\n")
    if threats_found > 0:
        summary_panel = Panel(Align.center(f"[bold]Scan Complete. {threats_found} potential threats detected.[/bold]"), style="bold red", title="[ FINAL VERDICT ]")
    else:
        summary_panel = Panel(Align.center("[bold]Scan Complete. System appears to be clean.[/bold]"), style="bold green", title="[ FINAL VERDICT ]")
    console.print(summary_panel)

def cmd_show(args):
    """Displays the baseline file with syntax highlighting."""
    print_banner()
    baseline = logic.load_baseline_data()
    if not baseline:
        console.print("[bold red][!] No baseline file to show![/bold red]")
        return
    console.print(Panel(JSON.from_data(baseline), title="Baseline Data", border_style="cyan"))

def main():
    ap = argparse.ArgumentParser(description="Warden - Rootkit Detection Tool", formatter_class=argparse.RawTextHelpFormatter)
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

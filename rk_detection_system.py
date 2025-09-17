'''
rootkit detection system [basic]

3 modes :

1. baseline - takes snapshot of system
2. scan - scan for changes
3. show - display baseline [only for developer]

author : 24mca21
'''

import argparse
import hashlib
import json
import os
import subprocess
import shlex
from pathlib import Path

BASELINE_PATH = Path("./rk_baseline.json")

def main():
	ap = argparse.ArgumentParser(description = "Kernel Rootkit Detection Tool");
	#this line creates the parser
	sub = ap.add_subparsers(dest = 'cmd',required = True)
	#adds subparser [main parser supports the subparser here]
	
	baselineParser = sub.add_parser(name = 'baseline' , description = 'Take the snapshot of current baseline')
	baselineParser.set_defaults(func=cmd_baseline)
	#argument , function is just referenced here not called
	
	scanParser = sub.add_parser(name = 'scan' , description = 'Load baseline and compare with baseline')
	scanParser.set_defaults(func=cmd_scan)
	
	#checks whether arguments are passed in cmd and calls 
	args = ap.parse_args()
	args.func(args)
	
def cmd_scan(args) :
	if not BASELINE_PATH.exists():
		print("No baseline file!! Run Baseline First")
		return 
	#loading baseline
	with open(BASELINE_PATH , "r" , encoding = 'utf-8') as f:
		baseline = json.load(f)
	
	#current state 
	curState = capture_baseline()
	
	#compare kernel versions
	if curState['kernel']['uname_r'] != baseline['kernel']['uname_r']:
		print(f"[!]Suspicious Mismatch in Kernel Version : {curState['kernel']['uname_r']} vs {baseline['kernel']['uname_r']}")
		
	#check for new or missing modules 
	curModules = set(curState['modules'])
	ogModules = set(baseline['modules'])
	
	missingModules = curModules - ogModules 
	newModules = ogModules - curModules 
	
	print("Process file integrity :")
	currHashes = curState.get("critical_proc_hashes",{})
	ogHashes = baseline.get("critical_proc_hashes",{})
	
	flag = False
	for path,curHash in currHashes.items() :
		baseHash = ogHashes.get(path)
		if baseHash and baseHash != curHash:
			print(f"Hash DRIFT in {path} found [!]:")
			print("Current Hash : ",curHash)
			print("Baseline Hash : ",baseHash)
			flag = True
	if not flag :
		print("All OK [+]")
	
	for i in newModules:
		print(f"Suspicious new modules detected: {i} [!]")
	for i in missingModules:
		print(f"Suspicious missing modules detected: {i} [!]")
	if not newModules and not missingModules :
		print("\nNo anomalies found in Kernel Modules [+]")

def cmd_baseline(args):
	data = capture_baseline()
	#print(data)
	save_baseline(data)
	
	
def run(cmd : str)->str:
	try:
		out = subprocess.check_output(shlex.split(cmd),stderr=subprocess.DEVNULL)
		return out.decode(errors="replace")
	except Exception:
		return ""
	
def capture_baseline() -> dict :
	uname_r = run("uname -r").strip()
	uname_a = run("uname -a").strip()
	
	mods = []
	
	try : 
		with open("/proc/modules","r") as f:
			for line in f :
				parts = line.split()
				if parts:
					mods.append(parts[0])
	except Exception :
		pass
		
	data = {
		"kernel" : {"uname_r":uname_r,"uname_a":uname_a},
		"modules" : sorted(mods),
		"critical_proc_hashes" : get_critical_proc_hash()
	}
	return data
	
def get_critical_proc_hash() -> dict:
	critical = [
		'/proc/modules',
		'/proc/kallsyms',
		'/proc/cmdline',
		'/proc/cpuinfo',
		'/proc/version'
		]
	
	out = {}
	
	for path in critical:
		try:
			with open(path,'r',encoding='utf-8',errors='replace') as f:
				txt = f.read()
			out[path] = hashlib.sha256(txt.encode("utf-8")).hexdigest()
		except Exception:
			continue
	return out
				
	
def save_baseline(data : dict,path : Path = BASELINE_PATH) -> None : 
	with open(path,"w",encoding="utf-8") as f:
		json.dump(data ,f ,indent = 2)

if __name__ == "__main__":
	main()

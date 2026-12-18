#!/usr/bin/env python3
"""Turn a run-matrix.sh log into a Markdown table: python3 summarize.py results/run3.log"""
import re
import sys

section = ""
ctx = cmd = None
rows = []
for line in open(sys.argv[1]):
    line = line.rstrip("\n")
    if line.startswith("################"):
        section = line.strip("# ").strip()
    elif line.startswith("[") and "]$ " in line:
        ctx, cmd = line[1:].split("]$ ", 1)
    elif line.startswith("mode=") and ctx:
        kv = dict(re.findall(r"(\w+)=(\S+)", line))
        if kv["mode"] == "ulp":
            result = "attached" if kv.get("ulp") == "ok" else f"refused ({kv.get('errno')})"
        elif kv.get("unshare") == "refused":
            result = f"userns refused ({kv.get('errno')})"
        else:
            result = "bond created" if kv.get("bond") == "created" else f"bond refused ({kv.get('errno')})"
        loaded = {("0", "0"): "no", ("0", "1"): "yes, loaded by this probe",
                  ("1", "1"): "was already loaded", ("1", "0"): "unloaded?"}[(kv["tls_before"], kv["tls_after"])]
        rows.append((section, ctx, kv["mode"], kv["uid"], kv["seccomp"], result, loaded))
        ctx = None

print("| Section | Context | Probe | uid | Seccomp | Result | tls module after |")
print("|---|---|---|---|---|---|---|")
for r in rows:
    print("| " + " | ".join(r) + " |")

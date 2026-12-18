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
        if "setup_error" in kv:
            result = f"setup error ({kv['setup_error']})"
        elif kv["mode"] == "ulp":
            result = "attached" if kv.get("ulp") == "ok" else f"refused ({kv.get('errno')})"
        elif kv.get("unshare") == "refused":
            result = f"unshare(USER+NET) refused ({kv.get('errno')})"
        else:
            result = "bond created" if kv.get("bond") == "created" else f"bond refused ({kv.get('errno')})"
            if kv.get("maps") != "ok":
                result += f", id maps {kv.get('maps', '?')}"
        before, after = kv.get("tls_before", "?"), kv.get("tls_after", "?")
        loaded = {("0", "0"): "absent", ("0", "1"): "became present during the probe",
                  ("1", "1"): "present before and after", ("1", "0"): "disappeared"}.get(
            (before, after), f"unknown (before={before}, after={after})")
        rows.append((section, ctx, kv["mode"], kv["uid"], kv["seccomp"], result, loaded))
        ctx = None
    elif ctx and re.search(r"/probe (ulp|bond)", cmd) and line.startswith(("exit=", "phase=")):
        rows.append((section, ctx, "?", "?", "?", "no probe output", "unknown"))
        ctx = None

print("| Section | Context | Probe | euid | Seccomp | Result | /sys/module/tls |")
print("|---|---|---|---|---|---|---|")
for r in rows:
    print("| " + " | ".join(r) + " |")

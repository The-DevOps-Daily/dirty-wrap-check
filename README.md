# dirty-wrap-check

Can a process on this host, in this container or in this pod reach the kernel TLS (kTLS) code that **CVE-2026-145930** ("Dirty Wrap") lives in?

```bash
gcc -O2 -static -o probe probe.c
./probe ulp     # attach the "tls" upper layer protocol to a loopback TCP socket
./probe bond    # new user + network namespace, create a bond interface (bonding pulls in tls)
```

Run the static binary anywhere you want an answer: as an ordinary user, inside a container (`docker run --rm -v $PWD:/dw:ro busybox /dw/probe ulp`), or in a pod. It prints one line:

```text
mode=ulp uid=1000 capeff=0000000000000000 seccomp=2 tls_before=1 ulp=ok errno=0 getsockopt_ulp=tls tls_after=1
```

- `ulp=ok`: this process can attach kTLS to a socket, so it can reach the code path of the bug.
- `ulp=refused errno=ENOENT`: the `tls` module is not loaded and this process may not load it.
- `tls_before` / `tls_after`: whether `/sys/module/tls` existed before and after the probe.
- `seccomp=2` means a seccomp filter is active, `0` means none.

The probe never sets TLS keys, never calls `splice()` and never opens a file. It shows that the vulnerable code is **reachable**, not that the kernel is exploitable. A fixed kernel gives the same `ulp=ok`. Check your kernel version separately (see the post).

Side effect: when the probe runs with `CAP_NET_ADMIN` (host root), `ulp` loads the `tls` module. When user namespaces are allowed, `bond` loads `bonding` and `tls`. Do not run it on a host where you are trying to keep `tls` unloaded.

Write-up with the full results and how to check your kernel: [devops-daily.com/posts/dirty-wrap-cve-2026-145930-ktls](https://devops-daily.com/posts/dirty-wrap-cve-2026-145930-ktls)

This repository has no exploit code and no trigger for the bug.

## Results

Ubuntu 24.04.5, kernel `6.8.0-155-generic` (not fixed), Docker 29.1.3 (Ubuntu `docker.io`), k3s v1.37.4+k3s1, AppArmor userns restriction on (Ubuntu default). Full table: [`results/run3-table.md`](results/run3-table.md). Raw log: [`results/run3.log`](results/run3.log).

| Context | `tls` not loaded: ulp | `tls` not loaded: bond | `tls` loaded: ulp |
|---|---|---|---|
| host, root | attached, loads tls | | attached |
| host, unprivileged user | refused (ENOENT) | refused (EPERM, AppArmor) | attached |
| host, unprivileged, AppArmor userns restriction off | | created, loads tls | |
| Docker default seccomp, root or uid 1000 | refused (ENOENT) | userns refused (EPERM) | attached |
| Docker `seccomp=unconfined`, root or uid 1000 | refused (ENOENT) | created, loads tls | attached |
| Docker default + `--cap-add NET_ADMIN`, root | attached, loads tls | | attached |
| k3s pod `RuntimeDefault`, uid 0 or 1000 | refused (ENOENT) | userns refused (EPERM) | attached |
| k3s pod `Unconfined`, uid 0 or 1000 | refused (ENOENT) | created, loads tls | attached |
| k3s pod with no `seccompProfile`, uid 0 or 1000 | refused (ENOENT) | created, loads tls | attached |

Mitigation (`install tls /bin/false` in `/etc/modprobe.d/`): `modprobe tls` and `modprobe bonding` fail, root's attach is refused, the bond path is refused (EOPNOTSUPP). But when `tls` was already loaded before the file was written, unprivileged users and default containers still attached until `modprobe -r bonding tls`. `pro status` and a Python HTTPS request still worked with the module blocked.

With `user.max_user_namespaces=0` the bond path failed at `unshare()` (ENOSPC), also from an unconfined container.

## What loads tls on a stock Ubuntu 24.04 host

[`results/what-loads-tls.log`](results/what-loads-tls.log) and [`results/first-boot-and-reboot.txt`](results/first-boot-and-reboot.txt): with the `module:module_request` tracepoint on, `pro status` and a root `python3` HTTPS request loaded `tls` through `setsockopt(TCP_ULP, "tls")`. `curl`, `apt-get update`, the motd scripts and a root SSH login after a reboot did not. On the droplet's first boot `tls` was already loaded at the first login; that boot was not traced.

## Files

| File | What it does |
|---|---|
| `probe.c` | the probe (`ulp` and `bond` modes) |
| `lab/up.sh`, `lab/setup-host.sh`, `lab/down.sh` | the DigitalOcean lab: one Ubuntu 24.04 droplet, SSH only from your IP (cloud firewall by droplet ID and host nftables), Docker and k3s |
| `lab/run-matrix.sh` | every case above, as root on the lab host. It loads and unloads modules and writes to `/etc/modprobe.d/`: lab hosts only |
| `lab/what-loads-tls.sh` | unloads `tls`, runs one candidate program, reports who requested the module |
| `lab/modtrace.service` | turns on the module tracepoints before `sysinit.target` |
| `summarize.py` | turns a matrix log into the Markdown table |

## Results files

- `results/run3.log`: the run behind the tables. The first line stamps the hashes of `probe.c` and `run-matrix.sh`; both match the files in this repository.
- `results/run2-superseded.log`: the same matrix before the non-root bond cases and the `max_user_namespaces` case were added. Same results for every case it has.
- `results/run1-discarded.log`: the first run, stopped early. It had a probe bug: in the `unshare()` failure branch, `errno` was read in the same `printf` as the `/sys/module/tls` check, whose `access()` call overwrote it with ENOENT. Docker's real answer is EPERM. Fixed by saving `errno` first.
- `results/kernel-check.log`: the droplet's kernel, and that its Ubuntu changelog does not mention the CVE or the fix commit.

## License

MIT

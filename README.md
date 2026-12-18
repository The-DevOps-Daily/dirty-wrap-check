# dirty-wrap-check

Can a process on this host, in this container or in this pod attach kernel TLS (kTLS) to a socket? That is the precondition for **CVE-2026-145930** ("Dirty Wrap").

**Side effect, read first:** with `CAP_NET_ADMIN` (host root, or a container with that capability), `probe ulp` loads the `tls` module. Where user namespaces and bond creation are allowed, `probe bond` can load `bonding` and `tls`. Do not run it on a host where you are trying to keep `tls` unloaded.

```bash
gcc -O2 -static -o probe probe.c
./probe ulp     # attach the "tls" upper layer protocol to a loopback TCP socket
./probe bond    # unshare(CLONE_NEWUSER|CLONE_NEWNET), then create a bond interface (bonding depends on tls)
```

Run the static binary where you want an answer: as an ordinary user, in a container (`docker run --rm -v "$PWD:/dw:ro" busybox:1.37 /dw/probe ulp`), or in a pod. It prints one line:

```text
mode=ulp uid=1000 capeff=0000000000000000 seccomp=2 tls_before=1 ulp=ok errno=0 getsockopt_ulp=tls tls_after=1
```

- `ulp=ok`: this process attached kTLS to a connected TCP socket.
- `ulp=refused errno=ENOENT`: the kernel could not find or load the `tls` upper layer protocol for this caller.
- `uid` is the effective uid. `seccomp=2` means a seccomp filter is active, `0` means none.
- `tls_before` / `tls_after`: whether `/sys/module/tls` was visible before and after (`1`), absent (`0`), or could not be checked (`?`). If the kernel has `CONFIG_TLS=y` (built in), there is no module and an absent entry does not mean kTLS is unavailable.

The probe never sets TLS keys, never calls `splice()` and never opens a target file. It shows that a process can take the first step the exploit needs. It does not show that the kernel is exploitable: a fixed kernel gives the same `ulp=ok`. Check your kernel version separately (see the post).

Write-up with the full results and how to check your kernel: [devops-daily.com/posts/dirty-wrap-cve-2026-145930-ktls](https://devops-daily.com/posts/dirty-wrap-cve-2026-145930-ktls)

This repository has no exploit code and no trigger for the bug.

## Results

Ubuntu 24.04.5, kernel `6.8.0-155-generic` (`CONFIG_TLS=m`, not fixed), Docker 29.1.3 (Ubuntu `docker.io`), k3s v1.37.4+k3s1, AppArmor userns restriction on (Ubuntu default). Full table: [`results/run4-table.md`](results/run4-table.md). Raw log: [`results/run4.log`](results/run4.log).

| Context | `tls` not loaded: attach | `tls` not loaded: bond path | `tls` loaded: attach |
|---|---|---|---|
| host, root | attached, `tls` appears | not tested | attached |
| host, unprivileged user | refused (ENOENT) | ID map setup failed, bond refused (EPERM) | attached |
| host, unprivileged, AppArmor userns restriction off | not tested | created, `tls` appears | not tested |
| Docker default seccomp, root or uid 1000 | refused (ENOENT) | `unshare` refused (EPERM) | attached |
| Docker `seccomp=unconfined`, root or uid 1000 | refused (ENOENT) | created, `tls` appears | attached |
| Docker default + `--cap-add NET_ADMIN`, root | attached, `tls` appears | not tested | attached |
| k3s pod `RuntimeDefault`, uid 0 or 1000 | refused (ENOENT) | `unshare` refused (EPERM) | attached |
| k3s pod `Unconfined`, uid 0 or 1000 | refused (ENOENT) | created, `tls` appears | attached |
| k3s pod with no `seccompProfile`, uid 0 or 1000 | refused (ENOENT) | created, `tls` appears | attached |

Mitigation (`install tls /bin/false` in `/etc/modprobe.d/`): `modprobe tls` and `modprobe bonding` failed, root's attach was refused, and the bond path (unprivileged user, AppArmor restriction off) was refused with EOPNOTSUPP. When `tls` was already loaded before the file was written, an unprivileged user and a uid 1000 default container still attached, until `modprobe -r bonding tls`; after that both were refused. With the module blocked, `pro status` exited 0 and a root Python HTTPS request got HTTP 200.

With `user.max_user_namespaces=0` (and the AppArmor restriction off), the bond path failed at `unshare()` with ENOSPC, for an unprivileged host user and for an unconfined root container.

## What loads tls on a stock Ubuntu 24.04 host

[`results/what-loads-tls.log`](results/what-loads-tls.log) and [`results/first-boot-and-reboot.txt`](results/first-boot-and-reboot.txt): with the `module:module_request` tracepoint on, `pro status` and a root `python3` HTTPS request loaded `tls` through `setsockopt(TCP_ULP, "tls")`. `curl`, `apt-get update`, the motd scripts, the `ua-timer`, `apt-news`, `esm-cache` and `motd-news` services, and a root SSH login after a reboot did not, in this test. On the droplet's first boot `tls` was already loaded at the first login; that boot was not traced.

## Files

| File | What it does |
|---|---|
| `probe.c` | the probe (`ulp` and `bond` modes) |
| `lab/up.sh`, `lab/setup-host.sh`, `lab/down.sh` | the DigitalOcean lab: one Ubuntu 24.04 droplet, SSH only from your IP (cloud firewall by droplet ID and host nftables), Docker and k3s |
| `lab/run-matrix.sh` | every case above, as root on the lab host. It loads and unloads `tls` and `bonding` (which takes bonded interfaces down), changes two sysctls and writes `/etc/modprobe.d/dirtywrap-test.conf`. On exit it puts the sysctls back and removes that file; it does not restore the original module state. Lab hosts only. It stops if a requested module state is not reached in the main matrix or a pod does not finish |
| `lab/what-loads-tls.sh` | unloads `tls` and `bonding` (which takes bonded interfaces down), runs one candidate program, reports who requested the module. Clears the system-wide trace buffer. Lab hosts only |
| `lab/modtrace.service` | turns on the module tracepoints before `sysinit.target` |
| `summarize.py` | turns a matrix log into the Markdown table |

## Results files

- `results/run4.log`: the run behind the tables. The first line stamps the hashes of `probe.c` and `run-matrix.sh`; both match the files in this repository.
- `results/run3-superseded.log`: the same matrix with the earlier probe, which did not check the id map writes, the `accept()` result or the netlink reply. Every case it has gives the same result in run 4. Superseded after review.
- `results/run2-superseded.log`: before the non-root Docker and pod bond cases and the `max_user_namespaces` case were added. Same results for every case it has.
- `results/run1-discarded.log`: the first run, stopped early. It had a probe bug: in the `unshare()` failure branch, `errno` was read in the same `printf` as the `/sys/module/tls` check, whose `access()` call overwrote it with ENOENT. Docker's real answer is EPERM.
- `results/kernel-check.log`: the droplet's kernel, and that its Ubuntu changelog does not mention the CVE or the fix commit.
- `results/tls-dependents.txt`: the modules that depend on `tls` on this kernel.
- `results/lab-notes.txt`: outside port checks, the pod and Docker audit outputs, teardown.

## License

MIT

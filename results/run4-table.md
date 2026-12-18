| Section | Context | Probe | euid | Seccomp | Result | /sys/module/tls |
|---|---|---|---|---|---|---|
| 1. no mitigation, tls not loaded | host root | ulp | 0 | 0 | attached | became present during the probe |
| 1. no mitigation, tls not loaded | host alice | ulp | 1000 | 0 | refused (ENOENT) | absent |
| 1. no mitigation, tls not loaded | host alice | bond | 1000 | 0 | bond refused (EPERM), id maps failed | absent |
| 1. no mitigation, tls not loaded | host alice, apparmor userns restriction off | bond | 1000 | 0 | bond created | became present during the probe |
| 1. no mitigation, tls not loaded | docker default, root | ulp | 0 | 2 | refused (ENOENT) | absent |
| 1. no mitigation, tls not loaded | docker default, root | bond | 0 | 2 | unshare(USER+NET) refused (EPERM) | absent |
| 1. no mitigation, tls not loaded | docker default, uid 1000 | ulp | 1000 | 2 | refused (ENOENT) | absent |
| 1. no mitigation, tls not loaded | docker default, uid 1000 | bond | 1000 | 2 | unshare(USER+NET) refused (EPERM) | absent |
| 1. no mitigation, tls not loaded | docker seccomp=unconfined, root | ulp | 0 | 0 | refused (ENOENT) | absent |
| 1. no mitigation, tls not loaded | docker seccomp=unconfined, root | bond | 0 | 0 | bond created | became present during the probe |
| 1. no mitigation, tls not loaded | docker seccomp=unconfined, uid 1000 | ulp | 1000 | 0 | refused (ENOENT) | absent |
| 1. no mitigation, tls not loaded | docker seccomp=unconfined, uid 1000 | bond | 1000 | 0 | bond created | became present during the probe |
| 1. no mitigation, tls not loaded | docker default + NET_ADMIN, root | ulp | 0 | 2 | attached | became present during the probe |
| 1. no mitigation, tls not loaded | k3s pod seccomp=RuntimeDefault runAsUser=0 | ulp | 0 | 2 | refused (ENOENT) | absent |
| 1. no mitigation, tls not loaded | k3s pod seccomp=RuntimeDefault runAsUser=0 | bond | 0 | 2 | unshare(USER+NET) refused (EPERM) | absent |
| 1. no mitigation, tls not loaded | k3s pod seccomp=RuntimeDefault runAsUser=1000 | ulp | 1000 | 2 | refused (ENOENT) | absent |
| 1. no mitigation, tls not loaded | k3s pod seccomp=RuntimeDefault runAsUser=1000 | bond | 1000 | 2 | unshare(USER+NET) refused (EPERM) | absent |
| 1. no mitigation, tls not loaded | k3s pod seccomp=Unconfined runAsUser=0 | ulp | 0 | 0 | refused (ENOENT) | absent |
| 1. no mitigation, tls not loaded | k3s pod seccomp=Unconfined runAsUser=0 | bond | 0 | 0 | bond created | became present during the probe |
| 1. no mitigation, tls not loaded | k3s pod seccomp=Unconfined runAsUser=1000 | ulp | 1000 | 0 | refused (ENOENT) | absent |
| 1. no mitigation, tls not loaded | k3s pod seccomp=Unconfined runAsUser=1000 | bond | 1000 | 0 | bond created | became present during the probe |
| 1. no mitigation, tls not loaded | k3s pod seccomp=none runAsUser=0 | ulp | 0 | 0 | refused (ENOENT) | absent |
| 1. no mitigation, tls not loaded | k3s pod seccomp=none runAsUser=0 | bond | 0 | 0 | bond created | became present during the probe |
| 1. no mitigation, tls not loaded | k3s pod seccomp=none runAsUser=1000 | ulp | 1000 | 0 | refused (ENOENT) | absent |
| 1. no mitigation, tls not loaded | k3s pod seccomp=none runAsUser=1000 | bond | 1000 | 0 | bond created | became present during the probe |
| 2. no mitigation, tls already loaded | host root | ulp | 0 | 0 | attached | present before and after |
| 2. no mitigation, tls already loaded | host alice | ulp | 1000 | 0 | attached | present before and after |
| 2. no mitigation, tls already loaded | host alice | bond | 1000 | 0 | bond refused (EPERM), id maps failed | present before and after |
| 2. no mitigation, tls already loaded | host alice, apparmor userns restriction off | bond | 1000 | 0 | bond created | present before and after |
| 2. no mitigation, tls already loaded | docker default, root | ulp | 0 | 2 | attached | present before and after |
| 2. no mitigation, tls already loaded | docker default, root | bond | 0 | 2 | unshare(USER+NET) refused (EPERM) | present before and after |
| 2. no mitigation, tls already loaded | docker default, uid 1000 | ulp | 1000 | 2 | attached | present before and after |
| 2. no mitigation, tls already loaded | docker default, uid 1000 | bond | 1000 | 2 | unshare(USER+NET) refused (EPERM) | present before and after |
| 2. no mitigation, tls already loaded | docker seccomp=unconfined, root | ulp | 0 | 0 | attached | present before and after |
| 2. no mitigation, tls already loaded | docker seccomp=unconfined, root | bond | 0 | 0 | bond created | present before and after |
| 2. no mitigation, tls already loaded | docker seccomp=unconfined, uid 1000 | ulp | 1000 | 0 | attached | present before and after |
| 2. no mitigation, tls already loaded | docker seccomp=unconfined, uid 1000 | bond | 1000 | 0 | bond created | present before and after |
| 2. no mitigation, tls already loaded | docker default + NET_ADMIN, root | ulp | 0 | 2 | attached | present before and after |
| 2. no mitigation, tls already loaded | k3s pod seccomp=RuntimeDefault runAsUser=0 | ulp | 0 | 2 | attached | present before and after |
| 2. no mitigation, tls already loaded | k3s pod seccomp=RuntimeDefault runAsUser=0 | bond | 0 | 2 | unshare(USER+NET) refused (EPERM) | present before and after |
| 2. no mitigation, tls already loaded | k3s pod seccomp=RuntimeDefault runAsUser=1000 | ulp | 1000 | 2 | attached | present before and after |
| 2. no mitigation, tls already loaded | k3s pod seccomp=RuntimeDefault runAsUser=1000 | bond | 1000 | 2 | unshare(USER+NET) refused (EPERM) | present before and after |
| 2. no mitigation, tls already loaded | k3s pod seccomp=Unconfined runAsUser=0 | ulp | 0 | 0 | attached | present before and after |
| 2. no mitigation, tls already loaded | k3s pod seccomp=Unconfined runAsUser=0 | bond | 0 | 0 | bond created | present before and after |
| 2. no mitigation, tls already loaded | k3s pod seccomp=Unconfined runAsUser=1000 | ulp | 1000 | 0 | attached | present before and after |
| 2. no mitigation, tls already loaded | k3s pod seccomp=Unconfined runAsUser=1000 | bond | 1000 | 0 | bond created | present before and after |
| 2. no mitigation, tls already loaded | k3s pod seccomp=none runAsUser=0 | ulp | 0 | 0 | attached | present before and after |
| 2. no mitigation, tls already loaded | k3s pod seccomp=none runAsUser=0 | bond | 0 | 0 | bond created | present before and after |
| 2. no mitigation, tls already loaded | k3s pod seccomp=none runAsUser=1000 | ulp | 1000 | 0 | attached | present before and after |
| 2. no mitigation, tls already loaded | k3s pod seccomp=none runAsUser=1000 | bond | 1000 | 0 | bond created | present before and after |
| 2b. no mitigation, tls not loaded, user namespaces limited to 0 | host alice, max_user_namespaces=0 | bond | 1000 | 0 | unshare(USER+NET) refused (ENOSPC) | absent |
| 2b. no mitigation, tls not loaded, user namespaces limited to 0 | docker seccomp=unconfined, root, max_user_namespaces=0 | bond | 0 | 0 | unshare(USER+NET) refused (ENOSPC) | absent |
| 3. mitigation: install tls /bin/false | host root | ulp | 0 | 0 | refused (ENOENT) | absent |
| 3. mitigation: install tls /bin/false | host alice, apparmor userns restriction off | bond | 1000 | 0 | bond refused (EOPNOTSUPP) | absent |
| 3. mitigation: install tls /bin/false | host alice | ulp | 1000 | 0 | attached | present before and after |
| 3. mitigation: install tls /bin/false | docker default, uid 1000 | ulp | 1000 | 2 | attached | present before and after |
| 3. mitigation: install tls /bin/false | host alice | ulp | 1000 | 0 | refused (ENOENT) | absent |
| 3. mitigation: install tls /bin/false | docker default, uid 1000 | ulp | 1000 | 2 | refused (ENOENT) | absent |
| 4. Red Hat variant: install tls /bin/true + blacklist tls | host root | ulp | 0 | 0 | refused (ENOENT) | absent |

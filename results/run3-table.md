| Section | Context | Probe | uid | Seccomp | Result | tls module after |
|---|---|---|---|---|---|---|
| 1. no mitigation, tls not loaded | host root | ulp | 0 | 0 | attached | yes, loaded by this probe |
| 1. no mitigation, tls not loaded | host alice | ulp | 1000 | 0 | refused (ENOENT) | no |
| 1. no mitigation, tls not loaded | host alice | bond | 1000 | 0 | bond refused (EPERM) | no |
| 1. no mitigation, tls not loaded | host alice, apparmor userns restriction off | bond | 1000 | 0 | bond created | yes, loaded by this probe |
| 1. no mitigation, tls not loaded | docker default, root | ulp | 0 | 2 | refused (ENOENT) | no |
| 1. no mitigation, tls not loaded | docker default, root | bond | 0 | 2 | userns refused (EPERM) | no |
| 1. no mitigation, tls not loaded | docker default, uid 1000 | ulp | 1000 | 2 | refused (ENOENT) | no |
| 1. no mitigation, tls not loaded | docker default, uid 1000 | bond | 1000 | 2 | userns refused (EPERM) | no |
| 1. no mitigation, tls not loaded | docker seccomp=unconfined, root | ulp | 0 | 0 | refused (ENOENT) | no |
| 1. no mitigation, tls not loaded | docker seccomp=unconfined, root | bond | 0 | 0 | bond created | yes, loaded by this probe |
| 1. no mitigation, tls not loaded | docker seccomp=unconfined, uid 1000 | ulp | 1000 | 0 | refused (ENOENT) | no |
| 1. no mitigation, tls not loaded | docker seccomp=unconfined, uid 1000 | bond | 1000 | 0 | bond created | yes, loaded by this probe |
| 1. no mitigation, tls not loaded | docker default + NET_ADMIN, root | ulp | 0 | 2 | attached | yes, loaded by this probe |
| 1. no mitigation, tls not loaded | k3s pod seccomp=RuntimeDefault runAsUser=0 | ulp | 0 | 2 | refused (ENOENT) | no |
| 1. no mitigation, tls not loaded | k3s pod seccomp=RuntimeDefault runAsUser=0 | bond | 0 | 2 | userns refused (EPERM) | no |
| 1. no mitigation, tls not loaded | k3s pod seccomp=RuntimeDefault runAsUser=1000 | ulp | 1000 | 2 | refused (ENOENT) | no |
| 1. no mitigation, tls not loaded | k3s pod seccomp=RuntimeDefault runAsUser=1000 | bond | 1000 | 2 | userns refused (EPERM) | no |
| 1. no mitigation, tls not loaded | k3s pod seccomp=Unconfined runAsUser=0 | ulp | 0 | 0 | refused (ENOENT) | no |
| 1. no mitigation, tls not loaded | k3s pod seccomp=Unconfined runAsUser=0 | bond | 0 | 0 | bond created | yes, loaded by this probe |
| 1. no mitigation, tls not loaded | k3s pod seccomp=Unconfined runAsUser=1000 | ulp | 1000 | 0 | refused (ENOENT) | no |
| 1. no mitigation, tls not loaded | k3s pod seccomp=Unconfined runAsUser=1000 | bond | 1000 | 0 | bond created | yes, loaded by this probe |
| 1. no mitigation, tls not loaded | k3s pod seccomp=none runAsUser=0 | ulp | 0 | 0 | refused (ENOENT) | no |
| 1. no mitigation, tls not loaded | k3s pod seccomp=none runAsUser=0 | bond | 0 | 0 | bond created | yes, loaded by this probe |
| 1. no mitigation, tls not loaded | k3s pod seccomp=none runAsUser=1000 | ulp | 1000 | 0 | refused (ENOENT) | no |
| 1. no mitigation, tls not loaded | k3s pod seccomp=none runAsUser=1000 | bond | 1000 | 0 | bond created | yes, loaded by this probe |
| 2. no mitigation, tls already loaded | host root | ulp | 0 | 0 | attached | was already loaded |
| 2. no mitigation, tls already loaded | host alice | ulp | 1000 | 0 | attached | was already loaded |
| 2. no mitigation, tls already loaded | host alice | bond | 1000 | 0 | bond refused (EPERM) | was already loaded |
| 2. no mitigation, tls already loaded | host alice, apparmor userns restriction off | bond | 1000 | 0 | bond created | was already loaded |
| 2. no mitigation, tls already loaded | docker default, root | ulp | 0 | 2 | attached | was already loaded |
| 2. no mitigation, tls already loaded | docker default, root | bond | 0 | 2 | userns refused (EPERM) | was already loaded |
| 2. no mitigation, tls already loaded | docker default, uid 1000 | ulp | 1000 | 2 | attached | was already loaded |
| 2. no mitigation, tls already loaded | docker default, uid 1000 | bond | 1000 | 2 | userns refused (EPERM) | was already loaded |
| 2. no mitigation, tls already loaded | docker seccomp=unconfined, root | ulp | 0 | 0 | attached | was already loaded |
| 2. no mitigation, tls already loaded | docker seccomp=unconfined, root | bond | 0 | 0 | bond created | was already loaded |
| 2. no mitigation, tls already loaded | docker seccomp=unconfined, uid 1000 | ulp | 1000 | 0 | attached | was already loaded |
| 2. no mitigation, tls already loaded | docker seccomp=unconfined, uid 1000 | bond | 1000 | 0 | bond created | was already loaded |
| 2. no mitigation, tls already loaded | docker default + NET_ADMIN, root | ulp | 0 | 2 | attached | was already loaded |
| 2. no mitigation, tls already loaded | k3s pod seccomp=RuntimeDefault runAsUser=0 | ulp | 0 | 2 | attached | was already loaded |
| 2. no mitigation, tls already loaded | k3s pod seccomp=RuntimeDefault runAsUser=0 | bond | 0 | 2 | userns refused (EPERM) | was already loaded |
| 2. no mitigation, tls already loaded | k3s pod seccomp=RuntimeDefault runAsUser=1000 | ulp | 1000 | 2 | attached | was already loaded |
| 2. no mitigation, tls already loaded | k3s pod seccomp=RuntimeDefault runAsUser=1000 | bond | 1000 | 2 | userns refused (EPERM) | was already loaded |
| 2. no mitigation, tls already loaded | k3s pod seccomp=Unconfined runAsUser=0 | ulp | 0 | 0 | attached | was already loaded |
| 2. no mitigation, tls already loaded | k3s pod seccomp=Unconfined runAsUser=0 | bond | 0 | 0 | bond created | was already loaded |
| 2. no mitigation, tls already loaded | k3s pod seccomp=Unconfined runAsUser=1000 | ulp | 1000 | 0 | attached | was already loaded |
| 2. no mitigation, tls already loaded | k3s pod seccomp=Unconfined runAsUser=1000 | bond | 1000 | 0 | bond created | was already loaded |
| 2. no mitigation, tls already loaded | k3s pod seccomp=none runAsUser=0 | ulp | 0 | 0 | attached | was already loaded |
| 2. no mitigation, tls already loaded | k3s pod seccomp=none runAsUser=0 | bond | 0 | 0 | bond created | was already loaded |
| 2. no mitigation, tls already loaded | k3s pod seccomp=none runAsUser=1000 | ulp | 1000 | 0 | attached | was already loaded |
| 2. no mitigation, tls already loaded | k3s pod seccomp=none runAsUser=1000 | bond | 1000 | 0 | bond created | was already loaded |
| 2b. no mitigation, tls not loaded, user namespaces limited to 0 | host alice, max_user_namespaces=0 | bond | 1000 | 0 | userns refused (ENOSPC) | no |
| 2b. no mitigation, tls not loaded, user namespaces limited to 0 | docker seccomp=unconfined, root, max_user_namespaces=0 | bond | 0 | 0 | userns refused (ENOSPC) | no |
| 3. mitigation: install tls /bin/false | host root | ulp | 0 | 0 | refused (ENOENT) | no |
| 3. mitigation: install tls /bin/false | host alice, apparmor userns restriction off | bond | 1000 | 0 | bond refused (EOPNOTSUPP) | no |
| 3. mitigation: install tls /bin/false | host alice | ulp | 1000 | 0 | attached | was already loaded |
| 3. mitigation: install tls /bin/false | docker default, uid 1000 | ulp | 1000 | 2 | attached | was already loaded |
| 3. mitigation: install tls /bin/false | host alice | ulp | 1000 | 0 | refused (ENOENT) | no |
| 4. Red Hat variant: install tls /bin/true + blacklist tls | host root | ulp | 0 | 0 | refused (ENOENT) | no |

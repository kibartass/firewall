# Architecture and traffic flow

## Nodes and networks

| Node | Lab role | Network | Static address | Access |
|---|---|---|---|---|
| `client` | **Machine A**: workstation behind the firewall; internal intranet web server (tcp/80), lab telnet (tcp/23) and diagnostic (tcp/2323) services; kernel-module build environment; self-check scripts | `client-switch` | `1.2.30.5/24` | User-accessible |
| `server` | **Machine B**: outside host; SSH server (tcp/22), lab telnet (tcp/23), probe agent (tcp/9999) | `server-switch` | `1.2.20.5/24` | User-accessible |
| `target` | **Machine C**: external telnet (tcp/23, flag), social site (tcp/80, flags), news site (tcp/8080) | `target-switch` | `1.2.40.10/24` | Not user-accessible; no trainee account |
| `router` | **Perimeter firewall** between the three networks | All three switches | `1.2.30.1`, `1.2.20.1`, `1.2.40.1` | No trainee account |

`client-switch` and `server-switch` are user-accessible; `target-switch` is not. The CyberRangeCZ `user-access` role creates the trainee account (`seed` / `dees`) on `client` and `server` only.

## Where the firewalls live

| Firewall | Where | Managed by | Used in |
|---|---|---|---|
| Personal firewall (`iptables` on Machine A) | `client` | **Student** | Task 1 |
| Netfilter kernel module `labfw` | `client` kernel | **Student** | Task 2 |
| Perimeter egress/ingress filter (chain `LAB_PERIMETER` in the router's FORWARD chain) | `router` | Provisioning (read-only for students) | Tasks 3 and 4 |

Keeping the perimeter filter on the router (the lab handout allows this: "you can set up a firewall at your router") has two benefits: it is realistic, and a student who flushes the iptables rules on Machine A (`iptables -F`, a command suggested by the handout) cannot accidentally remove the filter that Tasks 3 and 4 depend on.

### Perimeter policy (`LAB_PERIMETER`)

| Direction | Match | Action |
|---|---|---|
| Egress | source `1.2.30.0/24`, destination `1.2.40.10`, tcp/23 | REJECT (icmp-admin-prohibited) |
| Egress | source `1.2.30.0/24`, destination `1.2.40.10`, tcp/80 | REJECT |
| Ingress | source `1.2.20.0/24`, destination `1.2.30.5`, tcp/22 | REJECT |
| Ingress | source `1.2.20.0/24`, destination `1.2.30.5`, tcp/80 | REJECT |

Everything else is forwarded. In particular: SSH from Machine A to Machine B (tcp/22) is allowed; connections from Machine B to Machine C are allowed; the news site on tcp/8080 and Machine A's tcp/23 and tcp/2323 are not filtered by the router (they are used by Tasks 1 and 2, where the student's own firewall does the blocking).

## Traffic flows

**Task 3a (`ssh -L 8000:1.2.40.10:23`)**

1. `telnet localhost 8000` on A connects to the local SSH client's listener.
2. The SSH client sends the bytes inside the encrypted SSH session to `1.2.20.5:22` (allowed by the router).
3. Machine B's sshd opens a new TCP connection from `1.2.20.5` to `1.2.40.10:23`. The egress rule matches only source `1.2.30.0/24`, so it is not applied.
4. Replies return along the reverse path.

**Task 3b/3c (`ssh -D 9000`)** is the same, except the SSH client acts as a SOCKS5 proxy and tells Machine B per connection which destination to contact. With `curl --socks5-hostname` the name `www.social.lab` is resolved by Machine B (`/etc/hosts`). A capture on Machine A shows only SSH; a capture on Machine B toward Machine C shows plaintext HTTP.

**Task 4 (`ssh -R 9090:localhost:80`)**

1. Machine A opens an outbound SSH connection to `1.2.20.5:22` (allowed).
2. Machine B listens on `localhost:9090`.
3. `curl http://localhost:9090/flag` on B is carried back through the existing SSH connection; Machine A's ssh client connects to `localhost:80` on A. The router's ingress rules (which match *new* connections from `1.2.20.0/24` to `1.2.30.5` tcp/22 or tcp/80) are never involved.

## Self-check scripts and probe agent

Tasks 1 and 2 are configuration tasks, so their evidence is produced by functional self-checks on Machine A: `sudo lab-check-task1` and `sudo lab-check-task2`. They try to open the connections that must be blocked and the control connections that must still work. Inbound rules (Machine B to Machine A) can only be tested from Machine B, so the scripts call the **probe agent** on Machine B (`http://1.2.20.5:9999/probe?...`). The agent only answers for an allow-list (A's tcp/23 and tcp/2323, C's tcp/8080, B's own tcp/23, ping to A) and reports `REACHABLE`, `UNREACHABLE` or `FORBIDDEN`.

Both scripts include "control" checks (SSH from A to B, tcp/2323 from B to A), so an over-broad rule set (for example blocking everything from B) does not earn the flag.

The Task 2 check additionally requires that the kernel module is named `labfw`, that no iptables DROP/REJECT rules or restrictive policies remain in INPUT/OUTPUT (so only the module is tested), and tests five rules: A to B tcp/23, B to A tcp/23, A to `1.2.40.10` tcp/8080, ping A to B, and ping B to A.

The flags for Tasks 1 and 2 are stored in the root-only check scripts on Machine A. Trainees have `sudo` and could read them; as with every APG answer, treat them as training tokens, not secrets.

## Flags

| Variable | Level | Where it appears |
|---|---|---|
| `flag_iptables` | Task 1 | Printed by `lab-check-task1` after all checks pass |
| `flag_lkm` | Task 2 | Printed by `lab-check-task2` after all checks pass |
| `flag_telnet` | Task 3a | Banner of Machine C's telnet service (`TELNET_FLAG=`), reachable only through the tunnel |
| `flag_web` | Task 3b | `/flag` on Machine C's social site (`SOCIAL_FLAG=`), reachable only through the tunnel |
| `flag_pcap` | Task 3c | `X-Lab-Flag` response header from `/capture`, visible in plaintext only on Machine B's capture |
| `flag_reverse` | Task 4 | `/flag` on Machine A's intranet server (`INTRANET_FLAG=`), reachable from B only through the reverse tunnel |

## Differences from the SEED VM layout

The SEED handout uses several VirtualBox VMs and Firefox + Wireshark. In CyberRangeCZ the nodes are command-line machines on routed networks, so this implementation uses `curl --socks5-hostname` instead of a browser configured with a SOCKS proxy, `tcpdump` instead of Wireshark (captures can be saved with `-w` and opened elsewhere), and a lab-owned external site (`1.2.40.10`) instead of Facebook, which avoids dependence on public IP addresses and DNS. The kernel-module guidance is updated for current kernels (`nf_register_net_hook`; the handout's Ubuntu 16.04 `nf_register_hook` was removed in Linux 4.13).

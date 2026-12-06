# Student brief: Linux Firewall Exploration Lab on CyberRangeCZ

## Scenario

Your organization protects its network with firewalls. You will configure a personal firewall, build a simple packet filter inside the Linux kernel, and then get around the organization's perimeter filters with SSH tunnels.

## Access

Open both `client` (Machine A) and `server` (Machine B) from the CyberRangeCZ topology. Login on each with `seed` / `dees`. Machine C (`1.2.40.10`) and the router have no trainee login. Open at least two terminals per machine.

## Addresses

| Item | Address |
|---|---|
| Machine A (client) | `1.2.30.5` |
| Machine B (server) | `1.2.20.5`: SSH tcp/22, lab telnet tcp/23 |
| Machine C (target) | `1.2.40.10`: telnet tcp/23, social site tcp/80 (`www.social.lab`), news site tcp/8080 (`news.lab`) |
| Router (perimeter firewall) | `1.2.30.1`, `1.2.20.1`, `1.2.40.1` |

## Rules

- Never write an iptables rule, policy or kernel hook that drops *all* packets on Machine A: you would cut your own session.
- Do not try to change the router; it is the organization's firewall.
- Kernel-module starter code is in `~/lkm` on Machine A. The module must be named `labfw`.
- Keep all activity inside this sandbox. Passwords sent over telnet are visible to anyone who can capture the traffic.

## Work to complete

1. **Task 1**: with `iptables` on Machine A block telnet A to B, telnet B to A and the news site, then run `sudo lab-check-task1` and submit the flag it prints.
2. **Task 2**: implement the same kind of filter as a Netfilter kernel module (`labfw`) with five rules, then run `sudo lab-check-task2`.
3. **Task 3a**: reach Machine C's telnet server with an SSH tunnel through Machine B (`ssh -L`).
4. **Task 3b**: reach Machine C's social site with dynamic port forwarding (`ssh -D`, SOCKS).
5. **Task 3c**: capture the traffic on Machine A and Machine B and explain what the firewall can see.
6. **Task 4**: from Machine B, reach the internal web server on Machine A with a reverse tunnel (`ssh -R`).

## Useful tools

`iptables`, `ssh`, `telnet`, `curl`, `nc`, `tcpdump`, `ip`, `ping`, `make`, `gcc`, `insmod`, `rmmod`, `lsmod`, `dmesg`.

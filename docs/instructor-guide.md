# Instructor deployment and validation guide

> **Confidentiality:** `training.json` and `docs/solutions/` contain instructor solutions. Keep the repository private if CyberRangeCZ can clone it, or keep the instructor material outside any student-visible repository. APG values are generated independently for each sandbox and are not committed as literals.

## Before deployment

1. Confirm the cloud contains the `seed` (Ubuntu) image for client/server/target and the Debian 12 image for the router.
2. Confirm the selected flavors exist and are small enough for the pool.
3. Ensure provisioning can install `build-essential`, `openssh-server`, `telnet`, `tcpdump`, `iptables`, `python3` and **kernel headers matching the running kernel of the `seed` image**.
4. Ensure the provisioning environment has the CyberRangeCZ `user-access` Ansible role.
5. Confirm `client-switch` and `server-switch` are user-accessible and `target-switch` is not. `user-access` is applied to `client` and `server` only.
6. Test one sandbox before allocating the full pool.

## Capacity planning

Four nodes per sandbox: three `seed`-image hosts (`m1.medium`) and one Debian router (`standard.small`). Multiply by the number of students and verify quotas.

## One-sandbox smoke test

**1. Perimeter filter (from Machine A, `client`)**

```bash
timeout 8 telnet 1.2.40.10           # must fail (router REJECT)
curl --connect-timeout 5 http://1.2.40.10/        # must fail
curl --connect-timeout 5 http://1.2.40.10:8080/   # must succeed (news site)
```

From Machine B: `curl --connect-timeout 5 http://1.2.30.5/` must fail; `curl --connect-timeout 5 http://1.2.30.5:2323/` must connect (diagnostic service).

**2. Kernel headers (Machine A)**

```bash
ls /lib/modules/$(uname -r)/build
cd ~/lkm/hello && make && sudo insmod hello.ko && dmesg | tail -2 && sudo rmmod hello && make clean
```

If `/lib/modules/$(uname -r)/build` is missing the headers for the running kernel could not be installed (see Troubleshooting) and Task 2 cannot be completed.

**3. Task 1 reference solution (Machine A)**

```bash
sudo lab-check-task1          # before the rules: FAIL lines, no flag
sudo iptables -A OUTPUT -p tcp -d 1.2.20.5 --dport 23 -j DROP
sudo iptables -A INPUT  -p tcp -s 1.2.20.5 --dport 23 -j DROP
sudo iptables -A OUTPUT -p tcp -d 1.2.40.10 --dport 8080 -j DROP
sudo lab-check-task1          # all PASS and prints the flag
sudo iptables -F
```

**4. Task 2 reference solution (Machine A)**

```bash
# copy docs/solutions/labfw.c from this repository to ~/lkm/labfw/labfw.c on Machine A
cd ~/lkm/labfw && make && sudo insmod labfw.ko
sudo lab-check-task2          # all PASS and prints the flag
sudo rmmod labfw
```

**5. Tunnels**

```bash
# Machine A, terminal 1
ssh -L 8000:1.2.40.10:23 seed@1.2.20.5
# Machine A, terminal 2
telnet localhost 8000                                   # banner shows TELNET_FLAG
# Machine A (after stopping the -L tunnel)
ssh -D 9000 -C -N seed@1.2.20.5
curl --socks5-hostname 127.0.0.1:9000 http://www.social.lab/flag
curl -i --socks5-hostname 127.0.0.1:9000 http://1.2.40.10/capture    # X-Lab-Flag header
# Machine A
ssh -N -R 9090:localhost:80 seed@1.2.20.5
# Machine B
curl http://localhost:9090/flag                         # INTRANET_FLAG
```

## APG answer mapping

| Training level | APG variable | Where students find it |
|---|---|---|
| Task 1 - iptables | `flag_iptables` | Printed by `sudo lab-check-task1` |
| Task 2 - kernel module | `flag_lkm` | Printed by `sudo lab-check-task2` |
| Task 3a - local forwarding | `flag_telnet` | Telnet banner on Machine C, through the tunnel |
| Task 3b - dynamic forwarding | `flag_web` | `/flag` on the social site, through the tunnel |
| Task 3c - packet path | `flag_pcap` | `X-Lab-Flag` header in a capture on Machine B |
| Task 4 - reverse tunnel | `flag_reverse` | `/flag` on Machine A's intranet server, via Machine B |

The `variables.yml` names must match `answer_variable_name` in `training.json`. No literal flag values are committed.

## Troubleshooting

**Task 2 `make` fails with "No such file or directory" for `/lib/modules/.../build`:** the provisioning could not install `linux-headers-<running kernel>` (the package for that exact kernel is no longer in the repository) and the fallback `linux-headers-generic` targets a newer kernel. Rebuild the `seed` image with matching headers, or update and reboot the VMs so the running kernel matches the repository.

**`lab-check-task*` says it cannot reach the probe agent:** check `systemctl status lab-probe.service` on Machine B, that Machine A can reach `1.2.20.5:9999` and that the student's rules or module do not drop it.

**SSH to Machine B asks for a key or refuses the password:** the provisioning writes `/etc/ssh/sshd_config.d/00-lab-tunnel.conf` (`PasswordAuthentication yes`) and reloads sshd; check `sudo sshd -T | grep -i passwordauth` on Machine B.

**A service on tcp/80 or tcp/23 does not start on Machine A or B:** another server occupies the port. Check `sudo ss -ltnp | grep -E ':(23|80)\b'` and `systemctl status lab-services.service`.

**Reboot:** the inter-network routes added with `ip route replace` are not persistent, like the reference lab. If a VM is rebooted re-run the provisioning or add the routes manually.

**Perimeter filter:** on the router run `sudo iptables -S LAB_PERIMETER` (four REJECT rules) and `sudo systemctl restart lab-perimeter-firewall.service` to rebuild it.

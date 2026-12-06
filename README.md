# Linux Firewall Exploration Lab - CyberRangeCZ Platform

A CyberRangeCZ sandbox and linear training definition that adapts the SEED **Linux Firewall Exploration Lab** to a four-node routed sandbox. Students configure `iptables`, implement a packet filter as a Netfilter kernel module, and bypass egress and ingress filtering with SSH tunnels. The environment provides per-sandbox flags, an independent external machine, a perimeter firewall on the router, and self-check scripts.

The lab follows the four tasks of the SEED handout: (1) using a firewall (`iptables`), (2) implementing a simple firewall (loadable kernel module + Netfilter), (3) evading egress filtering (SSH local and dynamic port forwarding) and (4) evading ingress filtering (reverse SSH tunnel). It does not use any SEED-provided binaries; only the handout's kernel-module guidance is adapted (see [`NOTICE.md`](NOTICE.md)).

> **Safety boundary:** Use this environment only inside the isolated CyberRangeCZ sandbox. The lab telnet services transmit data in clear text on purpose. Never expose them to a production network or the public Internet.

## Repository contents

```text
.
├── topology.yml                # CyberRangeCZ topology (4 nodes, 3 networks)
├── variables.yml               # Six per-sandbox six-character APG flags
├── training.json               # Importable CyberRangeCZ linear training definition
├── provisioning/
│   ├── playbook.yml            # CyberRangeCZ Ansible provisioning entrypoint
│   ├── requirements.yml        # Platform Ansible roles (user-access, ...)
│   ├── group_vars/all.yml      # Lab addresses and ports
│   └── roles/
│       ├── client/             # Machine A: tools, kernel headers, LKM starter code, self-checks
│       ├── server/             # Machine B: sshd for tunnels, probe agent
│       ├── target/             # Machine C: routes (services come from lab_services)
│       ├── router/             # Perimeter egress/ingress filter (chain LAB_PERIMETER)
│       └── lab_services/       # Shared HTTP/TCP service program and per-host profiles
├── docs/
│   ├── architecture.md
│   ├── instructor-guide.md
│   ├── student-brief.md
│   └── solutions/              # Reference kernel module (instructor only)
├── scripts/
│   ├── validate.py             # Static checks for YAML, JSON and APG wiring
│   ├── test_templates.py       # Renders and checks all Jinja2 templates
│   └── test_services.py        # Smoke test for the service and probe programs
├── .github/workflows/validate.yml
├── LICENSE
└── NOTICE.md
```

## Network design

Each sandbox contains four nodes (`client`, `server`, `target`, `router`) and three isolated networks, plus the platform WAN:

```text
                    CyberRangeCZ sandbox (one student)

   client-switch 1.2.30.0/24                 server-switch 1.2.20.0/24
   (user-accessible)                         (user-accessible)

   +---------------------------+             +-------------------------------+
   | client = Machine A        |             | server = Machine B            |
   | 1.2.30.5                  |             | 1.2.20.5                      |
   | student shell, iptables,  |             | student shell, SSH server     |
   | kernel module, intranet   |             | tcp/22, probe agent tcp/9999  |
   | web server tcp/80         |             |                               |
   +-------------+-------------+             +---------------+---------------+
                 | 1.2.30.1                                  | 1.2.20.1
                 |          +-----------------------+        |
                 +----------| router                |--------+
                            | perimeter firewall    |
                            +-----------+-----------+
                                        | 1.2.40.1
                          target-switch 1.2.40.0/24 (not user-accessible)
                                        |
                            +-----------+-----------+
                            | target = Machine C    |
                            | 1.2.40.10             |
                            | telnet :23            |
                            | social site :80       |
                            | news site :8080       |
                            +-----------------------+
```

The router rejects (egress) tcp/23 and tcp/80 from the client network to Machine C and (ingress) tcp/22 and tcp/80 from the outside network to Machine A. SSH from Machine A to Machine B is allowed, so SSH tunnels can carry the blocked traffic. The router filter lives in its own iptables chain and is invisible to the trainee's `iptables -F` on Machine A. See [`docs/architecture.md`](docs/architecture.md) for the policy table and the traffic flow of each task.

## What is automated and what students do

**Automated during sandbox provisioning:**

- Create the student login (`seed` / `dees`) on `client` and `server` (CyberRangeCZ `user-access` role).
- Install the perimeter egress/ingress filter on the router.
- Start Machine C's services (telnet with a flag banner, social site with `/flag` and `/capture`, news site) and Machine A's internal intranet web server (flag), plus a lab telnet service on A and B.
- Configure Machine B's sshd for password login and tunnels; start the probe agent used by the self-checks.
- Install kernel headers, build tools, the Hello World / `labfw` kernel-module starter code (`~/lkm`) and the self-check scripts on Machine A.
- Generate and place six APG flags.

**Students complete:**

1. Configure `iptables` on Machine A and obtain the flag from `sudo lab-check-task1`.
2. Implement the `labfw` Netfilter kernel module and obtain the flag from `sudo lab-check-task2`.
3. Evade the egress filter with `ssh -L` (telnet banner flag) and `ssh -D` (web flag).
4. Capture the traffic on Machine A and Machine B and obtain the `X-Lab-Flag` header (packet-capture flag).
5. Evade the ingress filter with a reverse tunnel `ssh -R` and read the intranet flag from Machine B.

Both `client` and `server` are user-accessible, and each receives a trainee account. The `target` and `router` nodes have no trainee account.

## Instructor repository confidentiality

`training.json` includes solution text and hints so the platform can reveal them when a trainee requests help, and `docs/solutions/` contains a reference kernel module. Treat this as an instructor-side repository. Prefer a private Git repository when your CyberRangeCZ instance is configured to clone it; otherwise do not publish the instructor JSON and solution material in a repository students can browse. The APG flag values themselves are generated per sandbox and are not committed here. The `seed` / `dees` account is a disposable classroom login only and must not be reused outside these isolated sandboxes.

## Deploy on CyberRangeCZ

This repository follows the CyberRangeCZ **Sandbox Definition** structure (`topology.yml`, optional `variables.yml`, and `provisioning/playbook.yml`). See the official documentation:

- [Sandbox Definition](https://docs.platform.cyberrange.cz/user-guide-advanced/sandboxes/sandbox-definition/)
- [Topology Definition](https://docs.platform.cyberrange.cz/user-guide-advanced/sandboxes/topology-definition/)
- [Sandbox Provisioning](https://docs.platform.cyberrange.cz/user-guide-advanced/sandboxes/sandbox-provisioning/)
- [APG Variables](https://docs.platform.cyberrange.cz/user-guide-advanced/sandboxes/apg-variables/)
- [Training workflow](https://docs.platform.cyberrange.cz/basic-concepts/typical-training-workflow/training-workflow-cloud/)

### 1. Publish the repository

1. Create an empty GitHub repository (readable by the CyberRangeCZ sandbox service).
2. From the extracted repository directory, publish the contents:

   ```bash
   git init
   git add .
   git commit -m "Add CyberRangeCZ firewall exploration lab"
   git branch -M main
   git remote add origin https://github.com/<YOUR-ORG>/<YOUR-REPO>.git
   git push -u origin main
   ```

3. Make sure the default branch contains `topology.yml` at its root.

### 2. Register the sandbox definition

In the CyberRangeCZ portal, open **Sandboxes → Sandbox Definitions → Create** and enter:

- **Git URL:** `https://github.com/<YOUR-ORG>/<YOUR-REPO>.git`
- **Revision:** `main` (or the commit/tag you want to pin)

### 3. Create and allocate the sandbox pool

1. Open the new sandbox definition and create a pool.
2. Set the pool size to the number of students (for example **25**).
3. Allocate the pool and wait until all sandboxes finish provisioning.
4. Before giving students the access token, test one allocated sandbox using the checklist in [`docs/instructor-guide.md`](docs/instructor-guide.md).

**Capacity warning:** Each sandbox has four VMs: three `seed`-image hosts (`client`, `server`, `target`, flavor `m1.medium`) and one Debian 12 router (`standard.small`). Multiply the vCPU, RAM and disk of those flavors by the pool size and verify your quota before allocating. If your cloud uses different flavor names, edit the four `flavor` values in `topology.yml`.

### 4. Import the training definition

1. Open **Training → Linear Training Definitions**.
2. Use **Upload** and select `training.json` from this repository.
3. Confirm that the definition is recognized as APG / variant-sandbox training. The JSON sets `variant_sandboxes: true`; the six `answer_variable_name` fields must exactly match the names in `variables.yml`.
4. Preview the levels, adjust the wording if needed, then **Release** the definition.

### 5. Create a training instance

1. Open **Training → Training Instances → Create**.
2. Select this released training definition.
3. Select the allocated pool created in step 3.
4. Choose the cloud sandbox environment and set the training start/end window.
5. Create the instance with **local environment disabled**.
6. Open the instance for editing and, in the **Assign Pool** panel, assign the unlocked pool.
7. Save the instance and share its access token with the students.

Students start separate training runs; each run is assigned a sandbox from the pool. Do not share one sandbox login or one terminal session among students.

## Per-student flags

`variables.yml` defines six APG variables, each generated as a six-character random password value:

| Variable | Where students find it | Purpose |
|---|---|---|
| `flag_iptables` | Printed by `sudo lab-check-task1` | iptables firewall rules (functional check) |
| `flag_lkm` | Printed by `sudo lab-check-task2` | Netfilter kernel-module firewall (functional check) |
| `flag_telnet` | Banner of Machine C's telnet service | Egress evasion with `ssh -L` |
| `flag_web` | `/flag` on Machine C's social site | Egress evasion with `ssh -D` (SOCKS) |
| `flag_pcap` | `X-Lab-Flag` header returned by `/capture` | Packet-capture evidence on Machine B |
| `flag_reverse` | `/flag` on Machine A's intranet web server | Ingress evasion with `ssh -R` |

The corresponding training levels use `answer_variable_name` and `variant_answers: true`, so correct answers are sandbox-specific and no literal flag values are stored in Git. APG answers should still be treated as training tokens, not credentials or production secrets. The Task 1 and Task 2 flags are held in root-only scripts on Machine A, and trainees have `sudo`.

## Local checks before pushing

The static validators need Python 3, PyYAML and Jinja2:

```bash
python3 -m pip install -r requirements-dev.txt
python3 scripts/validate.py
python3 scripts/test_templates.py
python3 scripts/test_services.py
```

Compile the kernel-module sources locally (needs headers for your running kernel):

```bash
mkdir /tmp/labfw && cp docs/solutions/labfw.c docs/solutions/Makefile /tmp/labfw && make -C /tmp/labfw
```

The GitHub Actions workflow runs the same checks on pushes and pull requests. These local checks do not replace a first CyberRangeCZ allocation and an end-to-end test: the connected cloud must contain the selected images/flavors, have package-repository access (including kernel headers matching the `seed` image's running kernel), and permit the sandbox's routed TCP/ICMP traffic. Validate one sandbox before scaling the pool.

## Important compatibility notes

- The topology follows the documented `base_box.mgmt_user` field and the `seed` (Ubuntu) / Debian 12 image names. The exact image and flavor names must exist in your connected cloud.
- The `user-access` Ansible role is provided by the CyberRangeCZ provisioning environment (listed in `provisioning/requirements.yml`) and is used to create the trainee account on `client` and `server`.
- The `vpn:` field in recent CyberRangeCZ topology documentation configures the platform's NetBird access VPN; this lab does not use it.
- Package installation during provisioning requires the sandbox nodes to reach their OS package repositories. Task 2 needs `linux-headers-<running kernel>`; if your `seed` image is not current with the repository, pre-build an image that contains the matching headers.
- Machine B's sshd gets a drop-in `00-lab-tunnel.conf` (password login, TCP forwarding). Routes between the lab networks are added with `ip route replace` and are not persistent across reboots.

## Credits and license

The learning objectives are adapted from Wenliang Du's SEED Labs *Linux Firewall Exploration Lab*. The original handout states that its materials are free to use for non-commercial educational purposes and prohibits commercial use; see [`NOTICE.md`](NOTICE.md).

Original code and configuration created for this repository are offered under the MIT License; see [`LICENSE`](LICENSE).

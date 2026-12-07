# Jetson Hardening

> Almost every robot I see in the field runs on an NVIDIA Jetson, and most of them are still set up the way they came out of the box: the kit's published password, sudo without a password, Jupyter and VNC open on the Wi-Fi, a JetPack release with a year of NVIDIA security bulletins behind it. Not because people don't care, but because hardening a Jetson means reading fifty forum threads and hoping a firewall rule doesn't lock you out of a robot that's two hours away. So we built the tool we wanted: one command, a score, a plain explanation of every risk, and fixes you can preview and undo with one click.

**Audit and harden an NVIDIA Jetson in one command. Nothing changes until you click, and every change has an undo.**

Jetson Hardening checks 64 things on your Jetson, from default passwords on kit images to unpatched NVIDIA security bulletins, explains each one in plain words (what it found, why it matters on a robot, the exact fix and what that fix could break), and fixes them with a backup and one-click undo. SSH and firewall changes undo themselves unless you confirm you can still log in. It never touches fuses, the bootloader or partitions.

![Jetson Hardening finding a default password, passwordless sudo and an open Jupyter on a robot kit, then fixing the safe issues](docs/demo.gif)

## Try it in 30 seconds

On your Jetson (any model, JetPack 4 to 7). No install, no dependencies, no account, no internet:

```bash
git clone https://github.com/PhysicalFleet/jetson_hardening
sudo python3 jetson_hardening/run.py
```

It prints a link to the web UI on port **9393**:

```
  Open:  http://localhost:9393/#t=8Wq3...
         http://192.168.1.42:9393/#t=8Wq3...
```

Open the second one from your laptop. The link carries an access token (new every time it starts), because this page can change the system.

**No Jetson at hand?** Try the demo on any computer (macOS, Windows, Linux). It runs on made-up Jetsons, and fixes and undo really run, on a throwaway copy:

```bash
git clone https://github.com/PhysicalFleet/jetson_hardening
python3 jetson_hardening/run.py demo
```

then open http://localhost:9393.

### Safe by design

- **Audit first.** Nothing changes until you press Apply. Every fix shows the exact file diff and commands before it runs.
- **Every change can be undone.** The original is backed up in `/var/lib/jetson_hardening/backups/`, and History has an Undo button for each change (`sudo python3 run.py undo` in the terminal).
- **No lockouts.** It refuses to turn off SSH passwords until an account that can use sudo has an SSH key, keeps SSH and the USB-C cable link open when it turns the firewall on, checks the SSH config with `sshd -t` before reloading, and undoes SSH and firewall changes after 90 seconds unless you confirm a new login works. A separate process does that undo, so it happens even if your session drops or the machine restarts.
- **Never fuses, bootloader or partitions.** Secure Boot and disk encryption are reported read-only, with NVIDIA's guide for your release.
- **Each fix says what it could break.** For example: turning off X11 forwarding stops `ssh -X rviz2`; turning off Bluetooth stops your teleop gamepad; turning off USB device mode removes the 192.168.55.1 cable link.

## The web UI

- **One score per profile**, findings grouped by severity, each with what was found, why it matters on a robot, the exact fix and its risk.
- **A preview of every change**: the file diff and every command, before anything runs.
- **Fix all safe issues** in one go (changes that can't affect access or running apps), each one backed up.
- **Keep or undo**: SSH and firewall changes ask you to test a new login, and go back on their own if you don't confirm.
- **History** with an Undo button for every change. Light and dark. Works offline, no CDN.

![Overview: a score, three profiles and the findings by severity](docs/overview.png)

![Every fix shows the exact diff and commands, and what it could break](docs/fix-preview.png)

![Fix all safe issues: pick, preview, apply; each one can be undone](docs/fix-safe.png)

![SSH and firewall changes undo themselves unless you confirm a new login works](docs/keep-or-undo.png)

![History, with an undo for every change](docs/history.png)

![Dark mode, on a hardened AGX Orin](docs/dark.png)

## What it checks

Three profiles. **Essentials** is safe on any Jetson, **Recommended** is what a robot should have before it leaves your desk, **Strict** is for machines in public places.

<details open>
<summary><b>All 64 checks</b></summary>

| Area | Check | Profile | Fix | CIS |
|---|---|---|---|---|
| **Accounts** | No account uses a known default password `default-password` | Essentials | exact steps |  |
|  | Every account has a password or is locked `empty-password` | Essentials | one click + undo | 7.2.2 |
|  | Only root has user ID 0 `uid0-accounts` | Essentials | exact steps | 5.4.2.1 |
|  | sudo asks for a password `nopasswd-sudo` | Recommended | one click + undo | 5.2.4 |
|  | The desktop asks who you are `gui-autologin` | Recommended | one click + undo |  |
|  | root has no password (use sudo) `root-password` | Strict | one click + undo |  |
|  | Nobody is in the docker group `docker-group` | Strict | one click + undo |  |
|  | Home folders are private `home-permissions` | Strict | one click + undo |  |
| **Remote access** | SSH does not let root log in `ssh-root-login` | Essentials | one click + undo | 5.1.20 |
|  | SSH only accepts keys `ssh-password-auth` | Recommended | one click + undo |  |
|  | SSH refuses empty passwords `ssh-empty-passwords` | Essentials | one click + undo | 5.1.19 |
|  | SSH limits login attempts `ssh-max-auth-tries` | Recommended | one click + undo | 5.1.16 |
|  | SSH X11 forwarding is off `ssh-x11-forwarding` | Strict | one click + undo | 5.1.8 |
|  | SSH drops dead sessions `ssh-idle-timeout` | Strict | one click + undo | 5.1.7 |
|  | SSH key files are private `ssh-key-permissions` | Essentials | one click + undo |  |
| **Network** | No Jupyter server is open to the network `jupyter-exposed` | Essentials | one click + undo |  |
|  | No remote desktop is open to the network `remote-desktop-exposed` | Essentials | one click + undo |  |
|  | The Docker API is not on the network `docker-tcp` | Essentials | exact steps |  |
|  | ROS is not open to the network `ros-exposed` | Recommended | exact steps |  |
|  | Services reachable from the network `exposed-services` | Essentials | report |  |
|  | The firewall is on `firewall` | Recommended | one click + undo | 4.2.3, 4.2.7 (22.04: 4.1.x) |
|  | Bluetooth is off `bluetooth` | Strict | one click + undo | 3.1.3 |
|  | No open Wi-Fi hotspot `wifi-open-hotspot` | Essentials | exact steps |  |
|  | Wi-Fi is off or in use `wifi-unused` | Strict | one click + undo | 3.1.2 |
|  | Avahi is off `avahi` | Strict | one click + undo |  |
| **Physical access** | USB device-mode networking is off `usb-device-mode` | Strict | one click + undo |  |
|  | No login prompt on the debug serial port `serial-console` | Strict | one click + undo |  |
|  | USB storage is blocked `usb-storage` | Strict | one click + undo |  |
|  | Secure Boot is fused (production mode) `secure-boot` | Strict | exact steps |  |
|  | The root filesystem is encrypted `disk-encryption` | Strict | exact steps |  |
| **Jetson** | Jetson Linux is patched for every NVIDIA bulletin `l4t-security` | Essentials | exact steps |  |
|  | NVIDIA's apt repository is set up `nvidia-apt-repo` | Recommended | exact steps |  |
|  | OP-TEE is running `optee` | Strict | exact steps |  |
|  | Machine identity `machine-identity` | Recommended | report |  |
| **Kernel** | ASLR is fully on `kernel-aslr` | Essentials | one click + undo | 1.5.1 |
|  | Link protections are on `kernel-protected-links` | Essentials | one click + undo |  |
|  | Process tracing is restricted `kernel-ptrace` | Recommended | one click + undo | 1.5.2 |
|  | Kernel addresses are hidden `kernel-pointers` | Recommended | one click + undo | 1.5.8 (24.04 v2) |
|  | Only root reads the kernel log `kernel-dmesg` | Recommended | one click + undo | 1.5.5 (24.04 v2) |
|  | Privileged core dumps are off `kernel-suid-dumps` | Recommended | one click + undo | 1.5.3 |
|  | ICMP redirects are ignored `net-redirects` | Recommended | one click + undo | 3.3.x |
|  | ICMP redirects are not sent `net-send-redirects` | Recommended | one click + undo | 3.3.x |
|  | Source-routed packets are refused `net-source-route` | Recommended | one click + undo | 3.3.x |
|  | SYN cookies are on `net-syncookies` | Recommended | one click + undo | 3.3.x |
|  | Broadcast pings are ignored `net-icmp-broadcast` | Recommended | one click + undo | 3.3.x |
|  | Bogus ICMP responses are ignored `net-bogus-icmp` | Strict | one click + undo | 3.3.x |
|  | Martian packets are logged `net-martians` | Strict | one click + undo | 3.3.x |
|  | Reverse path filtering is strict `net-rp-filter` | Strict | one click + undo | 3.3.x |
|  | Performance events are restricted `kernel-perf` | Strict | one click + undo |  |
|  | Unprivileged BPF is off `kernel-bpf` | Strict | one click + undo |  |
|  | AppArmor is on `apparmor` | Recommended | one click + undo | 1.3.1.1-4 |
| **Updates** | Ubuntu security updates install automatically `unattended-upgrades` | Recommended | one click + undo | 1.2.2.1 |
|  | No security updates waiting `security-updates` | Essentials | exact steps | 1.2.2.1 |
|  | No reboot pending `reboot-required` | Recommended | exact steps |  |
| **System** | The clock is synchronized `time-sync` | Recommended | one click + undo | 2.3.x |
|  | auditd records security-relevant changes `auditd` | Strict | one click + undo | 6.2.1.1-2 (22.04: 6.3.1.x) |
|  | No world-writable system files `world-writable` | Recommended | one click + undo | 7.1.11 |
|  | Boots without a desktop `desktop-boot` | Strict | one click + undo |  |
| **Docker** | NVIDIA Container Toolkit is patched `container-toolkit` | Recommended | exact steps |  |
|  | Container logs are capped `docker-log-rotation` | Recommended | one click + undo |  |
|  | Containers can't gain new privileges `docker-no-new-privileges` | Strict | one click + undo |  |
|  | Containers survive Docker restarts `docker-live-restore` | Recommended | one click + undo |  |
|  | Docker's direct-access filtering is on `docker-iptables-raw` | Recommended | exact steps |  |
|  | No container port bypasses the firewall `docker-ports-bypass-firewall` | Recommended | exact steps |  |

CIS numbers are from the CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0 (22.04 v2.0.0 uses the same numbers for most). "One click + undo" fixes only show when the problem is found; some (Jupyter, VNC) need the service to be a systemd unit, otherwise you get exact steps.
</details>

### Jetson-specific, beyond a generic Linux audit

- **Default passwords from kit, robot and course images**: JetBot (`jetbot`), Yahboom (`yahboom`), JetRacer/JetCard and Waveshare (`jetson`), the DLI Nano course (`dlinano`), pre-R32.1 NVIDIA images (`nvidia`, `ubuntu`) and the usual first-boot choices. Hashes are checked locally; nothing is sent anywhere.
- **Your L4T release against every NVIDIA Jetson security bulletin** from 2023 to November 2026 (5442 to 5894), for each branch: R32 (end of life), R35, R36, R38 and R39. For example, JetPack 7.1 (R38.4) on Thor has no fix for bulletin 5894: the fix exists only on JetPack 7.2.1.
- **USB device mode** (`l4tbr0`, 192.168.55.1 and the serial login on `ttyGS0`) and the **debug UART login** (`ttyTCU0`, `ttyS0`, `nvgetty`).
- **Secure Boot fuses** (`nv_fuse_read.sh` on R35+, the fuse sysfs on R32), **disk encryption** (LUKS on the rootfs, unlocked by OP-TEE) and **OP-TEE** (`nv-tee-supplicant`). Read-only.
- **NVIDIA Container Toolkit** against its container-escape CVEs (CVE-2024-0132, CVE-2025-23359, CVE-2025-23266 "NVIDIAScape", CVE-2026-24260). The Jetson apt repos ship older toolkits than the fixed ones on every branch except r39.2.
- **Things robots run**: Jupyter on 8888, x11vnc and desktop sharing, xrdp, ROS 1 master, rosbridge, Foxglove bridge and ROS 2 DDS on every interface, the Docker API on TCP.
- **Jetson pitfalls**: `ufw` is reported to break networking on JetPack 7.2 on Orin, so the firewall fix refuses there; `DOCKER_INSECURE_NO_IPTABLES_RAW=1` (the common Docker 28 workaround on JetPack 6) is flagged; container ports that bypass ufw are listed; no clock battery means time sync matters.

## In the terminal and in CI

```bash
sudo python3 run.py audit                    # report with a score (add -v for evidence and steps)
sudo python3 run.py audit --profile strict
sudo python3 run.py fix ssh-password-auth    # preview, confirm, apply (with auto-undo for SSH)
sudo python3 run.py fix --safe               # every safe fix in the profile, after one preview
sudo python3 run.py history                  # what was changed
sudo python3 run.py undo last                # or an id, or "all"
```

```
Jetson Hardening 1.0.1  Jetson Orin NX Engineering Reference Developer Kit · Jetson Orin NX 16GB · JetPack 5.1.2 (L4T 35.4.1) · Ubuntu 20.04.6 LTS

  Score 44/100  Recommended profile   (Essentials 55  Strict 40)

  CRITICAL
   ✗ default-password           An account uses a known default password
     1 account with a known password   [manual fix]
   ✗ ssh-password-auth          SSH accepts passwords
     PasswordAuthentication yes   [fix: run.py fix ssh-password-auth]
   ✗ jupyter-exposed            Jupyter is open to the network
     Reachable from the network on tcp/8888 with no token or password   [fix: run.py fix jupyter-exposed]
   ✗ l4t-security               Jetson Linux has unpatched NVIDIA security bulletins
     L4T 35.4.1 (nvidia-l4t-core 35.4.1-20230801124926): 4 unpatched bulletins   [manual fix]
  ...
```

For CI and fleets of images:

```bash
python3 run.py audit --json > report.json
python3 run.py audit --sarif > jetson.sarif          # GitHub code scanning
python3 run.py audit --fail-on high                  # exit 1 on any high or critical issue
python3 run.py audit --min-score 80
sudo python3 run.py audit --root /mnt/rootfs         # audit an image before you flash it (read-only)
```

## FAQ

**What is the default password of a Jetson Nano or Jetson Orin?**
NVIDIA images have had no default password since L4T R32.1 (2019): you create the user at first boot. Older images used `nvidia`/`nvidia` or `ubuntu`/`ubuntu`, and many kit and course images still ship one: JetBot `jetbot`/`jetbot`, Yahboom `jetson`/`yahboom`, JetRacer `jetson`, the DLI course `dlinano`. Jetson Hardening tells you if any account still uses one.

**How do I secure an NVIDIA Jetson?**
Run this tool and fix what it finds, starting with Essentials: change default passwords, use SSH keys instead of passwords, close Jupyter and VNC to the network, turn on the firewall, and update to a JetPack release with every NVIDIA security fix. For robots in public places, look at the Strict profile: USB device mode, the debug UART, USB storage, Secure Boot and disk encryption.

**How do I enable Secure Boot on Jetson Orin? Does this tool burn fuses?**
No. Burning fuses is permanent and a mistake bricks the module, so this tool only reads them (`nv_fuse_read.sh`) and links NVIDIA's Secure Boot guide for your release. Do it from a host PC, on a test unit first, together with disk encryption.

**Is my JetPack version vulnerable?**
The `l4t-security` check compares your exact L4T version (from the `nvidia-l4t-core` package) with every NVIDIA Jetson security bulletin from 2023 to November 2026 and tells you the version that fixes each one. JetPack 4 (R32) is end of life and gets no more fixes.

**Can it lock me out of SSH?**
It is built not to. It won't turn off SSH passwords until an account with sudo has an SSH key, it keeps SSH open when the firewall turns on, and SSH and firewall changes are undone after 90 seconds unless you confirm that a new login works. We tested this for real (see below), including the automatic undo when nobody confirms.

**Does ufw work on Jetson?**
On JetPack 4 to 6 and on Thor, yes. On JetPack 7.2 on Orin, ufw is reported to fail with nf_tables errors that drop SSH, so Jetson Hardening refuses to enable it there and tells you why.

**How do I disable USB device mode (192.168.55.1) on a Jetson?**
`sudo systemctl disable --now nv-l4t-usb-device-mode`, or the `usb-device-mode` fix (with undo). It refuses while you are connected over that cable.

**How do I disable the serial console login on Jetson Orin?**
The `serial-console` fix masks `serial-getty@ttyTCU0.service` (with undo). Boot messages still go to the UART, because changing that means editing the bootloader configuration, which this tool never does.

**Does Docker bypass ufw on Jetson?**
Yes, ports published with `docker run -p` skip ufw's rules. The `docker-ports-bypass-firewall` check lists them and shows the fix (publish on 127.0.0.1, or rules in the `DOCKER-USER` chain).

**How do I undo everything?**
`sudo python3 run.py undo all`, or Undo in the History tab. Undo refuses to overwrite a file someone edited after the fix, unless you add `--force`.

**Does it work on a Raspberry Pi or any Ubuntu machine?**
Yes for the generic checks (accounts, SSH, firewall, services, kernel, updates, Docker); the Jetson checks show as not applicable.

**Does it send anything anywhere?**
No. No telemetry, no account, no internet needed. The web UI loads nothing from the internet.

## How we tested it

A hardening tool with a bug is worse than none, so we tested every change for real, not only on paper. What was tested where:

- **Every check and every fix, on six made-up Jetsons** (the five demo machines plus a "everything wrong" test machine), on macOS and Linux, Python 3.6 (JetPack 4's Python) and 3.12: all 64 checks run without error; every automatic fix is applied, re-checked, undone, and the whole file tree and service state compared byte for byte with the original. "Fix all safe issues" followed by undo of everything leaves no trace. The web UI's access rules (token, Host header, cross-origin, path traversal) have their own tests. CI runs the same on Python 3.6 to 3.13.
- **On real systems, in disposable arm64 Ubuntu 22.04 and 24.04 containers with systemd**, set up like an unboxed robot kit (L4T 36.4.3 and 39.2.2 release files, user `jetson`/`jetson` with passwordless sudo, SSH with root login and passwords, a Jupyter and a VNC stand-in, USB device mode, avahi, a world-writable vendor folder, Docker config):
  - every automatic fix that applies there (24 on 22.04, 25 on 24.04) was applied for real, checked, undone, and `/etc`, `/home`, `/opt`, installed packages, unit states, kernel settings and ufw compared with the start: identical;
  - SSH fixes were checked with real logins: after "keys only", sshd offers only `publickey` and key logins keep working; after "no root login", root's key is refused and the user's still works;
  - the firewall was checked from a second machine on the network: SSH still works, Jupyter is blocked, undo reopens it;
  - an SSH change nobody confirms is undone on its own by the guard; when the machine "restarts" before anyone confirms (guard stopped), the boot unit undoes it;
  - `audit --json/--sarif/--fail-on`, `fix --safe`, `history` and `undo all` from the command line, ending identical to the start;
  - these real-system tests run on our machines and in CI on GitHub's arm64 runners on every push.
- **Not testable in containers:** time sync (systemd-timesyncd won't start in a container), auditd (no kernel audit there; the fix was refused and rolled back cleanly) and AppArmor. Secure Boot fuses, disk encryption, OP-TEE, USB device mode and the serial console are covered by the demo-machine tests, which use the formats of real Jetsons.
- **Not yet on physical Jetson hardware.** Our Orin NX dev box was not reachable during release testing, and NVIDIA's `l4t-base` container image could not be pulled from that machine. Version detection and every Jetson check read the same files and commands a Jetson has (`nvidia-l4t-core`, `/etc/nv_tegra_release`, the device tree, `nv_fuse_read.sh`). If something looks wrong on your Jetson, please [open an issue](https://github.com/PhysicalFleet/jetson_hardening/issues/new/choose) with `sudo python3 run.py audit --format md`.
- **An independent security and safety review** of the code before release found 1 critical, 4 high and 9 medium issues (among them a symlink race in file-mode fixes, a sudo fix that could remove sudo, gaps in the automatic undo, and a cookie that other servers on the same machine could see). All critical, high and medium findings are fixed in 1.0.0, with tests (the "does an account with sudo have a working SSH key" check stays best effort, which is why the automatic undo exists), and so are most low ones.

Run the tests yourself: `python3 -m unittest discover -s tests` (seconds, any OS) and `tests/container/run_container_tests.sh` (a few minutes, needs Docker).

## Hardening one Jetson, or a whole fleet?

This tool hardens one Jetson, by hand, on your desk. When you have a fleet, [PhysicalFleet Security](https://physicalfleet.io/features/security) keeps every machine safe without anyone logging in: watchdogs that catch anyone getting into a machine (USB devices, logins, shells, new ports), vulnerability fixes shipped to every robot in one press with automatic rollback, and a secure tunnel for machines on networks you don't trust. It is free for up to 3 machines.

## More free Jetson tools from PhysicalFleet

- [jetson_monitor](https://github.com/PhysicalFleet/jetson_monitor): a live dashboard and health check for your Jetson: GPU, temperatures, power per rail, throttling, clocks and engines in your browser, with a plain-words fix for every problem. One command, no install.
- [jetson_guides](https://github.com/PhysicalFleet/jetson_guides): deep, source-checked NVIDIA Jetson setup guides, with the full versions at [physicalfleet.io/jetson](https://physicalfleet.io/jetson), including [how to harden a Jetson](https://physicalfleet.io/jetson/jetson-security-hardening).
- [robot_monitor](https://github.com/PhysicalFleet/robot_monitor): see what your ROS 2 robot is really doing, in one command.

## Contributing

Issues and pull requests are welcome, especially wrong findings on your Jetson, vendor images with default passwords and new NVIDIA bulletins. Run the tests with `python3 -m unittest discover -s tests`. See [CONTRIBUTING.md](CONTRIBUTING.md) and, for security bugs in the tool itself, [SECURITY.md](SECURITY.md).

## License and maintainers

MIT. Developed and maintained by [PhysicalFleet](https://physicalfleet.io/), infrastructure to remotely manage, monitor, debug and update fleets of robots and other intelligent machines. Jetson Hardening is our free, standalone tool: no account, and nothing leaves your Jetson.

NVIDIA and Jetson are trademarks of NVIDIA Corporation. This project is not affiliated with or endorsed by NVIDIA.

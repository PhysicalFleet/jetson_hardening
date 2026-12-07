# Changelog

## 1.0.1 (2026-12-08)

- Undo and rollback now always stop a service that was stopped before the fix, even if it is still starting
  when the undo runs. Before, a service that came up a moment late (seen with auditd on one kernel) could be
  left running after a failed fix was rolled back.

## 1.0.0 (2026-12-06)

First release.

- 64 checks for NVIDIA Jetson (Nano, TX2, Xavier, Orin Nano / NX / AGX, Thor) on JetPack 4 to 7:
  default passwords from kit and course images, passwordless sudo, SSH, exposed Jupyter / VNC / RDP /
  Docker API / ROS, firewall, USB device mode, serial console, L4T version against every NVIDIA Jetson
  security bulletin from 2023 to November 2026, NVIDIA apt repo, Secure Boot fuses (read-only), disk
  encryption, OP-TEE, NVIDIA Container Toolkit CVEs, kernel settings, AppArmor, updates, time sync, auditd,
  Docker daemon settings and more. CIS Ubuntu benchmark IDs where they apply.
- Local web UI: score, three profiles, findings by severity, a preview of every change, one-click fix and
  undo, "fix all safe issues", history. Light and dark, works offline.
- Every fix is reversible, with backups in /var/lib/jetson_hardening. SSH and firewall changes are undone
  automatically unless you confirm a new login works.
- Terminal report, JSON, SARIF and Markdown; `--fail-on` and `--min-score` for CI; `--root` to audit an
  offline image.
- Demo mode with five made-up Jetsons, for trying it on any computer.

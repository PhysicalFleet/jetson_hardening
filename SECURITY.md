# Security

Jetson Hardening runs as root and changes system settings, so we treat bugs in it as security bugs.

## Reporting a vulnerability

Please use GitHub's [private vulnerability reporting](https://github.com/PhysicalFleet/jetson_hardening/security/advisories/new)
(the "Report a vulnerability" button on the Security tab). Please don't open a public issue for a security bug. We reply within 3 working days and credit you in the
release notes unless you prefer otherwise.

A wrong finding or a fix that does not work is a normal bug: open an issue.

## How the tool protects your machine

- **Read-only until you confirm.** `audit` and the web UI only read. Nothing changes until you press Apply
  (or run `fix` and answer yes).
- **Every change is reversible.** Before a change, the original file (or the previous service state, sysctl
  value or file mode) is saved in `/var/lib/jetson_hardening/backups/` (root only, mode 700). `undo`
  restores it, and refuses to overwrite a file someone edited since, unless you add `--force`.
- **No lockouts.** SSH and firewall changes:
  - are refused when they would cut your access (for example, turning off SSH passwords when no account
    that can use sudo has an SSH key);
  - keep SSH and the USB-C cable link open when the firewall turns on;
  - are checked with `sshd -t` before sshd reloads, and applied with a reload that keeps open sessions;
  - are undone automatically after 90 seconds unless you confirm that a new login works. The undo is
    watched by a separate process (a transient systemd unit, outside your login session) that starts before
    the change does, so it still happens if your SSH session, the browser or the tool dies. If the machine
    restarts before you confirm, a small boot unit (`jetson-hardening-revert.service`, removed again
    automatically) undoes the change before sshd and ufw start.
- **Never adds permissions.** File-mode fixes only remove bits, use `O_NOFOLLOW` + `fchmod` (no symlink
  races), check the owner, and undo only restores the mode of the very same file.
- **Only system services are stopped.** A service is only offered for stopping when it runs in
  `system.slice`; a user's own units can't trick the tool into stopping `ssh.service`.
- **Never touches** fuses, the bootloader, boot configuration (extlinux.conf, UEFI) or partitions. Secure
  Boot and disk encryption are reported, read-only, with NVIDIA's documentation.
- **Python standard library only.** No dependencies to audit, nothing downloaded at run time. The only
  network access is `apt-get install` for the few fixes that install a package (ufw, auditd,
  unattended-upgrades, systemd-timesyncd), shown in the preview.

## The web UI

The UI can change the system, so:

- every API request needs the access token printed in the terminal. The printed link carries it in the
  URL fragment (`#t=...`), which browsers never send to a server or put in logs; the page keeps it in
  `sessionStorage` and sends it in a header. There is no cookie, so other servers on the same machine
  (another port, a Jupyter server) never see it, and other users or web pages can't act without it;
- requests with a Host header that is not this machine are refused (DNS rebinding);
- cross-origin requests are refused, and slow or idle connections are dropped after 30 seconds;
- the page has a strict Content-Security-Policy and loads nothing from the internet;
- it stops after 60 minutes without activity.

The UI is plain HTTP. On a network you don't trust, start it with `--local` and use an SSH tunnel:
`ssh -L 9393:localhost:9393 <user>@<jetson>`.

## Running it on a production robot

`sudo python3 run.py` runs the code in the folder you cloned. If other programs on the robot run as the
same user that owns that folder, they could change the code before you run it as root. On production
machines, keep a root-owned copy, for example:

```bash
sudo git clone https://github.com/PhysicalFleet/jetson_hardening /opt/jetson_hardening
sudo python3 /opt/jetson_hardening/run.py
```

## Supported versions

Security fixes go into the latest release.

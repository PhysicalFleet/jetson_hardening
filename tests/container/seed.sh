#!/bin/bash
# Seed the image with Jetson files and the mistakes a robot kit image ships with.
set -euxo pipefail
. /etc/os-release
# --- Jetson identity (L4T 36.4.3 on 22.04, 39.2.2 on 24.04) ---
if [ "$VERSION_ID" = "24.04" ]; then L4T=39.2.2; R=39; REV=2.2; else L4T=36.4.3; R=36; REV=4.3; fi
echo "# R$R (release), REVISION: $REV, GCID: 38968081, BOARD: generic, EABI: aarch64, DATE: Wed Jan  8 01:49:37 UTC 2025" > /etc/nv_tegra_release
cat >> /var/lib/dpkg/status <<DPKG

Package: nvidia-l4t-core
Status: install ok installed
Priority: optional
Section: libs
Installed-Size: 1
Maintainer: test
Architecture: arm64
Version: $L4T-20250107174145
Description: fake L4T core package for jetson_hardening tests

Package: nvidia-container-toolkit
Status: install ok installed
Priority: optional
Section: utils
Installed-Size: 1
Maintainer: test
Architecture: arm64
Version: 1.16.2-1
Description: fake toolkit package for jetson_hardening tests
DPKG
echo "deb https://repo.download.nvidia.com/jetson/common r${R}.${REV%%.*} main" > /etc/apt/sources.list.d/nvidia-l4t-apt-source.list.disabled
# --- the kit's user: jetson / jetson, passwordless sudo, an SSH key ---
id jetson 2>/dev/null || useradd -m -s /bin/bash -G sudo jetson
echo 'jetson:jetson' | chpasswd
chmod 755 /home/jetson
echo 'jetson ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/jetson && chmod 440 /etc/sudoers.d/jetson
ssh-keygen -t ed25519 -N '' -f /root/testkey -C test
install -d -m 700 -o jetson -g jetson /home/jetson/.ssh
install -m 600 -o jetson -g jetson /root/testkey.pub /home/jetson/.ssh/authorized_keys
install -d -m 700 /root/.ssh && install -m 600 /root/testkey.pub /root/.ssh/authorized_keys
ssh-keygen -A
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
rm -f /etc/ssh/sshd_config.d/*.conf
# Ubuntu 24.04 starts sshd through ssh.socket; make it a plain service like most Jetson images.
systemctl disable ssh.socket 2>/dev/null || true
systemctl enable ssh.service
# --- desktop auto-login (file only, no GDM installed) ---
mkdir -p /etc/gdm3 && printf '[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=jetson\n' > /etc/gdm3/custom.conf
# --- services a kit image runs: USB device mode, Jupyter on 8888, VNC on 5900 (stand-ins) ---
cat > /etc/systemd/system/nv-l4t-usb-device-mode.service <<'U'
[Unit]
Description=Stand-in for the L4T USB device mode service
[Service]
ExecStart=/bin/sleep infinity
[Install]
WantedBy=multi-user.target
U
cat > /etc/systemd/system/jupyter.service <<'U'
[Unit]
Description=Stand-in Jupyter (an HTTP server on 0.0.0.0:8888)
[Service]
ExecStart=/usr/bin/python3 -m http.server 8888 --bind 0.0.0.0
[Install]
WantedBy=multi-user.target
U
cat > /etc/systemd/system/x11vnc.service <<'U'
[Unit]
Description=Stand-in VNC server on 0.0.0.0:5900
[Service]
ExecStart=/usr/bin/python3 -m http.server 5900 --bind 0.0.0.0
[Install]
WantedBy=multi-user.target
U
systemctl enable nv-l4t-usb-device-mode.service jupyter.service x11vnc.service avahi-daemon.service
# --- Docker config without log limits (dockerd itself is not installed) ---
mkdir -p /etc/docker && printf '{\n    "runtimes": {"nvidia": {"path": "nvidia-container-runtime", "runtimeArgs": []}}\n}\n' > /etc/docker/daemon.json
cat > /etc/systemd/system/docker.service <<'U'
[Unit]
Description=Stand-in for docker.service (config file tests only)
[Service]
Type=oneshot
ExecStart=/bin/true
RemainAfterExit=yes
U
# --- a vendor folder anyone can write to ---
mkdir -p /opt/robot_demo/scripts && chmod 777 /opt/robot_demo/scripts
echo 'camera: csi' > /opt/robot_demo/config.yaml && chmod 666 /opt/robot_demo/config.yaml
# --- unattended upgrades off (if present) ---
rm -f /etc/apt/apt.conf.d/20auto-upgrades

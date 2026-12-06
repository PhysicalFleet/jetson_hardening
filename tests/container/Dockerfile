# A systemd Ubuntu that looks like a freshly unboxed Jetson robot kit, for real (non-demo) fix and undo tests.
ARG BASE=ubuntu:22.04
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus openssh-server openssh-client sudo ufw iptables iproute2 procps kmod \
      python3 ca-certificates curl netcat-openbsd avahi-daemon passwd
COPY seed.sh /seed.sh
RUN bash /seed.sh
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]

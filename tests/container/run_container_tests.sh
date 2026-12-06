#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
#
# Real fix-and-undo tests in disposable arm64 (or amd64) systemd containers that look like a Jetson robot kit.
#   tests/container/run_container_tests.sh            # Ubuntu 22.04 and 24.04
#   tests/container/run_container_tests.sh 24.04
# Needs Docker with privileged containers (systemd, iptables). Removes everything it creates.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/../.." && pwd)"
if [ $# -eq 0 ]; then VERSIONS=(22.04 24.04); else VERSIONS=("$@"); fi
NET=jh-test-net
FAIL=0
CPUS="${JH_TEST_CPUS:-4}"

cleanup() {
  docker rm -f jh-target jh-client >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
}
trap cleanup EXIT

docker network create "$NET" >/dev/null 2>&1 || true
for V in "${VERSIONS[@]}"; do
  IMG="jetson-hardening-test:$V"
  echo "=== Ubuntu $V: building $IMG"
  docker build -q --build-arg BASE="ubuntu:$V" -t "$IMG" "$HERE" >/dev/null || { echo "build failed"; FAIL=1; continue; }
  docker rm -f jh-target jh-client >/dev/null 2>&1
  docker run -d --name jh-target --hostname jetson --network "$NET" --cpus "$CPUS" --memory 2g \
    --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
    -v "$SRC:/src:ro" -e PYTHONDONTWRITEBYTECODE=1 "$IMG" >/dev/null
  for i in $(seq 1 60); do
    docker exec jh-target systemctl is-active ssh.service >/dev/null 2>&1 && break; sleep 1
  done
  docker exec jh-target bash -c 'for i in $(seq 1 30); do systemctl is-active jupyter.service >/dev/null && break; sleep 1; done'
  docker exec -e PYTHONDONTWRITEBYTECODE=1 jh-target python3 /src/tests/container/real_roundtrip.py snapshot /root/start.json

  echo "--- audit (terminal report)"
  docker exec -e PYTHONDONTWRITEBYTECODE=1 -e NO_COLOR=1 jh-target python3 /src/run.py audit --profile strict | head -70

  echo "--- every automatic fix: apply, verify, undo, compare"
  docker exec -e PYTHONDONTWRITEBYTECODE=1 jh-target python3 /src/tests/container/real_roundtrip.py roundtrip || FAIL=1

  echo "--- unconfirmed SSH change is undone by the detached guard"
  docker exec -e PYTHONDONTWRITEBYTECODE=1 jh-target python3 /src/tests/container/real_roundtrip.py guard || FAIL=1

  echo "--- the machine restarts before anyone confirms: the boot unit undoes the change"
  docker exec -e PYTHONDONTWRITEBYTECODE=1 jh-target python3 /src/tests/container/real_roundtrip.py boot || FAIL=1

  echo "--- firewall seen from another machine on the network"
  docker run -d --name jh-client --network "$NET" --entrypoint sleep "$IMG" infinity >/dev/null
  docker cp jh-target:/root/testkey /tmp/jh-testkey.$$ && docker cp /tmp/jh-testkey.$$ jh-client:/root/testkey && rm -f /tmp/jh-testkey.$$
  docker exec jh-client chmod 600 /root/testkey
  probe() {
    local ssh_ok=no jup=no
    docker exec jh-client ssh -i /root/testkey -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5 jetson@jh-target true 2>/dev/null && ssh_ok=yes
    docker exec jh-client curl -s -o /dev/null --max-time 4 http://jh-target:8888/ && jup=yes
    echo "ssh=$ssh_ok jupyter=$jup"
  }
  B=$(probe); echo "before firewall: $B"
  docker exec -e PYTHONDONTWRITEBYTECODE=1 jh-target python3 /src/tests/container/real_roundtrip.py fw-apply | tail -12
  A=$(probe); echo "with firewall:   $A"
  docker exec -e PYTHONDONTWRITEBYTECODE=1 jh-target python3 /src/tests/container/real_roundtrip.py fw-undo >/dev/null
  U=$(probe); echo "after undo:      $U"
  if [ "$B" = "ssh=yes jupyter=yes" ] && [ "$A" = "ssh=yes jupyter=no" ] && [ "$U" = "ssh=yes jupyter=yes" ]; then
    echo "firewall: OK (SSH kept, Jupyter blocked, undo reopened it)"
  else
    echo "firewall: FAILED"; FAIL=1
  fi
  docker rm -f jh-client >/dev/null

  echo "--- command line: fix --safe, history, undo all"
  docker exec -e PYTHONDONTWRITEBYTECODE=1 jh-target python3 /src/tests/container/real_roundtrip.py cli || FAIL=1

  echo "--- whole system compared with the start"
  docker exec -e PYTHONDONTWRITEBYTECODE=1 jh-target python3 /src/tests/container/real_roundtrip.py compare /root/start.json || FAIL=1
  docker rm -f jh-target >/dev/null
  [ -n "${JH_KEEP_IMAGES:-}" ] || docker rmi "$IMG" >/dev/null
done
echo
[ $FAIL -eq 0 ] && echo "ALL CONTAINER TESTS PASSED" || echo "SOME CONTAINER TESTS FAILED"
exit $FAIL

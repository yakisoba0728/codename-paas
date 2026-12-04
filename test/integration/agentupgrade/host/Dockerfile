# Disposable systemd host for the agent upgrade journey (rulings/agent-upgrade-keyless-cell.md R2). The packages come
# from a fixed Ubuntu snapshot; ca-certificates from the base archive only reaches the snapshot over HTTPS.
FROM docker.io/library/ubuntu:24.04@sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2
ARG SNAPSHOT=20261201T000000Z
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && apt-get update --snapshot "$SNAPSHOT" \
 && apt-get install -y --no-install-recommends --snapshot "$SNAPSHOT" systemd systemd-sysv iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl mask systemd-networkd.service systemd-resolved.service systemd-timesyncd.service \
      systemd-logind.service getty.target console-getty.service systemd-udevd.service systemd-udev-trigger.service \
      systemd-modules-load.service sys-kernel-config.mount sys-kernel-debug.mount sys-kernel-tracing.mount \
 && mkdir -p /etc/codename /usr/local/libexec
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]

# ocserv for vpncell's real-path tests on free-vm (DESIGN.md §15.5, OC4):
# Debian 12's ocserv 1.1.6 and a tiny web page behind it. Test-only; no
# secrets are in the image (certificate, key and password file are mounted
# from /opt/vpn-lab/ocserv/ on the VM).
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ocserv iptables iproute2 busybox ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]

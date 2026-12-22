# strongSwan for vpncell's real-path tests on free-vm (DESIGN.md §15.5,
# IK4): Debian 12's strongSwan 5.9 (another version than the client's) and
# a tiny web page behind it. Test-only; no secrets are in the image (keys and
# the password are mounted from /opt/vpn-lab/strongswan/swanctl on the VM).
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends charon-systemd strongswan-swanctl libcharon-extra-plugins libcharon-extauth-plugins \
      libstrongswan-standard-plugins iptables iproute2 busybox ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY strongswan.conf /etc/strongswan-lab.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]

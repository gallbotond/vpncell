#!/bin/bash
# Runs as root inside the Ubuntu-26.04 WSL2 distro on lab-win11, from the
# bundle that test/lab/win11/itest.sh unpacks to /root/vpncell-itest.
# Installs the suite's dependencies and the .deb in bin/, creates the test
# users, and runs the integration suite against the installed package.
# Arguments go to the test binary. The log is kept in
# /root/vpncell-itest/itest.log.
set -euo pipefail
d=$(cd "$(dirname "$0")" && pwd)
browser_user=${VPNCELL_TEST_BROWSER_USER:-vpncell}
export DEBIAN_FRONTEND=noninteractive

# System strongSwan and ocserv units stay masked, as on the dev host
# (test/scripts/lab-setup.sh): the lab starts its own servers in lab
# namespaces only.
for u in ocserv.service ocserv.socket strongswan.service strongswan-starter.service \
	strongswan-swanctl.service ipsec.service; do
	[ "$(systemctl is-enabled "$u" 2>/dev/null)" = masked ] || systemctl mask -q "$u"
done

# What the suite and its lab run (test/integration, test/lab).
pkgs="openvpn openconnect ocserv charon-systemd strongswan-swanctl
libcharon-extra-plugins nftables iproute2 curl jq tcpdump wireguard-tools dbus
openssl oathtool"
missing=()
for p in $pkgs; do
	[[ $(dpkg-query -W -f='${db:Status-Abbrev}' "$p" 2>/dev/null) == ii* ]] || missing+=("$p")
done
if [ ${#missing[@]} -gt 0 ]; then
	echo "==> apt: ${missing[*]}"
	apt-get update -q >/dev/null
	if apt-get -s install --no-install-recommends "${missing[@]}" | grep -q '^Remv'; then
		echo "installing ${missing[*]} would remove packages; refusing" >&2
		exit 1
	fi
	apt-get install -y -q --no-install-recommends "${missing[@]}" >/dev/null
fi

# The local test lab under /opt/vpncell-lab (ocserv 1.6.0 with OIDC, Dex,
# openconnect's fake servers, libreswan), which the OpenConnect tests since
# OC6 need. Built once in the distro, like on the dev host (#102); the
# read-only check is quick, the first install is slow (it builds ocserv
# and Dex). A failed install does not stop the run: the tests that need
# the lab fail and name it.
lab_log=$d/lab-setup.log
if bash "$d/test/scripts/lab-setup.sh" --check >"$lab_log" 2>&1; then
	echo "==> lab-setup --check: ok"
else
	echo "==> lab-setup: $(grep -c '^FAIL' "$lab_log" || true) check(s) failed; installing (slow the first time)"
	if bash "$d/test/scripts/lab-setup.sh" >"$lab_log" 2>&1; then
		echo "==> lab-setup: installed, all checks passed"
	else
		echo "==> lab-setup failed; the suite runs without the lab. Last lines of $lab_log:" >&2
		tail -20 "$lab_log" >&2
	fi
fi

deb=$(ls "$d"/bin/vpncell_*_amd64.deb)
echo "==> install $(basename "$deb")"
apt-get install -y -q "$deb" >/dev/null
dpkg-query -W -f='vpncell ${Version}\n' vpncell

for u in vctest1 vctest2 vctest3; do
	id "$u" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$u"
done
usermod -aG vpncell vctest1
usermod -aG vpncell vctest2
usermod -aG vpncell "$browser_user"

# Mirrored mode routes TCP and UDP to 127.0.0.1 through loopback0 to
# Windows (ip rule 1, table 127). Windows sends it back only to ports that
# a Linux process bound, and a kernel WireGuard socket is not one, so the
# lab WireGuard servers (Endpoint 127.0.0.1:<port>, test/lab) get no
# packets. Keep the lab's server ports (51900 + index, index 1-155,
# test/lab) in the local table for this run (issue #111).
lab_wg_rule="to 127.0.0.1 ipproto udp dport 51901-52055 lookup local"
if [[ $(wslinfo --networking-mode 2>/dev/null) == mirrored ]]; then
	# shellcheck disable=SC2086
	ip rule del pref 0 $lab_wg_rule 2>/dev/null || true
	# shellcheck disable=SC2086
	ip rule add pref 0 $lab_wg_rule
	# shellcheck disable=SC2086
	trap 'ip rule del pref 0 '"$lab_wg_rule"' 2>/dev/null || true' EXIT
fi

echo "==> kernel $(uname -r); WSL: ${WSL_DISTRO_NAME:-?}; $(wslinfo --networking-mode 2>/dev/null || echo 'networking mode unknown')"
cd "$d/test/integration"
set +e
VPNCELL_TEST_INSTALLED=1 VPNCELL_TEST_BROWSER_USER="$browser_user" \
	"$d/bin/itest" -test.v -test.timeout 60m "$@" 2>&1 | tee "$d/itest.log"
status=${PIPESTATUS[0]}
set -e
echo "==> itest exit status $status"
exit "$status"

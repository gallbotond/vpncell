#!/bin/bash
# Build the vpncell .deb (Ubuntu 26.04, amd64) from this checkout:
#   packaging/build-deb.sh [version]
# Output: bin/vpncell_<version>_amd64.deb
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
version=${1:-$(cd "$repo" && git describe --tags --always 2>/dev/null | sed 's/^v//; s/-/+/g')}
[[ "$version" =~ ^[0-9] ]] || version="0.1.0+git${version}"
make -C "$repo" build extension VERSION="$version" >/dev/null
# The Windows half of Firefox's native messaging under WSL2 (DESIGN.md
# §17.4 item 8), for the .deb's CPU architecture. `vpncell windows-setup`
# copies it to the Windows user's profile.
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -C "$repo" -trimpath -ldflags "-s -w -X main.version=$version" \
  -o "$repo/bin/vpncell-native-wsl.exe" ./cmd/vpncell-native-wsl
stage=$(mktemp -d); trap 'rm -rf "$stage"' EXIT
root=$stage/root
install -D -m 0755 "$repo/bin/vpncelld"        "$root/usr/sbin/vpncelld"
install -D -m 0755 "$repo/bin/vpncell"         "$root/usr/bin/vpncell"
install -D -m 0755 "$repo/bin/vpncell-native"  "$root/usr/lib/vpncell/vpncell-native"
install -D -m 0755 "$repo/bin/vpncell-native-wsl.exe" "$root/usr/lib/vpncell/windows/vpncell-native-wsl.exe"
install -D -m 0644 "$repo/bin/vpncell.xpi"     "$root/usr/share/vpncell/vpncell-unsigned.xpi"
sed "s|@DAEMON@|/usr/sbin/vpncelld|g" "$repo/packaging/systemd/vpncelld.service" > "$stage/vpncelld.service"
install -D -m 0644 "$stage/vpncelld.service"   "$root/usr/lib/systemd/system/vpncelld.service"
sed "s|@DAEMON@|/usr/sbin/vpncelld|g" "$repo/packaging/systemd/vpncell-openvpn@.service" > "$stage/ovpn.service"
install -D -m 0644 "$stage/ovpn.service"       "$root/usr/lib/systemd/system/vpncell-openvpn@.service"
sed "s|@DAEMON@|/usr/sbin/vpncelld|g" "$repo/packaging/systemd/vpncell-openconnect@.service" > "$stage/oc.service"
install -D -m 0644 "$stage/oc.service"         "$root/usr/lib/systemd/system/vpncell-openconnect@.service"
sed "s|@CHARON_CONF@|/usr/lib/vpncell/strongswan.conf|g" "$repo/packaging/systemd/vpncell-charon.service" > "$stage/charon.service"
install -D -m 0644 "$stage/charon.service"     "$root/usr/lib/systemd/system/vpncell-charon.service"
install -D -m 0644 "$repo/packaging/strongswan.conf" "$root/usr/lib/vpncell/strongswan.conf"
install -D -m 0644 "$repo/packaging/apparmor/charon-systemd" "$root/usr/share/vpncell/apparmor/charon-systemd"
install -D -m 0644 "$repo/packaging/native-messaging/vpncell.json" "$root/usr/lib/mozilla/native-messaging-hosts/vpncell.json"
install -D -m 0644 "$repo/packaging/networkmanager/vpncell.conf"   "$root/usr/lib/NetworkManager/conf.d/90-vpncell.conf"
install -D -m 0644 "$repo/packaging/vpncell.toml" "$root/etc/vpncell/vpncell.toml"
install -d -m 0755 "$root/etc/vpncell/profiles.d"
install -d -m 0700 "$root/etc/vpncell/secrets"
install -D -m 0644 "$repo/README.md" "$root/usr/share/doc/vpncell/README.md"
install -D -m 0644 "$repo/docs/DESIGN.md" "$root/usr/share/doc/vpncell/DESIGN.md"
install -d "$root/DEBIAN"
size=$(du -sk "$root" | cut -f1)
cat > "$root/DEBIAN/control" <<EOF
Package: vpncell
Version: $version
Architecture: amd64
Maintainer: vpncell <noreply@users.noreply.github.com>
Installed-Size: $size
Depends: systemd (>= 255), dbus, openvpn (>= 2.6)
Recommends: firefox, openconnect
Suggests: charon-systemd, libcharon-extauth-plugins, libcharon-extra-plugins
Section: net
Priority: optional
Homepage: https://github.com/gallbotond/vpncell
Description: per-profile VPN network namespaces for terminals and Firefox containers
 vpncell keeps several WireGuard, OpenVPN, OpenConnect and IKEv2 connections up at the same
 time, each in its own network namespace, and lets you choose which one a
 shell, a command or a Firefox Multi-Account Container uses. Traffic of a
 profile never leaves through another profile or the normal connection,
 DNS included; if a tunnel is down, that traffic fails.
EOF
echo /etc/vpncell/vpncell.toml > "$root/DEBIAN/conffiles"
# charon-systemd is only suggested: when it installs or upgrades its AppArmor
# profile, vpncell's postinst adds its include line again (DESIGN.md §4.6.4).
echo 'interest-noawait /etc/apparmor.d/usr.sbin.charon-systemd' > "$root/DEBIAN/triggers"
for s in postinst prerm postrm; do
  install -m 0755 "$repo/packaging/debian/$s" "$root/DEBIAN/$s"
done
mkdir -p "$repo/bin"
out="$repo/bin/vpncell_${version}_amd64.deb"
dpkg-deb --root-owner-group --build "$root" "$out" >/dev/null
echo "$out"

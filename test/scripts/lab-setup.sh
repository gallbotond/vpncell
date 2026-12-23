#!/bin/bash
# Test-only: install the local test lab for the OpenConnect and IKEv2
# backends (DESIGN.md §15.5, issues #82-#97) on this host, so the layer
# sessions do not have to install anything.
#
#   test/scripts/lab-setup.sh          install what is missing, then check
#   test/scripts/lab-setup.sh --check  change nothing, only verify
#
# What it installs (all versions and checksums pinned below):
#   /opt/vpncell-lab/ocserv-1.6.0/       ocserv built with OIDC browser login
#   /opt/vpncell-lab/bin/dex             Dex, built from its tag with the host Go
#   /opt/vpncell-lab/openconnect-tests/  openconnect 9.12's fake-*-server.py
#   /opt/vpncell-lab/libreswan-5.2/      Ubuntu's libreswan .deb, unpacked only
# plus their build and runtime dependencies from apt (--no-install-recommends).
#
# It never starts a server in the host namespace (the fake servers' smoke
# test binds 127.0.0.1 only and stops them again), installs no systemd units,
# sets no file capabilities, and never removes a package. It refuses an apt
# install that would remove anything. Host routes, rules, nftables, XFRM and
# DNS are not touched (AGENTS.md, Linux hard limits).
set -euo pipefail

# VPNCELL_LAB only for testing this script against a scratch prefix.
LAB=${VPNCELL_LAB:-/opt/vpncell-lab}

# ocserv >= 1.6.0 (OIDC, auth = "oidc[mode=browser]"). Signed by Nikos
# Mavrogiannopoulos; the key's fingerprint is the one in Debian's
# debian/upstream/signing-key.asc and on the ocserv download page.
OCSERV_VERSION=1.6.0
OCSERV_URL=https://www.infradead.org/ocserv/download/ocserv-$OCSERV_VERSION.tar.xz
OCSERV_SHA256=2d3303a0d9e06eabfa08694b9dca3c558fef36418857bebf1b8de57ece5f9f32
OCSERV_KEY=1F42418905D8206AA754CCDC29EE58B996865171

# Dex: the newest v2 release the host Go (1.26) builds. v2.46.x needs Go 1.27.
DEX_VERSION=v2.45.1
DEX_COMMIT=11d2eeb52b42e1980e14cb91e69dd9e3faab2076
DEX_REPO=https://github.com/dexidp/dex.git

# openconnect 9.12 (same version as the Ubuntu client), for tests/fake-*.
# Signed by David Woodhouse (key as in Debian's signing-key.asc).
OPENCONNECT_VERSION=9.12
OPENCONNECT_URL=https://www.infradead.org/openconnect/download/openconnect-$OPENCONNECT_VERSION.tar.gz
OPENCONNECT_SHA256=a2bedce3aa4dfe75e36e407e48e8e8bc91d46def5335ac9564fbf91bd4b2413e
OPENCONNECT_KEY=BE07D9FD54809AB2C4B0FF5F63762CDA67E2F359
FAKE_SERVERS="
1342af9ea847653bac257cf1259292806c1fbd7716bde32c4112bfe59dc0d29e fake-cisco-server.py
d3fa9fecd35e9f935ce4de0f7007de8bfdc6906fd8b1709a04081342f8456747 fake-f5-server.py
43fd1df67dad25dd333fde2bdd44aa7d60f247e602a436b9c4e86de040bb9fc1 fake-fortinet-server.py
b74a24822acc6012de59a81f7c1e7de80ec0efc9a09c54815bc5c3efafe614bc fake-gp-server.py
804e34598e4c2bce1e057acd404cd47334d3b22e32a7a9be7da4afa63d6e8938 fake-juniper-server.py
5bfc5d4d6e3374e0a7d2643a48ecafd2bff35999e6514e73a930ea65db94bd2f fake-juniper-sso-server.py
"

# libreswan conflicts with strongswan-libcharon, so it is never installed
# with apt: the .deb is unpacked into $LAB (no maintainer scripts, no units).
LIBRESWAN_DEB_VERSION=5.2-2.2ubuntu2
LIBRESWAN_SHA256=3f421c1dac605ce56c6d555a9f6cd5f61f011410456c38d27262823a96df531b
LIBRESWAN_DIR=$LAB/libreswan-5.2

# Masked before anything is installed; they must stay masked.
MASKED_UNITS="ocserv.service ocserv.socket strongswan.service
strongswan-starter.service strongswan-swanctl.service ipsec.service"

# Installed already on the dev host (verified, installed only if missing,
# after the units above are masked). "package:upstream-version".
APT_PRESENT="openconnect:9.12 ocserv:1.3.0 charon-systemd:6.0.4
strongswan-swanctl:6.0.4 libcharon-extra-plugins:6.0.4 oathtool:2.6.14
gnutls-bin:3.8 golang-go: nftables: tcpdump: iproute2: python3:"
# Tools this script itself needs.
APT_TOOLS="curl gpg git xz-utils ca-certificates pkgconf gcc"
# ocserv build. libreadline-dev, not libedit-dev: occtl 1.6.0 does not
# compile against libedit (c_isspace undeclared). libcrypt-dev for crypt()
# (ocpasswd, plain auth): the dev host had it through build-essential, a
# fresh WSL distro does not.
APT_OCSERV_BUILD="meson ninja-build gperf protobuf-c-compiler
libgnutls28-dev libev-dev libcurl4-gnutls-dev libcjose-dev libjansson-dev
libtalloc-dev libprotobuf-c-dev liboath-dev libnl-route-3-dev
libreadline-dev liblz4-dev libseccomp-dev libcrypt-dev"
# Fake servers (python3-openssl and python3-xmltodict for the Cisco stub).
APT_FAKE="python3-flask python3-openssl python3-xmltodict"
# Libraries libreswan's pluto links against that the host lacked, and the
# tools for its certificate database (IK5).
APT_LIBRESWAN="libldns3t64 libevent-pthreads-2.1-7t64 libunbound8 libnss3
libnspr4 libevent-core-2.1-7t64 libcap-ng0 libaudit1 libldap2
libcurl3t64-gnutls libnss3-tools"

CHECK_ONLY=0
case "${1:-}" in
	--check) CHECK_ONLY=1 ;;
	"") ;;
	*) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac

fails=0
ok() { printf 'ok    %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; fails=$((fails + 1)); }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*"; }

tmp=$(mktemp -d)
# meson install runs as root and leaves root-owned logs in the build dir.
trap 'rm -rf "$tmp" 2>/dev/null || sudo rm -rf "$tmp"' EXIT

pkg_installed() { [[ $(dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null) == ii* ]]; }
pkg_version() { dpkg-query -W -f='${Version}' "$1" 2>/dev/null; }

# apt_install PKG...: installs only the missing ones, never removes anything,
# never installs recommends.
apt_install() {
	local missing=() p u
	for p in "$@"; do pkg_installed "$p" || missing+=("$p"); done
	[ ${#missing[@]} -eq 0 ] && return 0
	log "apt: ${missing[*]}"
	local sim
	sim=$(apt-get -s install --no-install-recommends "${missing[@]}")
	if grep -q '^Remv' <<<"$sim"; then
		die "installing ${missing[*]} would remove packages; refusing"
	fi
	sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
		--no-install-recommends "${missing[@]}"
	# None of these may bring a unit that is not masked.
	for p in "${missing[@]}"; do
		for u in $(dpkg -L "$p" | sed -n 's|.*/systemd/system/\([^/]*\.\(service\|socket\)\)$|\1|p'); do
			[ "$(systemctl is-enabled "$u" 2>/dev/null)" = masked ] ||
				echo "warning: $p ships $u, which is not masked" >&2
		done
	done
}

mask_units() {
	local u
	for u in $MASKED_UNITS; do
		[ "$(systemctl is-enabled "$u" 2>/dev/null)" = masked ] && continue
		log "mask $u"
		sudo systemctl mask "$u"
	done
}

# fetch_verified URL SHA256 KEYFPR OUT: download, check the pinned sha256,
# and check the detached signature (URL.sig or URL.asc) with the pinned key.
fetch_verified() {
	local url=$1 sum=$2 fpr=$3 out=$4 sig
	# --retry alone does not retry a reset connection (curl error 35),
	# which www.infradead.org sends now and then (seen from lab-win11).
	local retry=(--retry 5 --retry-all-errors --retry-delay 3 --connect-timeout 30)
	curl -fsSL "${retry[@]}" -o "$out" "$url"
	echo "$sum  $out" | sha256sum -c --quiet - || die "sha256 mismatch: $url"
	for sig in "$url.sig" "$url.asc"; do
		curl -fsSL "${retry[@]}" -o "$out.sig" "$sig" 2>/dev/null && break
		rm -f "$out.sig"
	done
	local g=$tmp/gnupg; install -d -m 700 "$g"
	if [ -f "$out.sig" ] && curl -fsS "${retry[@]}" -o "$tmp/key.asc" \
		"https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$fpr" &&
		GNUPGHOME=$g gpg -q --import "$tmp/key.asc" 2>/dev/null; then
		local st
		st=$(GNUPGHOME=$g gpg --status-fd 1 --verify "$out.sig" "$out" 2>/dev/null) || true
		GNUPGHOME=$g gpgconf --kill all 2>/dev/null || true
		grep -q "VALIDSIG .*$fpr" <<<"$st" || die "bad signature: $url"
		log "signature ok: $(basename "$out") ($fpr)"
	else
		echo "warning: signature of $(basename "$out") not checked (key or .sig unavailable); pinned sha256 matched" >&2
	fi
}

ocserv_ok() {
	local o="$LAB/ocserv-$OCSERV_VERSION/sbin/ocserv" v
	[ -x "$o" ] || return 1
	# ocserv prints its version on stderr.
	v=$("$o" --version 2>&1) || return 1
	grep -q "Server $OCSERV_VERSION\$" <<<"$v" && grep -q oidc_auth <<<"$v"
}

install_ocserv() {
	ocserv_ok && { log "ocserv $OCSERV_VERSION present"; return; }
	apt_install $APT_OCSERV_BUILD
	local tb=$tmp/ocserv-$OCSERV_VERSION.tar.xz
	fetch_verified "$OCSERV_URL" "$OCSERV_SHA256" "$OCSERV_KEY" "$tb"
	mkdir -p "$tmp/src" && tar -C "$tmp/src" -xf "$tb"
	local prefix=$LAB/ocserv-$OCSERV_VERSION
	meson setup "$tmp/build-ocserv" "$tmp/src/ocserv-$OCSERV_VERSION" \
		--buildtype=release --prefix="$prefix" --sysconfdir="$prefix/etc" \
		-Doidc-auth=enabled -Dliboath=enabled -Dlibnl=enabled -Dseccomp=enabled \
		-Dtests=false -Dsystemd=disabled -Dpam=disabled -Dradius=disabled \
		-Dgssapi=disabled -Dmaxmind=disabled -Dgeoip=disabled \
		-Dlibwrap=disabled -Dutmp=disabled >"$tmp/meson.log" ||
		{ tail -30 "$tmp/meson.log"; die "ocserv: meson setup failed"; }
	ninja -C "$tmp/build-ocserv" >"$tmp/ninja.log" ||
		{ tail -30 "$tmp/ninja.log"; die "ocserv: build failed"; }
	sudo meson install -C "$tmp/build-ocserv" --no-rebuild >/dev/null
	ocserv_ok || die "ocserv: installed binary does not report $OCSERV_VERSION with oidc_auth"
}

# Dex signs ID tokens without a "typ" header; ocserv 1.6.0 refuses a token
# unless its header has "typ": "JWT" ("Token malformed - wrong typ claim",
# found in OC6). The lab's Dex is built with that one line changed; the
# marker file says that this binary has it. Only the lab's identity
# provider is changed, nothing of vpncell.
DEX_TYP_MARKER=$LAB/bin/dex.typ-jwt

dex_ok() {
	local v
	# The marker holds the checksum of the binary it vouches for: a binary
	# replaced by an unpatched build of the same version fails the check.
	[ -x "$LAB/bin/dex" ] && [ -e "$DEX_TYP_MARKER" ] &&
		grep -q "^sha256 $(sha256sum "$LAB/bin/dex" | cut -d' ' -f1)\$" "$DEX_TYP_MARKER" &&
		v=$("$LAB/bin/dex" version 2>/dev/null) &&
		grep -q "^Dex Version: $DEX_VERSION\$" <<<"$v"
}

install_dex() {
	dex_ok && { log "dex $DEX_VERSION present"; return; }
	apt_install golang-go git
	git -c advice.detachedHead=false clone -q --depth 1 --branch "$DEX_VERSION" "$DEX_REPO" "$tmp/dex"
	[ "$(git -C "$tmp/dex" rev-parse HEAD)" = "$DEX_COMMIT" ] ||
		die "dex: tag $DEX_VERSION is not commit $DEX_COMMIT"
	# The "typ": "JWT" header (see DEX_TYP_MARKER).
	sed -i 's|jose.NewSigner(signingKey, &jose.SignerOptions{})|jose.NewSigner(signingKey, (\&jose.SignerOptions{}).WithType("JWT"))|' "$tmp/dex/server/signer/utils.go"
	grep -q 'WithType("JWT")' "$tmp/dex/server/signer/utils.go" ||
		die "dex: the signer line to patch (server/signer/utils.go) is not as expected"
	# `go install ...@v2.x` does not work: the module path has no /v2.
	(cd "$tmp/dex" && GOTOOLCHAIN=local go build -trimpath \
		-ldflags "-w -X main.version=$DEX_VERSION" -o "$tmp/dex-bin" ./cmd/dex) ||
		die "dex: build failed (Go $(go env GOVERSION))"
	sudo install -d -m 755 "$LAB/bin"
	sudo install -m 755 "$tmp/dex-bin" "$LAB/bin/dex"
	{ echo "sha256 $(sha256sum "$LAB/bin/dex" | cut -d' ' -f1)"; echo "built with typ=JWT in ID token headers (lab-setup.sh)"; } | sudo tee "$DEX_TYP_MARKER" >/dev/null
	dex_ok || die "dex: installed binary does not report $DEX_VERSION"
}

fake_ok() {
	local d=$LAB/openconnect-tests
	[ -d "$d" ] && (cd "$d" && printf '%s\n' "$FAKE_SERVERS" | grep . |
		sed 's/ /  /' | sha256sum -c --quiet - >/dev/null 2>&1)
}

install_fake() {
	apt_install $APT_FAKE
	fake_ok && { log "openconnect $OPENCONNECT_VERSION fake servers present"; return; }
	local tb=$tmp/openconnect-$OPENCONNECT_VERSION.tar.gz f
	fetch_verified "$OPENCONNECT_URL" "$OPENCONNECT_SHA256" "$OPENCONNECT_KEY" "$tb"
	mkdir -p "$tmp/oc" && tar -C "$tmp/oc" -xzf "$tb"
	sudo install -d -m 755 "$LAB/openconnect-tests"
	for f in $(printf '%s\n' "$FAKE_SERVERS" | awk 'NF {print $2}'); do
		sudo install -m 644 "$tmp/oc/openconnect-$OPENCONNECT_VERSION/tests/$f" "$LAB/openconnect-tests/"
	done
	fake_ok || die "fake servers: checksum mismatch after copy"
}

libreswan_ok() {
	local v
	[ -x "$LIBRESWAN_DIR/usr/libexec/ipsec/pluto" ] &&
		v=$("$LIBRESWAN_DIR/usr/libexec/ipsec/pluto" --version 2>/dev/null) &&
		grep -q '^Libreswan 5\.2 ' <<<"$v"
}

install_libreswan() {
	apt_install $APT_LIBRESWAN
	libreswan_ok && { log "libreswan 5.2 present"; return; }
	local deb
	(cd "$tmp" && apt-get download -q "libreswan=$LIBRESWAN_DEB_VERSION" >/dev/null)
	deb=$tmp/libreswan_${LIBRESWAN_DEB_VERSION}_amd64.deb
	echo "$LIBRESWAN_SHA256  $deb" | sha256sum -c --quiet - || die "libreswan: sha256 mismatch"
	mkdir "$tmp/ls" && dpkg-deb -x "$deb" "$tmp/ls"
	# Unit files, tmpfiles, logrotate and PAM snippets are not used from /opt;
	# drop them so nothing there looks like a unit to install.
	rm -rf "$tmp/ls/usr/lib/systemd" "$tmp/ls/usr/lib/tmpfiles.d" \
		"$tmp/ls/etc/logrotate.d" "$tmp/ls/etc/pam.d"
	sudo install -d -m 755 "$LIBRESWAN_DIR"
	sudo cp -a --no-preserve=ownership "$tmp/ls/." "$LIBRESWAN_DIR/"
	libreswan_ok || die "libreswan: pluto --version does not report 5.2"
}

# smoke_fake: start each fake server on 127.0.0.1, wait for an HTTPS answer,
# stop it (Werkzeug's reloader runs a child too) and check nothing is left.
smoke_fake() {
	local d=$LAB/openconnect-tests port=38440 f n pid code i args
	certtool --generate-privkey --key-type=ecdsa --outfile "$tmp/k.pem" 2>/dev/null
	printf 'cn = lab-fake\nexpiration_days = 1\nsigning_key\nencryption_key\ntls_www_server\n' >"$tmp/t"
	certtool --generate-self-signed --load-privkey "$tmp/k.pem" --template "$tmp/t" --outfile "$tmp/c.pem" 2>/dev/null
	for f in "$d"/fake-*-server.py; do
		n=$(basename "$f"); port=$((port + 1))
		while [ -n "$(ss -Htln "sport = :$port")" ]; do port=$((port + 1)); done
		args=()
		[ "$n" = fake-cisco-server.py ] && args=(--enable-multicert --cafile "$tmp/c.pem")
		python3 -I "$f" "${args[@]}" 127.0.0.1 "$port" "$tmp/c.pem" "$tmp/k.pem" >"$tmp/$n.log" 2>&1 &
		pid=$!; code=000
		for i in $(seq 1 50); do
			code=$(curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1:$port/" 2>/dev/null) || true
			[ "$code" != 000 ] && break
			sleep 0.2
		done
		pkill -TERM -P "$pid" 2>/dev/null || true
		kill -TERM "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
		sleep 0.3
		if [ "$code" = 000 ]; then bad "$n did not start"; tail -5 "$tmp/$n.log"
		elif pgrep -f "^(/usr/bin/)?python3 -I $f" >/dev/null; then bad "$n still running after stop"
		else ok "$n starts on 127.0.0.1 (HTTP $code) and stops"; fi
	done
}

# ---------------------------------------------------------------- checks --

check_packages() {
	local e p v want
	for e in $APT_PRESENT; do
		p=${e%%:*}; want=${e#*:}
		if ! pkg_installed "$p"; then bad "apt $p missing"; continue; fi
		v=$(pkg_version "$p"); v=${v#*:}
		if [ -n "$want" ] && [ "${v#"$want"}" = "$v" ]; then bad "apt $p $v (want $want)"
		else ok "apt $p $v"; fi
	done
	local n=0
	for p in $APT_OCSERV_BUILD $APT_FAKE $APT_LIBRESWAN; do
		pkg_installed "$p" && n=$((n + 1)) || bad "apt $p missing"
	done
	ok "apt build and runtime dependencies: $n installed"
	if pkg_installed libreswan; then bad "apt libreswan is installed (must only be unpacked into $LIBRESWAN_DIR)"
	else ok "apt libreswan not installed (unpacked into $LIBRESWAN_DIR instead)"; fi
}

check_units() {
	local u s
	for u in $MASKED_UNITS; do
		s=$(systemctl is-enabled "$u" 2>/dev/null || true)
		[ "$s" = masked ] && ok "unit $u masked" || bad "unit $u is '$s', want masked"
	done
	if [ -n "$(find "$LAB" \( -name '*.service' -o -name '*.socket' -o -name '*.timer' \) 2>/dev/null)" ]; then
		bad "unit files under $LAB"
	else ok "no unit files under $LAB"; fi
	if [ -n "$(getcap -r "$LAB" 2>/dev/null)" ]; then bad "file capabilities under $LAB"
	else ok "no file capabilities under $LAB"; fi
}

check_versions() {
	local o=$LAB/ocserv-$OCSERV_VERSION/sbin/ocserv
	if ocserv_ok; then ok "ocserv: $("$o" --version 2>&1 | head -1) (oidc_auth)"
	else bad "ocserv $OCSERV_VERSION with oidc_auth not at $o"; fi
	if ocserv_ok; then
		local c=$tmp/occonf; mkdir -p "$c"
		certtool --generate-privkey --key-type=ecdsa --outfile "$c/key.pem" 2>/dev/null
		printf 'cn = lab-ocserv\nexpiration_days = 1\nsigning_key\nencryption_key\ntls_www_server\n' >"$c/t"
		certtool --generate-self-signed --load-privkey "$c/key.pem" --template "$c/t" --outfile "$c/cert.pem" 2>/dev/null
		printf '{"openid_configuration_url": "http://127.0.0.1:5556/dex/.well-known/openid-configuration", "user_name_claim": "preferred_username", "required_claims": {"iss": "http://127.0.0.1:5556/dex"}, "client_id": "ocserv-lab", "redirect_uri": "https://127.0.0.1:4443/sso/callback"}\n' >"$c/oidc.json"
		printf 'auth = "oidc[config=%s/oidc.json,mode=browser]"\ntcp-port = 4443\nsocket-file = %s/ocserv.sock\nserver-cert = %s/cert.pem\nserver-key = %s/key.pem\nisolate-workers = true\ndevice = vpns\nipv4-network = 192.168.250.0/24\n' "$c" "$c" "$c" "$c" >"$c/ocserv.conf"
		if "$o" -t -c "$c/ocserv.conf" >"$c/out" 2>&1; then ok "ocserv -t accepts auth = \"oidc[...,mode=browser]\""
		else bad "ocserv -t rejects the OIDC browser config: $(tail -1 "$c/out")"; fi
	fi
	if dex_ok; then ok "dex: $("$LAB/bin/dex" version | head -1) ($("$LAB/bin/dex" version | sed -n 's/^Go Version: //p'), typ=JWT patch)"
	else bad "dex $DEX_VERSION with the typ=JWT patch not at $LAB/bin/dex (run lab-setup.sh)"; fi
	if fake_ok; then ok "openconnect $OPENCONNECT_VERSION fake servers: $(cd "$LAB/openconnect-tests" && ls fake-*-server.py | tr '\n' ' ')"
	else bad "fake servers missing or changed in $LAB/openconnect-tests"; fi
	if libreswan_ok; then ok "libreswan: $("$LIBRESWAN_DIR/usr/libexec/ipsec/pluto" --version | cut -c1-40)..."
	else bad "libreswan 5.2 pluto not at $LIBRESWAN_DIR"; fi
	local f missing=""
	for f in "$LAB"/ocserv-*/sbin/* "$LAB"/ocserv-*/bin/* "$LAB"/bin/* "$LIBRESWAN_DIR"/usr/libexec/ipsec/* "$LIBRESWAN_DIR"/usr/sbin/*; do
		[ -f "$f" ] && [[ $(file -b "$f") == ELF*dynamic* ]] || continue
		[[ $(ldd "$f" 2>/dev/null) == *"not found"* ]] && missing+=" $f"
	done
	[ -z "$missing" ] && ok "ldd: no missing libraries under $LAB" || bad "ldd: missing libraries:$missing"
}

# Lab servers may run inside lab namespaces, never in the host namespace.
check_host_ns() {
	local hostns pid comm args ns found=0 pids=""
	hostns=$(sudo readlink /proc/1/ns/net)
	while read -r pid comm args; do
		case "$comm" in
			ocserv*|dex|pluto|charon|charon-systemd|starter) ;;
			python3*) case "$args" in *fake-*-server.py*) ;; *) continue ;; esac ;;
			*) continue ;;
		esac
		ns=$(sudo readlink "/proc/$pid/ns/net" 2>/dev/null) || continue
		pids+=" $pid"
		if [ "$ns" = "$hostns" ]; then bad "$comm (pid $pid) runs in the host namespace"; found=1; fi
	done < <(ps -eo pid=,comm=,args=)
	[ $found = 0 ] && ok "no lab server process in the host namespace${pids:+ (in lab namespaces:$pids)}"
	# ss here lists the host namespace's sockets only.
	local re='"(ocserv[^"]*|dex|pluto|charon[^"]*|starter)"'
	for pid in $pids; do re+="|pid=$pid,"; done
	if sudo ss -Htulnp | grep -E "$re" >"$tmp/ss"; then
		bad "lab sockets in the host namespace:"; cat "$tmp/ss"
	else ok "no lab server listens in the host namespace"; fi
}

run_checks() {
	log "checks"
	check_packages
	check_units
	check_versions
	check_host_ns
	echo
	if [ $fails -gt 0 ]; then echo "lab-setup: $fails check(s) failed"; return 1; fi
	echo "lab-setup: all checks passed"
}

if [ $CHECK_ONLY = 1 ]; then
	run_checks
	exit
fi

sudo -n true || die "needs sudo (passwordless or cached)"
mask_units
apt_install $APT_TOOLS
for e in $APT_PRESENT; do apt_install "${e%%:*}"; done
install_ocserv
install_dex
install_fake
install_libreswan
log "fake server smoke test (127.0.0.1)"
smoke_fake
run_checks

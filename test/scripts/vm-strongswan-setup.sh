#!/bin/bash
# Sets up (or repairs) the test strongSwan on free-vm for vpncell's IK4
# tests and writes its connection details, root-only, to
# /var/lib/vpncell-test/vm/vm-ik/ on this host. Idempotent. Needs
# Docker here and on the VM; reaches it as `ssh free-vm` (tailnet). See README "Test VM
# changes". Nothing secret is printed or kept in the repository. The GCP
# firewall is not changed here.
#
#   test/scripts/vm-strongswan-setup.sh [setup|fetch|remove]
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
src=$repo/test/lab/vm-strongswan
vm=${VPNCELL_TEST_VM_SSH:-free-vm}
dir=/opt/vpn-lab
out=/var/lib/vpncell-test/vm/vm-ik
cmd=${1:-setup}
compose="docker compose -f docker-compose.yml -f docker-compose.strongswan.yml"

ssh_vm() { ssh -o BatchMode=yes -o ConnectTimeout=10 "$vm" "$@"; }

# net prints the container's subnet and address: the second /112 of the /96
# that GCP routes to the VM (the VM's own address is in the first).
net() {
	ssh_vm "curl -fsS -m 10 -H 'Metadata-Flavor: Google' 'http://metadata.google.internal/computeMetadata/v1/instance/network-interfaces/0/?recursive=true'" |
		python3 -I -c '
import ipaddress, json, sys
n = ipaddress.ip_network(json.load(sys.stdin)["ipv6"][0])
assert n.prefixlen == 96, n
b = n.network_address + 0x10000
print(f"{b}/112", b + 2)'
}

case $cmd in
setup)
	read -r subnet addr <<<"$(net)"
	[ -n "$addr" ] || { echo "could not learn the VM's IPv6 range" >&2; exit 1; }
	ssh_vm "sudo mkdir -p $dir/strongswan && sudo chown \$(id -u):\$(id -g) $dir/strongswan && mkdir -p $dir/strongswan/swanctl/conf.d"
	# Built here and copied: the VM may have no DNS for public names (its
	# Tailscale had no upstream resolver on 2026-12-22). --network=host adds no
	# interface to this host.
	docker build -q --network=host -t vpncell-lab-strongswan:1 "$src"
	docker save vpncell-lab-strongswan:1 | gzip | ssh_vm "docker load"
	ssh_vm "cat > $dir/strongswan/swanctl/swanctl.conf" < "$src/swanctl.conf"
	sed "s|@SUBNET@|$subnet|; s|@ADDR@|$addr|" "$src/docker-compose.strongswan.yml" | ssh_vm "sudo tee $dir/docker-compose.strongswan.yml >/dev/null"
	# CA, certificates and the test account: generated once, on the VM.
	ssh_vm "bash -s" <<-REMOTE
		set -euo pipefail
		cd $dir/strongswan
		umask 077
		mkdir -p client swanctl/{x509,x509ca,private}
		if [ ! -s swanctl/private/server.key ]; then
		  new() { openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out "\$1"; }
		  leaf() { # key cert name SANs
		    openssl req -new -key "\$1" -subj "/CN=\$3" |
		      openssl x509 -req -CA swanctl/x509ca/ca.pem -CAkey ca.key -CAcreateserial -CAserial ca.srl -days 3650 -out "\$2" \
		        -extfile <(printf 'subjectAltName=%s\n' "\$4") 2>/dev/null
		  }
		  new ca.key
		  openssl req -x509 -new -key ca.key -subj '/CN=vpncell-lab-ikev2 CA' -days 3650 -out swanctl/x509ca/ca.pem
		  new client/client.key
		  leaf client/client.key client/client.pem client.vm-ik.test DNS:client.vm-ik.test
		  new server.key.new
		  leaf server.key.new swanctl/x509/server.pem pw.vm-ik.test DNS:pw.vm-ik.test,DNS:cert.vm-ik.test
		  mv server.key.new swanctl/private/server.key
		fi
		if [ ! -s swanctl/conf.d/secrets.conf ]; then
		  u=vcvm-\$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')
		  p=\$(head -c18 /dev/urandom | base64 | tr -d '+/=\n')
		  printf '%s\n' "\$u" > client/user
		  printf '%s\n' "\$p" > client/password
		  printf 'secrets {\n  eap-test {\n    id = %s\n    secret = "%s"\n  }\n}\n' "\$u" "\$p" > swanctl/conf.d/secrets.conf
		fi
		cp swanctl/x509ca/ca.pem client/ca.pem
		cd $dir
		$compose up -d --force-recreate strongswan
	REMOTE
	;;
esac
case $cmd in
setup|fetch)
	read -r _ addr <<<"$(net)"
	sudo install -d -m 0700 "$out"
	ssh_vm "tar -C $dir/strongswan/client -cf - ca.pem client.pem client.key user password" |
		sudo tar -C "$out" --no-same-owner -xf -
	echo "$addr" | sudo tee "$out/address" >/dev/null
	sudo chmod -R u=rwX,go= "$out"
	echo "wrote $out (root-only)"
	echo "the GCP firewall must let udp:500, udp:4500 and esp in from ::/0 (README \"Test VM changes\")"
	;;
remove)
	ssh_vm "cd $dir && $compose rm -sf strongswan; docker network rm vpn-lab_ik6 vpn-lab_ik4; sudo rm -f $dir/docker-compose.strongswan.yml"
	sudo rm -rf "$out"
	;;
*)
	echo "usage: $0 [setup|fetch|remove]" >&2; exit 2;;
esac

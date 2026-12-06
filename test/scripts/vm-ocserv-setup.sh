#!/bin/bash
# Sets up (or repairs) the test ocserv on free-vm for vpncell's OC4 tests
# and writes its connection details, root-only, to
# /var/lib/vpncell-test/vm/vm-oc.env on this host. Idempotent. Needs the
# VM's Docker; reaches it as `ssh free-vm` (tailnet). See README "Test VM
# changes" item 5. Nothing secret is printed or kept in the repository.
#
#   test/scripts/vm-ocserv-setup.sh [setup|fetch|remove]
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
src=$repo/test/lab/vm-ocserv
vm=${VPNCELL_TEST_VM_SSH:-free-vm}
dir=/opt/vpn-lab
out=/var/lib/vpncell-test/vm/vm-oc.env
cmd=${1:-setup}

ssh_vm() { ssh -o BatchMode=yes -o ConnectTimeout=10 "$vm" "$@"; }

case $cmd in
setup)
	ssh_vm "sudo mkdir -p $dir/ocserv && sudo chown \$(id -u):\$(id -g) $dir/ocserv"
	tar -C "$src" -cf - Dockerfile .dockerignore entrypoint.sh ocserv.conf | ssh_vm "tar -C $dir/ocserv -xf -"
	ssh_vm "sudo tee $dir/docker-compose.ocserv.yml >/dev/null" < "$src/docker-compose.ocserv.yml"
	# Certificate, key and test account: generated once, on the VM.
	ssh_vm "set -e; cd $dir/ocserv
	  if [ ! -s server.key ]; then
	    umask 077
	    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout server.key -out server.pem \
	      -subj '/CN=vpncell-lab-ocserv' -days 3650
	  fi
	  if [ ! -s ocpasswd ]; then
	    umask 077
	    u=vcvm-\$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n'); p=\$(head -c18 /dev/urandom | base64 | tr -d '+/=\n')
	    echo \"OC_USER=\$u\" > client.env; echo \"OC_PASSWORD=\$p\" >> client.env
	    # crypt(3) hash with openssl; ocserv's ocpasswd format: user:group:hash
	    # (the password goes to openssl on stdin, not argv)
	    echo \"\$u:users:\$(printf %s \"\$p\" | openssl passwd -6 -stdin)\" > ocpasswd
	  fi
	  chmod 0644 server.pem; chmod 0600 server.key ocpasswd client.env
	  cd $dir && docker compose -f docker-compose.yml -f docker-compose.ocserv.yml up -d --build ocserv"
	;;
esac
case $cmd in
setup|fetch)
	pin=$(ssh_vm "openssl x509 -in $dir/ocserv/server.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64")
	creds=$(ssh_vm "cat $dir/ocserv/client.env")
	sudo install -d -m 0700 "$(dirname "$out")"
	{ echo "$creds"; echo "OC_PIN=pin-sha256:$pin"; } | sudo tee "$out" >/dev/null
	sudo chmod 0600 "$out"
	echo "wrote $out (user, password and pin; root-only)"
	# The gateway must be reachable on TCP 443 from here over IPv6: the
	# GCP firewall needs an ingress rule for it (README "Test VM changes").
	addr=$(ssh_vm "curl -6 -fsS -m 10 https://ifconfig.me" || true)
	if [ -n "$addr" ] && curl -ksS -m 10 -o /dev/null "https://[$addr]/"; then
		echo "ocserv answers on [$addr]:443"
	else
		echo "warning: no TLS answer from ocserv on the VM's public IPv6 address${addr:+ [$addr]}:443; check the GCP firewall (tcp:443, udp:443) and docker logs ocserv" >&2
	fi
	;;
remove)
	ssh_vm "cd $dir && docker compose -f docker-compose.yml -f docker-compose.ocserv.yml rm -sf ocserv; sudo rm -f $dir/docker-compose.ocserv.yml"
	sudo rm -f "$out"
	;;
*)
	echo "usage: $0 [setup|fetch|remove]" >&2; exit 2;;
esac

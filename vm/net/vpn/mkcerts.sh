#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Make the certificates of the VPN lab
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: net/vpn/mkcerts.sh
# A private test root. Its key stays in this folder, and .gitignore keeps it out of the repository.
cd "$(dirname "$(realpath "$0")")" || exit 1
ext() { printf 'basicConstraints=CA:false\nextendedKeyUsage=%s\nsubjectAltName=%s\nkeyUsage=digitalSignature,keyEncipherment\n' "$2" "$3" > $1.ext; }
sign() { openssl req -new -key $1.key -subj "/CN=$2" -out $1.csr; openssl x509 -req -in $1.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3000 -extfile $1.ext -out $1.crt 2> /dev/null; }
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -subj "/CN=LiberNT VPN Lab Root" -days 3000 -addext basicConstraints=critical,CA:true -addext keyUsage=critical,keyCertSign,cRLSign 2> /dev/null
SERVER=serverAuth,1.3.6.1.5.5.8.2.2
ext lab $SERVER DNS:vpn.lab.test,IP:10.0.2.2; ext ec $SERVER DNS:vpn.lab.test,IP:10.0.2.2; ext other serverAuth DNS:other.lab.test; ext pc clientAuth DNS:pc.lab.test
for n in lab other pc; do openssl genrsa -out $n.key 2048 2> /dev/null; done; openssl ecparam -name prime256v1 -genkey -noout -out ec.key
sign lab vpn.lab.test; sign ec vpn.lab.test; sign other other.lab.test; sign pc pc.lab.test
openssl pkcs12 -export -inkey pc.key -in pc.crt -certfile ca.crt -passout pass:lab -out pc.pfx -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1
rm -f *.csr *.ext pc.key pc.crt

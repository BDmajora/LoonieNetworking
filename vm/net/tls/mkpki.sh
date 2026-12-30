#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Make the certificates of the TLS lab
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: mkpki.sh: certificates of the TLS lab, in pki/ (a private test root; its key never leaves this folder)
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../env.sh"
mkdir -p "$VM/net/tls/pki"; cd "$VM/net/tls/pki" || exit 1
ec() { openssl ecparam -name prime256v1 -genkey -noout -out $1.key 2>/dev/null; }
rsa() { openssl genrsa -out $1.key ${2:-2048} 2>/dev/null; }
D="-not_before 20260101000000Z -not_after 20360101000000Z"
rsa root; openssl req -x509 -new -key root.key -subj "/CN=Lab Root" $D -addext "keyUsage=critical,keyCertSign,cRLSign" -out root.pem
rsa other; openssl req -x509 -new -key other.key -subj "/CN=Unknown Root" $D -addext "keyUsage=critical,keyCertSign,cRLSign" -out other.pem
rm -f index.txt* serial crlnumber; touch index.txt; echo 1000 > serial; echo 01 > crlnumber
cat > ca.cnf <<E
[ca]
default_ca=d
[d]
database=index.txt
serial=serial
crlnumber=crlnumber
new_certs_dir=.
default_md=sha256
default_crl_days=3000
policy=p
unique_subject=no
copy_extensions=none
[p]
commonName=optional
E
sign() { # sign <name> <ca> <days args> <ext lines>
    openssl req -new -key $1.key -subj "${SUBJ:-/CN=$1.lab.test}" -out $1.csr
    printf "$4" > $1.ext; openssl ca -batch -config ca.cnf -md ${MD:-sha256} -keyfile $2.key -cert $2.pem -in $1.csr -out $1.pem -notext $3 -extfile $1.ext 2>> ca.log
}
V="-startdate 20260601000000Z -enddate 20270601000000Z"; K="keyUsage=critical,digitalSignature,keyEncipherment\n"; S="extendedKeyUsage=serverAuth\n"; CD="crlDistributionPoints=URI:http://10.9.0.1:8080/lab.crl\n"
rsa inter; SUBJ="/CN=Lab Intermediate" sign inter root "-startdate 20260101000000Z -enddate 20350101000000Z" "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
rsa ncinter; SUBJ="/CN=Lab Constrained" sign ncinter root "-startdate 20260101000000Z -enddate 20350101000000Z" "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nnameConstraints=critical,permitted;DNS:allowed.test\n"
rsa good; sign good inter "$V" "$K$S""subjectAltName=DNS:good.lab.test,DNS:*.wild.lab.test,IP:10.9.0.1\n"
ec goodec; sign goodec inter "$V" "keyUsage=critical,digitalSignature\n$S""subjectAltName=DNS:goodec.lab.test\n"
rsa expired; sign expired inter "-startdate 20250601000000Z -enddate 20260601000000Z" "$K$S""subjectAltName=DNS:expired.lab.test\n"
rsa future; sign future inter "-startdate 20300601000000Z -enddate 20310601000000Z" "$K$S""subjectAltName=DNS:future.lab.test\n"
rsa cnonly; sign cnonly inter "$V" "$K$S"
rsa clientonly; sign clientonly inter "$V" "$K""extendedKeyUsage=clientAuth\nsubjectAltName=DNS:clientonly.lab.test\n"
rsa noeku; sign noeku inter "$V" "$K""subjectAltName=DNS:noeku.lab.test\n"
rsa sha1; MD=sha1 sign sha1 inter "$V" "$K$S""subjectAltName=DNS:sha1.lab.test\n"
rsa small 1024; sign small inter "$V" "$K$S""subjectAltName=DNS:small.lab.test\n"
rsa constrained; sign constrained ncinter "$V" "$K$S""subjectAltName=DNS:constrained.lab.test\n"
rsa unknown; sign unknown other "$V" "$K$S""subjectAltName=DNS:unknown.lab.test\n"
rsa revoked; sign revoked inter "$V" "$K$S$CD""subjectAltName=DNS:revoked.lab.test\n"
rsa crlok; sign crlok inter "$V" "$K$S$CD""subjectAltName=DNS:crlok.lab.test\n"
rsa nocrl; sign nocrl inter "$V" "$K$S""crlDistributionPoints=URI:http://10.9.0.1:8081/none.crl\nsubjectAltName=DNS:nocrl.lab.test\n"
rsa aia; sign aia inter "$V" "$K$S""authorityInfoAccess=caIssuers;URI:http://10.9.0.1:8080/inter.cer\nsubjectAltName=DNS:aia.lab.test\n"
rsa self; openssl req -x509 -new -key self.key -subj "/CN=self.lab.test" $D -addext "subjectAltName=DNS:self.lab.test" -out self.pem
rsa client; SUBJ="/CN=Lab Client" sign client inter "$V" "$K""extendedKeyUsage=clientAuth\n"
openssl ca -config ca.cnf -keyfile inter.key -cert inter.pem -revoke revoked.pem 2>> ca.log; openssl ca -config ca.cnf -keyfile inter.key -cert inter.pem -gencrl -out crl.pem 2>> ca.log
openssl crl -in crl.pem -outform DER -out lab.crl; openssl x509 -in inter.pem -outform DER -out inter.cer; openssl x509 -in root.pem -outform DER -out root.cer
openssl pkcs12 -export -inkey client.key -in client.pem -certfile inter.pem -passout pass:lab -out client.pfx -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 2>&1 | head -2
for i in good goodec expired future cnonly clientonly noeku sha1 small revoked crlok nocrl; do cat $i.pem inter.pem > $i.chain; done; cp aia.pem aia.chain; cp self.pem self.chain; cat constrained.pem ncinter.pem > constrained.chain; cat unknown.pem other.pem > unknown.chain
ls *.chain | wc -l; ls -la lab.crl root.cer client.pfx | awk '{print $5,$9}'

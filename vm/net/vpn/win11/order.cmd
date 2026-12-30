dnsapi64.exe HostsFile > hosts.txt 2>&1
rasapi3264.exe Phonebook > phonebook.txt 2>&1
echo 10.55.0.1 vpn.lab.test>> %SystemRoot%\System32\drivers\etc\hosts
certutil -addstore Root ca.crt > cert.txt
powershell -c "Add-VpnConnection -Name Au -ServerAddress vpn.lab.test -TunnelType Automatic -EncryptionLevel Required -AllUserConnection -Force -SplitTunneling -PassThru | fl *" > add2.txt 2>&1
rp.exe order > order.txt 2>&1

echo 10.55.0.1 vpn.lab.test>> %SystemRoot%\System32\drivers\etc\hosts
certutil -addstore Root ca.crt > cert.txt
powershell -c "Add-VpnConnection -Name Au -ServerAddress vpn.lab.test -TunnelType Automatic -EncryptionLevel Required -AllUserConnection -Force -SplitTunneling -PassThru | fl *" > add2.txt 2>&1
rp.exe auto > auto.txt 2>&1
rp.exe move > move.txt 2>&1
wevtutil qe Application /q:"*[System[Provider[@Name='RasClient']]]" /f:text /c:400 /rd:true > ev.txt

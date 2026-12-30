powershell -c "Add-VpnConnection -Name Pp -ServerAddress 10.55.0.1 -TunnelType Pptp -AuthenticationMethod MSChapv2 -EncryptionLevel Required -AllUserConnection -Force -SplitTunneling -PassThru | fl *" > add.txt 2>&1
ipconfig /all > ipc.txt
rp.exe pptp all > pptp.txt 2>&1
echo 10.55.0.1 vpn.lab.test>> %SystemRoot%\System32\drivers\etc\hosts
certutil -addstore Root ca.crt > cert.txt
powershell -c "Add-VpnConnection -Name Au -ServerAddress vpn.lab.test -TunnelType Automatic -EncryptionLevel Required -AllUserConnection -Force -SplitTunneling -PassThru | fl *" > add2.txt 2>&1
call rd.cmd > rd.txt 2>&1
rp.exe auto > auto.txt 2>&1
wevtutil qe Application /q:"*[System[Provider[@Name='RasClient']]]" /f:text /c:400 /rd:true > ev.txt

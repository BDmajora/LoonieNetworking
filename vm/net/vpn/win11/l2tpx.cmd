certutil -addstore Root ca.crt > cert.txt
rp.exe pfx pc.pfx > pfx.txt
powershell -c "Add-VpnConnection -Name L2 -ServerAddress 10.0.2.2 -TunnelType L2tp -L2tpPsk labsecret -AuthenticationMethod MSChapv2 -EncryptionLevel Required -AllUserConnection -Force -SplitTunneling -PassThru | fl *; Add-VpnConnection -Name L2Cert -ServerAddress 10.0.2.2 -TunnelType L2tp -AuthenticationMethod MSChapv2 -EncryptionLevel Required -AllUserConnection -Force -SplitTunneling -PassThru | fl *" > add.txt 2>&1
rp.exe l2tpx all > l2tpx.txt 2>&1
wevtutil qe Application /q:"*[System[Provider[@Name='RasClient']]]" /f:text /c:400 /rd:true > ev.txt

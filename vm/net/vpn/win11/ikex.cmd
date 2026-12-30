certutil -addstore Root ca.crt > cert.txt
rp.exe pfx pc.pfx > pfx.txt
powershell -c "Add-VpnConnection -Name Ike -ServerAddress 10.0.2.2 -TunnelType Ikev2 -AuthenticationMethod Eap -EncryptionLevel Required -AllUserConnection -Force -SplitTunneling -PassThru | fl *; Add-VpnConnection -Name IkeCert -ServerAddress 10.0.2.2 -TunnelType Ikev2 -AuthenticationMethod MachineCertificate -EncryptionLevel Required -AllUserConnection -Force -SplitTunneling -PassThru | fl *" > add.txt 2>&1
rp.exe ikex > ikex.txt 2>&1
rp.exe ike x=1 > ikef.txt 2>&1
wevtutil qe Application /q:"*[System[Provider[@Name='RasClient']]]" /f:text /c:400 /rd:true > ev.txt

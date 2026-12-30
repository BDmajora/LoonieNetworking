certutil -addstore Root ca.crt > cert.txt
powershell -c "Add-VpnConnection -Name Ike -ServerAddress 10.0.2.2 -TunnelType Ikev2 -AuthenticationMethod Eap -EncryptionLevel Required -AllUserConnection -Force -PassThru | fl *; Set-VpnConnection -Name Ike -AllUserConnection -SplitTunneling 1 -Force" > add.txt 2>&1
rp.exe ike > ike.txt 2>&1
wevtutil qe Application /q:"*[System[Provider[@Name='RasClient']]]" /f:text /c:400 /rd:true > ev.txt
powershell -c "Get-NetIPsecMainModeCryptoSet -PolicyStore ActiveStore | fl *" > mm.txt 2>&1

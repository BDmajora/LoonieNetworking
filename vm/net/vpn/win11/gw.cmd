certutil -addstore Root ca.crt > cert.txt
rp.exe gw > gw.txt 2>&1
wevtutil qe Application /q:"*[System[Provider[@Name='RasClient' or @Name='RasSstp']]]" /f:text /c:20 /rd:true > ev.txt
curl -s -T gw.txt http://10.0.2.2:8471/gw.txt
curl -s -T ev.txt http://10.0.2.2:8471/ev.txt
reg add HKLM\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet /v EnableActiveProbing /t REG_DWORD /d 0 /f
rp.exe gw > gw2.txt 2>&1
curl -s -T gw2.txt http://10.0.2.2:8471/gw2.txt
rp.exe bad > bad.txt 2>&1
curl -s -T bad.txt http://10.0.2.2:8471/bad.txt
sc qc rasman > svc.txt
sc qc sstpsvc >> svc.txt
sc qc remoteaccess >> svc.txt
sc qc ikeext >> svc.txt
sc query rasman >> svc.txt
sc query sstpsvc >> svc.txt

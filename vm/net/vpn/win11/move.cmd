certutil -addstore Root ca.crt > cert.txt
rp.exe move > move.txt 2>&1
wevtutil qe Application /q:"*[System[Provider[@Name='RasClient']]]" /f:text /c:40 /rd:true > ev.txt

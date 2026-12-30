certutil -addstore Root ca.crt > cert.txt
rp.exe dial > dial.txt 2>&1
curl -s -T dial.txt http://10.0.2.2:8471/dial.txt
rp.exe bad > bad.txt 2>&1
curl -s -T bad.txt http://10.0.2.2:8471/bad.txt

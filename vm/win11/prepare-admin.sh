#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Make a copy of the Windows 11 reference image that runs test signed drivers and has an administrator task
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: win11/prepare-admin.sh
# The reference image is only a backing file. Delete $LDX_WORK/wddmwin when finished.
set -u
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../env.sh"
P=$LDX_WORK/wddmwin; W=$(mktemp -d "$LDX_WORK/prep.XXXXXX"); mkdir -p "$W/pay" "$P/prep"
S= V=; trap 'kill $V $S 2>/dev/null; rm -rf "$W"' EXIT
mon() { echo "$1" | socat - UNIX-CONNECT:"$W/mon" > /dev/null 2>&1; }
rm -f "$P/prep.qcow2" "$P/prep.ok" "$P/prep/prep.txt"
qemu-img create -q -f qcow2 -F qcow2 -b "$LDX_WIN11/win11-base.qcow2" "$P/prep.qcow2"; cp "$LDX_WIN11/ovmf_vars.fd" "$P/vars.fd"
cat > "$W/pay/run.cmd" <<'C'
mkdir C:\w
cd /d C:\w
curl -s -o prep.ps1 http://10.0.2.2:8471/prep.ps1
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File C:\w\prep.ps1'"
C
cat > "$W/pay/prep.ps1" <<'C'
Start-Transcript C:\w\prep.txt
bcdedit /set testsigning on
$c = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=LiberNT WDDM test' -CertStoreLocation Cert:\LocalMachine\My
Export-Certificate -Cert $c -FilePath C:\w\t.cer
Import-Certificate -FilePath C:\w\t.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath C:\w\t.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c C:\w\t\go.cmd'
$p = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
Register-ScheduledTask -TaskName wddm -Action $a -Principal $p -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries)
bcdedit /enum
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' | Select AutoAdminLogon,AutoLogonCount
Stop-Transcript
curl.exe -s -T C:\w\prep.txt http://10.0.2.2:8471/prep.txt
shutdown /s /t 0
C
sed -i 's/$/\r/' "$W/pay"/*
python3 -I "$VM/win11/harness/server.py" "$W/pay" "$P/prep" 8471 & S=$!
qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 4 -m 4096 -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
    -drive if=pflash,format=raw,file="$P/vars.fd" -device ahci,id=ahci -drive id=disk,file="$P/prep.qcow2",if=none,format=qcow2 -device ide-hd,drive=disk,bus=ahci.0 \
    -netdev user,id=n0 -device e1000e,netdev=n0 -display none -vnc 127.0.0.1:49 -monitor unix:"$W/mon",server,nowait -serial none & V=$!
# Windows asks before it starts the script as administrator
for i in $(seq 20); do sleep 10; kill -0 $V 2>/dev/null || break; [ $i -lt 4 ] || [ -f "$P/prep/prep.txt" ] || mon "sendkey alt-y"; done
kill -0 $V 2>/dev/null && { echo "the copy did not shut down"; exit 1; }
[ -f "$P/prep/prep.txt" ] && touch "$P/prep.ok" && cat "$P/prep/prep.txt"

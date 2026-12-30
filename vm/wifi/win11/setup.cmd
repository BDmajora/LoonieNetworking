for %%h in (HKLM HKCU) do reg add %%h\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location /v Value /t REG_SZ /d Allow /f
reg add HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\NonPackaged /v Value /t REG_SZ /d Allow /f
reg add HKLM\SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration /v Status /t REG_DWORD /d 1 /f
reg add HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location /v ShowGlobalPrompts /t REG_DWORD /d 0 /f
reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy /v LetAppsAccessLocation /t REG_DWORD /d 1 /f
net stop camsvc
net stop lfsvc
net start lfsvc
powershell -NoProfile -ExecutionPolicy Bypass -File vsign.ps1 > setup.txt 2>&1
pnputil /add-driver netvwifi.inf >> setup.txt 2>&1
copy netvwifi.inf C:\Windows\inf\ >> setup.txt
copy netvwifi.cat C:\Windows\inf\ >> setup.txt
copy vwifi.sys C:\Windows\inf\ >> setup.txt
net start wlansvc >> setup.txt 2>&1
vwinst.exe >> setup.txt 2>&1
ping -n 25 127.0.0.1 > nul
pnputil /enum-devices /instanceid ROOT\NET\0000 /drivers /services /stack /interfaces /properties > dev.txt 2>&1
netsh wlan show interfaces > netsh.txt
net stop wlansvc > nul
net start wlansvc > nul
ping -n 12 127.0.0.1 > nul
netsh wlan show interfaces >> netsh.txt
powershell -NoProfile -Command "Get-CimInstance -Namespace root/StandardCimv2 MSFT_NetAdapter | Where-Object InterfaceDescription -like '*LiberNT*' | Format-List *" > cim.txt 2>&1
netsh wlan show drivers >> netsh.txt
netsh wlan show networks mode=bssid >> netsh.txt
sc query nativewifip > sc.txt
sc query vwifi >> sc.txt
reg query HKLM\SYSTEM\CurrentControlSet\Services\vwifi >> sc.txt
powershell -NoProfile -Command "Get-WinEvent -FilterHashtable @{LogName='System';StartTime=(Get-Date).AddMinutes(-6)} | Where-Object {$_.ProviderName -match 'NDIS|PnP|WLAN|vwifi|Service Control'} | Select-Object -First 40 | Format-List TimeCreated,ProviderName,Id,Message" > ev.txt 2>&1
powershell -NoProfile -Command "Get-WinEvent -LogName Microsoft-Windows-WLAN-AutoConfig/Operational -MaxEvents 30 | Format-List Id,Message" >> ev.txt 2>&1
powershell -NoProfile -Command "Get-Content C:\Windows\INF\setupapi.dev.log -Tail 150" > sapi.txt
reg query HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e974-e325-11ce-bfc1-08002be10318} /s > filt.txt
powershell -NoProfile -Command "Get-NetAdapter -IncludeHidden | Format-Table Name,InterfaceDescription,Status,NdisPhysicalMedium,MediaType -Auto; Get-NetAdapterBinding -AllBindings -IncludeHidden -InterfaceDescription *LiberNT* | Format-Table -Auto" > bind.txt 2>&1

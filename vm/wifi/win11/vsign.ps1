# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Sign the virtual Wi-Fi card with the test certificate of the throwaway copy
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
$c = Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq 'CN=LiberNT WDDM test' | Select-Object -First 1
Export-Certificate -Cert $c -FilePath C:\w\t\t.cer | Out-Null
certutil -f -addstore TrustedPublisher C:\w\t\t.cer
certutil -f -addstore Root C:\w\t\t.cer
mkdir C:\w\cat | Out-Null
Copy-Item vwifi.sys,netvwifi.inf C:\w\cat
Set-AuthenticodeSignature C:\w\cat\vwifi.sys -Certificate $c -HashAlgorithm SHA256 | Format-List
New-FileCatalog -Path C:\w\cat -CatalogFilePath C:\w\t\netvwifi.cat -CatalogVersion 2.0
Set-AuthenticodeSignature C:\w\t\netvwifi.cat -Certificate $c -HashAlgorithm SHA256 | Format-List
Copy-Item C:\w\cat\vwifi.sys C:\w\t -Force

# Status

State on 30 December 2026.

## In short

- Everything in the tables works in virtual machines, and agrees with Windows 11 where the tests can compare.
- **No real network card, radio, router or commercial VPN has been tried.**
- Wi-Fi with a company login (802.1X) is missing.

## Results

Each cell is `checks / failures` of the same test program. "Before" is LiberNT at the start of this work.

| Test | Windows 11 | Before | After |
|---|---|---|---|
| **Sockets and TCP** | | | |
| `many_connections` | 73 / 0 | 9 / 1 | 73 / 0 |
| `select_many` | 38 / 0 | 38 / 17 | 38 / 0 |
| `close` | 4075 / 0 | 3353 / 2 | 4075 / 0 |
| `connect_select` | 2081 / 0 | 245 / 3 | 2081 / 0 |
| `reconnect_same_port` | 10031 / 0 | 49 / 3 | 10031 / 0 |
| **Names** | | | |
| `Message` | 197 / 0 | 28 / 27 | 197 / 0 |
| `QueryEx` | 36 / 0 | 23 / 5 | 42 / 0 |
| `DnsQuery` | 175 / 0 | 178 / 6 | 178 / 0 |
| `getaddrinfo` | 906 / 0 | 838 / 16 | 906 / 0 |
| `HostsFile` | 17 / 0 | 17 / 1 | 17 / 0 |
| **IPv6** | | | |
| `AddressSelection` | 171 / 0 | 32 / 4 | 229 / 0 |
| **TLS and certificates** | | | |
| `SchannelSession` | 250 / 0 | 208 / 94 | 250 / 0 |
| `ChainRevocation` | 4920 / 0 | 5178 / 1567 | 5178 / 0 |
| **Firewall** | | | |
| `FirewallLegacy` | 192 / 0 | 178 / 110 | 229 / 0 |
| **Wi-Fi** | | | |
| `WlanConnectionEvents` | 87 / 0 | 81 / 38 | 87 / 0 |
| `WlanProfileXml` | 89 / 0 | 101 / 41 | 89 / 0 |
| `WlanProfileStore` | 120 / 0 | 120 / 7 | 120 / 0 |
| `WlanProfilePosition` | 43 / 0 | 43 / 4 | 43 / 0 |
| `WlanProfileKeyMaterial` | 32 / 8 ¹ | 21 / 6 | 32 / 0 |
| `WlanReconnectAfterLostRoam` | 22 / 0 | 22 / 2 | 22 / 0 |
| `WlanReconnectAfterPeerKick` | 19 / 0 | 19 / 2 | 19 / 0 |
| `WlanAutoSwitch` | 12 / 0 | 12 / 2 | 12 / 0 |
| `WlanServiceSettings` | 259 / 2 ² | crash after 38 failures | 259 / 0 |
| **VPN** | | | |
| `Phonebook` | 669 / 0 | stops, function missing | 669 / 0 |
| `TunnelAdapter` | n/a (LiberNT driver) | stops after 12 failures | 60 / 0 |

¹ With the virtual card, Windows never answers the third WPA2 message, so 8 checks have no reference.
² The two expectations were corrected afterwards.

The number of checks differs where a machine has more addresses or adapters.

## Speed

Between a virtual machine and its host. Compare columns, not absolute numbers.

| | Windows 11 | Before | After |
|---|---|---|---|
| Download, Mbit/s | 4058–4789 | 731 | 5516–5726 |
| Upload, Mbit/s | 3215–3935 | 592 | 2110–2652 |
| Small question and answer, µs | 130 | 101 | 131 |
| Web page with many files, ms | 135–139 | 315 | 102–129 |
| Loss in a fast UDP stream | 0 % | 98 % | 0 % |
| SSTP down / up, Mbit/s | 565 / 671 | | 413 / 447 |
| IKEv2 down / up, Mbit/s | 244–488 / 173–299 | | 244–467 / 255–316 |
| L2TP down / up, Mbit/s | 429–488 / 299–488 | | 290–316 / 158–168 |
| PPTP down / up, Mbit/s | 370 / 326 | | 176 / 283 |

## Different on purpose

| Subject | LiberNT | Windows 11 |
|---|---|---|
| Cable pulled for a moment | TCP connections survive | They end |
| Wrong VPN password over IKEv2 or L2TP | Error 691 "access denied" | 628 "connection terminated" |
| Automatic VPN type, silent IKEv2 server | Next type after 5 s | Asks for more than 7 minutes |
| PPTP with 2 % loss | Stays up | Connection lost |
| L2TP server behind address translation | Connects | Refuses with 809 |
| Lost Wi-Fi link | Reported at once | After 10 s |
| Connect refused by a firewall rule | Fails at once | Fails after a delay |

## Smaller differences

- **TLS:** no DSA certificates, no information about resumed sessions, other packet sizes when closing.
- **DHCP:** jitter of retries. **IPv6:** rounding of lifetimes, connect timeout 22 s instead of 21 s.
- **VPN:** idle WAN miniports are not listed as adapters, own error texts, two extra IPv6 addresses on the IKEv2 adapter.
- **Firewall:** one profile for all adapters, no rules for a single service inside a shared process, no password question for standard users.

## Missing

| Feature | State |
|---|---|
| Wi-Fi: WPA2/WPA3-Enterprise, WPA, OWE, GCMP, mixed WPA2/WPA3 | Missing |
| Wi-Fi: three real card drivers (`rt2800usb`, `rtw8852bs`, `cyw43455`) | Do not answer one new question about ciphers |
| VPN: login by smart card or PEAP, elliptic machine certificates, IPsec without UDP, web proxy for SSTP | Missing |
| VPN: the dial dialogs of `rasdlg`, `rasphone`, the VPN list in the tray | Missing. Settings and `rasdial` work |
| DNS over HTTPS, service discovery by mDNS | Missing |
| Wake-on-LAN, hibernation | Missing or not run |

## Not proven

- **Real hardware.** The Intel driver was tested on QEMU's 82574L. `igb`, `virtio-net` and the debugger's card passed the sleep test.
- **Radio.** The virtual Wi-Fi card proves protocol and service, not signal, rates or roaming in the air.
- **Other vendors' VPN programs.** Windows allows drivers such as Wintun and TAP. None was downloaded for a test.
- **VPN servers other than the lab's.** The lab server is our own, so a shared misreading of an RFC would stay unnoticed. The same server accepted Windows 11, which makes that less likely.
- **Security.** Nobody outside has reviewed the cryptographic code of the VPN service.

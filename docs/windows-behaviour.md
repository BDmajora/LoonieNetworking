# What Windows 11 did

Measured as a black box with the [labs](testing.md). Only outputs, status codes, times and packets on the wire were looked at.

## VPN: events of a dial

`RasDial` reports a state for every step. Numbers are `RASCONNSTATE` values.

| Case | States | Error |
|---|---|---|
| Success, all PPP types and IKEv2 | 0 1 2 3 4 5 6 10 6 18 6 14 24 8192 | |
| SSTP, server says 403 or 503 | 0 1 2 2 | `800704D4` |
| L2TP, wrong shared key or no answer | 0 1 2 2, after 57–65 s | 789 |
| L2TP, no answer behind IPsec | 0 1 2 2 | 651 |
| PPTP, refused or no answer | 0 1 2 2 | 807 |
| PPTP, GRE never arrives | after 30 s | 806 |
| Encryption required but not offered | | 742 |
| Wrong password, IKEv2 and L2TP | ends with 8193 | 628, LiberNT says 691 |

## VPN: order of the automatic type

| `VpnStrategy` | Order seen |
|---|---|
| 0, 14 | IKEv2 first |
| 12 | PPTP (60 s), then SSTP |
| 2 | PPTP, then IKEv2 |
| 4 | L2TP (65 s), then IKEv2 |
| 13 | L2TP, then SSTP |
| 6 and success with IKEv2 | Becomes 8: the next dial starts with IKEv2 |

- A refused login ends the attempts.
- IKEv2 does not give up on a silent server: it asked for more than 7 minutes, so the types behind it were never reached. LiberNT goes on after 5 s.
- A server that rejects the proposals leaves IKEv2 hanging for more than 150 s.

## VPN: details

- No authentication at all: accepted over SSTP, where the certificate proves the server. Over L2TP and PPTP the connection ends with 628.
- The connection to the server gets a host route with metric 1, also when only part of the traffic uses the tunnel.
- Without the network for 75 s, or after a change of address, a TCP connection inside an IKEv2 tunnel continues. After the change it was silent for 3.3 s.
- With 2 % loss, PPTP lost its connection.

## Sockets, TCP and names

- 200 sockets in one `select()` work, and a socket given twice is listed once.
- Pulling the cable ends open TCP connections with 10054.
- A connect to a silent IPv4 address fails after 21 s.
- `localhost` is answered by the system, not by the hosts file. A hosts entry with only an IPv4 address answers a question for IPv6 at once with "no records".

## DHCP

- Discover is repeated after about 4 and 8 s, then in growing intervals with some jitter. Without an answer an automatic address from `169.254.0.0/16` is used while asking goes on.
- Another offer waits 1 s. An address in use is declined.
- Unplugging and plugging in asks for the old address first.

## Firewall

- Inbound connections without a rule are dropped without an answer. A new listening program causes a question to the user.
- `INetFwPolicy2` lists three profiles; rules are text such as `v2.33|Action=Allow|Active=TRUE|…`.

## Wi-Fi

- `WlanSvc` does not run without a Wi-Fi card. The labs give Windows the virtual card `vwifi`.
- A lost link is reported after about 10 s.
- New profiles go to the top of the list; overwriting one keeps its place.

## TLS

- TLS 1.3 is on by default. Revocation is checked only when the program asks.
- A wrong name, a wrong purpose, an expired certificate and a violated name constraint are refused, each with its own error. Under a private root, SHA-1 and 1024-bit certificates are still accepted, and so is a certificate that carries its name only in the subject.

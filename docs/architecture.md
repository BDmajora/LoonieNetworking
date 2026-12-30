# Architecture

## The path of a packet

```mermaid
flowchart TD
    P[Program] --> W[ws2_32, msafd]
    P --> H[winhttp, wininet, schannel] --> W
    W --> A[afd: sockets]
    A --> T[tcpip: TCP, UDP, IP]
    T <--> F[netio: packet filter]
    M[mpssvc: firewall rules] --> F
    T --> N[ndis]
    N --> E[e1000e and other cards]
    N --> V[vwifi, through nwifi]
    N --> R[rasvpn: VPN card]
    R <--> S[rasman: VPN service]
    S --> A
```

A VPN packet passes twice: first as the packet of the program to the virtual card, then encrypted by the service to the server.

## Sockets

- `select()` takes as many sockets as the program's lists hold. A socket listed twice is reported once.
- A closed connection leaves its port at once, so the same port can connect again.
- UDP packets wait in one queue per socket, limited by bytes. The previous queue lost 98 % in a fast stream.

## TCP

- Loss is found by time and selective acknowledgements (RACK, RFC 8985). The rate falls gently (RFC 9937) and grows by CUBIC (RFC 9438).
- Connection numbers follow RFC 6528 and ports are random, so an outsider cannot guess them.
- The table of connections grows as needed.

## Names, addresses and firewall

- **DNS.** The service answers all programs from one cache. Programs that ask the same question at the same time share one query.
- **DHCP.** The client keeps a lease over restarts, renews it at half of its life, asks anybody at seven eighths, and picks an automatic address if nobody answers.
- **IPv6.** Router advertisements set addresses and routes. The choice of the source address follows RFC 6724.
- **Firewall.** It remembers connections. Answers come in, new connections from outside only by rule.

## Sleep

```mermaid
sequenceDiagram
    participant P as Power manager
    participant N as ndis
    participant D as Card driver
    participant T as tcpip
    P->>N: going to sleep
    N->>T: pause, let open requests finish
    N->>D: low power
    Note over P: the computer sleeps
    P->>N: awake
    N->>D: full power, programs its registers again
    D->>N: link is up
    N->>T: restart
    T->>T: open TCP connections continue
```

The Wi-Fi service leaves its network before sleep and joins it again after it.

## VPN

`rasman` runs one thread per connection. Every protocol ends in the same two parts: a PPP or IKE conversation that yields addresses, and a tunnel that moves packets between `rasvpn` and the server.

| Protocol | To the server | Encryption | Proof of the server |
|---|---|---|---|
| SSTP | TLS on TCP 443 | TLS 1.3 | Certificate, tied to the login |
| IKEv2 | UDP 500 and 4500 | IPsec | Certificate |
| L2TP/IPsec | UDP 500 and 4500 | IPsec | Shared key or certificate, then MS-CHAPv2 |
| PPTP | TCP 1723 and GRE | MPPE, weak by today's standards | MS-CHAPv2 |

With the automatic type, the chosen protocol comes first, then IKEv2, SSTP, L2TP and PPTP. A refused login ends the attempts. The one that worked is remembered.

IKEv2 connections move to another network and stay up through an outage (MOBIKE, RFC 4555). The limit is the time in the phonebook entry, 30 minutes by default.

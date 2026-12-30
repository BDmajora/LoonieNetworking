# LoonieNetworking

LoonieNetworking is the network work done for [LiberNT](https://github.com/LiberNT/LiberNT), gathered in one repository for future use in LoonieNT: the drivers, the services, the libraries programs call, and the labs that compare them with Windows 11.

It is the companion of [LoonieDX](https://github.com/BDmajora/LoonieDX), [LoonieWDDM](https://github.com/BDmajora/LoonieWDDM), [LoonieDWM](https://github.com/BDmajora/LoonieDWM) and [Loonie-V](https://github.com/BDmajora/Loonie-V).

| | |
|---|---|
| **Status** | Works in virtual machines. Not yet tried on a real network card, radio or commercial VPN |
| **Agrees with Windows 11** | In everything the tests compare, except the differences listed in [Status](docs/status.md) |
| **Test systems** | LiberNT for amd64 and Windows 11, both under QEMU/KVM. i386 and arm64 only build |
| **Based on** | LiberNT, [base commit](patches/libernt-base.txt) plus uncommitted work, 30 December 2026 |
| **Report** | [Technical report (PDF)](report/loonienetworking-report.pdf) |

## What is included

| Part | What it does | Source |
|---|---|---|
| **Drivers** | | |
| `rasvpn` | New. The virtual network card behind every VPN connection | [`rasvpn`](src/drivers/network/dd/rasvpn) |
| `vwifi` | A virtual Wi-Fi card with access points of its own, for tests without a radio. Also runs on Windows 11 | [`vwifi`](src/drivers/network/dd/vwifi) |
| `e1000e` | Intel network cards. New ring handling, interrupt rate, sleep | [`e1000e`](src/drivers/network/dd/e1000e) |
| `tcpip` | TCP, UDP, IPv4, IPv6, routes, on a changed lwIP | [`tcpip`](src/drivers/network/tcpip) |
| `ndis`, `netio`, `nwifi`, `afd` | The layer for card drivers, the packet filter, Wi-Fi, sockets | [`network`](src/drivers/network) |
| **Services** | | |
| `rasman` | New. SSTP, IKEv2, L2TP/IPsec and PPTP | [`rasman`](src/base/services/rasman) |
| `wlansvc`, `dhcpcsvc`, `dnsrslvr`, `mpssvc` | Wi-Fi, addresses, names, firewall | [`services`](src/base/services) |
| **Libraries and programs** | | |
| `rasapi32`, `rasdial` | New. The Windows interface to VPN connections, and its command | [`rasapi32`](src/dll/win32/rasapi32), [`rasdial`](src/base/applications/network/rasdial) |
| `dnsapi`, `wlanapi`, `hnetcfg`, `iphlpapi`, `msafd` | Names, Wi-Fi, firewall, interface lists, sockets | [`win32`](src/dll/win32) |
| **Changes elsewhere** | TLS 1.3, certificates, web libraries, the Settings page | [patch](patches/rest-of-tree.patch) |

## Repository layout

| Path | Contents |
|---|---|
| `src/` | Sources and tests at the same relative paths as in LiberNT |
| `patches/` | Changes to other LiberNT files, and the base commit |
| `vm/` | The labs: virtual machines, servers with chosen faults, probes |
| `scripts/` | Refresh the snapshot, run the host tests |
| `docs/` | Architecture, measured Windows behaviour, testing, status |
| `report/` | The technical report |

## Quick start

The sources need a LiberNT tree at the base commit. Copy `src/` over it, apply the patch, and build the image:

```bash
rsync -a src/ /path/to/LiberNT/ && git -C /path/to/LiberNT apply "$PWD/patches/rest-of-tree.patch"
```

`dll/win32/rasapi32/rasapi.c` is replaced by the new files and must be deleted.

Refresh the snapshot from a LiberNT checkout. This replaces `src/` and `patches/` and only reads the checkout:

```bash
scripts/sync-from-libernt.sh /path/to/LiberNT
```

## Documentation

| Document | Read it to |
|---|---|
| [Architecture](docs/architecture.md) | See how a packet, a name lookup and a VPN connection travel |
| [Windows behaviour](docs/windows-behaviour.md) | Look up what Windows 11 did in the labs |
| [Testing](docs/testing.md) | Run the labs on LiberNT and Windows 11 |
| [Status](docs/status.md) | See results, differences, gaps and what a virtual machine cannot prove |

## Credits and licences

- **LiberNT, ReactOS** and their contributors wrote the system and much of the code changed here.
- **[lwIP](https://savannah.nongnu.org/projects/lwip/)** (BSD licence) is the core of `tcpip`. **[Mbed TLS](https://github.com/Mbed-TLS/mbedtls)** (Apache-2.0 or GPL-2.0-or-later) does the TLS cryptography. **Wine** (LGPL) is the origin of several libraries.
- The **IETF** publishes the RFCs, and **Microsoft** the Windows SDK, the WDK and the open specifications that the code follows.

The repository's [licence](LICENSE) is GPL-3.0. Every file keeps the licence in its own header. No Windows file is included, and no leaked source was used. AI tools were used for the code and the documents.

Windows is a trademark of Microsoft. This project is not affiliated with Microsoft.

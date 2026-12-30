# Testing

```mermaid
flowchart LR
    P[Same probe or test] --> W[Windows 11, throwaway copy]
    P --> L[LiberNT]
    S[Lab server with chosen faults] --- W
    S --- L
    W --> D{Compare results and packets}
    L --> D
    D --> H[Host test pins the cause of a difference]
```

## Kinds of tests

| Test | Needs | Finds |
|---|---|---|
| Labs in [`vm/net`](../vm/net) | QEMU, a LiberNT image, Windows 11 | Differences in results, times and packets |
| API tests in [`apitests`](../src/modules/rostests/apitests) | The same | Differences in what programs get back |
| Wi-Fi tests | `vwifi`, in both systems | Faults in connecting, roaming and profiles |
| Host tests in [`host-tests`](../src/submodules/host-tests) | A configured LiberNT tree | Races and faults that no machine shows on demand |

## Requirements

QEMU 11 with KVM, OVMF, Python 3 with `cryptography`, `socat`, `mkfs.vfat`, `openssl` and `x86_64-w64-mingw32-gcc`. The kernel must allow user namespaces: the labs need no root. Settings are in [`vm/env.sh`](../vm/env.sh). They keep the `LDX_` names of LoonieDX, so all repositories can share one setup.

Prepare the lab once:

```bash
vm/net/build.sh && vm/net/tls/mkpki.sh && vm/net/vpn/mkcerts.sh
```

LiberNT images belong in `~/.local/share/looniedx/images`. The tools take their names without `.iso`. An image whose debugger uses the network takes the first card; [`run.sh`](../vm/net/vpn/run.sh) of the VPN lab gives it one.

## The labs

| Lab | Command | Compares |
|---|---|---|
| Speed | `vm/net/bench.sh <run> <image>`, tests in `vm/net/set.txt` | Speed, delay, loss, connection numbers |
| Addresses | `vm/net/dhcp/run.sh <run> <image or win> "<scenario seconds …>"` | What the client asks, when, and what it keeps |
| Names | `vm/net/dns/run.sh <run> <image or win> vm/net/dns/scripts/a.txt` | Answers, times and questions on the wire |
| Firewall | `vm/net/fw/run.sh <run> <image or win> vm/net/fw/scripts/a.txt` | Who reaches whom |
| TLS | `vm/net/tls/run.sh <run> <image or win> vm/net/tls/scripts/a.txt` | Versions, certificates, errors |
| IPv6 | `X=a.txt vm/net/probe.sh v6 <run> <image or win> v6peer.py v6probe.exe a.txt` | Addresses, routes, connections |
| Sleep | `vm/net/sleep/run.sh <run> <image> <rounds>` | Whether an open connection survives |
| VPN | See below | Events, errors, routes, speed |

Results land next to the lab: `<run>.txt` from the machine, `<run>.log` from the server.

## VPN

Start the server, run sections of the probe, and stop it:

```bash
vm/net/vpn/lab.sh start
```

```bash
T=300 vm/net/vpn/lab.sh run "$PWD/vm/net/vpn/run.sh" first LiberNT 250 dial ike l2tp
```

```bash
vm/net/vpn/summary.sh ~/.local/share/looniedx/vm.first/fat/ike.txt
```

| Section | What it does |
|---|---|
| `api`, `cred` | Phonebook entries and stored passwords |
| `dial`, `ike`, `ikex`, `l2tp`, `l2tpx` | One dial for each server fault |
| `pptp`, `auto`, `order` | The same, with a second card on `tap0` |
| `gw` | Addresses, routes and name servers with all traffic in the tunnel |
| `move`, `outage+<seconds>` | A change of address, a pulled cable |

The server takes its faults as options such as `quirks=silent`, `fail=691` or `dh=19`. The probe sets them itself through port 8492.

## On Windows 11

Bring your own Windows 11 and licence, as described in [LoonieDX's VM lab](https://github.com/BDmajora/LoonieDX/blob/main/docs/vm-lab.md). The reference image is only a backing file and never changes.

- [`win11/api.sh`](../vm/win11/api.sh) runs tests as a normal user.
- [`win11/prepare-admin.sh`](../vm/win11/prepare-admin.sh) makes a copy with test signing and an administrator task. [`win11/admin.sh`](../vm/win11/admin.sh) runs a command file in a copy of that copy:

```bash
WINSECS=1200 vm/net/vpn/lab.sh run "$PWD/vm/win11/admin.sh" ike1 vm/net/vpn/win11/ike.cmd vm/net/vpn/{rp.exe,ca.crt,pc.pfx}
```

For Wi-Fi, [`setup.cmd`](../vm/wifi/win11/setup.cmd) signs and installs `vwifi`.

## Host tests

```bash
scripts/run-c-host-tests.sh ~/libernt/output-Clang-amd64-debug /tmp/network-host-tests
```

## Traps

- **Do not run two machines against one lab server.** They share its faults.
- **Windows waits long.** A silent server costs about a minute per dial, and IKEv2 alone may take more than 7 minutes.
- **A result that changes between runs is a lead.** The adapter test failed in one of four runs. Three races were behind it, one in each of `tcpip`, `ndis` and `iphlpapi`, and a mistake in the test itself.

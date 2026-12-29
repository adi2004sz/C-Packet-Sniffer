# Packet Sniffer

[![CI](https://github.com/adi2004sz/C-Packet-Sniffer/actions/workflows/ci.yml/badge.svg)](https://github.com/adi2004sz/C-Packet-Sniffer/actions/workflows/ci.yml)

A small terminal tool that shows what is happening on a network and points out things a team should fix: passwords sent without encryption, scans, fake DHCP servers, internal services open to the Internet and more. Written in C++20 on top of `libpcap`.

![Dashboard](docs/dashboard.png)

![Devices](docs/devices.png)

## Try it

No root and no network access needed. The repo includes a synthetic capture that triggers every alert, the passwords in it are fake. You need Linux, CMake 3.24+ and a compiler with C++20 `std::format` (tested with GCC 13 and Clang 18).

```bash
sudo apt install g++ cmake libpcap-dev libgtest-dev
cmake -B build && cmake --build build -j
./build/sniffer -r samples/demo.pcap
```

## Usage

```bash
./build/sniffer --list                          # available interfaces
sudo ./build/sniffer -i eth0                    # live dashboard, keys 1-4 switch pages, q quits
sudo ./build/sniffer -i eth0 -f "port 53"       # tcpdump-style filter
sudo ./build/sniffer -i eth0 -w evidence.pcap   # also save the packets for Wireshark
./build/sniffer -r office.pcap --page devices   # overview, alerts, devices or web
sudo ./build/sniffer -i eth0 -t 60 --json       # one-minute report for scripts
```

| Page | Key | Shows |
|---|---|---|
| `overview` | 1 | Latest alerts, traffic, services, DNS lookups and top hosts |
| `alerts` | 2 | All alerts, starting with the newest of each kind |
| `devices` | 3 | Traffic per VLAN and each device's IP, MAC, name and VLAN. `virtual` marks MACs set by software, as on virtual machines and phones that hide their real address |
| `web` | 4 | Sites visited, from HTTP and TLS, and errors per web server |

To capture without `sudo`, give the binary only the permission it needs, again after each build:

```bash
sudo setcap cap_net_raw,cap_net_admin+ep build/sniffer
```

### In scripts

The exit code is `0` when clean, `1` on error and `2` when alerts were raised:

```bash
./build/sniffer -r samples/demo.pcap --json > report.json
if [ $? -eq 2 ]; then jq -r '.alerts[] | "\(.kind): \(.text)"' report.json; fi
```

The report also has `services`, `vlans`, `domains`, `sites`, `web_servers`, `devices` and `hosts`.

## What it detects

**Attacks and suspicious behavior**

| Alert | Raised when |
|---|---|
| `port-scan` | One host tries 20 or more ports on another within a minute |
| `host-sweep` | One host tries the same port on 20 or more hosts within a minute (web ports 80 and 443 are skipped) |
| `password-guessing` | A web server refuses the same client 20 times within a minute |
| `arp-change` | An IP address moves to a different MAC address, as in ARP spoofing |
| `second-dhcp-server` | A second server hands out addresses in the same VLAN |
| `dhcp-flood` | 50 or more new devices ask for an address within a minute |
| `icmp-redirect` | A host tells others to send their traffic through a different router |
| `vlan-hopping` | A frame carries two VLAN tags |
| `zone-transfer` | A host asks for a copy of a whole DNS zone |
| `failed-lookups` | A host looks up 20 names that do not exist within a minute, as malware often does (reverse lookups are skipped) |

**Weak or broken configuration**

| Alert | Raised when |
|---|---|
| `cleartext-login` | A password is sent over FTP, SMTP, POP3, IMAP or HTTP Basic (any port), or Telnet is used |
| `weak-tls` | A server accepts TLS 1.1 or older |
| `exposed-service` | SSH, Telnet, RDP, VNC, SMB, LDAP or a database on a private address accepts a connection from the Internet |
| `no-dhcp-lease` | A device chose a 169.254.x.x address because it got none from DHCP |
| `server-errors` | A web server answers with 20 server errors within a minute |
| `wrong-clock` | A time server is not synchronized or is more than 10 seconds off |
| `two-masters` | Two routers act as VRRP master at the same time |
| `failover` | A shared VRRP address moved to the backup router |

Passwords are never shown or included in reports. Files saved with `-w` contain the raw packets, so treat them as sensitive.

## Code layout

| File | Role |
|---|---|
| `src/capture` | Wraps `libpcap` |
| `src/bytes` | Safe reading of raw bytes, address helpers |
| `src/packet` | Ethernet, VLAN, ARP, IP, TCP and UDP headers |
| `src/protocols` | DHCP, DNS, HTTP, TLS, NTP, VRRP and ICMP messages |
| `src/detector`, `src/login`, `src/burst` | Raise the alerts |
| `src/stats` | Counts traffic and lists devices |
| `src/dashboard`, `src/json` | Turn the stats into text |
| `src/screen` | Full-screen terminal mode |

To support a new protocol, add a struct and a parser in `src/protocols` and an `on()` method in `src/detector`.

## Tests

```bash
cmake -B build-test -DSANITIZE=ON && cmake --build build-test -j && ctest --test-dir build-test
```

The parser reads untrusted input, so CI runs the GoogleTest suite with AddressSanitizer and UBSan, then fuzzes the parser with libFuzzer:

```bash
cmake -B build-fuzz -DFUZZ=ON -DBUILD_TESTING=OFF -DCMAKE_CXX_COMPILER=clang++
cmake --build build-fuzz -j && ./build-fuzz/fuzz_packet -max_total_time=60
```

## Limits

- Linux and Ethernet-style interfaces only.
- TCP streams are not reassembled, so a login or site name split across packets can be missed.
- On a switched network you only see your own traffic, unless the switch mirrors a port to you.
- Some alerts can be harmless: `arp-change` when DHCP gives an address to another device, `second-dhcp-server` with a redundant pair, `zone-transfer` from a secondary DNS server, `host-sweep` from a mail server or a monitoring system.
- The first DHCP server seen in each VLAN is assumed to be the real one.
- Devices are found through ARP and DHCP, so IPv6-only devices are not listed.
- `exposed-service` covers servers with a private address, not those with a public one.

Only capture traffic on networks where you have permission.

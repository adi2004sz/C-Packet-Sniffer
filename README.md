# Packet Sniffer

[![CI](https://github.com/adi2004sz/C-Packet-Sniffer/actions/workflows/ci.yml/badge.svg)](https://github.com/adi2004sz/C-Packet-Sniffer/actions/workflows/ci.yml)

A small terminal tool that shows what is happening on a network and points out things a team should fix: logins sent without encryption, network scans and ARP changes. Written in C++20 on top of `libpcap`.

![Dashboard](docs/dashboard.png)

## Try it

No root and no network access needed, the repo includes a synthetic capture:

```bash
sudo apt install g++ cmake libpcap-dev libgtest-dev
cmake -B build && cmake --build build -j
./build/sniffer -r samples/demo.pcap
```

## Usage

```bash
./build/sniffer --list                          # available interfaces
sudo ./build/sniffer -i eth0                    # live dashboard, q to quit
sudo ./build/sniffer -i eth0 -f "port 53"       # tcpdump-style filter
sudo ./build/sniffer -i eth0 -w evidence.pcap   # also save the packets for Wireshark
sudo ./build/sniffer -i eth0 -t 60 --json       # one-minute report for scripts
```

To capture without `sudo`, give the binary only the permission it needs:

```bash
sudo setcap cap_net_raw,cap_net_admin+ep build/sniffer
```

The exit code makes it easy to use from cron or CI: `0` clean, `1` error, `2` alerts were raised.

## What it detects

| Alert | Raised when |
|---|---|
| `cleartext-login` | A password is sent over FTP, POP3, IMAP or HTTP Basic (any port), or Telnet is used |
| `port-scan` | One host tries 20 or more ports on another within a minute |
| `host-sweep` | One host tries the same port on 20 or more hosts within a minute (web ports 80 and 443 are skipped) |
| `arp-change` | An IP address moves to a different MAC address, as in ARP spoofing |

Passwords are never shown or included in reports. Files saved with `-w` contain the raw packets, so treat them as sensitive.

## Code layout

| File | Role |
|---|---|
| `src/packet` | Turns raw bytes into a `Packet`, checking every length (Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP, DNS) |
| `src/stats` | Counts traffic and raises alerts |
| `src/dashboard`, `src/json` | Turn the stats into text |
| `src/capture` | Wraps `libpcap` |
| `src/screen` | Full-screen terminal mode |

## Tests

```bash
cmake -B build -DSANITIZE=ON && cmake --build build -j && ctest --test-dir build
```

The parser reads untrusted input, so CI runs the GoogleTest suite with AddressSanitizer and UBSan, then fuzzes the parser with libFuzzer:

```bash
cmake -B build-fuzz -DFUZZ=ON -DBUILD_TESTING=OFF -DCMAKE_CXX_COMPILER=clang++
cmake --build build-fuzz -j && ./build-fuzz/fuzz_packet -max_total_time=60
```

## Limits

- Linux and Ethernet-style interfaces only.
- TCP streams are not reassembled, so a login split across packets can be missed.
- An `arp-change` can be harmless, for example when DHCP gives an address to another device.

Only capture traffic on networks where you have permission.

# Build and Test Report — Pi LAN Watch

**Execution date:** 2026-12-25 15:52 UTC

## Build environment

- Hardware class: Raspberry Pi 5 (ARM64 / aarch64; confirmed by Raspberry Pi 5 kernel build).
- Operating system: Debian GNU/Linux 13 (trixie).
- Python: 3.13.5.
- Runtime dependencies: Python standard library, iproute2 and iputils.

## Live test on the Raspberry Pi

- Result: **PASS** — the program completed a live scan on the Pi.
- Scope: private IPv4 subnet, /24; actual network address intentionally withheld.
- Candidate host addresses probed: **253**.
- ICMP echo replies: **6**.
- Devices with a valid ARP neighbour entry: **7**.
- At least one device was visible through ARP without returning an ICMP echo reply: **yes**.

## Automated tests

- Command: python3 -m unittest discover -s tests -v
- Result: **PASS** — 7 tests passed.
- Python bytecode compilation: **PASS**.

The tests cover default-interface parsing, missing routes, private subnet acceptance, rejection of public or oversized subnets, filtering invalid neighbour states, and excluding the Raspberry Pi itself.

## Privacy and baseline state

The detailed scan inventory is stored only on the Raspberry Pi under data/latest_scan.json. That directory is excluded from Git. It contains private IP and MAC addresses and is deliberately **not included** in this public report or repository.

The trusted-device baseline has **not** been initialised. This is intentional: the owner must review the discovered devices in the router and explicitly confirm the known devices before using the --learn-current option.

## Limitations

This is an entry-level LAN inventory monitor, not a full intrusion detection system. Sleeping devices, wireless client isolation, ARP filtering, and MAC randomisation can affect results. A new MAC address is a prompt to investigate, not proof of an intruder.

## Attribution

The project was implemented and tested on the Raspberry Pi with AI assistance. The project owner should review the code, understand the scan boundaries and limitations, and make personal improvements before presenting it as a skills demonstration.

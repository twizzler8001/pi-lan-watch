# Pi LAN Watch

A beginner-friendly Python network inventory and change-monitoring project for a Raspberry Pi on a **network you own or are explicitly authorised to test**.

Pi LAN Watch discovers IPv4 neighbours on the Pi's active private LAN, saves a local trusted-device baseline, and reports MAC addresses it has not seen in that baseline.

## What it demonstrates

- Python 3, functions, data structures, JSON, exception handling and command-line arguments.
- Linux networking basics: interfaces, routes, IPv4 subnets and the ARP neighbour table.
- Safe scoping: the tool refuses non-private networks and networks larger than a /24.
- Practical security thinking: local baselines, unknown-device alerts and privacy-aware handling of scan data.
- Automated tests with Python's standard unittest framework.

## How it works

1. Detects the interface carrying the default IPv4 route (or uses --interface).
2. Reads that interface's private IPv4 address and subnet.
3. Refuses to scan public address space or a subnet larger than 256 IPv4 addresses.
4. Sends one ICMP echo request to each other address in that local subnet, using a bounded thread pool.
5. Reads the Linux ARP neighbour table to collect IP address, MAC address and neighbour state. Devices that block ping may still appear if they answered ARP.
6. Compares discovered MAC addresses with a trusted baseline stored on the Pi.

This is a lightweight inventory exercise, not a full IDS. A device may be missed if it is asleep, isolated by the access point, or does not answer ARP. MAC randomisation can also make a familiar phone look new.

## Requirements

- Raspberry Pi OS or another Linux distribution.
- Python 3.10 or newer.
- ip from iproute2 and ping from iputils.
- No third-party Python packages.

## Run it on your Raspberry Pi

    git clone https://github.com/twizzler8001/pi-lan-watch.git
    cd pi-lan-watch
    python3 network_monitor.py

The first scan is unclassified until you create a baseline. Check the discovered IP/MAC pairs against the connected-device list in your own router before trusting them.

After confirming that every listed device is yours or expected:

    python3 network_monitor.py --learn-current

At the confirmation prompt, type LEARN to save the trusted MAC addresses locally.

Run a later comparison:

    python3 network_monitor.py

Repeat a scan every five minutes:

    python3 network_monitor.py --interval 300

Choose an interface explicitly when needed:

    python3 network_monitor.py --interface wlan1

Run the tests:

    python3 -m unittest discover -s tests -v

## Local data and privacy

Real scan details and trusted MAC addresses are saved under data/. That directory is excluded by .gitignore, and the tool attempts to restrict it to owner-only permissions (0700 for the directory and 0600 for files).

**Do not publish raw network scans.** IP addresses, MAC addresses and device names can reveal details about your home network. The public repository contains code, tests and anonymised aggregate evidence only. The sample values in documentation are illustrative, not a real household inventory.

## Safe-use boundary

Use this only on your own home network or a network for which you have explicit permission. It sends a small number of discovery pings within the Pi's private IPv4 /24 and reads the local neighbour table. It does not exploit devices, capture traffic, attempt logins, change router settings, or disconnect anything.

## Project status

- Built and executed on a Raspberry Pi 5 (ARM64 Linux) with Python 3.13.
- Implementation and documentation prepared with AI assistance. The project owner should review the code, run the tests, and be able to explain its design and limitations before presenting it as a personal skills demonstration.

## Possible next steps

- Add a small SQLite history of first-seen and last-seen timestamps.
- Add optional device labels configured locally by MAC address.
- Add a dashboard showing changes without exposing the inventory publicly.

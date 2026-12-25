# Networking concepts used in Pi LAN Watch

This short guide explains the ideas behind the implementation. You should be able to explain these before presenting the project.

## 1. IPv4 address and subnet

An IPv4 address identifies a device on an IP network. A subnet mask or CIDR prefix tells the computer which addresses are local.

For example, a private /24 subnet contains 256 total addresses: a network address, a broadcast address, and usually 254 assignable host addresses. Pi LAN Watch refuses to probe a scope larger than /24.

## 2. Default route and interface

The default route tells Linux which network interface it uses to reach destinations outside directly connected networks. The program reads the default IPv4 route and uses the associated interface unless you provide --interface.

## 3. ICMP echo

The program sends one ICMP echo request (the packet used by ping) to each candidate address in the permitted private subnet. A reply suggests the host is reachable, but no reply does not prove the device is offline: many devices filter ping.

## 4. ARP neighbour table

On IPv4 Ethernet and Wi-Fi LANs, Address Resolution Protocol (ARP) maps a local IPv4 address to a link-layer MAC address. Linux stores recently resolved neighbours in its neighbour table. The program reads that table after discovery and filters out failed or incomplete entries.

## 5. Trusted baseline

A baseline is a list of MAC addresses the owner has reviewed and chosen to trust. A later scan compares observed MAC addresses with the baseline. An unfamiliar address is an alert to investigate, not proof of malicious activity.

## 6. Limitations you should understand

- A sleeping or disconnected device may not appear.
- Wireless client isolation can hide devices from one another.
- MAC randomisation can make a familiar phone appear under a different address.
- A device can answer ARP but block ICMP echo.
- MAC addresses can be spoofed; a MAC address is not a strong identity or authentication mechanism.
- This tool does not inspect traffic contents and is not a full intrusion-detection system.

## Suggested learning exercise

Run a scan, note which devices appear, and compare them with the device list in your own router. Do not trust an unfamiliar device until you have identified it. Then use --learn-current to create the baseline and run another scan to see how known-device classification works.

#!/usr/bin/env python3
"""Pi LAN Watch: a small, read-only IPv4 neighbour monitor for your own LAN."""
from __future__ import annotations
import argparse, concurrent.futures, datetime as dt, ipaddress, json, os, re, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data"
BASELINE_FILE = DATA_DIR / "trusted_devices.json"
LATEST_FILE = DATA_DIR / "latest_scan.json"
RFC1918 = tuple(ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))

class MonitorError(RuntimeError):
    """Raised when the local network cannot be inspected safely."""

def run_command(args: list[str], timeout: int = 5) -> str:
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise MonitorError(f"Could not run {args[0]}: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise MonitorError(f"{' '.join(args)} failed: {detail}")
    return result.stdout

def get_default_interface() -> str:
    routes = run_command(["ip", "-4", "route", "show", "default"])
    match = re.search(r"\bdev\s+(\S+)", routes)
    if not match:
        raise MonitorError("No active IPv4 default route was found.")
    return match.group(1)

def get_interface_network(interface: str) -> tuple[ipaddress.IPv4Network, ipaddress.IPv4Address]:
    raw = run_command(["ip", "-j", "-4", "addr", "show", "dev", interface])
    try:
        for entry in json.loads(raw):
            for address in entry.get("addr_info", []):
                if address.get("family") != "inet" or address.get("scope") != "global":
                    continue
                local = ipaddress.ip_address(address["local"])
                network = ipaddress.ip_network(f"{local}/{int(address['prefixlen'])}", strict=False)
                if not isinstance(local, ipaddress.IPv4Address):
                    continue
                if not any(local in block for block in RFC1918):
                    raise MonitorError("Refusing to scan a non-private IPv4 network.")
                if network.prefixlen < 24 or network.num_addresses > 256:
                    raise MonitorError(f"Refusing to scan {network}: scope must be /24 or smaller.")
                return network, local
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise MonitorError(f"Could not parse IPv4 interface details: {exc}") from exc
    raise MonitorError(f"No private IPv4 address was found on {interface}.")

def ping_host(address: ipaddress.IPv4Address) -> bool:
    """One ICMP echo request; the result is only a discovery hint."""
    try:
        result = subprocess.run(
            ["ping", "-n", "-c", "1", "-W", "1", str(address)],
            capture_output=True, text=True, timeout=2, check=False)
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False

def read_neighbours(interface: str, network: ipaddress.IPv4Network,
                    own_ip: ipaddress.IPv4Address, pinged: set[str]) -> list[dict]:
    output = run_command(["ip", "-4", "neigh", "show", "dev", interface])
    devices: dict[str, dict] = {}
    for line in output.splitlines():
        fields = line.split()
        if not fields:
            continue
        try:
            address = ipaddress.ip_address(fields[0])
        except ValueError:
            continue
        if not isinstance(address, ipaddress.IPv4Address) or address not in network or address == own_ip:
            continue
        if "lladdr" not in fields:
            continue
        mac_index = fields.index("lladdr") + 1
        if mac_index >= len(fields):
            continue
        mac = fields[mac_index].lower()
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            continue
        state = fields[-1].upper()
        if state in {"FAILED", "INCOMPLETE", "NOARP"}:
            continue
        devices[mac] = {"ip": str(address), "mac": mac, "state": state,
                        "responded_to_ping": str(address) in pinged}
    return sorted(devices.values(), key=lambda x: (ipaddress.ip_address(x["ip"]), x["mac"]))

def discover(interface: str | None = None) -> dict:
    interface = interface or get_default_interface()
    network, own_ip = get_interface_network(interface)
    hosts = [host for host in network.hosts() if host != own_ip]
    pinged: set[str] = set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as pool:
        futures = {pool.submit(ping_host, host): host for host in hosts}
        for future in concurrent.futures.as_completed(futures):
            host = futures[future]
            try:
                if future.result():
                    pinged.add(str(host))
            except Exception:
                continue
    devices = read_neighbours(interface, network, own_ip, pinged)
    return {"timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "interface": interface, "network": str(network),
            "host_addresses_probed": len(hosts), "ping_responses": len(pinged),
            "devices": devices}

def load_baseline() -> set[str]:
    if not BASELINE_FILE.exists():
        return set()
    try:
        payload = json.loads(BASELINE_FILE.read_text(encoding="utf-8"))
        return {str(mac).lower() for mac in payload.get("trusted_macs", [])}
    except (OSError, json.JSONDecodeError, AttributeError) as exc:
        raise MonitorError(f"Could not read trusted-device baseline: {exc}") from exc

def save_json_private(path: Path, payload: dict) -> None:
    DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(DATA_DIR, 0o700)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(path)
    os.chmod(path, 0o600)

def print_scan(result: dict, trusted: set[str] | None) -> None:
    print(f"Interface: {result['interface']}")
    print(f"Private scan scope: {result['network']}")
    print(f"IPv4 addresses probed: {result['host_addresses_probed']}")
    print(f"ICMP replies: {result['ping_responses']}")
    print(f"Devices with an ARP neighbour entry: {len(result['devices'])}\n")
    if not result["devices"]:
        print("No devices were discovered in the neighbour table.")
        return
    for item in result["devices"]:
        status = "KNOWN" if trusted is not None and item["mac"] in trusted else (
            "NEW" if trusted is not None else "UNCLASSIFIED")
        ping_note = "ping reply" if item["responded_to_ping"] else "ARP only"
        print(f"[{status:11}] {item['ip']:15} {item['mac']}  {item['state']}  ({ping_note})")

def learn_current(result: dict) -> None:
    print("\nReview the devices above before trusting them.")
    answer = input("Trust every currently discovered device? Type LEARN to confirm: ").strip()
    if answer != "LEARN":
        print("No baseline changes made.")
        return
    macs = sorted({item["mac"] for item in result["devices"]})
    save_json_private(BASELINE_FILE, {
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "trusted_macs": macs})
    print(f"Saved {len(macs)} trusted MAC address(es) locally in data/trusted_devices.json.")

def scan_once(interface: str | None, learning: bool = False) -> dict:
    result = discover(interface)
    save_json_private(LATEST_FILE, result)
    baseline_exists = BASELINE_FILE.exists()
    trusted = None if learning or not baseline_exists else load_baseline()
    print_scan(result, trusted)
    if learning:
        learn_current(result)
    elif baseline_exists:
        new_devices = [item for item in result["devices"] if item["mac"] not in (trusted or set())]
        if new_devices:
            print(f"\nALERT: {len(new_devices)} device(s) are not in your trusted baseline.")
            print("Verify them in your router's device list before deciding what to do.")
        else:
            print("\nNo unrecognised MAC addresses found in this scan.")
    else:
        print("\nNo trusted baseline exists yet. Review the list, then run with --learn-current.")
    print("\nRaw scan details are saved locally under data/ (excluded from Git).")
    return result

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Discover devices on your own private IPv4 LAN and flag untrusted MACs.")
    parser.add_argument("--interface", help="Network interface (default: active IPv4 route).")
    parser.add_argument("--learn-current", action="store_true",
                        help="Review and explicitly trust all devices found in this scan.")
    parser.add_argument("--interval", type=int, default=0,
                        help="Repeat scan every N seconds (minimum 30).")
    args = parser.parse_args()
    if args.interval and args.interval < 30:
        parser.error("--interval must be at least 30 seconds.")
    try:
        while True:
            scan_once(args.interface, args.learn_current)
            if args.learn_current or not args.interval:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")
        return 130
    except MonitorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

"""Network scanner tool for discovering devices on a local network."""
import asyncio
import ipaddress
import socket
import struct
import fcntl
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Tuple

from app.tool.base import BaseTool, ToolResult


_NETWORK_SCANNER_DESCRIPTION = """Scan the local network to discover connected devices.
* Detects all active hosts on the LAN using ARP, ping, and port probing.
* Returns IP addresses, MAC addresses, hostnames, and open ports for each device.
* Parameters:
  - target: (optional) IP range to scan, e.g. "192.168.1.0/24". Auto-detected if omitted.
  - ports: (optional) Comma-separated list of ports to check, e.g. "22,80,443". Default: common ports.
  - timeout: (optional) Timeout per host in seconds. Default: 1.
"""

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389, 5900, 8080, 8443]

PORT_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 139: "NetBIOS", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5900: "VNC", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}


def _get_local_interfaces() -> List[Tuple[str, str, str]]:
    """Get local network interfaces: (name, ip, netmask)."""
    interfaces = []
    try:
        import socket, struct, fcntl
        SIOCGIFCONF = 0x8912
        SIOCGIFNETMASK = 0x891B
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Get interface list
        buf = b'\x00' * 4096
        ifconf = fcntl.ioctl(s.fileno(), SIOCGIFCONF, struct.pack('iL', len(buf), id(buf)))
        # Parse result
        ifreq_size = 40
        n_ifaces = struct.unpack('i', ifconf[:4])[0] // ifreq_size
        for i in range(n_ifaces):
            ifreq = buf[i * ifreq_size:(i + 1) * ifreq_size]
            name = ifreq[:16].rstrip(b'\x00').decode()
            family = struct.unpack('H', ifreq[16:18])[0]
            if family == socket.AF_INET:
                ip = socket.inet_ntoa(ifreq[20:24])
                # Get netmask
                try:
                    nm_ifreq = fcntl.ioctl(s.fileno(), SIOCGIFNETMASK,
                                            struct.pack('256s', name.encode()))
                    netmask = socket.inet_ntoa(nm_ifreq[20:24])
                    interfaces.append((name, ip, netmask))
                except Exception:
                    pass
        s.close()
    except Exception:
        pass

    # Fallback: read from /proc
    if not interfaces:
        try:
            with open('/proc/net/fib_trie') as f:
                content = f.read()
            # parse hostname -I
            result = subprocess.run(['hostname', '-I'], capture_output=True, text=True, timeout=2)
            ips = result.stdout.strip().split()
            for ip in ips:
                if not ip.startswith('127.'):
                    interfaces.append(('eth0', ip, '255.255.255.0'))
        except Exception:
            pass

    # Filter out loopback
    return [(n, ip, nm) for n, ip, nm in interfaces if not ip.startswith('127.')]


def _get_local_network() -> Optional[str]:
    """Auto-detect the local network CIDR (e.g. 192.168.1.0/24)."""
    # Try /proc/net/route first (most reliable in Linux)
    try:
        with open('/proc/net/route') as f:
            lines = f.readlines()[1:]
        local_ip = None
        try:
            result = subprocess.run(['hostname', '-I'], capture_output=True, text=True, timeout=2)
            ips = result.stdout.strip().split()
            local_ip = next((ip for ip in ips if not ip.startswith('127.')), None)
        except Exception:
            pass

        for line in lines:
            parts = line.strip().split()
            if len(parts) < 8:
                continue
            dest = int(parts[1], 16)
            gw = int(parts[2], 16)
            mask = int(parts[7], 16)
            if dest == 0:
                continue  # skip default route
            # Convert little-endian hex to IP
            net_ip = socket.inet_ntoa(struct.pack('<I', dest))
            net_mask = socket.inet_ntoa(struct.pack('<I', mask))
            prefix = bin(struct.unpack('>I', socket.inet_aton(net_mask))[0]).count('1')
            if local_ip:
                return f"{local_ip.rsplit('.', 1)[0]}.0/{prefix}"
            return f"{net_ip}/{prefix}"
    except Exception:
        pass

    # Fallback: use socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        local_ip = s.getsockname()[0]
        s.close()
        base = '.'.join(local_ip.split('.')[:3]) + '.0'
        return f"{base}/24"
    except Exception:
        return None


def _read_arp_table() -> Dict[str, str]:
    """Read ARP cache: returns {ip: mac}."""
    arp = {}
    # /proc/net/arp
    try:
        with open('/proc/net/arp') as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 4 and parts[3] != '00:00:00:00:00:00':
                    flags = int(parts[2], 16)
                    if flags & 0x2:  # ATF_COM = complete entry
                        arp[parts[0]] = parts[3]
    except Exception:
        pass
    # Try 'arp -a' as fallback
    try:
        result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=5)
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                ip = parts[1].strip('()')
                mac = parts[3]
                if mac != '<incomplete>' and ':' in mac:
                    arp[ip] = mac
    except Exception:
        pass
    return arp


def _resolve_hostname(ip: str, timeout: float = 0.5) -> Optional[str]:
    """Reverse DNS lookup."""
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def _ping_host(ip: str, timeout: float = 1.0) -> bool:
    """Ping a host, return True if alive."""
    try:
        result = subprocess.run(
            ['ping', '-c', '1', '-W', str(int(timeout)), ip],
            capture_output=True, timeout=timeout + 1
        )
        return result.returncode == 0
    except Exception:
        pass
    # TCP fallback on port 80 or 443
    for port in [80, 443, 22, 445]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout / 4)
            if s.connect_ex((ip, port)) == 0:
                s.close()
                return True
            s.close()
        except Exception:
            pass
    return False


def _scan_ports(ip: str, ports: List[int], timeout: float = 0.5) -> List[Dict]:
    """Scan ports on a host, return list of open port info."""
    open_ports = []
    for port in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                banner = ""
                try:
                    s.settimeout(0.3)
                    banner = s.recv(256).decode(errors='ignore').strip()[:60]
                except Exception:
                    pass
                open_ports.append({
                    "port": port,
                    "service": PORT_NAMES.get(port, "unknown"),
                    "banner": banner,
                })
            s.close()
        except Exception:
            pass
    return open_ports


def _trigger_arp(network: str, timeout: float = 1.0):
    """Send pings to populate ARP cache."""
    try:
        net = ipaddress.ip_network(network, strict=False)
        hosts = list(net.hosts())
        # Limit to /24 max for speed
        if len(hosts) > 254:
            hosts = hosts[:254]

        def _ping(ip):
            _ping_host(str(ip), timeout)

        with ThreadPoolExecutor(max_workers=64) as executor:
            list(executor.map(_ping, hosts))
    except Exception:
        pass


class NetworkScanner(BaseTool):
    """A tool for scanning LAN devices."""

    name: str = "network_scanner"
    description: str = _NETWORK_SCANNER_DESCRIPTION
    parameters: dict = {
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "description": "IP range in CIDR notation, e.g. '192.168.1.0/24'. Auto-detected if omitted.",
            },
            "ports": {
                "type": "string",
                "description": "Comma-separated ports to scan, e.g. '22,80,443'. Defaults to common ports.",
            },
            "timeout": {
                "type": "number",
                "description": "Timeout per host in seconds. Default: 1.",
            },
        },
        "required": [],
    }

    async def execute(
        self,
        target: Optional[str] = None,
        ports: Optional[str] = None,
        timeout: float = 1.0,
        **kwargs,
    ) -> ToolResult:
        loop = asyncio.get_event_loop()
        result = await loop.run_in_executor(None, self._scan_sync, target, ports, timeout)
        return result

    def _scan_sync(
        self,
        target: Optional[str],
        ports_str: Optional[str],
        timeout: float,
    ) -> ToolResult:
        # Resolve target network
        if not target:
            target = _get_local_network()
        if not target:
            return ToolResult(error="Could not detect local network. Please specify 'target'.")

        # Parse ports
        if ports_str:
            try:
                port_list = [int(p.strip()) for p in ports_str.split(',')]
            except ValueError:
                return ToolResult(error="Invalid ports format. Use comma-separated integers.")
        else:
            port_list = COMMON_PORTS

        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError as e:
            return ToolResult(error=f"Invalid target network: {e}")

        hosts = list(network.hosts())
        if len(hosts) > 1024:
            return ToolResult(error=f"Target too large ({len(hosts)} hosts). Limit to /22 or smaller.")

        output_lines = [
            f"Scanning network: {network}",
            f"Hosts to check: {len(hosts)}",
            f"Ports: {', '.join(str(p) for p in port_list)}",
            "-" * 60,
        ]

        # Step 1: Trigger ARP population via parallel pings
        _trigger_arp(str(network), timeout)

        # Step 2: Read ARP table
        arp_table = _read_arp_table()

        # Step 3: Collect alive hosts (from ARP + ping)
        alive_hosts = set(arp_table.keys())

        # Also ping any hosts not yet in ARP
        remaining = [h for h in hosts if str(h) not in alive_hosts]
        if remaining:
            def check_host(ip):
                ip_str = str(ip)
                if _ping_host(ip_str, timeout / 2):
                    return ip_str
                return None
            with ThreadPoolExecutor(max_workers=32) as executor:
                futures = {executor.submit(check_host, h): h for h in remaining}
                for future in as_completed(futures):
                    result = future.result()
                    if result:
                        alive_hosts.add(result)

        # Re-read ARP after pings
        arp_table = _read_arp_table()

        if not alive_hosts:
            output_lines.append("No devices found on the network.")
            return ToolResult(output="\n".join(output_lines))

        output_lines.append(f"Found {len(alive_hosts)} device(s):\n")

        # Step 4: Scan ports and resolve hostnames for each alive host
        devices = []
        sorted_hosts = sorted(alive_hosts, key=lambda ip: socket.inet_aton(ip))

        def enrich_host(ip: str) -> dict:
            mac = arp_table.get(ip, "unknown")
            hostname = _resolve_hostname(ip, timeout / 2) or ""
            open_ports = _scan_ports(ip, port_list, timeout / 2)
            return {
                "ip": ip,
                "mac": mac,
                "hostname": hostname,
                "open_ports": open_ports,
            }

        with ThreadPoolExecutor(max_workers=16) as executor:
            futures = {executor.submit(enrich_host, ip): ip for ip in sorted_hosts}
            for future in as_completed(futures):
                devices.append(future.result())

        devices.sort(key=lambda d: socket.inet_aton(d["ip"]))

        for dev in devices:
            line = f"  {dev['ip']:<18}"
            if dev["mac"] != "unknown":
                line += f"  MAC: {dev['mac']:<20}"
            if dev["hostname"]:
                line += f"  Host: {dev['hostname']}"
            output_lines.append(line)
            if dev["open_ports"]:
                ports_info = ", ".join(
                    f"{p['port']}/{p['service']}" + (f" [{p['banner']}]" if p["banner"] else "")
                    for p in dev["open_ports"]
                )
                output_lines.append(f"    Open ports: {ports_info}")

        output_lines.append("-" * 60)
        output_lines.append(f"Scan complete. {len(devices)} device(s) discovered.")

        return ToolResult(output="\n".join(output_lines))

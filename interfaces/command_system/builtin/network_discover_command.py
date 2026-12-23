#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Network discovery command implementation
"""

import socket
import threading
import time
import ipaddress
import subprocess
import platform
import re
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from interfaces.command_system.base_command import BaseCommand
from core.output_handler import print_info, print_success, print_error, print_warning
from core.utils.paths import data_resource_exists, read_data_text
from core.utils.service_fingerprint import (
    fingerprint_services,
    format_service_label,
)
from lib.network.host_classifier import Host_classifier


class _AddressSpan:
    """Small ipaddress-compatible adapter for explicit IPv4 start-end ranges."""

    def __init__(self, start, end):
        self.start = ipaddress.ip_address(start)
        self.end = ipaddress.ip_address(end)
        if self.start.version != 4 or self.end.version != 4:
            raise ValueError("Explicit network ranges currently support IPv4 only")
        if int(self.end) < int(self.start):
            self.start, self.end = self.end, self.start
        self.num_addresses = int(self.end) - int(self.start) + 1
        if self.num_addresses > 65536:
            raise ValueError("Explicit ranges are limited to 65536 addresses")

    def hosts(self):
        for value in range(int(self.start), int(self.end) + 1):
            yield ipaddress.ip_address(value)

    def __contains__(self, value):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return address.version == 4 and int(self.start) <= int(address) <= int(self.end)

    def __str__(self):
        return f"{self.start}-{self.end}"

class NetworkDiscoverCommand(BaseCommand):
    """Command to discover hosts on the network"""

    # Delegate to Host_classifier without mixing BaseCommand (ABC) + BaseModule metaclasses.
    merge_host = staticmethod(Host_classifier.merge_host)
    skip_ipv4 = staticmethod(Host_classifier.skip_ipv4)
    filter_hosts = staticmethod(Host_classifier.filter_hosts)
    enrich_device_types = staticmethod(Host_classifier.enrich_device_types)
    format_method_tags = staticmethod(Host_classifier.format_method_tags)
    method_tags = staticmethod(Host_classifier.method_tags)
    mac_is_locally_administered = staticmethod(Host_classifier.mac_is_locally_administered)
    iter_host_addresses = staticmethod(Host_classifier.iter_host_addresses)
    
    def __init__(self, framework=None, session=None, output_handler=None):
        """Initialize the command and load OUI database"""
        super().__init__(framework, session, output_handler)
        self.oui_db = None
        self._load_oui_database()
    
    def _load_oui_database(self):
        """Load OUI (MAC vendor) database"""
        try:
            if not data_resource_exists("vendors", "oui.json"):
                print_warning("OUI database not found (data/vendors/oui.json)")
                return

            self.oui_db = json.loads(read_data_text("vendors", "oui.json"))
        except Exception as e:
            print_warning(f"Failed to load OUI database: {e}")
    
    def _get_mac_vendor(self, mac_address):
        """Get vendor name from MAC address using OUI database"""
        if not self.oui_db or not mac_address or mac_address == 'Unknown':
            return 'Unknown'
        
        try:
            # Extract first 3 octets (6 hex characters) from MAC address
            # Handle both formats: xx-xx-xx-xx-xx-xx and xx:xx:xx:xx:xx:xx
            mac_clean = mac_address.replace('-', '').replace(':', '').upper()
            if len(mac_clean) >= 6:
                oui_prefix = mac_clean[:6]
                return self.oui_db.get(oui_prefix, 'Unknown')
        except Exception as e:
            pass
        
        return 'Unknown'
    
    def _merge_host_data(self, existing_host, new_host):
        return self.merge_host(existing_host, new_host)

    def _merge_hosts_dict(self, hosts, new_hosts):
        for ip, host_data in (new_hosts or {}).items():
            if self.skip_ipv4(ip):
                continue
            if ip in hosts:
                hosts[ip] = self._merge_host_data(hosts[ip], host_data)
            else:
                hosts[ip] = host_data

    def _scan_address_list(self, network):
        cached = getattr(self, "_scan_address_list_cache", None)
        if cached is not None:
            return cached
        self._scan_address_list_cache = self.iter_host_addresses(network)
        return self._scan_address_list_cache

    def _reverse_dns(self, ip, timeout=1.0):
        old = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(float(timeout))
            name, _, _ = socket.gethostbyaddr(str(ip))
            return str(name).rstrip(".")
        except Exception:
            return None
        finally:
            socket.setdefaulttimeout(old)

    def _resolve_hostnames(self, hosts, options):
        if not hosts:
            return hosts
        timeout = min(float(options.get("timeout", 1)), 2.0)

        def work(ip_host):
            ip, host = ip_host
            if host.get("hostname") not in (None, "", "Unknown", "mDNS Device"):
                return ip, None
            name = self._reverse_dns(ip, timeout=timeout)
            return ip, name

        with ThreadPoolExecutor(max_workers=min(options.get("threads", 50), 30)) as executor:
            futures = [executor.submit(work, item) for item in hosts.items()]
            for future in as_completed(futures):
                ip, name = future.result()
                if name:
                    hosts[ip]["hostname"] = name
        return hosts
    @property
    def name(self) -> str:
        return "network_discover"
    
    @property
    def description(self) -> str:
        return "Discover hosts on the current network using multiple techniques"
    
    @property
    def usage(self) -> str:
        return "network_discover [--range <CIDR|start-end>] [--timeout <seconds>] [--threads <num>] [--method <method>] [--fingerprint|--no-fingerprint]"
    
    @property
    def help_text(self) -> str:
        return f"""
{self.description}

Usage: {self.usage}

This command discovers hosts on the network using multiple discovery techniques:
    - ARP scanning (local network)
    - ICMP ping sweep
    - TCP port scanning
    - UDP scanning
    - NetBIOS discovery
    - mDNS/Bonjour discovery
    - Service fingerprinting (banner grab) with suggested KittySploit modules
    - Heuristic device type (router, Windows host, printer, etc.) in results

When --method all (default), TCP/UDP/NetBIOS run only on hosts already seen via
ARP or ping (faster on /24). Use --method tcp alone to port-scan the whole range.

Options:
    --range <network>     Network range to scan (e.g., 192.168.1.0/24)
    --timeout <seconds>   Timeout for each probe (default: 1)
    --threads <num>       Number of threads to use (default: 50)
    --method <method>     Discovery method: all, arp, ping, tcp, udp, netbios, mdns
    --fingerprint         Grab service banners and suggest modules (default)
    --no-fingerprint      Skip banner fingerprinting and module suggestions

Examples:
    network_discover                                    # Auto-detect network and scan
    network_discover --range 192.168.1.0/24            # Scan specific network
    network_discover --method arp --threads 100        # Use ARP only with 100 threads
    network_discover --timeout 2 --method ping         # Use ping with 2s timeout

Note: Some methods require elevated privileges (sudo/Administrator).
        """
    
    def execute(self, args, **kwargs) -> bool:
        """Execute the network discovery command"""
        raw = list(args or [])
        if not raw or raw[0].lower() in ("help", "--help", "-h"):
            print_info(self.help_text)
            return True

        try:
            # Parse arguments
            options = self._parse_args(raw)
            
            # Get network range
            if options['range']:
                network = self._parse_network_target(options['range'])
            else:
                network = self._get_local_network()
                if not network:
                    print_error("Could not determine local network. Please specify --range")
                    print_info("Example: network_discover --range 192.168.1.0/24")
                    return False
            
            print_info(f"Starting network discovery on {network}")
            print_info(f"Method: {options['method']}, Threads: {options['threads']}, Timeout: {options['timeout']}s")
            scan_count = len(self.iter_host_addresses(network))
            print_info(f"Scanning {scan_count} host addresses (excluding network/broadcast)")
            print_info("=" * 80)

            self._scan_address_list_cache = None
            hosts = self._discover_hosts(network, options)
            hosts = self.filter_hosts(hosts)
            hosts = self._resolve_hostnames(hosts, options)

            if options.get('fingerprint', True):
                hosts = self._enrich_with_fingerprints(hosts, options)

            self.enrich_device_types(hosts)
            
            # Display results
            self._display_results(hosts, network)
            
            return True
            
        except Exception as e:
            print_error(f"Error during network discovery: {str(e)}")
            return False

    @staticmethod
    def _parse_network_target(value):
        raw = str(value or "").strip()
        if "-" not in raw:
            return ipaddress.ip_network(raw, strict=False)
        start, end = (part.strip() for part in raw.split("-", 1))
        if "." not in end:
            prefix = start.rsplit(".", 1)[0]
            end = f"{prefix}.{end}"
        return _AddressSpan(start, end)
    
    def _parse_args(self, args):
        """Parse command line arguments"""
        options = {
            'range': None,
            'timeout': 1,
            'threads': 50,
            'method': 'all',
            'fingerprint': True,
        }
        
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in ("--help", "-h"):
                i += 1
                continue
            if arg == '--range' and i + 1 < len(args):
                options['range'] = args[i + 1]
                i += 2
            elif arg == '--timeout' and i + 1 < len(args):
                try:
                    options['timeout'] = int(args[i + 1])
                except ValueError:
                    print_warning(f"Invalid timeout value: {args[i + 1]}, using default")
                i += 2
            elif arg == '--threads' and i + 1 < len(args):
                try:
                    options['threads'] = int(args[i + 1])
                except ValueError:
                    print_warning(f"Invalid threads value: {args[i + 1]}, using default")
                i += 2
            elif arg == '--method' and i + 1 < len(args):
                options['method'] = args[i + 1].lower()
                i += 2
            elif arg == '--fingerprint':
                options['fingerprint'] = True
                i += 1
            elif arg == '--no-fingerprint':
                options['fingerprint'] = False
                i += 1
            else:
                i += 1
        
        return options
    
    def _get_local_ip(self):
        """Return the primary local IPv4 address, if any."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2)
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            sock.close()
            if ip and not ip.startswith("127."):
                return ip
        except Exception:
            pass

        try:
            hostname = socket.gethostname()
            ip = socket.gethostbyname(hostname)
            if ip and not ip.startswith("127."):
                return ip
        except Exception:
            pass
        return None

    def _network_from_ip_linux(self, local_ip):
        """Resolve CIDR for local_ip using `ip addr`."""
        try:
            result = subprocess.run(
                ["ip", "-o", "-4", "addr", "show"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode != 0:
                return None
            pattern = re.compile(rf"\binet {re.escape(local_ip)}/(\d+)\b")
            for line in result.stdout.splitlines():
                match = pattern.search(line)
                if match:
                    return ipaddress.ip_network(f"{local_ip}/{match.group(1)}", strict=False)
        except Exception:
            return None
        return None

    def _get_local_network(self):
        """Get the local network range"""
        try:
            local_ip = self._get_local_ip()
            if not local_ip:
                return None

            if platform.system() == "Windows":
                result = subprocess.run(['ipconfig'], capture_output=True, text=True)
                lines = result.stdout.split('\n')
                for i, line in enumerate(lines):
                    if local_ip in line:
                        for j in range(max(0, i - 5), min(len(lines), i + 5)):
                            if 'Subnet Mask' in lines[j] or 'Masque' in lines[j]:
                                mask_line = lines[j]
                                mask = mask_line.split(':')[-1].strip()
                                if mask:
                                    cidr = self._mask_to_cidr(mask)
                                    if cidr:
                                        return ipaddress.ip_network(f"{local_ip}/{cidr}", strict=False)
            else:
                network = self._network_from_ip_linux(local_ip)
                if network:
                    return network

                result = subprocess.run(
                    ['ip', 'route', 'get', '8.8.8.8'],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if result.returncode == 0:
                    for line in result.stdout.split('\n'):
                        if 'src' in line:
                            parts = line.split()
                            for idx, part in enumerate(parts):
                                if part == 'src' and idx + 1 < len(parts):
                                    src_ip = parts[idx + 1]
                                    network = self._network_from_ip_linux(src_ip)
                                    if network:
                                        return network

            for cidr in (24, 16, 8):
                try:
                    network = ipaddress.ip_network(f"{local_ip}/{cidr}", strict=False)
                    if ipaddress.ip_address(local_ip) in network:
                        return network
                except Exception:
                    continue

            return None

        except Exception as e:
            print_warning(f"Could not determine local network: {e}")
            return None
    
    def _mask_to_cidr(self, mask):
        """Convert subnet mask to CIDR notation"""
        try:
            parts = mask.split('.')
            if len(parts) != 4:
                return None
            
            binary = ''
            for part in parts:
                binary += format(int(part), '08b')
            
            return binary.count('1')
        except:
            return None
    
    def _discover_hosts(self, network, options):
        """Discover hosts using specified methods"""
        hosts = {}
        method = options['method']
        active_targets = None

        if method == 'all' or method == 'arp':
            print_info("Performing ARP scan...")
            self._merge_hosts_dict(hosts, self._arp_scan(network, options))

        if method == 'all' or method == 'ping':
            print_info("Performing ICMP ping sweep...")
            self._merge_hosts_dict(hosts, self._ping_sweep(network, options))

        if method == 'all':
            active_targets = sorted(hosts.keys(), key=lambda x: int(ipaddress.ip_address(x)))
            if active_targets:
                print_info(
                    f"TCP/UDP/NetBIOS limited to {len(active_targets)} live host(s) "
                    "(ARP/PING); use --method tcp for a full-subnet port sweep"
                )

        if method == 'all' or method == 'tcp':
            print_info("Performing TCP port scan...")
            targets = active_targets if method == 'all' else None
            self._merge_hosts_dict(hosts, self._tcp_scan(network, options, targets=targets))

        if method == 'all' or method == 'udp':
            print_info("Performing UDP scan...")
            targets = active_targets if method == 'all' else None
            self._merge_hosts_dict(hosts, self._udp_scan(network, options, targets=targets))

        if method == 'all' or method == 'netbios':
            print_info("Performing NetBIOS discovery...")
            targets = active_targets if method == 'all' else None
            self._merge_hosts_dict(hosts, self._netbios_scan(network, options, targets=targets))

        if method == 'all' or method == 'mdns':
            print_info("Performing mDNS/Bonjour discovery...")
            self._merge_hosts_dict(hosts, self._mdns_scan(network, options))

        for ip in list(hosts.keys()):
            mac = hosts[ip].get('mac')
            if mac and mac != 'Unknown':
                vendor = self._get_mac_vendor(mac)
                if vendor == 'Unknown' and self.mac_is_locally_administered(mac):
                    vendor = 'Private (LAA MAC)'
                hosts[ip]['vendor'] = vendor

        return hosts

    def _fingerprint_host(self, ip, host, timeout):
        services = host.get('services') or []
        if not services:
            return ip, host
        fingerprints, suggested = fingerprint_services(ip, services, timeout=timeout)
        if fingerprints:
            host['service_fingerprints'] = fingerprints
            host['services'] = [format_service_label(item) for item in fingerprints]
        if suggested:
            host['suggested_modules'] = suggested
        return ip, host

    def _enrich_with_fingerprints(self, hosts, options):
        """Fingerprint open services and attach suggested KittySploit modules."""
        if not hosts:
            return hosts

        print_info("Fingerprinting open services and suggesting modules...")
        timeout = float(options.get('timeout', 1))
        workers = min(int(options.get('threads', 50)), max(len(hosts), 1), 24)

        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {
                executor.submit(self._fingerprint_host, ip, host, timeout): ip
                for ip, host in hosts.items()
                if host.get('services')
            }
            for future in as_completed(futures):
                ip, host = future.result()
                hosts[ip] = host

        return hosts
    
    def _arp_scan(self, network, options):
        """Perform ARP scan"""
        hosts = {}
        
        try:
            if platform.system() == "Windows":
                # Windows ARP scan
                result = subprocess.run(['arp', '-a'], capture_output=True, text=True, encoding='utf-8', errors='ignore')
                if result.returncode == 0:
                    for line in result.stdout.split('\n'):
                        line = line.strip()
                        # Skip empty lines, headers, and interface lines
                        if not line or 'Interface' in line or 'Adresse Internet' in line or 'Internet Address' in line or 'Type' in line:
                            continue
                        
                        # Try to match IP address pattern
                        # Format can be: "10.81.7.4             b4-00-16-0b-0f-c7     dynamique"
                        # or: "10.81.7.4 (192.168.1.1)     b4-00-16-0b-0f-c7     dynamique"
                        ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                        if ip_match:
                            try:
                                ip = ip_match.group(1)
                                # Extract MAC address (format: xx-xx-xx-xx-xx-xx or xx:xx:xx:xx:xx:xx)
                                mac_match = re.search(r'([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}', line)
                                mac = mac_match.group(0) if mac_match else 'Unknown'
                                
                                # Check if IP is in the target network
                                if ipaddress.ip_address(ip) in network:
                                    hosts[ip] = {
                                        'ip': ip,
                                        'mac': mac,
                                        'hostname': 'Unknown',
                                        'services': [],
                                        'method': 'ARP',
                                        'methods': ['ARP'],
                                    }
                            except Exception as e:
                                continue
            else:
                # Linux/Mac ARP scan
                result = subprocess.run(['arp', '-a'], capture_output=True, text=True)
                if result.returncode == 0:
                    for line in result.stdout.split('\n'):
                        if '(' in line and ')' in line:
                            try:
                                ip = line.split('(')[1].split(')')[0]
                                parts = line.split()
                                mac = parts[3] if len(parts) > 3 else 'Unknown'
                                hostname = parts[0] if len(parts) > 0 else 'Unknown'
                                if ipaddress.ip_address(ip) in network:
                                    hosts[ip] = {
                                        'ip': ip,
                                        'mac': mac,
                                        'hostname': hostname,
                                        'services': [],
                                        'method': 'ARP',
                                        'methods': ['ARP'],
                                    }
                            except:
                                continue
        except Exception as e:
            print_warning(f"ARP scan failed: {e}")
        
        return hosts
    
    def _ping_sweep(self, network, options):
        """Perform ICMP ping sweep"""
        hosts = {}
        
        def ping_host(ip):
            try:
                if platform.system() == "Windows":
                    result = subprocess.run(['ping', '-n', '1', '-w', str(options['timeout'] * 1000), str(ip)], 
                                          capture_output=True, text=True, timeout=options['timeout'] + 1)
                else:
                    result = subprocess.run(['ping', '-c', '1', '-W', str(options['timeout']), str(ip)], 
                                          capture_output=True, text=True, timeout=options['timeout'] + 1)
                
                if result.returncode == 0:
                    return str(ip)
            except:
                pass
            return None
        
        with ThreadPoolExecutor(max_workers=options['threads']) as executor:
            futures = {
                executor.submit(ping_host, str(ip)): ip for ip in self._scan_address_list(network)
            }
            
            for future in as_completed(futures):
                result = future.result()
                if result:
                    hosts[result] = {
                        'ip': result,
                        'mac': 'Unknown',
                        'hostname': 'Unknown',
                        'services': [],
                        'method': 'PING',
                        'methods': ['PING'],
                    }
        
        return hosts
    
    def _tcp_scan(self, network, options, targets=None):
        """Perform TCP port scan"""
        hosts = {}
        common_ports = [
            21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 445, 443, 993, 995, 3389, 5432, 5900, 8080,
        ]
        if targets is not None:
            ip_list = [ipaddress.ip_address(ip) for ip in targets if not self.skip_ipv4(ip)]
        else:
            ip_list = self._scan_address_list(network)
        
        def scan_host(ip):
            open_ports = []
            for port in common_ports:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(options['timeout'])
                    result = sock.connect_ex((str(ip), port))
                    if result == 0:
                        open_ports.append(port)
                    sock.close()
                except:
                    pass
            
            if open_ports:
                return str(ip), open_ports
            return None, []
        
        with ThreadPoolExecutor(max_workers=options['threads']) as executor:
            futures = {executor.submit(scan_host, ip): ip for ip in ip_list}

            for future in as_completed(futures):
                ip, ports = future.result()
                if ip:
                    hosts[ip] = {
                        'ip': ip,
                        'mac': 'Unknown',
                        'hostname': 'Unknown',
                        'services': [f"tcp/{port}" for port in ports],
                        'method': 'TCP',
                        'methods': ['TCP'],
                    }

        return hosts
    
    def _udp_scan(self, network, options, targets=None):
        """Perform UDP scan"""
        hosts = {}
        common_ports = [53, 67, 68, 69, 123, 135, 137, 138, 161, 162, 500, 514, 520, 631, 1434]
        
        def scan_host(ip):
            open_ports = []
            for port in common_ports:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sock.settimeout(options['timeout'])
                    sock.sendto(b'\x00', (str(ip), port))
                    sock.recvfrom(1024)
                    open_ports.append(port)
                except:
                    pass
                finally:
                    sock.close()
            
            if open_ports:
                return str(ip), open_ports
            return None, []
        
        if targets is not None:
            ip_list = [ipaddress.ip_address(ip) for ip in targets if not self.skip_ipv4(ip)]
        else:
            ip_list = self._scan_address_list(network)

        with ThreadPoolExecutor(max_workers=options['threads']) as executor:
            futures = {executor.submit(scan_host, ip): ip for ip in ip_list}

            for future in as_completed(futures):
                ip, ports = future.result()
                if ip:
                    hosts[ip] = {
                        'ip': ip,
                        'mac': 'Unknown',
                        'hostname': 'Unknown',
                        'services': [f"udp/{port}" for port in ports],
                        'method': 'UDP',
                        'methods': ['UDP'],
                    }

        return hosts
    
    def _netbios_scan(self, network, options, targets=None):
        """Perform NetBIOS scan"""
        hosts = {}
        
        def scan_host(ip):
            try:
                # Try to get NetBIOS name
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(options['timeout'])
                
                # NetBIOS name query
                query = b'\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01'
                sock.sendto(query, (str(ip), 137))
                
                response, addr = sock.recvfrom(1024)
                if response:
                    if len(response) > 56:
                        name_length = response[56]
                        if name_length > 0 and name_length < 16:
                            name = response[57:57+name_length].decode('ascii', errors='ignore')
                            return str(ip), name
            except:
                pass
            finally:
                sock.close()
            
            return None, None
        
        if targets is not None:
            ip_list = [ipaddress.ip_address(ip) for ip in targets if not self.skip_ipv4(ip)]
        else:
            ip_list = self._scan_address_list(network)

        with ThreadPoolExecutor(max_workers=options['threads']) as executor:
            futures = {executor.submit(scan_host, ip): ip for ip in ip_list}

            for future in as_completed(futures):
                ip, hostname = future.result()
                if ip:
                    hosts[ip] = {
                        'ip': ip,
                        'mac': 'Unknown',
                        'hostname': hostname or 'Unknown',
                        'services': ['netbios/137'],
                        'method': 'NetBIOS',
                        'methods': ['NetBIOS'],
                    }

        return hosts
    
    def _mdns_scan(self, network, options):
        """Perform mDNS/Bonjour scan"""
        hosts = {}
        
        try:
            # Try to discover mDNS services
            if platform.system() == "Windows":
                # Windows - use nslookup for mDNS
                result = subprocess.run(['nslookup', '-type=PTR', '_services._dns-sd._udp.local'], 
                                     capture_output=True, text=True, timeout=options['timeout'])
            else:
                # Linux/Mac - use avahi-browse or dns-sd
                result = subprocess.run(['avahi-browse', '-at'], capture_output=True, text=True, timeout=options['timeout'])
            
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if 'IPv4' in line or 'IPv6' in line:
                        parts = line.split()
                        for part in parts:
                            try:
                                ip = ipaddress.ip_address(part)
                                if ip in network:
                                    hosts[str(ip)] = {
                                        'ip': str(ip),
                                        'mac': 'Unknown',
                                        'hostname': 'mDNS Device',
                                        'services': ['mdns'],
                                        'method': 'mDNS'
                                    }
                            except:
                                continue
        except Exception as e:
            print_warning(f"mDNS scan failed: {e}")
        
        return hosts
    
    def _display_results(self, hosts, network):
        """Display discovery results"""
        if not hosts:
            print_warning("No hosts discovered")
            return
        
        print_success(f"Discovered {len(hosts)} hosts on {network}")
        print_info("=" * 100)

        for ip, info in sorted(hosts.items(), key=lambda x: ipaddress.ip_address(x[0])):
            vendor = info.get('vendor', 'Unknown')
            dtype = info.get('device_type', 'Unknown')
            hostname = info.get('hostname', 'Unknown')
            methods = self.format_method_tags(info)
            mac = info.get('mac', 'Unknown')

            print_info(
                f"{info['ip']}  type={dtype}  vendor={vendor}  "
                f"hostname={hostname}  methods={methods}"
            )
            if mac and mac != 'Unknown':
                print_info(f"  mac: {mac}")
            hint = info.get('device_hint')
            if hint:
                print_info(f"  hint: {hint}")

            if info.get('service_fingerprints'):
                services = ', '.join(format_service_label(item) for item in info['service_fingerprints'])
            else:
                services = ', '.join(str(s) for s in info.get('services') or [])
            if services:
                print_info(f"  services: {services}")

            suggested = info.get('suggested_modules') or []
            if suggested:
                print_info(f"  suggested_modules: {', '.join(suggested)}")
            print_info("")

        print_info("=" * 100)
        print_info(f"Total: {len(hosts)} hosts discovered")

        by_type: dict[str, int] = {}
        by_method: dict[str, int] = {}
        for info in hosts.values():
            dtype = info.get('device_type', 'Unknown')
            by_type[dtype] = by_type.get(dtype, 0) + 1
            for tag in self.method_tags(info):
                by_method[tag] = by_method.get(tag, 0) + 1

        print_info("By device type:")
        for dtype, count in sorted(by_type.items(), key=lambda item: (-item[1], item[0])):
            print_info(f"  {dtype}: {count}")

        print_info("By discovery method (a host may be counted in several methods):")
        for method, count in sorted(by_method.items(), key=lambda item: (-item[1], item[0])):
            print_info(f"  {method}: {count}")

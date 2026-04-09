"""
Port scanner module for network port scanning and service detection
"""

import asyncio
import logging
import socket
import time
from typing import Dict, List, Optional, Any, Tuple
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

import nmap
from scapy.all import IP, TCP, sr1

from utils.config import Config


@dataclass
class PortResult:
    """Data class for port scan results"""
    port: int
    state: str  # open, closed, filtered
    service: Optional[str]
    version: Optional[str]
    banner: Optional[str]


class PortScanner:
    """Advanced port scanner with service detection"""
    
    def __init__(self, config: Config):
        """Initialize the port scanner"""
        self.config = config
        self.logger = logging.getLogger(__name__)
        self.nm = nmap.PortScanner()
        self.executor = ThreadPoolExecutor(max_workers=config.max_scan_threads)
        
        # Common ports to scan
        self.common_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 993, 995,
            1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017
        ]
        
        # All ports for comprehensive scan
        self.all_ports = list(range(1, 65536))
    
    async def scan_ports(self, target: str, ports: Optional[List[int]] = None, scan_type: str = "tcp") -> List[int]:
        """Scan ports on target and return open ports"""
        if ports is None:
            ports = self.common_ports
        
        self.logger.info(f"Scanning {len(ports)} ports on {target}")
        
        try:
            if scan_type == "tcp":
                open_ports = await self._tcp_scan(target, ports)
            elif scan_type == "udp":
                open_ports = await self._udp_scan(target, ports)
            elif scan_type == "syn":
                open_ports = await self._syn_scan(target, ports)
            else:
                open_ports = await self._tcp_scan(target, ports)
            
            self.logger.info(f"Found {len(open_ports)} open ports on {target}")
            return sorted(open_ports)
            
        except Exception as e:
            self.logger.error(f"Error scanning ports on {target}: {str(e)}")
            return []
    
    async def scan_ports_detailed(self, target: str, ports: Optional[List[int]] = None) -> List[PortResult]:
        """Perform detailed port scan with service detection"""
        if ports is None:
            ports = self.common_ports
        
        self.logger.info(f"Performing detailed port scan on {target}")
        
        try:
            # Use nmap for detailed scanning
            nmap_args = f"-sS -sV -O --version-intensity 7 -p {','.join(map(str, ports))}"
            
            # Run nmap scan
            result = self.nm.scan(target, arguments=nmap_args)
            
            port_results = []
            
            if target in self.nm.all_hosts():
                host = self.nm[target]
                
                for protocol in host.all_protocols():
                    if protocol in ['tcp', 'udp']:
                        for port in host[protocol].keys():
                            port_info = host[protocol][port]
                            
                            port_result = PortResult(
                                port=port,
                                state=port_info['state'],
                                service=port_info.get('name'),
                                version=port_info.get('version'),
                                banner=port_info.get('banner')
                            )
                            port_results.append(port_result)
            
            self.logger.info(f"Detailed scan completed for {target}, found {len(port_results)} ports")
            return port_results
            
        except Exception as e:
            self.logger.error(f"Error in detailed port scan: {str(e)}")
            return []
    
    async def _tcp_scan(self, target: str, ports: List[int]) -> List[int]:
        """Perform TCP connect scan"""
        open_ports = []
        
        # Use ThreadPoolExecutor for concurrent scanning
        loop = asyncio.get_event_loop()
        
        # Create tasks for each port
        tasks = []
        for port in ports:
            task = loop.run_in_executor(self.executor, self._check_tcp_port, target, port)
            tasks.append(task)
        
        # Wait for all tasks to complete
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for i, result in enumerate(results):
            if isinstance(result, bool) and result:
                open_ports.append(ports[i])
        
        return open_ports
    
    async def _udp_scan(self, target: str, ports: List[int]) -> List[int]:
        """Perform UDP scan (limited to common UDP ports)"""
        open_ports = []
        
        # UDP scanning is much slower, so limit the number of ports
        udp_ports = [port for port in ports if port in [53, 123, 161, 162, 500, 514, 1900]]
        
        if not udp_ports:
            return []
        
        try:
            # Use nmap for UDP scanning (more reliable)
            nmap_args = f"-sU -p {','.join(map(str, udp_ports))}"
            result = self.nm.scan(target, arguments=nmap_args)
            
            if target in self.nm.all_hosts():
                host = self.nm[target]
                if 'udp' in host:
                    for port in host['udp'].keys():
                        if host['udp'][port]['state'] == 'open':
                            open_ports.append(port)
            
        except Exception as e:
            self.logger.error(f"Error in UDP scan: {str(e)}")
        
        return open_ports
    
    async def _syn_scan(self, target: str, ports: List[int]) -> List[int]:
        """Perform SYN scan using Scapy"""
        open_ports = []
        
        try:
            # Create SYN packets
            packets = []
            for port in ports:
                packet = IP(dst=target) / TCP(dport=port, flags="S")
                packets.append(packet)
            
            # Send packets and receive responses
            responses, unanswered = sr1(packets, timeout=2, verbose=0)
            
            if responses:
                for response in responses:
                    if response.haslayer(TCP):
                        tcp_layer = response.getlayer(TCP)
                        if tcp_layer.flags == 0x12:  # SYN-ACK
                            open_ports.append(tcp_layer.sport)
            
        except Exception as e:
            self.logger.error(f"Error in SYN scan: {str(e)}")
        
        return open_ports
    
    def _check_tcp_port(self, target: str, port: int) -> bool:
        """Check if a TCP port is open"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            result = sock.connect_ex((target, port))
            sock.close()
            return result == 0
        except:
            return False
    
    async def get_service_banner(self, target: str, port: int) -> Optional[str]:
        """Get service banner from a port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            # Some services send banner immediately
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            return banner if banner else None
            
        except Exception:
            return None
    
    async def detect_service_version(self, target: str, port: int) -> Optional[str]:
        """Detect service version using various techniques"""
        try:
            # Try to get banner first
            banner = await self.get_service_banner(target, port)
            if banner:
                return banner
            
            # Use nmap for version detection
            nmap_args = f"-sV --version-intensity 7 -p {port}"
            result = self.nm.scan(target, arguments=nmap_args)
            
            if target in self.nm.all_hosts():
                host = self.nm[target]
                for protocol in host.all_protocols():
                    if port in host[protocol]:
                        return host[protocol][port].get('version')
            
        except Exception as e:
            self.logger.debug(f"Error detecting service version: {str(e)}")
        
        return None
    
    async def scan_port_range(self, target: str, start_port: int, end_port: int) -> List[int]:
        """Scan a specific range of ports"""
        ports = list(range(start_port, end_port + 1))
        return await self.scan_ports(target, ports)
    
    async def quick_scan(self, target: str) -> List[int]:
        """Perform quick scan of common ports"""
        return await self.scan_ports(target, self.common_ports)
    
    async def comprehensive_scan(self, target: str) -> List[int]:
        """Perform comprehensive scan of all ports"""
        # Split into chunks to avoid overwhelming the target
        chunk_size = 1000
        all_open_ports = []
        
        for i in range(1, 65536, chunk_size):
            end_port = min(i + chunk_size - 1, 65535)
            ports = list(range(i, end_port + 1))
            open_ports = await self.scan_ports(target, ports)
            all_open_ports.extend(open_ports)
            
            # Add delay between chunks to be respectful
            await asyncio.sleep(0.1)
        
        return sorted(all_open_ports)
    
    async def scan_multiple_targets(self, targets: List[str], ports: Optional[List[int]] = None) -> Dict[str, List[int]]:
        """Scan multiple targets concurrently"""
        if ports is None:
            ports = self.common_ports
        
        self.logger.info(f"Scanning {len(targets)} targets")
        
        # Create tasks for each target
        tasks = []
        for target in targets:
            task = self.scan_ports(target, ports)
            tasks.append((target, task))
        
        # Wait for all scans to complete
        results = {}
        for target, task in tasks:
            try:
                open_ports = await task
                results[target] = open_ports
            except Exception as e:
                self.logger.error(f"Error scanning target {target}: {str(e)}")
                results[target] = []
        
        return results
    
    def get_port_info(self, port: int) -> Dict[str, Any]:
        """Get information about a specific port"""
        port_info = {
            "port": port,
            "common_service": None,
            "description": None,
            "security_risk": "low"
        }
        
        # Common port mappings
        port_services = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            111: "RPC",
            135: "RPC",
            139: "NetBIOS",
            143: "IMAP",
            443: "HTTPS",
            993: "IMAPS",
            995: "POP3S",
            1723: "PPTP",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            5900: "VNC",
            6379: "Redis",
            8080: "HTTP-Alt",
            8443: "HTTPS-Alt",
            9200: "Elasticsearch",
            27017: "MongoDB"
        }
        
        port_info["common_service"] = port_services.get(port)
        
        # Security risk assessment
        high_risk_ports = [21, 23, 25, 53, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379, 27017]
        medium_risk_ports = [22, 80, 110, 111, 143, 443, 993, 995, 1723, 8080, 8443, 9200]
        
        if port in high_risk_ports:
            port_info["security_risk"] = "high"
        elif port in medium_risk_ports:
            port_info["security_risk"] = "medium"
        
        return port_info

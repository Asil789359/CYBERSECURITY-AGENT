"""
Network scanner module for network-level vulnerability detection
"""

import asyncio
import logging
import socket
import subprocess
import time
from typing import Dict, List, Optional, Any
from dataclasses import dataclass

import aiohttp
import nmap
import requests
from scapy.all import ARP, Ether, IP, ICMP, TCP, UDP, srp, sr1

from utils.config import Config


@dataclass
class NetworkHost:
    """Data class for network host information"""
    ip: str
    mac: Optional[str]
    hostname: Optional[str]
    os: Optional[str]
    open_ports: List[int]
    services: Dict[int, str]
    vulnerabilities: List[str]


class NetworkScanner:
    """Network scanner for discovering and analyzing network hosts"""
    
    def __init__(self, config: Config):
        """Initialize the network scanner"""
        self.config = config
        self.logger = logging.getLogger(__name__)
        self.nm = nmap.PortScanner()
    
    async def scan_network_vulnerabilities(self, target: str) -> List[Dict[str, Any]]:
        """Scan for network-level vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check for various network vulnerabilities
            vulns = await asyncio.gather(
                self._check_arp_spoofing(target),
                self._check_dns_amplification(target),
                self._check_smtp_relay(target),
                self._check_snmp_default(target),
                self._check_rdp_vulnerabilities(target),
                self._check_smb_vulnerabilities(target),
                self._check_misconfigured_dns(target)
            )
            
            for vuln_list in vulns:
                vulnerabilities.extend(vuln_list)
                
        except Exception as e:
            self.logger.error(f"Error scanning network vulnerabilities: {str(e)}")
        
        return vulnerabilities
    
    async def discover_network_hosts(self, network_range: str) -> List[NetworkHost]:
        """Discover hosts in a network range"""
        hosts = []
        
        try:
            # ARP scan for local network
            if self._is_local_network(network_range):
                hosts = await self._arp_scan(network_range)
            else:
                hosts = await self._ping_scan(network_range)
            
            # Get detailed information for each host
            detailed_hosts = []
            for host in hosts:
                detailed_host = await self._get_host_details(host.ip)
                detailed_hosts.append(detailed_host)
            
            return detailed_hosts
            
        except Exception as e:
            self.logger.error(f"Error discovering network hosts: {str(e)}")
            return []
    
    async def _arp_scan(self, network_range: str) -> List[NetworkHost]:
        """Perform ARP scan to discover hosts"""
        hosts = []
        
        try:
            # Create ARP request packet
            arp = ARP(pdst=network_range)
            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = ether/arp
            
            # Send packets and receive responses
            result = srp(packet, timeout=3, verbose=0)[0]
            
            for sent, received in result:
                host = NetworkHost(
                    ip=received.psrc,
                    mac=received.hwsrc,
                    hostname=None,
                    os=None,
                    open_ports=[],
                    services={},
                    vulnerabilities=[]
                )
                hosts.append(host)
                
        except Exception as e:
            self.logger.error(f"Error in ARP scan: {str(e)}")
        
        return hosts
    
    async def _ping_scan(self, network_range: str) -> List[NetworkHost]:
        """Perform ping scan to discover hosts"""
        hosts = []
        
        try:
            # Use nmap for ping scan
            result = self.nm.scan(hosts=network_range, arguments="-sn")
            
            for host in self.nm.all_hosts():
                if self.nm[host].state() == "up":
                    host_info = NetworkHost(
                        ip=host,
                        mac=None,
                        hostname=None,
                        os=None,
                        open_ports=[],
                        services={},
                        vulnerabilities=[]
                    )
                    hosts.append(host_info)
                    
        except Exception as e:
            self.logger.error(f"Error in ping scan: {str(e)}")
        
        return hosts
    
    async def _get_host_details(self, ip: str) -> NetworkHost:
        """Get detailed information about a host"""
        try:
            # Port scan
            port_result = self.nm.scan(ip, arguments="-sS -O")
            
            open_ports = []
            services = {}
            
            if ip in self.nm.all_hosts():
                for protocol in self.nm[ip].all_protocols():
                    ports = self.nm[ip][protocol].keys()
                    for port in ports:
                        if self.nm[ip][protocol][port]['state'] == 'open':
                            open_ports.append(port)
                            services[port] = self.nm[ip][protocol][port]['name']
            
            # OS detection
            os_info = None
            if ip in self.nm.all_hosts() and 'osmatch' in self.nm[ip]:
                os_matches = self.nm[ip]['osmatch']
                if os_matches:
                    os_info = os_matches[0]['name']
            
            # Hostname resolution
            hostname = None
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except:
                pass
            
            return NetworkHost(
                ip=ip,
                mac=None,
                hostname=hostname,
                os=os_info,
                open_ports=open_ports,
                services=services,
                vulnerabilities=[]
            )
            
        except Exception as e:
            self.logger.error(f"Error getting host details for {ip}: {str(e)}")
            return NetworkHost(
                ip=ip,
                mac=None,
                hostname=None,
                os=None,
                open_ports=[],
                services={},
                vulnerabilities=[]
            )
    
    async def _check_arp_spoofing(self, target: str) -> List[Dict[str, Any]]:
        """Check for ARP spoofing vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check if target responds to ARP requests for other IPs
            # This indicates potential ARP spoofing capability
            
            test_ips = ["192.168.1.1", "192.168.1.254"]  # Common gateway IPs
            
            for test_ip in test_ips:
                arp = ARP(pdst=test_ip, pdst=target)
                ether = Ether(dst="ff:ff:ff:ff:ff:ff")
                packet = ether/arp
                
                result = srp(packet, timeout=2, verbose=0)[0]
                
                if result:
                    vulnerabilities.append({
                        "id": f"arp_spoof_{target}",
                        "name": "ARP Spoofing Vulnerability",
                        "description": f"Target {target} responds to ARP requests for other IPs",
                        "severity": "medium",
                        "cvss_score": 5.3,
                        "protocol": "arp"
                    })
                    break
                    
        except Exception as e:
            self.logger.debug(f"Error checking ARP spoofing: {str(e)}")
        
        return vulnerabilities
    
    async def _check_dns_amplification(self, target: str) -> List[Dict[str, Any]]:
        """Check for DNS amplification vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check if DNS server allows recursive queries from external sources
            import dns.resolver
            
            resolver = dns.resolver.Resolver()
            resolver.nameservers = [target]
            resolver.timeout = 5
            
            # Try to resolve an external domain
            try:
                answers = resolver.resolve("google.com", "A")
                if answers:
                    vulnerabilities.append({
                        "id": f"dns_amplification_{target}",
                        "name": "DNS Amplification Vulnerability",
                        "description": f"DNS server {target} allows recursive queries from external sources",
                        "severity": "high",
                        "cvss_score": 7.5,
                        "protocol": "dns"
                    })
            except:
                pass
                
        except Exception as e:
            self.logger.debug(f"Error checking DNS amplification: {str(e)}")
        
        return vulnerabilities
    
    async def _check_smtp_relay(self, target: str) -> List[Dict[str, Any]]:
        """Check for SMTP open relay vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check if SMTP server allows open relay
            import smtplib
            
            server = smtplib.SMTP(target, 25, timeout=10)
            
            # Try to send email to external domain
            try:
                server.mail("test@example.com")
                server.rcpt("external@gmail.com")
                
                vulnerabilities.append({
                    "id": f"smtp_relay_{target}",
                    "name": "SMTP Open Relay",
                    "description": f"SMTP server {target} allows open relay",
                    "severity": "high",
                    "cvss_score": 7.5,
                    "protocol": "smtp"
                })
                
            except smtplib.SMTPRecipientsRefused:
                # Server properly rejects external recipients
                pass
            finally:
                server.quit()
                
        except Exception as e:
            self.logger.debug(f"Error checking SMTP relay: {str(e)}")
        
        return vulnerabilities
    
    async def _check_snmp_default(self, target: str) -> List[Dict[str, Any]]:
        """Check for SNMP default community strings"""
        vulnerabilities = []
        
        try:
            from pysnmp.hlapi import getCmd, SnmpEngine, CommunityData, UdpTransportTarget, ContextData, ObjectType, ObjectIdentity
            
            # Common default community strings
            communities = ["public", "private", "admin", "cisco", "password"]
            
            for community in communities:
                try:
                    iterator = getCmd(SnmpEngine(),
                                    CommunityData(community),
                                    UdpTransportTarget((target, 161)),
                                    ContextData(),
                                    ObjectType(ObjectIdentity('1.3.6.1.2.1.1.1.0')))  # sysDescr
                    
                    error_indication, error_status, error_index, var_binds = next(iterator)
                    
                    if error_indication is None and error_status == 0:
                        vulnerabilities.append({
                            "id": f"snmp_default_{target}_{community}",
                            "name": "SNMP Default Community String",
                            "description": f"SNMP server {target} uses default community string: {community}",
                            "severity": "medium",
                            "cvss_score": 5.3,
                            "protocol": "snmp"
                        })
                        break
                        
                except:
                    continue
                    
        except Exception as e:
            self.logger.debug(f"Error checking SNMP default: {str(e)}")
        
        return vulnerabilities
    
    async def _check_rdp_vulnerabilities(self, target: str) -> List[Dict[str, Any]]:
        """Check for RDP vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check if RDP port 3389 is open
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            
            result = sock.connect_ex((target, 3389))
            sock.close()
            
            if result == 0:
                # Check for BlueKeep vulnerability (CVE-2019-0708)
                try:
                    # Send RDP connection request
                    rdp_packet = self._create_rdp_handshake()
                    
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(5)
                    sock.connect((target, 3389))
                    sock.send(rdp_packet)
                    
                    response = sock.recv(1024)
                    sock.close()
                    
                    # Analyze response for vulnerability indicators
                    if self._is_vulnerable_rdp(response):
                        vulnerabilities.append({
                            "id": f"rdp_bluekeep_{target}",
                            "name": "RDP BlueKeep Vulnerability",
                            "description": f"RDP server {target} may be vulnerable to BlueKeep (CVE-2019-0708)",
                            "severity": "critical",
                            "cvss_score": 9.8,
                            "protocol": "rdp"
                        })
                    else:
                        vulnerabilities.append({
                            "id": f"rdp_exposed_{target}",
                            "name": "RDP Service Exposed",
                            "description": f"RDP service exposed on {target}",
                            "severity": "medium",
                            "cvss_score": 5.3,
                            "protocol": "rdp"
                        })
                        
                except:
                    # RDP port is open but connection failed
                    vulnerabilities.append({
                        "id": f"rdp_exposed_{target}",
                        "name": "RDP Service Exposed",
                        "description": f"RDP service exposed on {target}",
                        "severity": "medium",
                        "cvss_score": 5.3,
                        "protocol": "rdp"
                    })
                    
        except Exception as e:
            self.logger.debug(f"Error checking RDP vulnerabilities: {str(e)}")
        
        return vulnerabilities
    
    async def _check_smb_vulnerabilities(self, target: str) -> List[Dict[str, Any]]:
        """Check for SMB vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check SMB ports
            smb_ports = [445, 139]
            
            for port in smb_ports:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(5)
                
                result = sock.connect_ex((target, port))
                sock.close()
                
                if result == 0:
                    # Check for EternalBlue vulnerability (CVE-2017-0144)
                    if await self._check_eternalblue(target, port):
                        vulnerabilities.append({
                            "id": f"smb_eternalblue_{target}_{port}",
                            "name": "SMB EternalBlue Vulnerability",
                            "description": f"SMB service on {target}:{port} may be vulnerable to EternalBlue",
                            "severity": "critical",
                            "cvss_score": 9.8,
                            "protocol": "smb"
                        })
                    else:
                        vulnerabilities.append({
                            "id": f"smb_exposed_{target}_{port}",
                            "name": "SMB Service Exposed",
                            "description": f"SMB service exposed on {target}:{port}",
                            "severity": "medium",
                            "cvss_score": 5.3,
                            "protocol": "smb"
                        })
                        
        except Exception as e:
            self.logger.debug(f"Error checking SMB vulnerabilities: {str(e)}")
        
        return vulnerabilities
    
    async def _check_misconfigured_dns(self, target: str) -> List[Dict[str, Any]]:
        """Check for misconfigured DNS"""
        vulnerabilities = []
        
        try:
            import dns.resolver
            
            # Check for zone transfer vulnerability
            try:
                ns_records = dns.resolver.resolve(target, 'NS')
                for ns in ns_records:
                    try:
                        zone = dns.zone.from_xfr(dns.query.xfr(str(ns), target))
                        if zone:
                            vulnerabilities.append({
                                "id": f"dns_zonetransfer_{target}",
                                "name": "DNS Zone Transfer Vulnerability",
                                "description": f"DNS server {ns} allows zone transfer for {target}",
                                "severity": "high",
                                "cvss_score": 7.5,
                                "protocol": "dns"
                            })
                            break
                    except:
                        continue
            except:
                pass
                
        except Exception as e:
            self.logger.debug(f"Error checking DNS misconfiguration: {str(e)}")
        
        return vulnerabilities
    
    def _is_local_network(self, network_range: str) -> bool:
        """Check if network range is local"""
        try:
            import ipaddress
            network = ipaddress.ip_network(network_range, strict=False)
            
            # Check if it's a private network
            return network.is_private
        except:
            return False
    
    def _create_rdp_handshake(self) -> bytes:
        """Create RDP handshake packet"""
        # Simplified RDP handshake packet
        # In real implementation, this would be a proper RDP protocol handshake
        return b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00"
    
    def _is_vulnerable_rdp(self, response: bytes) -> bool:
        """Check if RDP response indicates vulnerability"""
        # Simplified vulnerability check
        # In real implementation, this would analyze RDP protocol response
        return len(response) > 0 and b"MS_T120" in response
    
    async def _check_eternalblue(self, target: str, port: int) -> bool:
        """Check for EternalBlue vulnerability"""
        try:
            # Simplified EternalBlue check
            # In real implementation, this would use proper SMB protocol checks
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            # Send SMB negotiation request
            smb_negotiate = b"\x00\x00\x00\x85\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x53\xc8"
            sock.send(smb_negotiate)
            
            response = sock.recv(1024)
            sock.close()
            
            # Check response for vulnerability indicators
            return len(response) > 0 and b"SMB" in response
            
        except:
            return False

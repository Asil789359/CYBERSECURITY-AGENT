"""
Vulnerability scanning engine - core component for automated vulnerability detection
"""

import asyncio
import logging
import socket
import subprocess
import time
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor, as_completed

import aiohttp
import nmap
import requests
from scapy.all import ARP, Ether, srp

from .network_scanner import NetworkScanner
from .web_scanner import WebScanner
from .port_scanner import PortScanner
from .service_scanner import ServiceScanner
from .vulnerability_db import VulnerabilityDatabase
from utils.config import Config


@dataclass
class Vulnerability:
    """Data class for vulnerability information"""
    id: str
    name: str
    description: str
    severity: str  # critical, high, medium, low, info
    cvss_score: Optional[float]
    cve_id: Optional[str]
    port: Optional[int]
    service: Optional[str]
    protocol: Optional[str]
    payload: Optional[str]
    exploit_available: bool
    references: List[str]
    discovered_at: str


@dataclass
class ScanResult:
    """Data class for scan results"""
    target: str
    scan_id: str
    vulnerabilities: List[Vulnerability]
    open_ports: List[int]
    services: Dict[int, str]
    os_info: Optional[Dict[str, str]]
    scan_duration: float
    timestamp: str


class VulnerabilityScanner:
    """Main vulnerability scanning engine"""
    
    def __init__(self, config: Config):
        """Initialize the vulnerability scanner"""
        self.config = config
        self.logger = logging.getLogger(__name__)
        
        # Initialize sub-scanners
        self.network_scanner = NetworkScanner(config)
        self.web_scanner = WebScanner(config)
        self.port_scanner = PortScanner(config)
        self.service_scanner = ServiceScanner(config)
        self.vuln_db = VulnerabilityDatabase(config)
        
        # Thread pool for concurrent operations
        self.executor = ThreadPoolExecutor(max_workers=config.max_scan_threads)
        
        # Session for HTTP requests
        self.session = None
    
    async def __aenter__(self):
        """Async context manager entry"""
        self.session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self.config.scan_timeout)
        )
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit"""
        if self.session:
            await self.session.close()
    
    async def reconnaissance(self, target: str) -> Dict[str, Any]:
        """Perform initial reconnaissance on target"""
        self.logger.info(f"Starting reconnaissance on {target}")
        
        recon_data = {
            "target": target,
            "timestamp": time.time(),
            "hostname_resolution": await self._resolve_hostname(target),
            "geo_location": await self._get_geo_location(target),
            "whois_info": await self._get_whois_info(target),
            "dns_records": await self._get_dns_records(target),
            "subdomains": await self._discover_subdomains(target),
            "technologies": await self._detect_technologies(target)
        }
        
        self.logger.info(f"Reconnaissance completed for {target}")
        return recon_data
    
    async def scan_vulnerabilities(self, target: str, comprehensive: bool = False) -> ScanResult:
        """Perform comprehensive vulnerability scan"""
        start_time = time.time()
        scan_id = f"scan_{int(start_time)}_{hash(target) % 10000}"
        
        self.logger.info(f"Starting vulnerability scan {scan_id} on {target}")
        
        try:
            # Port scanning
            open_ports = await self.port_scanner.scan_ports(target)
            self.logger.info(f"Found {len(open_ports)} open ports on {target}")
            
            # Service detection
            services = await self.service_scanner.detect_services(target, open_ports)
            
            # OS fingerprinting
            os_info = await self._detect_os(target)
            
            # Vulnerability scanning
            vulnerabilities = []
            
            # Scan each open port for vulnerabilities
            for port in open_ports:
                port_vulns = await self._scan_port_vulnerabilities(target, port, services.get(port))
                vulnerabilities.extend(port_vulns)
            
            # Web application scanning if web ports are open
            web_ports = [80, 443, 8080, 8443]
            if any(port in open_ports for port in web_ports):
                web_vulns = await self.web_scanner.scan_web_application(target)
                vulnerabilities.extend(web_vulns)
            
            # Network-level vulnerabilities
            network_vulns = await self.network_scanner.scan_network_vulnerabilities(target)
            vulnerabilities.extend(network_vulns)
            
            # Remove duplicates and prioritize
            vulnerabilities = self._deduplicate_vulnerabilities(vulnerabilities)
            vulnerabilities = self._prioritize_vulnerabilities(vulnerabilities)
            
            scan_duration = time.time() - start_time
            
            result = ScanResult(
                target=target,
                scan_id=scan_id,
                vulnerabilities=vulnerabilities,
                open_ports=open_ports,
                services=services,
                os_info=os_info,
                scan_duration=scan_duration,
                timestamp=time.time()
            )
            
            self.logger.info(f"Scan {scan_id} completed in {scan_duration:.2f}s, found {len(vulnerabilities)} vulnerabilities")
            return result
            
        except Exception as e:
            self.logger.error(f"Error during vulnerability scan of {target}: {str(e)}")
            raise
    
    async def _scan_port_vulnerabilities(self, target: str, port: int, service: Optional[str]) -> List[Vulnerability]:
        """Scan specific port for vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Get vulnerability patterns for this service
            vuln_patterns = await self.vuln_db.get_vulnerabilities_for_service(service)
            
            # Test each vulnerability pattern
            for pattern in vuln_patterns:
                if await self._test_vulnerability_pattern(target, port, pattern):
                    vuln = Vulnerability(
                        id=f"vuln_{port}_{pattern['id']}",
                        name=pattern['name'],
                        description=pattern['description'],
                        severity=pattern['severity'],
                        cvss_score=pattern.get('cvss_score'),
                        cve_id=pattern.get('cve_id'),
                        port=port,
                        service=service,
                        protocol=pattern.get('protocol', 'tcp'),
                        payload=pattern.get('payload'),
                        exploit_available=pattern.get('exploit_available', False),
                        references=pattern.get('references', []),
                        discovered_at=time.time()
                    )
                    vulnerabilities.append(vuln)
            
            # Service-specific vulnerability checks
            if service:
                service_vulns = await self._check_service_vulnerabilities(target, port, service)
                vulnerabilities.extend(service_vulns)
                
        except Exception as e:
            self.logger.warning(f"Error scanning port {port} on {target}: {str(e)}")
        
        return vulnerabilities
    
    async def _test_vulnerability_pattern(self, target: str, port: int, pattern: Dict[str, Any]) -> bool:
        """Test if a vulnerability pattern exists on target"""
        try:
            # Implement pattern testing logic based on vulnerability type
            vuln_type = pattern.get('type')
            
            if vuln_type == 'version_check':
                return await self._check_service_version(target, port, pattern)
            elif vuln_type == 'banner_check':
                return await self._check_service_banner(target, port, pattern)
            elif vuln_type == 'protocol_check':
                return await self._check_protocol_vulnerability(target, port, pattern)
            else:
                return False
                
        except Exception as e:
            self.logger.debug(f"Error testing vulnerability pattern: {str(e)}")
            return False
    
    async def _check_service_version(self, target: str, port: int, pattern: Dict[str, Any]) -> bool:
        """Check if service version is vulnerable"""
        try:
            # Get service banner
            banner = await self._get_service_banner(target, port)
            if not banner:
                return False
            
            # Check if version matches vulnerable pattern
            vulnerable_versions = pattern.get('vulnerable_versions', [])
            for vuln_version in vulnerable_versions:
                if vuln_version.lower() in banner.lower():
                    return True
            
            return False
            
        except Exception:
            return False
    
    async def _check_service_banner(self, target: str, port: int, pattern: Dict[str, Any]) -> bool:
        """Check service banner for vulnerability indicators"""
        try:
            banner = await self._get_service_banner(target, port)
            if not banner:
                return False
            
            # Check for vulnerable patterns in banner
            vulnerable_patterns = pattern.get('banner_patterns', [])
            for vuln_pattern in vulnerable_patterns:
                if vuln_pattern.lower() in banner.lower():
                    return True
            
            return False
            
        except Exception:
            return False
    
    async def _check_protocol_vulnerability(self, target: str, port: int, pattern: Dict[str, Any]) -> bool:
        """Check for protocol-level vulnerabilities"""
        try:
            # Implement protocol-specific vulnerability checks
            protocol = pattern.get('protocol', 'tcp')
            
            if protocol == 'ssh':
                return await self._check_ssh_vulnerabilities(target, port, pattern)
            elif protocol == 'ftp':
                return await self._check_ftp_vulnerabilities(target, port, pattern)
            elif protocol == 'http':
                return await self._check_http_vulnerabilities(target, port, pattern)
            else:
                return False
                
        except Exception:
            return False
    
    async def _get_service_banner(self, target: str, port: int) -> Optional[str]:
        """Get service banner from target port"""
        try:
            # Connect to service and read banner
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            # Some services send banner immediately
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            return banner if banner else None
            
        except Exception:
            return None
    
    async def _resolve_hostname(self, target: str) -> Dict[str, Any]:
        """Resolve hostname to IP addresses"""
        try:
            result = socket.getaddrinfo(target, None)
            ips = list(set([addr[4][0] for addr in result]))
            return {
                "hostname": target,
                "ip_addresses": ips,
                "resolved": True
            }
        except Exception as e:
            return {
                "hostname": target,
                "ip_addresses": [],
                "resolved": False,
                "error": str(e)
            }
    
    async def _get_geo_location(self, target: str) -> Optional[Dict[str, Any]]:
        """Get geographical location of target IP"""
        try:
            # Use IP geolocation API
            async with self.session.get(f"http://ip-api.com/json/{target}") as response:
                if response.status == 200:
                    data = await response.json()
                    return {
                        "country": data.get("country"),
                        "region": data.get("regionName"),
                        "city": data.get("city"),
                        "lat": data.get("lat"),
                        "lon": data.get("lon"),
                        "isp": data.get("isp")
                    }
        except Exception as e:
            self.logger.debug(f"Error getting geo location: {str(e)}")
        return None
    
    async def _get_whois_info(self, target: str) -> Optional[Dict[str, Any]]:
        """Get WHOIS information for target"""
        try:
            # Use python-whois library
            import whois
            w = whois.whois(target)
            return {
                "registrar": w.get("registrar"),
                "creation_date": w.get("creation_date"),
                "expiration_date": w.get("expiration_date"),
                "name_servers": w.get("name_servers"),
                "country": w.get("country")
            }
        except Exception as e:
            self.logger.debug(f"Error getting WHOIS info: {str(e)}")
        return None
    
    async def _get_dns_records(self, target: str) -> Dict[str, List[str]]:
        """Get DNS records for target"""
        records = {
            "A": [],
            "AAAA": [],
            "MX": [],
            "NS": [],
            "TXT": [],
            "CNAME": []
        }
        
        try:
            import dns.resolver
            
            for record_type in records.keys():
                try:
                    answers = dns.resolver.resolve(target, record_type)
                    records[record_type] = [str(rdata) for rdata in answers]
                except:
                    continue
                    
        except Exception as e:
            self.logger.debug(f"Error getting DNS records: {str(e)}")
        
        return records
    
    async def _discover_subdomains(self, target: str) -> List[str]:
        """Discover subdomains using various techniques"""
        subdomains = set()
        
        try:
            # DNS enumeration
            common_subdomains = [
                "www", "mail", "ftp", "admin", "api", "dev", "test", "staging",
                "blog", "shop", "secure", "vpn", "remote", "portal", "dashboard"
            ]
            
            for subdomain in common_subdomains:
                subdomain_target = f"{subdomain}.{target}"
                try:
                    socket.gethostbyname(subdomain_target)
                    subdomains.add(subdomain_target)
                except:
                    continue
                    
        except Exception as e:
            self.logger.debug(f"Error discovering subdomains: {str(e)}")
        
        return list(subdomains)
    
    async def _detect_technologies(self, target: str) -> List[Dict[str, str]]:
        """Detect web technologies used by target"""
        technologies = []
        
        try:
            # Check HTTP headers for technology indicators
            async with self.session.get(f"http://{target}", ssl=False) as response:
                headers = response.headers
                
                # Check common technology headers
                tech_indicators = {
                    "server": "Web Server",
                    "x-powered-by": "Framework",
                    "x-generator": "Generator",
                    "x-drupal-cache": "Drupal",
                    "x-joomla": "Joomla",
                    "x-wordpress": "WordPress",
                    "x-magento-cache": "Magento"
                }
                
                for header, tech in tech_indicators.items():
                    if header in headers:
                        technologies.append({
                            "type": tech,
                            "version": headers[header],
                            "source": "header"
                        })
                        
        except Exception as e:
            self.logger.debug(f"Error detecting technologies: {str(e)}")
        
        return technologies
    
    async def _detect_os(self, target: str) -> Optional[Dict[str, str]]:
        """Detect operating system using various techniques"""
        try:
            # Use nmap for OS detection
            nm = nmap.PortScanner()
            
            # Perform OS detection
            result = nm.scan(target, arguments="-O")
            
            if target in result['scan']:
                host_result = result['scan'][target]
                if 'osmatch' in host_result and host_result['osmatch']:
                    os_match = host_result['osmatch'][0]
                    return {
                        "name": os_match['name'],
                        "accuracy": str(os_match['accuracy']),
                        "line": os_match['line'],
                        "osclass": host_result.get('osclass', [])
                    }
                    
        except Exception as e:
            self.logger.debug(f"Error detecting OS: {str(e)}")
        
        return None
    
    async def _check_service_vulnerabilities(self, target: str, port: int, service: str) -> List[Vulnerability]:
        """Check service-specific vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Service-specific vulnerability checks
            if 'ssh' in service.lower():
                vulns = await self._check_ssh_vulnerabilities(target, port, {})
                vulnerabilities.extend(vulns)
            elif 'ftp' in service.lower():
                vulns = await self._check_ftp_vulnerabilities(target, port, {})
                vulnerabilities.extend(vulns)
            elif 'http' in service.lower():
                vulns = await self._check_http_vulnerabilities(target, port, {})
                vulnerabilities.extend(vulns)
                
        except Exception as e:
            self.logger.debug(f"Error checking service vulnerabilities: {str(e)}")
        
        return vulnerabilities
    
    async def _check_ssh_vulnerabilities(self, target: str, port: int, pattern: Dict[str, Any]) -> List[Vulnerability]:
        """Check SSH-specific vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check for weak SSH configurations
            banner = await self._get_service_banner(target, port)
            if banner:
                # Check for vulnerable SSH versions
                vulnerable_versions = ["OpenSSH_7.4", "OpenSSH_6.6", "OpenSSH_5.3"]
                for vuln_version in vulnerable_versions:
                    if vuln_version in banner:
                        vuln = Vulnerability(
                            id=f"ssh_version_{port}",
                            name="Vulnerable SSH Version",
                            description=f"SSH server running vulnerable version: {vuln_version}",
                            severity="high",
                            cvss_score=7.5,
                            cve_id=None,
                            port=port,
                            service="ssh",
                            protocol="tcp",
                            payload=None,
                            exploit_available=True,
                            references=[],
                            discovered_at=time.time()
                        )
                        vulnerabilities.append(vuln)
                        break
                        
        except Exception as e:
            self.logger.debug(f"Error checking SSH vulnerabilities: {str(e)}")
        
        return vulnerabilities
    
    async def _check_ftp_vulnerabilities(self, target: str, port: int, pattern: Dict[str, Any]) -> List[Vulnerability]:
        """Check FTP-specific vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check for anonymous FTP access
            banner = await self._get_service_banner(target, port)
            if banner and "anonymous" in banner.lower():
                vuln = Vulnerability(
                    id=f"ftp_anonymous_{port}",
                    name="Anonymous FTP Access",
                    description="FTP server allows anonymous access",
                    severity="medium",
                    cvss_score=5.3,
                    cve_id=None,
                    port=port,
                    service="ftp",
                    protocol="tcp",
                    payload=None,
                    exploit_available=False,
                    references=[],
                    discovered_at=time.time()
                )
                vulnerabilities.append(vuln)
                
        except Exception as e:
            self.logger.debug(f"Error checking FTP vulnerabilities: {str(e)}")
        
        return vulnerabilities
    
    async def _check_http_vulnerabilities(self, target: str, port: int, pattern: Dict[str, Any]) -> List[Vulnerability]:
        """Check HTTP-specific vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check for common HTTP vulnerabilities
            url = f"http://{target}:{port}"
            
            async with self.session.get(url, ssl=False) as response:
                headers = response.headers
                
                # Check for missing security headers
                security_headers = [
                    "X-Frame-Options",
                    "X-Content-Type-Options", 
                    "X-XSS-Protection",
                    "Strict-Transport-Security",
                    "Content-Security-Policy"
                ]
                
                missing_headers = [header for header in security_headers if header not in headers]
                
                if missing_headers:
                    vuln = Vulnerability(
                        id=f"http_headers_{port}",
                        name="Missing Security Headers",
                        description=f"Missing security headers: {', '.join(missing_headers)}",
                        severity="low",
                        cvss_score=3.7,
                        cve_id=None,
                        port=port,
                        service="http",
                        protocol="tcp",
                        payload=None,
                        exploit_available=False,
                        references=[],
                        discovered_at=time.time()
                    )
                    vulnerabilities.append(vuln)
                    
        except Exception as e:
            self.logger.debug(f"Error checking HTTP vulnerabilities: {str(e)}")
        
        return vulnerabilities
    
    def _deduplicate_vulnerabilities(self, vulnerabilities: List[Vulnerability]) -> List[Vulnerability]:
        """Remove duplicate vulnerabilities"""
        seen = set()
        unique_vulns = []
        
        for vuln in vulnerabilities:
            # Create unique key based on name, port, and service
            key = (vuln.name, vuln.port, vuln.service)
            if key not in seen:
                seen.add(key)
                unique_vulns.append(vuln)
        
        return unique_vulns
    
    def _prioritize_vulnerabilities(self, vulnerabilities: List[Vulnerability]) -> List[Vulnerability]:
        """Prioritize vulnerabilities by severity and CVSS score"""
        # Sort by severity (critical > high > medium > low > info) and CVSS score
        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
        
        return sorted(
            vulnerabilities,
            key=lambda v: (severity_order.get(v.severity, 5), -(v.cvss_score or 0))
        )
    
    async def compare_results(self, previous_results: Dict[str, Any], current_results: Dict[str, Any]) -> Dict[str, Any]:
        """Compare previous and current scan results"""
        comparison = {
            "new_vulnerabilities": [],
            "fixed_vulnerabilities": [],
            "persistent_vulnerabilities": [],
            "severity_changes": [],
            "port_changes": {
                "new_ports": [],
                "closed_ports": []
            }
        }
        
        try:
            # Compare vulnerabilities
            prev_vulns = {v.id: v for v in previous_results.get("vulnerabilities", [])}
            curr_vulns = {v.id: v for v in current_results.get("vulnerabilities", [])}
            
            # New vulnerabilities
            for vuln_id, vuln in curr_vulns.items():
                if vuln_id not in prev_vulns:
                    comparison["new_vulnerabilities"].append(vuln)
                else:
                    # Check for severity changes
                    prev_vuln = prev_vulns[vuln_id]
                    if prev_vuln.severity != vuln.severity:
                        comparison["severity_changes"].append({
                            "vulnerability_id": vuln_id,
                            "previous_severity": prev_vuln.severity,
                            "current_severity": vuln.severity
                        })
                    comparison["persistent_vulnerabilities"].append(vuln)
            
            # Fixed vulnerabilities
            for vuln_id, vuln in prev_vulns.items():
                if vuln_id not in curr_vulns:
                    comparison["fixed_vulnerabilities"].append(vuln)
            
            # Compare open ports
            prev_ports = set(previous_results.get("open_ports", []))
            curr_ports = set(current_results.get("open_ports", []))
            
            comparison["port_changes"]["new_ports"] = list(curr_ports - prev_ports)
            comparison["port_changes"]["closed_ports"] = list(prev_ports - curr_ports)
            
        except Exception as e:
            self.logger.error(f"Error comparing scan results: {str(e)}")
        
        return comparison

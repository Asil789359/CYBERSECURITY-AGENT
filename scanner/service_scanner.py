"""
Service scanner module for service detection and fingerprinting
"""

import asyncio
import logging
import re
import socket
import ssl
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass

import aiohttp
import requests

from utils.config import Config


@dataclass
class ServiceInfo:
    """Data class for service information"""
    port: int
    protocol: str
    name: str
    version: Optional[str]
    banner: Optional[str]
    details: Dict[str, Any]
    vulnerabilities: List[str]


class ServiceScanner:
    """Service scanner for detailed service detection and fingerprinting"""
    
    def __init__(self, config: Config):
        """Initialize the service scanner"""
        self.config = config
        self.logger = logging.getLogger(__name__)
        self.session = None
        
        # Service signatures for fingerprinting
        self.service_signatures = {
            'ssh': [
                r'SSH-\d+\.\d+-(.+)',
                r'OpenSSH[_\s]+(\d+\.\d+)',
                r'Dropbear SSH ([\d\.]+)'
            ],
            'ftp': [
                r'220 (.+) FTP',
                r'FileZilla Server version (\d+\.\d+\.\d+)',
                r'vsftpd (\d+\.\d+\.\d+)'
            ],
            'http': [
                r'Server:\s*(.+)',
                r'X-Powered-By:\s*(.+)',
                r'Apache/(\d+\.\d+\.\d+)',
                r'nginx/(\d+\.\d+\.\d+)'
            ],
            'smtp': [
                r'220 (.+) ESMTP',
                r'Postfix (\d+\.\d+\.\d+)',
                r'Exim (\d+\.\d+)'
            ],
            'mysql': [
                r'(\d+\.\d+\.\d+)-MySQL',
                r'mysql_native_password'
            ],
            'redis': [
                r'redis_version:(\d+\.\d+\.\d+)',
                r'redis_version:(\d+\.\d+)'
            ]
        }
    
    async def __aenter__(self):
        """Async context manager entry"""
        self.session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self.config.scan_timeout),
            headers={'User-Agent': 'Mozilla/5.0 (compatible; ServiceScanner/1.0)'}
        )
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit"""
        if self.session:
            await self.session.close()
    
    async def detect_services(self, target: str, open_ports: List[int]) -> Dict[int, ServiceInfo]:
        """Detect services on open ports"""
        services = {}
        
        self.logger.info(f"Detecting services on {len(open_ports)} ports for {target}")
        
        # Detect services concurrently
        tasks = []
        for port in open_ports:
            task = self._detect_service_on_port(target, port)
            tasks.append((port, task))
        
        # Wait for all detections to complete
        for port, task in tasks:
            try:
                service_info = await task
                if service_info:
                    services[port] = service_info
            except Exception as e:
                self.logger.error(f"Error detecting service on port {port}: {str(e)}")
        
        self.logger.info(f"Detected {len(services)} services on {target}")
        return services
    
    async def _detect_service_on_port(self, target: str, port: int) -> Optional[ServiceInfo]:
        """Detect service on a specific port"""
        try:
            # Get service banner
            banner = await self._get_service_banner(target, port)
            
            # Determine service type based on port and banner
            service_name = self._identify_service(port, banner)
            
            # Extract version information
            version = self._extract_version(service_name, banner)
            
            # Get additional service details
            details = await self._get_service_details(target, port, service_name)
            
            # Check for service-specific vulnerabilities
            vulnerabilities = await self._check_service_vulnerabilities(target, port, service_name, version)
            
            return ServiceInfo(
                port=port,
                protocol='tcp',
                name=service_name,
                version=version,
                banner=banner,
                details=details,
                vulnerabilities=vulnerabilities
            )
            
        except Exception as e:
            self.logger.debug(f"Error detecting service on port {port}: {str(e)}")
            return None
    
    async def _get_service_banner(self, target: str, port: int) -> Optional[str]:
        """Get service banner from target port"""
        try:
            # Try different methods based on port
            if port in [80, 8080, 8443]:
                return await self._get_http_banner(target, port)
            elif port in [443, 8443]:
                return await self._get_https_banner(target, port)
            elif port == 22:
                return await self._get_ssh_banner(target, port)
            elif port == 21:
                return await self._get_ftp_banner(target, port)
            elif port in [25, 587]:
                return await self._get_smtp_banner(target, port)
            elif port in [110, 995]:
                return await self._get_pop3_banner(target, port)
            elif port in [143, 993]:
                return await self._get_imap_banner(target, port)
            else:
                return await self._get_generic_banner(target, port)
                
        except Exception as e:
            self.logger.debug(f"Error getting banner for port {port}: {str(e)}")
            return None
    
    async def _get_http_banner(self, target: str, port: int) -> Optional[str]:
        """Get HTTP service banner"""
        try:
            url = f"http://{target}:{port}"
            async with self.session.get(url, ssl=False) as response:
                headers = response.headers
                banner_parts = []
                
                if 'Server' in headers:
                    banner_parts.append(f"Server: {headers['Server']}")
                if 'X-Powered-By' in headers:
                    banner_parts.append(f"X-Powered-By: {headers['X-Powered-By']}")
                
                return " | ".join(banner_parts) if banner_parts else None
                
        except Exception:
            return None
    
    async def _get_https_banner(self, target: str, port: int) -> Optional[str]:
        """Get HTTPS service banner"""
        try:
            url = f"https://{target}:{port}"
            async with self.session.get(url, ssl=False) as response:
                headers = response.headers
                banner_parts = []
                
                if 'Server' in headers:
                    banner_parts.append(f"Server: {headers['Server']}")
                if 'X-Powered-By' in headers:
                    banner_parts.append(f"X-Powered-By: {headers['X-Powered-By']}")
                
                # Get SSL certificate info
                ssl_info = await self._get_ssl_info(target, port)
                if ssl_info:
                    banner_parts.append(f"SSL: {ssl_info}")
                
                return " | ".join(banner_parts) if banner_parts else None
                
        except Exception:
            return None
    
    async def _get_ssh_banner(self, target: str, port: int) -> Optional[str]:
        """Get SSH service banner"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            return banner
            
        except Exception:
            return None
    
    async def _get_ftp_banner(self, target: str, port: int) -> Optional[str]:
        """Get FTP service banner"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            return banner
            
        except Exception:
            return None
    
    async def _get_smtp_banner(self, target: str, port: int) -> Optional[str]:
        """Get SMTP service banner"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            return banner
            
        except Exception:
            return None
    
    async def _get_pop3_banner(self, target: str, port: int) -> Optional[str]:
        """Get POP3 service banner"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            return banner
            
        except Exception:
            return None
    
    async def _get_imap_banner(self, target: str, port: int) -> Optional[str]:
        """Get IMAP service banner"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            return banner
            
        except Exception:
            return None
    
    async def _get_generic_banner(self, target: str, port: int) -> Optional[str]:
        """Get generic service banner"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            # Some services require sending data first
            try:
                sock.send(b"\r\n")
                banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            except:
                banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            
            sock.close()
            
            return banner if banner else None
            
        except Exception:
            return None
    
    async def _get_ssl_info(self, target: str, port: int) -> Optional[str]:
        """Get SSL certificate information"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((target, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=target) as ssock:
                    cert = ssock.getpeercert()
                    
                    if cert:
                        subject = cert.get('subject', [])
                        issuer = cert.get('issuer', [])
                        version = cert.get('version')
                        serial = cert.get('serialNumber')
                        
                        info_parts = []
                        if subject:
                            for item in subject:
                                if item[0][0] == 'commonName':
                                    info_parts.append(f"CN: {item[0][1]}")
                        
                        if issuer:
                            for item in issuer:
                                if item[0][0] == 'commonName':
                                    info_parts.append(f"Issuer: {item[0][1]}")
                        
                        if version:
                            info_parts.append(f"Version: {version}")
                        
                        return " | ".join(info_parts) if info_parts else None
            
        except Exception:
            return None
    
    def _identify_service(self, port: int, banner: Optional[str]) -> str:
        """Identify service based on port and banner"""
        # Port-based identification
        port_services = {
            21: 'ftp',
            22: 'ssh',
            23: 'telnet',
            25: 'smtp',
            53: 'dns',
            80: 'http',
            110: 'pop3',
            143: 'imap',
            443: 'https',
            993: 'imaps',
            995: 'pop3s',
            3306: 'mysql',
            3389: 'rdp',
            5432: 'postgresql',
            6379: 'redis',
            8080: 'http',
            8443: 'https',
            27017: 'mongodb'
        }
        
        service = port_services.get(port, 'unknown')
        
        # Banner-based identification refinement
        if banner:
            banner_lower = banner.lower()
            
            if 'ssh' in banner_lower:
                service = 'ssh'
            elif 'ftp' in banner_lower:
                service = 'ftp'
            elif 'http' in banner_lower or 'apache' in banner_lower or 'nginx' in banner_lower:
                service = 'http'
            elif 'smtp' in banner_lower or 'esmtp' in banner_lower:
                service = 'smtp'
            elif 'mysql' in banner_lower:
                service = 'mysql'
            elif 'redis' in banner_lower:
                service = 'redis'
            elif 'postgresql' in banner_lower:
                service = 'postgresql'
            elif 'mongodb' in banner_lower:
                service = 'mongodb'
        
        return service
    
    def _extract_version(self, service_name: str, banner: Optional[str]) -> Optional[str]:
        """Extract version information from banner"""
        if not banner:
            return None
        
        signatures = self.service_signatures.get(service_name, [])
        
        for pattern in signatures:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                return match.group(1) if match.groups() else match.group(0)
        
        return None
    
    async def _get_service_details(self, target: str, port: int, service_name: str) -> Dict[str, Any]:
        """Get additional service details"""
        details = {}
        
        try:
            if service_name == 'http':
                details = await self._get_http_details(target, port)
            elif service_name == 'https':
                details = await self._get_https_details(target, port)
            elif service_name == 'ssh':
                details = await self._get_ssh_details(target, port)
            elif service_name == 'ftp':
                details = await self._get_ftp_details(target, port)
            elif service_name == 'mysql':
                details = await self._get_mysql_details(target, port)
            elif service_name == 'redis':
                details = await self._get_redis_details(target, port)
            
        except Exception as e:
            self.logger.debug(f"Error getting service details: {str(e)}")
        
        return details
    
    async def _get_http_details(self, target: str, port: int) -> Dict[str, Any]:
        """Get HTTP service details"""
        details = {}
        
        try:
            url = f"http://{target}:{port}"
            async with self.session.get(url, ssl=False) as response:
                details['status_code'] = response.status
                details['headers'] = dict(response.headers)
                
                # Check for common directories
                common_paths = ['/admin', '/login', '/api', '/robots.txt']
                accessible_paths = []
                
                for path in common_paths:
                    try:
                        test_url = f"{url}{path}"
                        async with self.session.get(test_url, ssl=False) as path_response:
                            if path_response.status in [200, 301, 302, 403]:
                                accessible_paths.append(path)
                    except:
                        continue
                
                details['accessible_paths'] = accessible_paths
                
        except Exception as e:
            self.logger.debug(f"Error getting HTTP details: {str(e)}")
        
        return details
    
    async def _get_https_details(self, target: str, port: int) -> Dict[str, Any]:
        """Get HTTPS service details"""
        details = {}
        
        try:
            url = f"https://{target}:{port}"
            async with self.session.get(url, ssl=False) as response:
                details['status_code'] = response.status
                details['headers'] = dict(response.headers)
                
                # SSL/TLS details
                ssl_info = await self._get_ssl_info(target, port)
                if ssl_info:
                    details['ssl_info'] = ssl_info
                
        except Exception as e:
            self.logger.debug(f"Error getting HTTPS details: {str(e)}")
        
        return details
    
    async def _get_ssh_details(self, target: str, port: int) -> Dict[str, Any]:
        """Get SSH service details"""
        details = {}
        
        try:
            banner = await self._get_ssh_banner(target, port)
            if banner:
                details['banner'] = banner
                
                # Extract SSH version and supported algorithms
                if 'SSH-' in banner:
                    parts = banner.split()
                    if len(parts) >= 2:
                        details['version'] = parts[1]
                
        except Exception as e:
            self.logger.debug(f"Error getting SSH details: {str(e)}")
        
        return details
    
    async def _get_ftp_details(self, target: str, port: int) -> Dict[str, Any]:
        """Get FTP service details"""
        details = {}
        
        try:
            banner = await self._get_ftp_banner(target, port)
            if banner:
                details['banner'] = banner
                
                # Check for anonymous access
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(5)
                sock.connect((target, port))
                
                # Send USER anonymous
                sock.send(b"USER anonymous\r\n")
                response = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                
                if '230' in response or '331' in response:
                    details['anonymous_access'] = True
                
                sock.close()
                
        except Exception as e:
            self.logger.debug(f"Error getting FTP details: {str(e)}")
        
        return details
    
    async def _get_mysql_details(self, target: str, port: int) -> Dict[str, Any]:
        """Get MySQL service details"""
        details = {}
        
        try:
            # MySQL handshake analysis
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            handshake = sock.recv(1024)
            sock.close()
            
            if handshake:
                # Parse MySQL handshake packet
                if len(handshake) > 4:
                    protocol_version = handshake[4]
                    if protocol_version == 10:
                        details['protocol_version'] = protocol_version
                        
                        # Extract server version
                        version_end = handshake.find(b'\x00', 5)
                        if version_end > 5:
                            server_version = handshake[5:version_end].decode('utf-8', errors='ignore')
                            details['server_version'] = server_version
                
        except Exception as e:
            self.logger.debug(f"Error getting MySQL details: {str(e)}")
        
        return details
    
    async def _get_redis_details(self, target: str, port: int) -> Dict[str, Any]:
        """Get Redis service details"""
        details = {}
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            # Send INFO command
            sock.send(b"INFO\r\n")
            info_response = sock.recv(4096).decode('utf-8', errors='ignore')
            sock.close()
            
            # Parse INFO response
            if 'redis_version:' in info_response:
                for line in info_response.split('\r\n'):
                    if line.startswith('redis_version:'):
                        details['version'] = line.split(':')[1]
                        break
                    elif line.startswith('redis_mode:'):
                        details['mode'] = line.split(':')[1]
                    elif line.startswith('os:'):
                        details['os'] = line.split(':')[1]
            
        except Exception as e:
            self.logger.debug(f"Error getting Redis details: {str(e)}")
        
        return details
    
    async def _check_service_vulnerabilities(self, target: str, port: int, service_name: str, version: Optional[str]) -> List[str]:
        """Check for service-specific vulnerabilities"""
        vulnerabilities = []
        
        try:
            if service_name == 'ssh':
                vulnerabilities.extend(await self._check_ssh_vulnerabilities(version))
            elif service_name == 'ftp':
                vulnerabilities.extend(await self._check_ftp_vulnerabilities(version))
            elif service_name == 'http':
                vulnerabilities.extend(await self._check_http_vulnerabilities(target, port))
            elif service_name == 'mysql':
                vulnerabilities.extend(await self._check_mysql_vulnerabilities(version))
            elif service_name == 'redis':
                vulnerabilities.extend(await self._check_redis_vulnerabilities(version))
            
        except Exception as e:
            self.logger.debug(f"Error checking service vulnerabilities: {str(e)}")
        
        return vulnerabilities
    
    async def _check_ssh_vulnerabilities(self, version: Optional[str]) -> List[str]:
        """Check for SSH vulnerabilities"""
        vulnerabilities = []
        
        if version:
            # Check for known vulnerable SSH versions
            vulnerable_versions = {
                '7.4': 'CVE-2018-15473',
                '6.6': 'CVE-2016-0777',
                '5.3': 'CVE-2010-4478'
            }
            
            for vuln_version, cve in vulnerable_versions.items():
                if version.startswith(vuln_version):
                    vulnerabilities.append(f"Vulnerable SSH version {version} - {cve}")
                    break
        
        return vulnerabilities
    
    async def _check_ftp_vulnerabilities(self, version: Optional[str]) -> List[str]:
        """Check for FTP vulnerabilities"""
        vulnerabilities = []
        
        # Common FTP vulnerabilities
        vulnerabilities.append("Anonymous FTP access check")
        vulnerabilities.append("FTP bounce attack check")
        
        return vulnerabilities
    
    async def _check_http_vulnerabilities(self, target: str, port: int) -> List[str]:
        """Check for HTTP vulnerabilities"""
        vulnerabilities = []
        
        try:
            url = f"http://{target}:{port}"
            async with self.session.get(url, ssl=False) as response:
                headers = response.headers
                
                # Check for missing security headers
                security_headers = [
                    'X-Frame-Options',
                    'X-Content-Type-Options',
                    'X-XSS-Protection',
                    'Strict-Transport-Security',
                    'Content-Security-Policy'
                ]
                
                missing_headers = [h for h in security_headers if h not in headers]
                if missing_headers:
                    vulnerabilities.append(f"Missing security headers: {', '.join(missing_headers)}")
                
                # Check for server information disclosure
                if 'Server' in headers:
                    server_info = headers['Server']
                    if any(version in server_info for version in ['1.0', '2.0', '2.2']):
                        vulnerabilities.append(f"Outdated server version: {server_info}")
                
        except Exception as e:
            self.logger.debug(f"Error checking HTTP vulnerabilities: {str(e)}")
        
        return vulnerabilities
    
    async def _check_mysql_vulnerabilities(self, version: Optional[str]) -> List[str]:
        """Check for MySQL vulnerabilities"""
        vulnerabilities = []
        
        if version:
            # Check for known vulnerable MySQL versions
            vulnerable_versions = {
                '5.7': 'MySQL 5.7 vulnerabilities',
                '5.6': 'MySQL 5.6 vulnerabilities',
                '8.0': 'MySQL 8.0 vulnerabilities'
            }
            
            for vuln_version, description in vulnerable_versions.items():
                if version.startswith(vuln_version):
                    vulnerabilities.append(f"Check MySQL {version} for known vulnerabilities")
                    break
        
        return vulnerabilities
    
    async def _check_redis_vulnerabilities(self, version: Optional[str]) -> List[str]:
        """Check for Redis vulnerabilities"""
        vulnerabilities = []
        
        # Common Redis vulnerabilities
        vulnerabilities.append("Unauthenticated Redis access")
        vulnerabilities.append("Redis CONFIG command exposure")
        
        if version:
            # Check for known vulnerable Redis versions
            if version.startswith('4.') or version.startswith('5.'):
                vulnerabilities.append(f"Redis {version} - check for CVE-2022-0543")
        
        return vulnerabilities

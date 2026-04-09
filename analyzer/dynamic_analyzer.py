"""
Dynamic analyzer module for runtime vulnerability detection and fuzzing
"""

import asyncio
import logging
import subprocess
import time
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor

import aiohttp
import requests

from utils.config import Config


@dataclass
class DynamicVulnerability:
    """Data class for dynamic vulnerability information"""
    id: str
    target: str
    vulnerability_type: str
    severity: str
    description: str
    evidence: str
    payload: Optional[str]
    request_data: Optional[Dict[str, Any]]
    response_data: Optional[Dict[str, Any]]
    timestamp: float


@dataclass
class FuzzResult:
    """Data class for fuzzing results"""
    target: str
    parameter: str
    payload: str
    response_code: int
    response_length: int
    response_time: float
    vulnerability_detected: bool
    vulnerability_type: Optional[str]


class DynamicAnalyzer:
    """Dynamic analyzer for runtime vulnerability detection and fuzzing"""
    
    def __init__(self, config: Config):
        """Initialize dynamic analyzer"""
        self.config = config
        self.logger = logging.getLogger(__name__)
        self.executor = ThreadPoolExecutor(max_workers=config.max_fuzz_threads)
        
        # Fuzzing payloads
        self.sql_payloads = [
            "'", "''", "\"", "\\\"", "\\", "\\\\", 
            "1' OR '1'='1", "1\" OR \"1\"=\"1", 
            "' OR 1=1--", "\" OR 1=1--",
            "'; DROP TABLE users--", "'; INSERT INTO users VALUES('hacker','pass')--"
        ]
        
        self.xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "javascript:alert('XSS')",
            "';alert('XSS');//",
            "\";alert('XSS');//",
            "<svg onload=alert('XSS')>"
        ]
        
        self.command_payloads = [
            "; ls", "; dir", "| whoami", "& whoami",
            "; cat /etc/passwd", "| cat /etc/passwd",
            "`id`", "$(id)", ";id"
        ]
        
        self.path_traversal_payloads = [
            "../../../etc/passwd",
            "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
            "....//....//....//etc/passwd",
            "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            "..%252f..%252f..%252fetc%252fpasswd"
        ]
    
    async def analyze_application(self, target: str, endpoints: List[str]) -> List[DynamicVulnerability]:
        """Perform dynamic analysis on web application"""
        vulnerabilities = []
        
        self.logger.info(f"Starting dynamic analysis of {target}")
        
        try:
            # Analyze each endpoint
            for endpoint in endpoints:
                url = f"{target.rstrip('/')}/{endpoint.lstrip('/')}"
                
                # Test for various vulnerabilities
                endpoint_vulns = await asyncio.gather(
                    self._test_sql_injection(url),
                    self._test_xss(url),
                    self._test_command_injection(url),
                    self._test_path_traversal(url),
                    self._test_information_disclosure(url)
                )
                
                for vuln_list in endpoint_vulns:
                    if vuln_list:
                        vulnerabilities.extend(vuln_list)
            
            # Remove duplicates
            vulnerabilities = self._deduplicate_vulnerabilities(vulnerabilities)
            
            self.logger.info(f"Dynamic analysis completed. Found {len(vulnerabilities)} vulnerabilities")
            
        except Exception as e:
            self.logger.error(f"Error in dynamic analysis: {str(e)}")
        
        return vulnerabilities
    
    async def fuzz_endpoint(self, target: str, parameters: Dict[str, str]) -> List[FuzzResult]:
        """Fuzz parameters of an endpoint"""
        results = []
        
        self.logger.info(f"Starting fuzzing of {target}")
        
        try:
            # Combine all payloads
            all_payloads = []
            all_payloads.extend(self.sql_payloads)
            all_payloads.extend(self.xss_payloads)
            all_payloads.extend(self.command_payloads)
            all_payloads.extend(self.path_traversal_payloads)
            
            # Create fuzzing tasks
            fuzz_tasks = []
            for param_name, param_value in parameters.items():
                for payload in all_payloads:
                    task = self._fuzz_parameter(target, param_name, payload)
                    fuzz_tasks.append(task)
            
            # Execute fuzzing tasks
            fuzz_results = await asyncio.gather(*fuzz_tasks, return_exceptions=True)
            
            for result in fuzz_results:
                if isinstance(result, FuzzResult):
                    results.append(result)
                elif isinstance(result, Exception):
                    self.logger.error(f"Fuzzing error: {str(result)}")
            
            self.logger.info(f"Fuzzing completed. Tested {len(results)} parameter combinations")
            
        except Exception as e:
            self.logger.error(f"Error in fuzzing: {str(e)}")
        
        return results
    
    async def _test_sql_injection(self, url: str) -> List[DynamicVulnerability]:
        """Test for SQL injection vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Test with SQL injection payloads
            for payload in self.sql_payloads:
                test_url = f"{url}?id={payload}"
                
                async with aiohttp.ClientSession() as session:
                    try:
                        async with session.get(test_url, timeout=10) as response:
                            content = await response.text()
                            
                            # Check for SQL error messages
                            sql_errors = [
                                "SQL syntax", "mysql_fetch", "ORA-", "Microsoft OLE DB",
                                "ODBC SQL Server Driver", "SQLiteException", "PostgreSQL query failed"
                            ]
                            
                            if any(error in content for error in sql_errors):
                                vulnerabilities.append(DynamicVulnerability(
                                    id=f"sql_injection_{hash(test_url) % 10000}",
                                    target=test_url,
                                    vulnerability_type="SQL Injection",
                                    severity="critical",
                                    description=f"SQL injection vulnerability detected with payload: {payload}",
                                    evidence=content[:500],
                                    payload=payload,
                                    request_data={"url": test_url},
                                    response_data={"status": response.status, "content_length": len(content)},
                                    timestamp=time.time()
                                ))
                                break
                                
                    except Exception:
                        continue
                        
        except Exception as e:
            self.logger.debug(f"Error testing SQL injection: {str(e)}")
        
        return vulnerabilities
    
    async def _test_xss(self, url: str) -> List[DynamicVulnerability]:
        """Test for XSS vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Test with XSS payloads
            for payload in self.xss_payloads:
                test_url = f"{url}?search={payload}"
                
                async with aiohttp.ClientSession() as session:
                    try:
                        async with session.get(test_url, timeout=10) as response:
                            content = await response.text()
                            
                            # Check if payload is reflected
                            if payload.replace('<script>', '').replace('</script>', '').replace('alert(', '').replace(')', '') in content:
                                vulnerabilities.append(DynamicVulnerability(
                                    id=f"xss_{hash(test_url) % 10000}",
                                    target=test_url,
                                    vulnerability_type="Cross-Site Scripting (XSS)",
                                    severity="high",
                                    description=f"XSS vulnerability detected with payload: {payload}",
                                    evidence=content[:500],
                                    payload=payload,
                                    request_data={"url": test_url},
                                    response_data={"status": response.status, "content_length": len(content)},
                                    timestamp=time.time()
                                ))
                                break
                                
                    except Exception:
                        continue
                        
        except Exception as e:
            self.logger.debug(f"Error testing XSS: {str(e)}")
        
        return vulnerabilities
    
    async def _test_command_injection(self, url: str) -> List[DynamicVulnerability]:
        """Test for command injection vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Test with command injection payloads
            for payload in self.command_payloads:
                test_url = f"{url}?cmd={payload}"
                
                async with aiohttp.ClientSession() as session:
                    try:
                        start_time = time.time()
                        async with session.get(test_url, timeout=10) as response:
                            content = await response.text()
                            response_time = time.time() - start_time
                            
                            # Check for command output indicators
                            command_indicators = [
                                "uid=", "gid=", "root:", "bin/bash", "system32",
                                "Directory of", "Volume Serial Number"
                            ]
                            
                            if any(indicator in content for indicator in command_indicators):
                                vulnerabilities.append(DynamicVulnerability(
                                    id=f"cmd_injection_{hash(test_url) % 10000}",
                                    target=test_url,
                                    vulnerability_type="Command Injection",
                                    severity="critical",
                                    description=f"Command injection vulnerability detected with payload: {payload}",
                                    evidence=content[:500],
                                    payload=payload,
                                    request_data={"url": test_url},
                                    response_data={"status": response.status, "content_length": len(content), "response_time": response_time},
                                    timestamp=time.time()
                                ))
                                break
                                
                    except Exception:
                        continue
                        
        except Exception as e:
            self.logger.debug(f"Error testing command injection: {str(e)}")
        
        return vulnerabilities
    
    async def _test_path_traversal(self, url: str) -> List[DynamicVulnerability]:
        """Test for path traversal vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Test with path traversal payloads
            for payload in self.path_traversal_payloads:
                test_url = f"{url}?file={payload}"
                
                async with aiohttp.ClientSession() as session:
                    try:
                        async with session.get(test_url, timeout=10) as response:
                            content = await response.text()
                            
                            # Check for file content indicators
                            file_indicators = [
                                "root:x:0:0", "bin/bash", "# This is the hosts file",
                                "[boot loader]", "default=multi"
                            ]
                            
                            if any(indicator in content for indicator in file_indicators):
                                vulnerabilities.append(DynamicVulnerability(
                                    id=f"path_traversal_{hash(test_url) % 10000}",
                                    target=test_url,
                                    vulnerability_type="Path Traversal",
                                    severity="high",
                                    description=f"Path traversal vulnerability detected with payload: {payload}",
                                    evidence=content[:500],
                                    payload=payload,
                                    request_data={"url": test_url},
                                    response_data={"status": response.status, "content_length": len(content)},
                                    timestamp=time.time()
                                ))
                                break
                                
                    except Exception:
                        continue
                        
        except Exception as e:
            self.logger.debug(f"Error testing path traversal: {str(e)}")
        
        return vulnerabilities
    
    async def _test_information_disclosure(self, url: str) -> List[DynamicVulnerability]:
        """Test for information disclosure vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Test common information disclosure paths
            info_paths = [
                '/.env', '/config.php', '/database.yml', '/web.config',
                '/.htaccess', '/backup.sql', '/dump.sql',
                '/phpinfo.php', '/info.php', '/test.php',
                '/.git/config', '/robots.txt', '/sitemap.xml'
            ]
            
            for path in info_paths:
                test_url = f"{url.rstrip('/')}{path}"
                
                async with aiohttp.ClientSession() as session:
                    try:
                        async with session.get(test_url, timeout=10) as response:
                            content = await response.text()
                            
                            # Check if sensitive information is exposed
                            if response.status == 200:
                                if any(keyword in content.lower() for keyword in ['password', 'secret', 'key', 'token', 'api_key']):
                                    vulnerabilities.append(DynamicVulnerability(
                                        id=f"info_disclosure_{hash(test_url) % 10000}",
                                        target=test_url,
                                        vulnerability_type="Information Disclosure",
                                        severity="medium",
                                        description=f"Sensitive information exposed at {path}",
                                        evidence=content[:500],
                                        payload=None,
                                        request_data={"url": test_url},
                                        response_data={"status": response.status, "content_length": len(content)},
                                        timestamp=time.time()
                                    ))
                                        
                    except Exception:
                        continue
                        
        except Exception as e:
            self.logger.debug(f"Error testing information disclosure: {str(e)}")
        
        return vulnerabilities
    
    async def _fuzz_parameter(self, target: str, parameter: str, payload: str) -> FuzzResult:
        """Fuzz a single parameter with a payload"""
        try:
            # Create test URL
            if '?' in target:
                base_url, query_string = target.split('?', 1)
                params = query_string.split('&')
                modified_params = []
                
                for param in params:
                    if '=' in param:
                        param_name, param_value = param.split('=', 1)
                        if param_name == parameter:
                            modified_params.append(f"{param_name}={payload}")
                        else:
                            modified_params.append(param)
                    else:
                        modified_params.append(param)
                
                test_url = f"{base_url}?{'&'.join(modified_params)}"
            else:
                test_url = f"{target}?{parameter}={payload}"
            
            # Make request
            start_time = time.time()
            
            async with aiohttp.ClientSession() as session:
                try:
                    async with session.get(test_url, timeout=10) as response:
                        content = await response.text()
                        response_time = time.time() - start_time
                        
                        # Determine if vulnerability was detected
                        vulnerability_detected = False
                        vulnerability_type = None
                        
                        # SQL injection detection
                        if any(payload in self.sql_payloads for payload in [payload]):
                            sql_errors = ["SQL syntax", "mysql_fetch", "ORA-", "Microsoft OLE DB"]
                            if any(error in content for error in sql_errors):
                                vulnerability_detected = True
                                vulnerability_type = "SQL Injection"
                        
                        # XSS detection
                        elif any(payload in self.xss_payloads for payload in [payload]):
                            if payload.replace('<script>', '').replace('</script>', '').replace('alert(', '').replace(')', '') in content:
                                vulnerability_detected = True
                                vulnerability_type = "XSS"
                        
                        # Command injection detection
                        elif any(payload in self.command_payloads for payload in [payload]):
                            command_indicators = ["uid=", "gid=", "root:", "bin/bash"]
                            if any(indicator in content for indicator in command_indicators):
                                vulnerability_detected = True
                                vulnerability_type = "Command Injection"
                        
                        return FuzzResult(
                            target=test_url,
                            parameter=parameter,
                            payload=payload,
                            response_code=response.status,
                            response_length=len(content),
                            response_time=response_time,
                            vulnerability_detected=vulnerability_detected,
                            vulnerability_type=vulnerability_type
                        )
                        
                except Exception:
                    return FuzzResult(
                        target=test_url,
                        parameter=parameter,
                        payload=payload,
                        response_code=0,
                        response_length=0,
                        response_time=0,
                        vulnerability_detected=False,
                        vulnerability_type=None
                    )
                    
        except Exception as e:
            self.logger.debug(f"Error fuzzing parameter {parameter}: {str(e)}")
            return FuzzResult(
                target=target,
                parameter=parameter,
                payload=payload,
                response_code=0,
                response_length=0,
                response_time=0,
                vulnerability_detected=False,
                vulnerability_type=None
            )
    
    async def analyze_api(self, base_url: str, api_spec: Dict[str, Any]) -> List[DynamicVulnerability]:
        """Analyze API endpoints for vulnerabilities"""
        vulnerabilities = []
        
        self.logger.info(f"Starting API analysis of {base_url}")
        
        try:
            # Extract endpoints from API spec
            endpoints = []
            if 'paths' in api_spec:
                for path, methods in api_spec['paths'].items():
                    for method in methods.keys():
                        endpoints.append({
                            'path': path,
                            'method': method.upper(),
                            'parameters': api_spec['paths'][path][method].get('parameters', [])
                        })
            
            # Test each endpoint
            for endpoint in endpoints:
                url = f"{base_url.rstrip('/')}/{endpoint['path'].lstrip('/')}"
                
                # Test based on HTTP method
                if endpoint['method'] == 'GET':
                    endpoint_vulns = await self._test_get_endpoint(url, endpoint['parameters'])
                elif endpoint['method'] == 'POST':
                    endpoint_vulns = await self._test_post_endpoint(url, endpoint['parameters'])
                else:
                    endpoint_vulns = []
                
                vulnerabilities.extend(endpoint_vulns)
            
            # Remove duplicates
            vulnerabilities = self._deduplicate_vulnerabilities(vulnerabilities)
            
            self.logger.info(f"API analysis completed. Found {len(vulnerabilities)} vulnerabilities")
            
        except Exception as e:
            self.logger.error(f"Error in API analysis: {str(e)}")
        
        return vulnerabilities
    
    async def _test_get_endpoint(self, url: str, parameters: List[Dict[str, Any]]) -> List[DynamicVulnerability]:
        """Test GET endpoint for vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Build query parameters
            params = {}
            for param in parameters:
                if param.get('in') == 'query':
                    params[param['name']] = 'test'
            
            # Test with various payloads
            for param_name in params.keys():
                for payload in self.sql_payloads[:3]:  # Test with first 3 SQL payloads
                    test_params = params.copy()
                    test_params[param_name] = payload
                    
                    async with aiohttp.ClientSession() as session:
                        try:
                            async with session.get(url, params=test_params, timeout=10) as response:
                                content = await response.text()
                                
                                # Check for SQL errors
                                sql_errors = ["SQL syntax", "mysql_fetch", "ORA-", "Microsoft OLE DB"]
                                if any(error in content for error in sql_errors):
                                    vulnerabilities.append(DynamicVulnerability(
                                        id=f"api_sql_{hash(url) % 10000}",
                                        target=url,
                                        vulnerability_type="SQL Injection",
                                        severity="critical",
                                        description=f"API SQL injection in parameter {param_name}",
                                        evidence=content[:500],
                                        payload=payload,
                                        request_data={"params": test_params},
                                        response_data={"status": response.status, "content_length": len(content)},
                                        timestamp=time.time()
                                    ))
                                    break
                                    
                        except Exception:
                            continue
                            
        except Exception as e:
            self.logger.debug(f"Error testing GET endpoint: {str(e)}")
        
        return vulnerabilities
    
    async def _test_post_endpoint(self, url: str, parameters: List[Dict[str, Any]]) -> List[DynamicVulnerability]:
        """Test POST endpoint for vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Build request body
            body = {}
            for param in parameters:
                if param.get('in') in ['body', 'formData']:
                    body[param['name']] = 'test'
            
            # Test with various payloads
            for param_name in body.keys():
                for payload in self.xss_payloads[:3]:  # Test with first 3 XSS payloads
                    test_body = body.copy()
                    test_body[param_name] = payload
                    
                    async with aiohttp.ClientSession() as session:
                        try:
                            async with session.post(url, json=test_body, timeout=10) as response:
                                content = await response.text()
                                
                                # Check for XSS
                                if payload.replace('<script>', '').replace('</script>', '').replace('alert(', '').replace(')', '') in content:
                                    vulnerabilities.append(DynamicVulnerability(
                                        id=f"api_xss_{hash(url) % 10000}",
                                        target=url,
                                        vulnerability_type="Cross-Site Scripting (XSS)",
                                        severity="high",
                                        description=f"API XSS in parameter {param_name}",
                                        evidence=content[:500],
                                        payload=payload,
                                        request_data={"body": test_body},
                                        response_data={"status": response.status, "content_length": len(content)},
                                        timestamp=time.time()
                                    ))
                                    break
                                    
                        except Exception:
                            continue
                            
        except Exception as e:
            self.logger.debug(f"Error testing POST endpoint: {str(e)}")
        
        return vulnerabilities
    
    def _deduplicate_vulnerabilities(self, vulnerabilities: List[DynamicVulnerability]) -> List[DynamicVulnerability]:
        """Remove duplicate vulnerabilities"""
        seen = set()
        unique_vulns = []
        
        for vuln in vulnerabilities:
            # Create unique key based on target and vulnerability type
            key = (vuln.target, vuln.vulnerability_type)
            if key not in seen:
                seen.add(key)
                unique_vulns.append(vuln)
        
        return unique_vulns
    
    async def generate_fuzz_report(self, results: List[FuzzResult]) -> Dict[str, Any]:
        """Generate fuzzing report"""
        report = {
            'summary': {
                'total_tests': len(results),
                'vulnerabilities_found': len([r for r in results if r.vulnerability_detected]),
                'unique_parameters': len(set(r.parameter for r in results)),
                'unique_payloads': len(set(r.payload for r in results))
            },
            'vulnerabilities': [],
            'statistics': {
                'by_parameter': {},
                'by_payload_type': {},
                'response_codes': {},
                'average_response_time': 0
            }
        }
        
        # Process results
        total_response_time = 0
        for result in results:
            # Add to vulnerabilities if detected
            if result.vulnerability_detected:
                report['vulnerabilities'].append({
                    'target': result.target,
                    'parameter': result.parameter,
                    'payload': result.payload,
                    'vulnerability_type': result.vulnerability_type,
                    'response_code': result.response_code,
                    'response_time': result.response_time
                })
            
            # Statistics by parameter
            if result.parameter not in report['statistics']['by_parameter']:
                report['statistics']['by_parameter'][result.parameter] = {
                    'total_tests': 0,
                    'vulnerabilities': 0
                }
            report['statistics']['by_parameter'][result.parameter]['total_tests'] += 1
            if result.vulnerability_detected:
                report['statistics']['by_parameter'][result.parameter]['vulnerabilities'] += 1
            
            # Statistics by payload type
            payload_type = self._classify_payload(result.payload)
            if payload_type not in report['statistics']['by_payload_type']:
                report['statistics']['by_payload_type'][payload_type] = {
                    'total_tests': 0,
                    'vulnerabilities': 0
                }
            report['statistics']['by_payload_type'][payload_type]['total_tests'] += 1
            if result.vulnerability_detected:
                report['statistics']['by_payload_type'][payload_type]['vulnerabilities'] += 1
            
            # Response codes
            code = str(result.response_code)
            report['statistics']['response_codes'][code] = report['statistics']['response_codes'].get(code, 0) + 1
            
            total_response_time += result.response_time
        
        # Calculate average response time
        if results:
            report['statistics']['average_response_time'] = total_response_time / len(results)
        
        return report
    
    def _classify_payload(self, payload: str) -> str:
        """Classify payload type"""
        if any(payload in self.sql_payloads for payload in [payload]):
            return 'sql_injection'
        elif any(payload in self.xss_payloads for payload in [payload]):
            return 'xss'
        elif any(payload in self.command_payloads for payload in [payload]):
            return 'command_injection'
        elif any(payload in self.path_traversal_payloads for payload in [payload]):
            return 'path_traversal'
        else:
            return 'other'

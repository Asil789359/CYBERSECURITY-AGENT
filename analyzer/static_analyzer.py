"""
Static code analyzer for detecting security vulnerabilities in source code
"""

import asyncio
import ast
import logging
import os
import re
import time
from pathlib import Path
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass

import bandit
from bandit.core import manager
import pylint.lint
import semgrep
from semgrep import semgrep_main

from .code_parser import CodeParser
from .vulnerability_detector import VulnerabilityDetector
from .pattern_matcher import PatternMatcher
from .security_rules import SecurityRules
from utils.config import Config


@dataclass
class CodeVulnerability:
    """Data class for code vulnerability information"""
    id: str
    file_path: str
    line_number: int
    column_number: int
    vulnerability_type: str
    severity: str
    confidence: str
    message: str
    code_snippet: str
    cwe_id: Optional[str]
    owasp_category: Optional[str]
    remediation: str
    references: List[str]


@dataclass
class AnalysisResult:
    """Data class for analysis results"""
    file_path: str
    language: str
    vulnerabilities: List[CodeVulnerability]
    metrics: Dict[str, Any]
    analysis_time: float
    timestamp: str


class StaticAnalyzer:
    """Static code analyzer for security vulnerability detection"""
    
    def __init__(self, config: Config):
        """Initialize the static analyzer"""
        self.config = config
        self.logger = logging.getLogger(__name__)
        
        # Initialize components
        self.code_parser = CodeParser(config)
        self.vulnerability_detector = VulnerabilityDetector(config)
        self.pattern_matcher = PatternMatcher(config)
        self.security_rules = SecurityRules(config)
        
        # Supported languages and file extensions
        self.language_extensions = {
            'python': ['.py'],
            'javascript': ['.js', '.jsx', '.ts', '.tsx'],
            'java': ['.java'],
            'c': ['.c', '.h'],
            'cpp': ['.cpp', '.cxx', '.cc', '.hpp'],
            'php': ['.php'],
            'ruby': ['.rb'],
            'go': ['.go'],
            'rust': ['.rs'],
            'csharp': ['.cs'],
            'sql': ['.sql'],
            'html': ['.html', '.htm'],
            'xml': ['.xml'],
            'yaml': ['.yml', '.yaml'],
            'json': ['.json']
        }
        
        # Analysis tools configuration
        self.bandit_config = self._create_bandit_config()
        self.pylint_config = self._create_pylint_config()
        self.semgrep_config = self._create_semgrep_config()
    
    async def analyze(self, code_path: str, language: Optional[str] = None) -> List[AnalysisResult]:
        """Analyze code for security vulnerabilities"""
        self.logger.info(f"Starting static analysis of {code_path}")
        
        results = []
        
        try:
            # Discover code files
            code_files = await self._discover_code_files(code_path, language)
            
            self.logger.info(f"Found {len(code_files)} code files to analyze")
            
            # Analyze files concurrently
            analysis_tasks = []
            for file_path in code_files:
                task = self._analyze_file(file_path)
                analysis_tasks.append(task)
            
            # Wait for all analyses to complete
            file_results = await asyncio.gather(*analysis_tasks, return_exceptions=True)
            
            for result in file_results:
                if isinstance(result, AnalysisResult):
                    results.append(result)
                elif isinstance(result, Exception):
                    self.logger.error(f"Error analyzing file: {str(result)}")
            
            self.logger.info(f"Static analysis completed. Analyzed {len(results)} files")
            return results
            
        except Exception as e:
            self.logger.error(f"Error in static analysis: {str(e)}")
            return []
    
    async def _discover_code_files(self, code_path: str, language: Optional[str] = None) -> List[str]:
        """Discover code files in the given path"""
        code_files = []
        
        try:
            path = Path(code_path)
            
            if path.is_file():
                # Single file
                if self._is_code_file(path):
                    code_files.append(str(path))
            elif path.is_dir():
                # Directory - recursively find code files
                for root, dirs, files in os.walk(path):
                    for file in files:
                        file_path = Path(root) / file
                        if self._is_code_file(file_path, language):
                            code_files.append(str(file_path))
            
        except Exception as e:
            self.logger.error(f"Error discovering code files: {str(e)}")
        
        return code_files
    
    def _is_code_file(self, file_path: Path, language: Optional[str] = None) -> bool:
        """Check if file is a code file"""
        suffix = file_path.suffix.lower()
        
        if language:
            extensions = self.language_extensions.get(language.lower(), [])
            return suffix in extensions
        else:
            # Check all supported extensions
            for extensions in self.language_extensions.values():
                if suffix in extensions:
                    return True
        
        return False
    
    def _detect_language(self, file_path: str) -> str:
        """Detect programming language from file extension"""
        suffix = Path(file_path).suffix.lower()
        
        for language, extensions in self.language_extensions.items():
            if suffix in extensions:
                return language
        
        return 'unknown'
    
    async def _analyze_file(self, file_path: str) -> AnalysisResult:
        """Analyze a single file for vulnerabilities"""
        start_time = time.time()
        
        try:
            language = self._detect_language(file_path)
            
            # Read file content
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Perform multiple analysis techniques
            vulnerabilities = []
            
            # AST-based analysis
            ast_vulns = await self._analyze_ast(file_path, content, language)
            vulnerabilities.extend(ast_vulns)
            
            # Pattern-based analysis
            pattern_vulns = await self._analyze_patterns(file_path, content, language)
            vulnerabilities.extend(pattern_vulns)
            
            # Tool-based analysis
            tool_vulns = await self._analyze_with_tools(file_path, content, language)
            vulnerabilities.extend(tool_vulns)
            
            # Security rules analysis
            rules_vulns = await self._analyze_security_rules(file_path, content, language)
            vulnerabilities.extend(rules_vulns)
            
            # Calculate metrics
            metrics = await self._calculate_metrics(content, language)
            
            # Remove duplicates and prioritize
            vulnerabilities = self._deduplicate_vulnerabilities(vulnerabilities)
            
            analysis_time = time.time() - start_time
            
            return AnalysisResult(
                file_path=file_path,
                language=language,
                vulnerabilities=vulnerabilities,
                metrics=metrics,
                analysis_time=analysis_time,
                timestamp=time.time()
            )
            
        except Exception as e:
            self.logger.error(f"Error analyzing file {file_path}: {str(e)}")
            # Return empty result on error
            return AnalysisResult(
                file_path=file_path,
                language='unknown',
                vulnerabilities=[],
                metrics={},
                analysis_time=time.time() - start_time,
                timestamp=time.time()
            )
    
    async def _analyze_ast(self, file_path: str, content: str, language: str) -> List[CodeVulnerability]:
        """Perform AST-based vulnerability analysis"""
        vulnerabilities = []
        
        try:
            if language == 'python':
                vulnerabilities = await self._analyze_python_ast(file_path, content)
            elif language in ['javascript', 'typescript']:
                vulnerabilities = await self._analyze_javascript_ast(file_path, content)
            elif language == 'java':
                vulnerabilities = await self._analyze_java_ast(file_path, content)
            elif language in ['c', 'cpp']:
                vulnerabilities = await self._analyze_c_ast(file_path, content)
            
        except Exception as e:
            self.logger.debug(f"Error in AST analysis for {file_path}: {str(e)}")
        
        return vulnerabilities
    
    async def _analyze_python_ast(self, file_path: str, content: str) -> List[CodeVulnerability]:
        """Analyze Python AST for vulnerabilities"""
        vulnerabilities = []
        
        try:
            tree = ast.parse(content)
            
            # Walk through AST nodes
            for node in ast.walk(tree):
                line_num = getattr(node, 'lineno', 0)
                col_num = getattr(node, 'col_offset', 0)
                
                # Check for dangerous imports
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name in ['pickle', 'cPickle', 'marshal', 'shelve', 'subprocess']:
                            vulnerabilities.append(CodeVulnerability(
                                id=f"dangerous_import_{line_num}",
                                file_path=file_path,
                                line_number=line_num,
                                column_number=col_num,
                                vulnerability_type="Dangerous Import",
                                severity="medium",
                                confidence="high",
                                message=f"Dangerous import: {alias.name}",
                                code_snippet=self._get_code_snippet(content, line_num),
                                cwe_id="CWE-502",
                                owasp_category="A8: Software and Data Integrity Failures",
                                remediation="Avoid using dangerous modules. Use safer alternatives.",
                                references=["https://owasp.org/www-project-top-ten/2021/A08_2021-Software_and_Data_Integrity_Failures/"]
                            ))
                
                # Check for eval/exec usage
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        func_name = node.func.id
                        if func_name in ['eval', 'exec', 'compile']:
                            vulnerabilities.append(CodeVulnerability(
                                id=f"dangerous_function_{line_num}",
                                file_path=file_path,
                                line_number=line_num,
                                column_number=col_num,
                                vulnerability_type="Code Injection",
                                severity="high",
                                confidence="high",
                                message=f"Dangerous function usage: {func_name}",
                                code_snippet=self._get_code_snippet(content, line_num),
                                cwe_id="CWE-94",
                                owasp_category="A03:2021-Injection",
                                remediation="Avoid using eval/exec. Use safer alternatives.",
                                references=["https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/"]
                            ))
                
                # Check for SQL injection patterns
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if node.func.attr in ['execute', 'executemany']:
                        # Check if SQL query is being formatted
                        for arg in node.args:
                            if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod):
                                vulnerabilities.append(CodeVulnerability(
                                    id=f"sql_injection_{line_num}",
                                    file_path=file_path,
                                    line_number=line_num,
                                    column_number=col_num,
                                    vulnerability_type="SQL Injection",
                                    severity="critical",
                                    confidence="medium",
                                    message="Potential SQL injection - string formatting in SQL query",
                                    code_snippet=self._get_code_snippet(content, line_num),
                                    cwe_id="CWE-89",
                                    owasp_category="A03:2021-Injection",
                                    remediation="Use parameterized queries or prepared statements.",
                                    references=["https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/"]
                                ))
                                break
                
                # Check for hardcoded passwords/secrets
                elif isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            var_name = target.id.lower()
                            if any(secret in var_name for secret in ['password', 'secret', 'key', 'token', 'api_key']):
                                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                                    vulnerabilities.append(CodeVulnerability(
                                        id=f"hardcoded_secret_{line_num}",
                                        file_path=file_path,
                                        line_number=line_num,
                                        column_number=col_num,
                                        vulnerability_type="Hardcoded Secret",
                                        severity="high",
                                        confidence="high",
                                        message=f"Hardcoded secret in variable: {var_name}",
                                        code_snippet=self._get_code_snippet(content, line_num),
                                        cwe_id="CWE-798",
                                        owasp_category="A02:2021-Cryptographic Failures",
                                        remediation="Use environment variables or secure configuration management.",
                                        references=["https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures/"]
                                    ))
                
                # Check for weak cryptography
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if node.func.attr in ['md5', 'sha1', 'sha']:
                        vulnerabilities.append(CodeVulnerability(
                            id=f"weak_crypto_{line_num}",
                            file_path=file_path,
                            line_number=line_num,
                            column_number=col_num,
                            vulnerability_type="Weak Cryptography",
                            severity="medium",
                            confidence="high",
                            message=f"Weak cryptographic function: {node.func.attr}",
                            code_snippet=self._get_code_snippet(content, line_num),
                            cwe_id="CWE-327",
                            owasp_category="A02:2021-Cryptographic Failures",
                            remediation="Use strong cryptographic functions (SHA-256, SHA-512, bcrypt).",
                            references=["https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures/"]
                        ))
            
        except Exception as e:
            self.logger.debug(f"Error in Python AST analysis: {str(e)}")
        
        return vulnerabilities
    
    async def _analyze_javascript_ast(self, file_path: str, content: str) -> List[CodeVulnerability]:
        """Analyze JavaScript AST for vulnerabilities"""
        vulnerabilities = []
        
        try:
            # This would use a JavaScript AST parser like esprima
            # For now, we'll do pattern-based analysis
            
            # Check for eval usage
            eval_pattern = r'\beval\s*\('
            matches = re.finditer(eval_pattern, content)
            
            for match in matches:
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                vulnerabilities.append(CodeVulnerability(
                    id=f"js_eval_{line_num}",
                    file_path=file_path,
                    line_number=line_num,
                    column_number=col_num,
                    vulnerability_type="Code Injection",
                    severity="high",
                    confidence="medium",
                    message="Dangerous eval() usage detected",
                    code_snippet=self._get_code_snippet(content, line_num),
                    cwe_id="CWE-94",
                    owasp_category="A03:2021-Injection",
                    remediation="Avoid using eval(). Use safer alternatives.",
                    references=["https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/"]
                ))
            
            # Check for innerHTML usage (XSS)
            innerhtml_pattern = r'\.innerHTML\s*='
            matches = re.finditer(innerhtml_pattern, content)
            
            for match in matches:
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                vulnerabilities.append(CodeVulnerability(
                    id=f"js_innerhtml_{line_num}",
                    file_path=file_path,
                    line_number=line_num,
                    column_number=col_num,
                    vulnerability_type="Cross-Site Scripting (XSS)",
                    severity="high",
                    confidence="medium",
                    message="Potential XSS - innerHTML assignment detected",
                    code_snippet=self._get_code_snippet(content, line_num),
                    cwe_id="CWE-79",
                    owasp_category="A03:2021-Injection",
                    remediation="Use textContent or sanitize input before using innerHTML.",
                    references=["https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/"]
                ))
            
        except Exception as e:
            self.logger.debug(f"Error in JavaScript AST analysis: {str(e)}")
        
        return vulnerabilities
    
    async def _analyze_java_ast(self, file_path: str, content: str) -> List[CodeVulnerability]:
        """Analyze Java AST for vulnerabilities"""
        vulnerabilities = []
        
        try:
            # This would use a Java AST parser
            # For now, we'll do pattern-based analysis
            
            # Check for SQL injection patterns
            sql_patterns = [
                r'Statement\.execute\s*\(',
                r'PreparedStatement\.execute\s*\(',
                r'createStatement\s*\('
            ]
            
            for pattern in sql_patterns:
                matches = re.finditer(pattern, content)
                for match in matches:
                    line_num = content[:match.start()].count('\n') + 1
                    col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                    
                    vulnerabilities.append(CodeVulnerability(
                        id=f"java_sql_{line_num}",
                        file_path=file_path,
                        line_number=line_num,
                        column_number=col_num,
                        vulnerability_type="SQL Injection",
                        severity="high",
                        confidence="low",
                        message="Potential SQL injection - direct statement execution",
                        code_snippet=self._get_code_snippet(content, line_num),
                        cwe_id="CWE-89",
                        owasp_category="A03:2021-Injection",
                        remediation="Use PreparedStatement with parameterized queries.",
                        references=["https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/"]
                    ))
            
        except Exception as e:
            self.logger.debug(f"Error in Java AST analysis: {str(e)}")
        
        return vulnerabilities
    
    async def _analyze_c_ast(self, file_path: str, content: str) -> List[CodeVulnerability]:
        """Analyze C/C++ AST for vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check for buffer overflow patterns
            unsafe_functions = [
                'strcpy', 'strcat', 'sprintf', 'gets', 'scanf'
            ]
            
            for func in unsafe_functions:
                pattern = rf'\b{func}\s*\('
                matches = re.finditer(pattern, content)
                
                for match in matches:
                    line_num = content[:match.start()].count('\n') + 1
                    col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                    
                    vulnerabilities.append(CodeVulnerability(
                        id=f"c_buffer_{line_num}",
                        file_path=file_path,
                        line_number=line_num,
                        column_number=col_num,
                        vulnerability_type="Buffer Overflow",
                        severity="high",
                        confidence="medium",
                        message=f"Unsafe function usage: {func}",
                        code_snippet=self._get_code_snippet(content, line_num),
                        cwe_id="CWE-120",
                        owasp_category="A03:2021-Injection",
                        remediation=f"Use safe alternatives: {func}_s, strlcpy, snprintf, etc.",
                        references=["https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/"]
                    ))
            
        except Exception as e:
            self.logger.debug(f"Error in C/C++ AST analysis: {str(e)}")
        
        return vulnerabilities
    
    async def _analyze_patterns(self, file_path: str, content: str, language: str) -> List[CodeVulnerability]:
        """Perform pattern-based vulnerability analysis"""
        vulnerabilities = []
        
        try:
            # Get vulnerability patterns for the language
            patterns = await self.pattern_matcher.get_patterns_for_language(language)
            
            for pattern in patterns:
                matches = re.finditer(pattern['regex'], content, re.MULTILINE | re.IGNORECASE)
                
                for match in matches:
                    line_num = content[:match.start()].count('\n') + 1
                    col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                    
                    vulnerabilities.append(CodeVulnerability(
                        id=f"pattern_{pattern['id']}_{line_num}",
                        file_path=file_path,
                        line_number=line_num,
                        column_number=col_num,
                        vulnerability_type=pattern['type'],
                        severity=pattern['severity'],
                        confidence=pattern['confidence'],
                        message=pattern['message'],
                        code_snippet=self._get_code_snippet(content, line_num),
                        cwe_id=pattern.get('cwe_id'),
                        owasp_category=pattern.get('owasp_category'),
                        remediation=pattern.get('remediation', 'Review and fix the identified issue.'),
                        references=pattern.get('references', [])
                    ))
            
        except Exception as e:
            self.logger.debug(f"Error in pattern analysis for {file_path}: {str(e)}")
        
        return vulnerabilities
    
    async def _analyze_with_tools(self, file_path: str, content: str, language: str) -> List[CodeVulnerability]:
        """Analyze using external security tools"""
        vulnerabilities = []
        
        try:
            if language == 'python':
                # Use Bandit for Python security analysis
                vulnerabilities.extend(await self._run_bandit(file_path))
                
                # Use Pylint for additional checks
                vulnerabilities.extend(await self._run_pylint(file_path))
            
            # Use Semgrep for multiple languages
            vulnerabilities.extend(await self._run_semgrep(file_path, language))
            
        except Exception as e:
            self.logger.debug(f"Error in tool-based analysis for {file_path}: {str(e)}")
        
        return vulnerabilities
    
    async def _run_bandit(self, file_path: str) -> List[CodeVulnerability]:
        """Run Bandit security analysis on Python file"""
        vulnerabilities = []
        
        try:
            # Configure Bandit
            b_mgr = manager.BanditManager(self.bandit_config, 'file')
            
            # Run analysis
            b_mgr.discover_files([file_path], False)
            b_mgr.run_tests()
            
            # Get results
            results = b_mgr.get_results()
            
            for result in results.get('results', []):
                vulnerabilities.append(CodeVulnerability(
                    id=f"bandit_{result.get('test_id', 'unknown')}_{result.get('line_number', 0)}",
                    file_path=file_path,
                    line_number=result.get('line_number', 0),
                    column_number=result.get('col_offset', 0),
                    vulnerability_type=result.get('test_name', 'Unknown'),
                    severity=self._convert_bandit_severity(result.get('issue_severity', 'MEDIUM')),
                    confidence=self._convert_bandit_confidence(result.get('issue_confidence', 'MEDIUM')),
                    message=result.get('issue_text', 'Security issue detected'),
                    code_snippet=result.get('code', ''),
                    cwe_id=result.get('cwe_id'),
                    owasp_category=result.get('owasp_category'),
                    remediation=result.get('issue_text', 'Review and fix the identified issue.'),
                    references=result.get('references', [])
                ))
            
        except Exception as e:
            self.logger.debug(f"Error running Bandit on {file_path}: {str(e)}")
        
        return vulnerabilities
    
    async def _run_pylint(self, file_path: str) -> List[CodeVulnerability]:
        """Run Pylint analysis on Python file"""
        vulnerabilities = []
        
        try:
            # Configure Pylint
            reporter = lint.CyclomaticComplexityReporter()
            linter = lint.PyLinter(reporter=reporter)
            
            # Load configuration
            linter.load_default_plugins()
            
            # Run analysis
            linter.check([file_path])
            
            # Get security-related messages
            security_msgs = ['W0703', 'R0902', 'R0903', 'R0904', 'C0111']
            
            for msg in linter.reporter.messages:
                if msg.msg_id in security_msgs:
                    vulnerabilities.append(CodeVulnerability(
                        id=f"pylint_{msg.msg_id}_{msg.line}",
                        file_path=file_path,
                        line_number=msg.line,
                        column_number=msg.column,
                        vulnerability_type="Code Quality",
                        severity="low",
                        confidence="medium",
                        message=msg.msg,
                        code_snippet=self._get_code_snippet_from_file(file_path, msg.line),
                        cwe_id=None,
                        owasp_category=None,
                        remediation="Improve code quality and structure.",
                        references=[]
                    ))
            
        except Exception as e:
            self.logger.debug(f"Error running Pylint on {file_path}: {str(e)}")
        
        return vulnerabilities
    
    async def _run_semgrep(self, file_path: str, language: str) -> List[CodeVulnerability]:
        """Run Semgrep analysis on file"""
        vulnerabilities = []
        
        try:
            # Configure Semgrep
            config = {
                'targets': [file_path],
                'config': self.semgrep_config,
                'output_format': 'json'
            }
            
            # Run Semgrep
            result = semgrep_main.main(config)
            
            if result and 'results' in result:
                for semgrep_result in result['results']:
                    vulnerabilities.append(CodeVulnerability(
                        id=f"semgrep_{semgrep_result.get('check_id', 'unknown')}_{semgrep_result.get('line', 0)}",
                        file_path=file_path,
                        line_number=semgrep_result.get('line', 0),
                        column_number=semgrep_result.get('col', 0),
                        vulnerability_type=semgrep_result.get('metadata', {}).get('category', 'Security'),
                        severity=semgrep_result.get('metadata', {}).get('severity', 'INFO'),
                        confidence=semgrep_result.get('metadata', {}).get('confidence', 'MEDIUM'),
                        message=semgrep_result.get('message', 'Security issue detected'),
                        code_snippet=semgrep_result.get('lines', ''),
                        cwe_id=semgrep_result.get('metadata', {}).get('cwe_id'),
                        owasp_category=semgrep_result.get('metadata', {}).get('owasp_category'),
                        remediation=semgrep_result.get('metadata', {}).get('remediation', 'Review and fix the identified issue.'),
                        references=semgrep_result.get('metadata', {}).get('references', [])
                    ))
            
        except Exception as e:
            self.logger.debug(f"Error running Semgrep on {file_path}: {str(e)}")
        
        return vulnerabilities
    
    async def _analyze_security_rules(self, file_path: str, content: str, language: str) -> List[CodeVulnerability]:
        """Analyze using custom security rules"""
        vulnerabilities = []
        
        try:
            # Get security rules for the language
            rules = await self.security_rules.get_rules_for_language(language)
            
            for rule in rules:
                rule_vulns = await self.security_rules.apply_rule(rule, file_path, content)
                vulnerabilities.extend(rule_vulns)
            
        except Exception as e:
            self.logger.debug(f"Error in security rules analysis for {file_path}: {str(e)}")
        
        return vulnerabilities
    
    async def _calculate_metrics(self, content: str, language: str) -> Dict[str, Any]:
        """Calculate code metrics"""
        metrics = {}
        
        try:
            lines = content.split('\n')
            
            # Basic metrics
            metrics['total_lines'] = len(lines)
            metrics['code_lines'] = len([line for line in lines if line.strip() and not line.strip().startswith('#')])
            metrics['comment_lines'] = len([line for line in lines if line.strip().startswith('#')])
            metrics['blank_lines'] = len([line for line in lines if not line.strip()])
            
            # Complexity metrics (simplified)
            metrics['cyclomatic_complexity'] = content.count('if') + content.count('while') + content.count('for') + content.count('case') + 1
            
            # Security metrics
            metrics['dangerous_functions'] = len(re.findall(r'\b(eval|exec|system|shell_exec|passthru)\b', content, re.IGNORECASE))
            metrics['sql_queries'] = len(re.findall(r'\b(SELECT|INSERT|UPDATE|DELETE|FROM)\b', content, re.IGNORECASE))
            metrics['crypto_functions'] = len(re.findall(r'\b(md5|sha1|sha256|sha512|encrypt|decrypt)\b', content, re.IGNORECASE))
            
        except Exception as e:
            self.logger.debug(f"Error calculating metrics: {str(e)}")
        
        return metrics
    
    def _get_code_snippet(self, content: str, line_number: int, context: int = 3) -> str:
        """Get code snippet around a specific line"""
        lines = content.split('\n')
        start = max(0, line_number - context - 1)
        end = min(len(lines), line_number + context)
        
        snippet_lines = []
        for i in range(start, end):
            prefix = ">>> " if i == line_number - 1 else "    "
            snippet_lines.append(f"{prefix}{lines[i]}")
        
        return '\n'.join(snippet_lines)
    
    def _get_code_snippet_from_file(self, file_path: str, line_number: int, context: int = 3) -> str:
        """Get code snippet from file around a specific line"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            return self._get_code_snippet(content, line_number, context)
        except:
            return f"Line {line_number}: Unable to retrieve code snippet"
    
    def _deduplicate_vulnerabilities(self, vulnerabilities: List[CodeVulnerability]) -> List[CodeVulnerability]:
        """Remove duplicate vulnerabilities"""
        seen = set()
        unique_vulns = []
        
        for vuln in vulnerabilities:
            # Create unique key based on file, line, and type
            key = (vuln.file_path, vuln.line_number, vuln.vulnerability_type)
            if key not in seen:
                seen.add(key)
                unique_vulns.append(vuln)
        
        return unique_vulns
    
    def _convert_bandit_severity(self, bandit_severity: str) -> str:
        """Convert Bandit severity to standard severity"""
        severity_map = {
            'LOW': 'low',
            'MEDIUM': 'medium',
            'HIGH': 'high'
        }
        return severity_map.get(bandit_severity, 'medium')
    
    def _convert_bandit_confidence(self, bandit_confidence: str) -> str:
        """Convert Bandit confidence to standard confidence"""
        confidence_map = {
            'LOW': 'low',
            'MEDIUM': 'medium',
            'HIGH': 'high'
        }
        return confidence_map.get(bandit_confidence, 'medium')
    
    def _create_bandit_config(self) -> Dict[str, Any]:
        """Create Bandit configuration"""
        return {
            'tests': ['B101', 'B102', 'B103', 'B104', 'B105', 'B106', 'B107', 'B108', 'B110', 'B112', 'B201', 'B301', 'B302', 'B303', 'B304', 'B305', 'B306', 'B307', 'B308', 'B309', 'B310', 'B311', 'B312', 'B313', 'B314', 'B315', 'B316', 'B317', 'B318', 'B319', 'B320', 'B321', 'B322', 'B323', 'B324', 'B325', 'B401', 'B402', 'B403', 'B404', 'B405', 'B406', 'B407', 'B408', 'B409', 'B410', 'B411', 'B412', 'B413', 'B501', 'B502', 'B503', 'B504', 'B505', 'B506', 'B507', 'B601', 'B602', 'B603', 'B604', 'B605', 'B606', 'B607', 'B608', 'B609', 'B610', 'B611', 'B701', 'B702', 'B703'],
            'skips': [],
            'exclude_dirs': [],
            'severity_level': 'medium',
            'confidence_level': 'medium',
            'progress': False
        }
    
    def _create_pylint_config(self) -> Dict[str, Any]:
        """Create Pylint configuration"""
        return {
            'disable': ['C0111', 'R0903', 'R0902', 'W0703'],
            'enable': ['all'],
            'reports': False,
            'score': False
        }
    
    def _create_semgrep_config(self) -> Dict[str, Any]:
        """Create Semgrep configuration"""
        return {
            'rules': [
                'p/security-audit',
                'p/owasp-top-ten',
                'p/cwe-top-25',
                'p/secrets',
                'p/insecure-transport'
            ],
            'exclude': ['test', 'tests', 'node_modules'],
            'severity': 'WARNING'
        }

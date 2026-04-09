"""
Pattern matcher module for matching vulnerability patterns in source code
"""

import logging
import re
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass

from utils.config import Config


@dataclass
class VulnerabilityPattern:
    """Data class for vulnerability patterns"""
    id: str
    name: str
    description: str
    type: str
    severity: str
    confidence: str
    message: str
    regex: str
    language: str
    cwe_id: Optional[str]
    owasp_category: Optional[str]
    remediation: str
    references: List[str]


class PatternMatcher:
    """Pattern matcher for detecting vulnerability patterns in source code"""
    
    def __init__(self, config: Config):
        """Initialize the pattern matcher"""
        self.config = config
        self.logger = logging.getLogger(__name__)
        
        # Load vulnerability patterns
        self.patterns = self._load_vulnerability_patterns()
        
        # Language-specific pattern collections
        self.language_patterns = self._organize_patterns_by_language()
    
    def _load_vulnerability_patterns(self) -> Dict[str, VulnerabilityPattern]:
        """Load vulnerability patterns"""
        patterns = {}
        
        # Python patterns
        patterns['python_hardcoded_secret'] = VulnerabilityPattern(
            id='python_hardcoded_secret',
            name='Hardcoded Secret',
            description='Hardcoded secret or password in Python code',
            type='hardcoded_secret',
            severity='high',
            confidence='high',
            message='Hardcoded secret detected in variable assignment',
            regex=r'(password|secret|key|token|api_key|private_key)\s*=\s*["\'][^"\']+["\']',
            language='python',
            cwe_id='CWE-798',
            owasp_category='A02:2021-Cryptographic Failures',
            remediation='Use environment variables or secure configuration management.',
            references=['https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures/']
        )
        
        patterns['python_sql_injection'] = VulnerabilityPattern(
            id='python_sql_injection',
            name='SQL Injection',
            description='Potential SQL injection vulnerability in Python',
            type='sql_injection',
            severity='critical',
            confidence='medium',
            message='SQL query with string concatenation detected',
            regex=r'(execute|executemany)\s*\([^)]*\+[^)]*\)',
            language='python',
            cwe_id='CWE-89',
            owasp_category='A03:2021-Injection',
            remediation='Use parameterized queries or prepared statements.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/']
        )
        
        patterns['python_eval_usage'] = VulnerabilityPattern(
            id='python_eval_usage',
            name='Dangerous eval() Usage',
            description='Use of eval() function in Python code',
            type='code_injection',
            severity='high',
            confidence='high',
            message='Dangerous eval() function usage detected',
            regex=r'\beval\s*\(',
            language='python',
            cwe_id='CWE-94',
            owasp_category='A03:2021-Injection',
            remediation='Avoid using eval(). Use safer alternatives.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/']
        )
        
        patterns['python_weak_crypto'] = VulnerabilityPattern(
            id='python_weak_crypto',
            name='Weak Cryptography',
            description='Use of weak cryptographic functions in Python',
            type='weak_cryptography',
            severity='medium',
            confidence='high',
            message='Weak cryptographic function detected',
            regex=r'\b(md5|sha1)\s*\(',
            language='python',
            cwe_id='CWE-327',
            owasp_category='A02:2021-Cryptographic Failures',
            remediation='Use strong cryptographic functions (SHA-256, SHA-512, bcrypt).',
            references=['https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures/']
        )
        
        # JavaScript patterns
        patterns['js_xss_innerhtml'] = VulnerabilityPattern(
            id='js_xss_innerhtml',
            name='XSS - innerHTML Assignment',
            description='Potential XSS vulnerability using innerHTML',
            type='xss',
            severity='high',
            confidence='medium',
            message='innerHTML assignment may be vulnerable to XSS',
            regex=r'\.innerHTML\s*=',
            language='javascript',
            cwe_id='CWE-79',
            owasp_category='A03:2021-Injection',
            remediation='Use textContent or sanitize input before using innerHTML.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/']
        )
        
        patterns['js_eval_usage'] = VulnerabilityPattern(
            id='js_eval_usage',
            name='Dangerous eval() Usage',
            description='Use of eval() function in JavaScript',
            type='code_injection',
            severity='high',
            confidence='high',
            message='Dangerous eval() function usage detected',
            regex=r'\beval\s*\(',
            language='javascript',
            cwe_id='CWE-94',
            owasp_category='A03:2021-Injection',
            remediation='Avoid using eval(). Use safer alternatives.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/']
        )
        
        patterns['js_document_write'] = VulnerabilityPattern(
            id='js_document_write',
            name='XSS - document.write() Usage',
            description='Potential XSS vulnerability using document.write()',
            type='xss',
            severity='high',
            confidence='medium',
            message='document.write() may be vulnerable to XSS',
            regex=r'document\.write\s*\(',
            language='javascript',
            cwe_id='CWE-79',
            owasp_category='A03:2021-Injection',
            remediation='Avoid using document.write() with user input.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/']
        )
        
        # Java patterns
        patterns['java_sql_statement'] = VulnerabilityPattern(
            id='java_sql_statement',
            name='SQL Injection - Statement Usage',
            description='Potential SQL injection using Statement.execute()',
            type='sql_injection',
            severity='high',
            confidence='medium',
            message='Statement.execute() may be vulnerable to SQL injection',
            regex=r'Statement\.execute\s*\(',
            language='java',
            cwe_id='CWE-89',
            owasp_category='A03:2021-Injection',
            remediation='Use PreparedStatement with parameterized queries.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/']
        )
        
        patterns['java_path_traversal'] = VulnerabilityPattern(
            id='java_path_traversal',
            name='Path Traversal',
            description='Potential path traversal vulnerability',
            type='path_traversal',
            severity='high',
            confidence='medium',
            message='File path may be vulnerable to traversal attacks',
            regex=r'new\s+File\s*\([^)]*\.\.',
            language='java',
            cwe_id='CWE-22',
            owasp_category='A01:2021-Broken Access Control',
            remediation='Validate and sanitize file paths. Use a whitelist of allowed files.',
            references=['https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control/']
        )
        
        patterns['java_weak_crypto'] = VulnerabilityPattern(
            id='java_weak_crypto',
            name='Weak Cryptography',
            description='Use of weak cryptographic algorithms in Java',
            type='weak_cryptography',
            severity='medium',
            confidence='high',
            message='Weak cryptographic algorithm detected',
            regex=r'MessageDigest\.getInstance\s*\(\s*["\'](?:MD5|SHA1)["\']',
            language='java',
            cwe_id='CWE-327',
            owasp_category='A02:2021-Cryptographic Failures',
            remediation='Use strong cryptographic algorithms (SHA-256, SHA-512).',
            references=['https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures/']
        )
        
        # C/C++ patterns
        patterns['c_buffer_overflow'] = VulnerabilityPattern(
            id='c_buffer_overflow',
            name='Buffer Overflow',
            description='Potential buffer overflow vulnerability',
            type='buffer_overflow',
            severity='high',
            confidence='high',
            message='Unsafe buffer operation detected',
            regex=r'\b(strcpy|strcat|sprintf|gets)\s*\(',
            language='c',
            cwe_id='CWE-120',
            owasp_category='A03:2021-Injection',
            remediation='Use safe string functions (strncpy_s, strncat_s, snprintf).',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/']
        )
        
        patterns['cpp_buffer_overflow'] = VulnerabilityPattern(
            id='cpp_buffer_overflow',
            name='Buffer Overflow',
            description='Potential buffer overflow vulnerability in C++',
            type='buffer_overflow',
            severity='high',
            confidence='high',
            message='Unsafe buffer operation detected',
            regex=r'\b(strcpy|strcat|sprintf|gets)\s*\(',
            language='cpp',
            cwe_id='CWE-120',
            owasp_category='A03:2021-Injection',
            remediation='Use safe string functions (strncpy_s, strncat_s, snprintf).',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/']
        )
        
        # PHP patterns
        patterns['php_eval_usage'] = VulnerabilityPattern(
            id='php_eval_usage',
            name='Dangerous eval() Usage',
            description='Use of eval() function in PHP',
            type='code_injection',
            severity='high',
            confidence='high',
            message='Dangerous eval() function usage detected',
            regex=r'\beval\s*\(',
            language='php',
            cwe_id='CWE-94',
            owasp_category='A03:2021-Injection',
            remediation='Avoid using eval(). Use safer alternatives.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/']
        )
        
        patterns['php_sql_injection'] = VulnerabilityPattern(
            id='php_sql_injection',
            name='SQL Injection',
            description='Potential SQL injection vulnerability in PHP',
            type='sql_injection',
            severity='critical',
            confidence='medium',
            message='SQL query with string concatenation detected',
            regex=r'(mysql_query|mysqli_query|PDO::query)\s*\([^)]*\$[^)]*\.[^)]*\)',
            language='php',
            cwe_id='CWE-89',
            owasp_category='A03:2021-Injection',
            remediation='Use parameterized queries or prepared statements.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/']
        )
        
        patterns['php_file_inclusion'] = VulnerabilityPattern(
            id='php_file_inclusion',
            name='File Inclusion',
            description='Potential file inclusion vulnerability',
            type='file_inclusion',
            severity='high',
            confidence='medium',
            message='File inclusion may be vulnerable to path traversal',
            regex=r'(include|require)(?:_once)?\s*\([^)]*\$',
            language='php',
            cwe_id='CWE-98',
            owasp_category='A01:2021-Broken Access Control',
            remediation='Validate and sanitize file paths. Use a whitelist of allowed files.',
            references=['https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control/']
        )
        
        # Ruby patterns
        patterns['ruby_eval_usage'] = VulnerabilityPattern(
            id='ruby_eval_usage',
            name='Dangerous eval() Usage',
            description='Use of eval() function in Ruby',
            type='code_injection',
            severity='high',
            confidence='high',
            message='Dangerous eval() function usage detected',
            regex=r'\beval\s*\(',
            language='ruby',
            cwe_id='CWE-94',
            owasp_category='A03:2021-Injection',
            remediation='Avoid using eval(). Use safer alternatives.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/']
        )
        
        patterns['ruby_sql_injection'] = VulnerabilityPattern(
            id='ruby_sql_injection',
            name='SQL Injection',
            description='Potential SQL injection vulnerability in Ruby',
            type='sql_injection',
            severity='critical',
            confidence='medium',
            message='SQL query with string interpolation detected',
            regex=r'(execute|query)\s*\([^)]*#\{[^}]*\}[^)]*\)',
            language='ruby',
            cwe_id='CWE-89',
            owasp_category='A03:2021-Injection',
            remediation='Use parameterized queries or prepared statements.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/']
        )
        
        return patterns
    
    def _organize_patterns_by_language(self) -> Dict[str, List[VulnerabilityPattern]]:
        """Organize patterns by programming language"""
        language_patterns = {}
        
        for pattern in self.patterns.values():
            language = pattern.language
            if language not in language_patterns:
                language_patterns[language] = []
            language_patterns[language].append(pattern)
        
        return language_patterns
    
    async def get_patterns_for_language(self, language: str) -> List[VulnerabilityPattern]:
        """Get vulnerability patterns for a specific language"""
        return self.language_patterns.get(language.lower(), [])
    
    async def match_patterns(self, content: str, language: str) -> List[Dict[str, Any]]:
        """Match vulnerability patterns in source code"""
        matches = []
        
        try:
            patterns = await self.get_patterns_for_language(language)
            
            for pattern in patterns:
                try:
                    regex = re.compile(pattern.regex, re.MULTILINE | re.IGNORECASE)
                    pattern_matches = regex.finditer(content)
                    
                    for match in pattern_matches:
                        line_num = content[:match.start()].count('\n') + 1
                        col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                        
                        matches.append({
                            'pattern_id': pattern.id,
                            'name': pattern.name,
                            'description': pattern.description,
                            'type': pattern.type,
                            'severity': pattern.severity,
                            'confidence': pattern.confidence,
                            'message': pattern.message,
                            'line_number': line_num,
                            'column_number': col_num,
                            'match': match.group(),
                            'language': language,
                            'cwe_id': pattern.cwe_id,
                            'owasp_category': pattern.owasp_category,
                            'remediation': pattern.remediation,
                            'references': pattern.references
                        })
                
                except re.error as e:
                    self.logger.error(f"Invalid regex pattern {pattern.id}: {str(e)}")
                    continue
        
        except Exception as e:
            self.logger.error(f"Error matching patterns: {str(e)}")
        
        return matches
    
    async def add_pattern(self, pattern: VulnerabilityPattern) -> bool:
        """Add a new vulnerability pattern"""
        try:
            self.patterns[pattern.id] = pattern
            
            # Update language patterns
            language = pattern.language
            if language not in self.language_patterns:
                self.language_patterns[language] = []
            self.language_patterns[language].append(pattern)
            
            self.logger.info(f"Added vulnerability pattern: {pattern.id}")
            return True
            
        except Exception as e:
            self.logger.error(f"Error adding pattern: {str(e)}")
            return False
    
    async def remove_pattern(self, pattern_id: str) -> bool:
        """Remove a vulnerability pattern"""
        try:
            if pattern_id in self.patterns:
                pattern = self.patterns[pattern_id]
                del self.patterns[pattern_id]
                
                # Update language patterns
                language = pattern.language
                if language in self.language_patterns:
                    self.language_patterns[language] = [
                        p for p in self.language_patterns[language] 
                        if p.id != pattern_id
                    ]
                
                self.logger.info(f"Removed vulnerability pattern: {pattern_id}")
                return True
            else:
                self.logger.warning(f"Pattern not found: {pattern_id}")
                return False
                
        except Exception as e:
            self.logger.error(f"Error removing pattern: {str(e)}")
            return False
    
    async def update_pattern(self, pattern_id: str, updates: Dict[str, Any]) -> bool:
        """Update a vulnerability pattern"""
        try:
            if pattern_id in self.patterns:
                pattern = self.patterns[pattern_id]
                
                # Update fields
                for field, value in updates.items():
                    if hasattr(pattern, field):
                        setattr(pattern, field, value)
                
                self.logger.info(f"Updated vulnerability pattern: {pattern_id}")
                return True
            else:
                self.logger.warning(f"Pattern not found: {pattern_id}")
                return False
                
        except Exception as e:
            self.logger.error(f"Error updating pattern: {str(e)}")
            return False
    
    async def get_pattern_by_id(self, pattern_id: str) -> Optional[VulnerabilityPattern]:
        """Get a pattern by ID"""
        return self.patterns.get(pattern_id)
    
    async def search_patterns(self, query: str, field: Optional[str] = None) -> List[VulnerabilityPattern]:
        """Search vulnerability patterns"""
        results = []
        query_lower = query.lower()
        
        for pattern in self.patterns.values():
            if field:
                # Search in specific field
                field_value = getattr(pattern, field, "")
                if isinstance(field_value, str) and query_lower in field_value.lower():
                    results.append(pattern)
            else:
                # Search in all fields
                pattern_dict = pattern.__dict__
                for value in pattern_dict.values():
                    if isinstance(value, str) and query_lower in value.lower():
                        results.append(pattern)
                        break
        
        return results
    
    async def get_patterns_by_severity(self, severity: str) -> List[VulnerabilityPattern]:
        """Get patterns by severity level"""
        return [p for p in self.patterns.values() if p.severity == severity]
    
    async def get_patterns_by_type(self, vulnerability_type: str) -> List[VulnerabilityPattern]:
        """Get patterns by vulnerability type"""
        return [p for p in self.patterns.values() if p.type == vulnerability_type]
    
    async def validate_pattern(self, pattern: VulnerabilityPattern) -> Tuple[bool, List[str]]:
        """Validate a vulnerability pattern"""
        errors = []
        
        # Check required fields
        required_fields = ['id', 'name', 'description', 'type', 'severity', 'confidence', 'regex', 'language']
        for field in required_fields:
            if not getattr(pattern, field, None):
                errors.append(f"Missing required field: {field}")
        
        # Validate regex
        try:
            re.compile(pattern.regex)
        except re.error as e:
            errors.append(f"Invalid regex pattern: {str(e)}")
        
        # Validate severity
        valid_severities = ['low', 'medium', 'high', 'critical']
        if pattern.severity not in valid_severities:
            errors.append(f"Invalid severity: {pattern.severity}. Must be one of {valid_severities}")
        
        # Validate confidence
        valid_confidences = ['low', 'medium', 'high']
        if pattern.confidence not in valid_confidences:
            errors.append(f"Invalid confidence: {pattern.confidence}. Must be one of {valid_confidences}")
        
        return len(errors) == 0, errors
    
    async def get_statistics(self) -> Dict[str, Any]:
        """Get pattern statistics"""
        stats = {
            'total_patterns': len(self.patterns),
            'patterns_by_language': {},
            'patterns_by_severity': {},
            'patterns_by_type': {}
        }
        
        # Language breakdown
        for language, patterns in self.language_patterns.items():
            stats['patterns_by_language'][language] = len(patterns)
        
        # Severity breakdown
        for pattern in self.patterns.values():
            severity = pattern.severity
            stats['patterns_by_severity'][severity] = stats['patterns_by_severity'].get(severity, 0) + 1
        
        # Type breakdown
        for pattern in self.patterns.values():
            vuln_type = pattern.type
            stats['patterns_by_type'][vuln_type] = stats['patterns_by_type'].get(vuln_type, 0) + 1
        
        return stats

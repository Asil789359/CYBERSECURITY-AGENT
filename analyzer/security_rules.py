"""
Security rules module for applying custom security rules to source code
"""

import logging
import re
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass

from utils.config import Config


@dataclass
class SecurityRule:
    """Data class for security rules"""
    id: str
    name: str
    description: str
    category: str
    severity: str
    language: str
    condition: str
    action: str
    message: str
    cwe_id: Optional[str]
    owasp_category: Optional[str]
    remediation: str
    references: List[str]
    enabled: bool


class SecurityRules:
    """Security rules engine for applying custom security rules"""
    
    def __init__(self, config: Config):
        """Initialize the security rules engine"""
        self.config = config
        self.logger = logging.getLogger(__name__)
        
        # Load security rules
        self.rules = self._load_security_rules()
        
        # Rule engine
        self.rule_engine = RuleEngine()
    
    def _load_security_rules(self) -> Dict[str, SecurityRule]:
        """Load security rules"""
        rules = {}
        
        # Python security rules
        rules['python_no_hardcoded_secrets'] = SecurityRule(
            id='python_no_hardcoded_secrets',
            name='No Hardcoded Secrets',
            description='Detect hardcoded secrets and passwords in Python code',
            category='credentials',
            severity='high',
            language='python',
            condition='contains_secret_assignment',
            action='report_vulnerability',
            message='Hardcoded secret detected: {variable_name}',
            cwe_id='CWE-798',
            owasp_category='A02:2021-Cryptographic Failures',
            remediation='Use environment variables or secure configuration management.',
            references=['https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures/'],
            enabled=True
        )
        
        rules['python_secure_sql_queries'] = SecurityRule(
            id='python_secure_sql_queries',
            name='Secure SQL Queries',
            description='Ensure SQL queries use parameterized statements',
            category='injection',
            severity='critical',
            language='python',
            condition='contains_unsafe_sql',
            action='report_vulnerability',
            message='Unsafe SQL query detected: {query_type}',
            cwe_id='CWE-89',
            owasp_category='A03:2021-Injection',
            remediation='Use parameterized queries or prepared statements.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/'],
            enabled=True
        )
        
        rules['python_no_eval_exec'] = SecurityRule(
            id='python_no_eval_exec',
            name='No eval/exec Usage',
            description='Prevent usage of eval() and exec() functions',
            category='code_injection',
            severity='high',
            language='python',
            condition='contains_dangerous_eval',
            action='report_vulnerability',
            message='Dangerous function usage detected: {function_name}',
            cwe_id='CWE-94',
            owasp_category='A03:2021-Injection',
            remediation='Avoid using eval/exec. Use safer alternatives.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/'],
            enabled=True
        )
        
        # JavaScript security rules
        rules['js_no_innerhtml_user_input'] = SecurityRule(
            id='js_no_innerhtml_user_input',
            name='No innerHTML with User Input',
            description='Prevent innerHTML usage with potential user input',
            category='xss',
            severity='high',
            language='javascript',
            condition='contains_unsafe_innerhtml',
            action='report_vulnerability',
            message='Unsafe innerHTML usage detected',
            cwe_id='CWE-79',
            owasp_category='A03:2021-Injection',
            remediation='Use textContent or sanitize input before using innerHTML.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/'],
            enabled=True
        )
        
        rules['js_no_eval_user_input'] = SecurityRule(
            id='js_no_eval_user_input',
            name='No eval with User Input',
            description='Prevent eval() usage with potential user input',
            category='code_injection',
            severity='critical',
            language='javascript',
            condition='contains_unsafe_eval',
            action='report_vulnerability',
            message='Unsafe eval() usage detected',
            cwe_id='CWE-94',
            owasp_category='A03:2021-Injection',
            remediation='Avoid using eval() with user input.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/'],
            enabled=True
        )
        
        # Java security rules
        rules['java_secure_file_operations'] = SecurityRule(
            id='java_secure_file_operations',
            name='Secure File Operations',
            description='Ensure file operations are secure and validated',
            category='path_traversal',
            severity='high',
            language='java',
            condition='contains_unsafe_file_ops',
            action='report_vulnerability',
            message='Unsafe file operation detected',
            cwe_id='CWE-22',
            owasp_category='A01:2021-Broken Access Control',
            remediation='Validate and sanitize file paths. Use a whitelist of allowed files.',
            references=['https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control/'],
            enabled=True
        )
        
        rules['java_secure_sql_queries'] = SecurityRule(
            id='java_secure_sql_queries',
            name='Secure SQL Queries',
            description='Ensure SQL queries use PreparedStatement',
            category='injection',
            severity='critical',
            language='java',
            condition='contains_unsafe_sql',
            action='report_vulnerability',
            message='Unsafe SQL query detected',
            cwe_id='CWE-89',
            owasp_category='A03:2021-Injection',
            remediation='Use PreparedStatement with parameterized queries.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/'],
            enabled=True
        )
        
        # C/C++ security rules
        rules['c_secure_buffer_operations'] = SecurityRule(
            id='c_secure_buffer_operations',
            name='Secure Buffer Operations',
            description='Ensure buffer operations are safe and bounded',
            category='buffer_overflow',
            severity='high',
            language='c',
            condition='contains_unsafe_buffer_ops',
            action='report_vulnerability',
            message='Unsafe buffer operation detected: {function_name}',
            cwe_id='CWE-120',
            owasp_category='A03:2021-Injection',
            remediation='Use safe buffer functions (strncpy_s, strncat_s, snprintf).',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/'],
            enabled=True
        )
        
        rules['cpp_secure_buffer_operations'] = SecurityRule(
            id='cpp_secure_buffer_operations',
            name='Secure Buffer Operations',
            description='Ensure buffer operations are safe and bounded in C++',
            category='buffer_overflow',
            severity='high',
            language='cpp',
            condition='contains_unsafe_buffer_ops',
            action='report_vulnerability',
            message='Unsafe buffer operation detected: {function_name}',
            cwe_id='CWE-120',
            owasp_category='A03:2021-Injection',
            remediation='Use safe buffer functions (strncpy_s, strncat_s, snprintf) or C++ string classes.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/'],
            enabled=True
        )
        
        # PHP security rules
        rules['php_secure_file_inclusion'] = SecurityRule(
            id='php_secure_file_inclusion',
            name='Secure File Inclusion',
            description='Ensure file inclusion operations are secure',
            category='file_inclusion',
            severity='high',
            language='php',
            condition='contains_unsafe_file_inclusion',
            action='report_vulnerability',
            message='Unsafe file inclusion detected',
            cwe_id='CWE-98',
            owasp_category='A01:2021-Broken Access Control',
            remediation='Validate and sanitize file paths. Use a whitelist of allowed files.',
            references=['https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control/'],
            enabled=True
        )
        
        rules['php_secure_user_input'] = SecurityRule(
            id='php_secure_user_input',
            name='Secure User Input Handling',
            description='Ensure user input is properly validated and sanitized',
            category='injection',
            severity='high',
            language='php',
            condition='contains_unsafe_user_input',
            action='report_vulnerability',
            message='Unsafe user input handling detected',
            cwe_id='CWE-20',
            owasp_category='A03:2021-Injection',
            remediation='Validate and sanitize all user input.',
            references=['https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/'],
            enabled=True
        )
        
        return rules
    
    async def get_rules_for_language(self, language: str) -> List[SecurityRule]:
        """Get security rules for a specific language"""
        return [rule for rule in self.rules.values() if rule.language == language and rule.enabled]
    
    async def apply_rule(self, rule: SecurityRule, file_path: str, content: str) -> List[Dict[str, Any]]:
        """Apply a security rule to source code"""
        vulnerabilities = []
        
        try:
            # Evaluate rule condition
            condition_result = await self.rule_engine.evaluate_condition(rule.condition, content)
            
            if condition_result['matches']:
                for match in condition_result['matches']:
                    line_num = content[:match['start']].count('\n') + 1
                    col_num = match['start'] - content.rfind('\n', 0, match['start']) - 1
                    
                    vulnerabilities.append({
                        'rule_id': rule.id,
                        'name': rule.name,
                        'description': rule.description,
                        'category': rule.category,
                        'severity': rule.severity,
                        'line_number': line_num,
                        'column_number': col_num,
                        'message': rule.message.format(**match.get('context', {})),
                        'match': match.get('text', ''),
                        'language': rule.language,
                        'cwe_id': rule.cwe_id,
                        'owasp_category': rule.owasp_category,
                        'remediation': rule.remediation,
                        'references': rule.references
                    })
        
        except Exception as e:
            self.logger.error(f"Error applying rule {rule.id}: {str(e)}")
        
        return vulnerabilities
    
    async def add_rule(self, rule: SecurityRule) -> bool:
        """Add a new security rule"""
        try:
            self.rules[rule.id] = rule
            self.logger.info(f"Added security rule: {rule.id}")
            return True
        except Exception as e:
            self.logger.error(f"Error adding rule: {str(e)}")
            return False
    
    async def remove_rule(self, rule_id: str) -> bool:
        """Remove a security rule"""
        try:
            if rule_id in self.rules:
                del self.rules[rule_id]
                self.logger.info(f"Removed security rule: {rule_id}")
                return True
            else:
                self.logger.warning(f"Rule not found: {rule_id}")
                return False
        except Exception as e:
            self.logger.error(f"Error removing rule: {str(e)}")
            return False
    
    async def update_rule(self, rule_id: str, updates: Dict[str, Any]) -> bool:
        """Update a security rule"""
        try:
            if rule_id in self.rules:
                rule = self.rules[rule_id]
                for field, value in updates.items():
                    if hasattr(rule, field):
                        setattr(rule, field, value)
                self.logger.info(f"Updated security rule: {rule_id}")
                return True
            else:
                self.logger.warning(f"Rule not found: {rule_id}")
                return False
        except Exception as e:
            self.logger.error(f"Error updating rule: {str(e)}")
            return False
    
    async def enable_rule(self, rule_id: str) -> bool:
        """Enable a security rule"""
        return await self.update_rule(rule_id, {'enabled': True})
    
    async def disable_rule(self, rule_id: str) -> bool:
        """Disable a security rule"""
        return await self.update_rule(rule_id, {'enabled': False})
    
    async def get_rule_by_id(self, rule_id: str) -> Optional[SecurityRule]:
        """Get a rule by ID"""
        return self.rules.get(rule_id)
    
    async def search_rules(self, query: str, field: Optional[str] = None) -> List[SecurityRule]:
        """Search security rules"""
        results = []
        query_lower = query.lower()
        
        for rule in self.rules.values():
            if field:
                # Search in specific field
                field_value = getattr(rule, field, "")
                if isinstance(field_value, str) and query_lower in field_value.lower():
                    results.append(rule)
            else:
                # Search in all fields
                rule_dict = rule.__dict__
                for value in rule_dict.values():
                    if isinstance(value, str) and query_lower in value.lower():
                        results.append(rule)
                        break
        
        return results
    
    async def get_rules_by_category(self, category: str) -> List[SecurityRule]:
        """Get rules by category"""
        return [rule for rule in self.rules.values() if rule.category == category]
    
    async def get_rules_by_severity(self, severity: str) -> List[SecurityRule]:
        """Get rules by severity"""
        return [rule for rule in self.rules.values() if rule.severity == severity]


class RuleEngine:
    """Rule engine for evaluating security rule conditions"""
    
    def __init__(self):
        """Initialize the rule engine"""
        self.logger = logging.getLogger(__name__)
        
        # Condition evaluators
        self.condition_evaluators = {
            'contains_secret_assignment': self._contains_secret_assignment,
            'contains_unsafe_sql': self._contains_unsafe_sql,
            'contains_dangerous_eval': self._contains_dangerous_eval,
            'contains_unsafe_innerhtml': self._contains_unsafe_innerhtml,
            'contains_unsafe_eval': self._contains_unsafe_eval,
            'contains_unsafe_file_ops': self._contains_unsafe_file_ops,
            'contains_unsafe_file_inclusion': self._contains_unsafe_file_inclusion,
            'contains_unsafe_user_input': self._contains_unsafe_user_input
        }
    
    async def evaluate_condition(self, condition: str, content: str) -> Dict[str, Any]:
        """Evaluate a rule condition"""
        try:
            evaluator = self.condition_evaluators.get(condition)
            if evaluator:
                return await evaluator(content)
            else:
                self.logger.warning(f"Unknown condition: {condition}")
                return {'matches': [], 'count': 0}
        except Exception as e:
            self.logger.error(f"Error evaluating condition {condition}: {str(e)}")
            return {'matches': [], 'count': 0}
    
    async def _contains_secret_assignment(self, content: str) -> Dict[str, Any]:
        """Check for secret assignment patterns"""
        matches = []
        
        # Secret variable patterns
        secret_patterns = [
            r'(password|secret|key|token|api_key|private_key)\s*=\s*["\'][^"\']+["\']',
            r'(password|secret|key|token|api_key|private_key)\s*=\s*f["\'][^"\']*["\']',
            r'(password|secret|key|token|api_key|private_key)\s*=\s*r["\'][^"\']*["\']'
        ]
        
        for pattern in secret_patterns:
            regex = re.compile(pattern, re.MULTILINE | re.IGNORECASE)
            for match in regex.finditer(content):
                matches.append({
                    'start': match.start(),
                    'end': match.end(),
                    'text': match.group(),
                    'context': {
                        'variable_name': match.group(1)
                    }
                })
        
        return {'matches': matches, 'count': len(matches)}
    
    async def _contains_unsafe_sql(self, content: str) -> Dict[str, Any]:
        """Check for unsafe SQL patterns"""
        matches = []
        
        # Unsafe SQL patterns
        sql_patterns = [
            r'(execute|executemany|query)\s*\([^)]*\+[^)]*\)',
            r'(execute|executemany|query)\s*\([^)]*%[^)]*\)',
            r'SELECT.*FROM.*WHERE.*\+',
            r'INSERT.*INTO.*VALUES.*\+',
            r'UPDATE.*SET.*\+',
            r'DELETE.*FROM.*WHERE.*\+',
            r'Statement\.execute\s*\(',
            r'createStatement\s*\('
        ]
        
        for pattern in sql_patterns:
            regex = re.compile(pattern, re.MULTILINE | re.IGNORECASE)
            for match in regex.finditer(content):
                matches.append({
                    'start': match.start(),
                    'end': match.end(),
                    'text': match.group(),
                    'context': {
                        'query_type': 'SQL injection risk'
                    }
                })
        
        return {'matches': matches, 'count': len(matches)}
    
    async def _contains_dangerous_eval(self, content: str) -> Dict[str, Any]:
        """Check for dangerous eval/exec patterns"""
        matches = []
        
        # Dangerous function patterns
        dangerous_patterns = [
            r'\beval\s*\(',
            r'\bexec\s*\(',
            r'\bexecfile\s*\(',
            r'\bcompile\s*\(',
            r'\bglobal\s*\('
        ]
        
        for pattern in dangerous_patterns:
            regex = re.compile(pattern, re.MULTILINE)
            for match in regex.finditer(content):
                matches.append({
                    'start': match.start(),
                    'end': match.end(),
                    'text': match.group(),
                    'context': {
                        'function_name': match.group().replace('(', '')
                    }
                })
        
        return {'matches': matches, 'count': len(matches)}
    
    async def _contains_unsafe_innerhtml(self, content: str) -> Dict[str, Any]:
        """Check for unsafe innerHTML patterns"""
        matches = []
        
        # Unsafe innerHTML patterns
        innerhtml_patterns = [
            r'\.innerHTML\s*=',
            r'\.outerHTML\s*=',
            r'document\.write\s*\(',
            r'document\.writeln\s*\('
        ]
        
        for pattern in innerhtml_patterns:
            regex = re.compile(pattern, re.MULTILINE)
            for match in regex.finditer(content):
                matches.append({
                    'start': match.start(),
                    'end': match.end(),
                    'text': match.group(),
                    'context': {}
                })
        
        return {'matches': matches, 'count': len(matches)}
    
    async def _contains_unsafe_eval(self, content: str) -> Dict[str, Any]:
        """Check for unsafe eval patterns"""
        matches = []
        
        # Unsafe eval patterns
        eval_patterns = [
            r'\beval\s*\(',
            r'\bFunction\s*\(',
            r'\bsetTimeout\s*\([^,]*,\s*[^)]*\)',
            r'\bsetInterval\s*\([^,]*,\s*[^)]*\)'
        ]
        
        for pattern in eval_patterns:
            regex = re.compile(pattern, re.MULTILINE)
            for match in regex.finditer(content):
                matches.append({
                    'start': match.start(),
                    'end': match.end(),
                    'text': match.group(),
                    'context': {}
                })
        
        return {'matches': matches, 'count': len(matches)}
    
    async def _contains_unsafe_file_ops(self, content: str) -> Dict[str, Any]:
        """Check for unsafe file operations"""
        matches = []
        
        # Unsafe file operation patterns
        file_patterns = [
            r'new\s+File\s*\([^)]*\.\.',
            r'fopen\s*\([^)]*\.\.',
            r'open\s*\([^)]*\.\.',
            r'readfile\s*\([^)]*\.\.',
            r'file_get_contents\s*\([^)]*\.\.',
            r'\.\./',
            r'\.\.\\'
        ]
        
        for pattern in file_patterns:
            regex = re.compile(pattern, re.MULTILINE)
            for match in regex.finditer(content):
                matches.append({
                    'start': match.start(),
                    'end': match.end(),
                    'text': match.group(),
                    'context': {}
                })
        
        return {'matches': matches, 'count': len(matches)}
    
    async def _contains_unsafe_file_inclusion(self, content: str) -> Dict[str, Any]:
        """Check for unsafe file inclusion patterns"""
        matches = []
        
        # Unsafe file inclusion patterns
        inclusion_patterns = [
            r'(include|require)(?:_once)?\s*\([^)]*\$',
            r'(include|require)(?:_once)?\s*\([^)]*\.\.',
            r'(include|require)(?:_once)?\s*\([^)]*http'
        ]
        
        for pattern in inclusion_patterns:
            regex = re.compile(pattern, re.MULTILINE | re.IGNORECASE)
            for match in regex.finditer(content):
                matches.append({
                    'start': match.start(),
                    'end': match.end(),
                    'text': match.group(),
                    'context': {}
                })
        
        return {'matches': matches, 'count': len(matches)}
    
    async def _contains_unsafe_user_input(self, content: str) -> Dict[str, Any]:
        """Check for unsafe user input patterns"""
        matches = []
        
        # Unsafe user input patterns
        input_patterns = [
            r'\$_GET\[',
            r'\$_POST\[',
            r'\$_REQUEST\[',
            r'\$_COOKIE\[',
            r'\$_SERVER\[',
            r'\$_FILES\['
        ]
        
        for pattern in input_patterns:
            regex = re.compile(pattern, re.MULTILINE)
            for match in regex.finditer(content):
                matches.append({
                    'start': match.start(),
                    'end': match.end(),
                    'text': match.group(),
                    'context': {}
                })
        
        return {'matches': matches, 'count': len(matches)}

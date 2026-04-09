"""
Logging utilities for cybersecurity agent
"""

import logging
import logging.handlers
import os
from typing import Optional


def setup_logging(log_level: str = "INFO", log_file: str = "cybersecurity_agent.log", 
                  log_max_size: int = 10*1024*1024, log_backup_count: int = 5) -> logging.Logger:
    """Setup logging configuration"""
    
    # Create logs directory if it doesn't exist
    log_dir = os.path.dirname(log_file)
    if log_dir and not os.path.exists(log_dir):
        os.makedirs(log_dir, exist_ok=True)
    
    # Configure root logger
    logger = logging.getLogger()
    logger.setLevel(getattr(logging, log_level.upper()))
    
    # Clear existing handlers
    logger.handlers.clear()
    
    # Create formatter
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)
    
    # File handler with rotation
    file_handler = logging.handlers.RotatingFileHandler(
        log_file, maxBytes=log_max_size, backupCount=log_backup_count
    )
    file_handler.setLevel(getattr(logging, log_level.upper()))
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    
    return logger


def get_logger(name: str) -> logging.Logger:
    """Get logger with specific name"""
    return logging.getLogger(name)


class SecurityLogger:
    """Specialized logger for security events"""
    
    def __init__(self, name: str = "security"):
        self.logger = logging.getLogger(name)
        self.setup_security_logger()
    
    def setup_security_logger(self):
        """Setup security-specific logger"""
        # Create security log file
        security_log_file = "security_events.log"
        
        # Create file handler for security events
        security_handler = logging.handlers.RotatingFileHandler(
            security_log_file, maxBytes=10*1024*1024, backupCount=10
        )
        
        # Create formatter for security events
        security_formatter = logging.Formatter(
            '%(asctime)s - SECURITY - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        security_handler.setFormatter(security_formatter)
        security_handler.setLevel(logging.INFO)
        
        self.logger.addHandler(security_handler)
        self.logger.setLevel(logging.INFO)
    
    def log_scan_start(self, target: str, scan_type: str):
        """Log scan start event"""
        self.logger.info(f"SCAN_START - Target: {target}, Type: {scan_type}")
    
    def log_scan_complete(self, target: str, scan_type: str, vulnerabilities_found: int):
        """Log scan completion event"""
        self.logger.info(f"SCAN_COMPLETE - Target: {target}, Type: {scan_type}, Vulnerabilities: {vulnerabilities_found}")
    
    def log_vulnerability_found(self, target: str, vulnerability_type: str, severity: str):
        """Log vulnerability discovery"""
        self.logger.warning(f"VULNERABILITY_FOUND - Target: {target}, Type: {vulnerability_type}, Severity: {severity}")
    
    def log_exploit_generated(self, vulnerability_id: str, exploit_type: str):
        """Log exploit generation"""
        self.logger.info(f"EXPLOIT_GENERATED - Vulnerability: {vulnerability_id}, Type: {exploit_type}")
    
    def log_exploit_tested(self, exploit_id: str, result: str):
        """Log exploit testing"""
        self.logger.info(f"EXPLOIT_TESTED - Exploit: {exploit_id}, Result: {result}")
    
    def log_access_attempt(self, ip_address: str, user_agent: str, success: bool):
        """Log access attempt"""
        status = "SUCCESS" if success else "FAILED"
        self.logger.info(f"ACCESS_ATTEMPT - IP: {ip_address}, User-Agent: {user_agent}, Status: {status}")
    
    def log_suspicious_activity(self, activity: str, details: str):
        """Log suspicious activity"""
        self.logger.warning(f"SUSPICIOUS_ACTIVITY - Activity: {activity}, Details: {details}")
    
    def log_block_attempt(self, ip_address: str, reason: str):
        """Log IP blocking attempt"""
        self.logger.info(f"BLOCK_ATTEMPT - IP: {ip_address}, Reason: {reason}")
    
    def log_data_breach(self, target: str, data_type: str, severity: str):
        """Log data breach event"""
        self.logger.critical(f"DATA_BREACH - Target: {target}, Type: {data_type}, Severity: {severity}")
    
    def log_privilege_escalation(self, user: str, from_level: str, to_level: str):
        """Log privilege escalation"""
        self.logger.warning(f"PRIVILEGE_ESCALATION - User: {user}, From: {from_level}, To: {to_level}")
    
    def log_configuration_change(self, component: str, change: str, user: str):
        """Log configuration change"""
        self.logger.info(f"CONFIG_CHANGE - Component: {component}, Change: {change}, User: {user}")
    
    def log_error(self, component: str, error: str, context: str = ""):
        """Log error event"""
        self.logger.error(f"ERROR - Component: {component}, Error: {error}, Context: {context}")


class AuditLogger:
    """Audit logger for compliance and forensics"""
    
    def __init__(self, name: str = "audit"):
        self.logger = logging.getLogger(name)
        self.setup_audit_logger()
    
    def setup_audit_logger(self):
        """Setup audit-specific logger"""
        # Create audit log file
        audit_log_file = "audit.log"
        
        # Create file handler for audit events
        audit_handler = logging.handlers.RotatingFileHandler(
            audit_log_file, maxBytes=50*1024*1024, backupCount=20
        )
        
        # Create formatter for audit events
        audit_formatter = logging.Formatter(
            '%(asctime)s - AUDIT - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        audit_handler.setFormatter(audit_formatter)
        audit_handler.setLevel(logging.INFO)
        
        self.logger.addHandler(audit_handler)
        self.logger.setLevel(logging.INFO)
    
    def log_user_action(self, user_id: str, action: str, resource: str, result: str):
        """Log user action"""
        self.logger.info(f"USER_ACTION - User: {user_id}, Action: {action}, Resource: {resource}, Result: {result}")
    
    def log_system_event(self, event_type: str, description: str, user_id: str = None):
        """Log system event"""
        user_info = f", User: {user_id}" if user_id else ""
        self.logger.info(f"SYSTEM_EVENT - Type: {event_type}, Description: {description}{user_info}")
    
    def log_data_access(self, user_id: str, data_type: str, record_id: str, purpose: str):
        """Log data access"""
        self.logger.info(f"DATA_ACCESS - User: {user_id}, Type: {data_type}, Record: {record_id}, Purpose: {purpose}")
    
    def log_permission_change(self, admin_id: str, user_id: str, permission: str, action: str):
        """Log permission change"""
        self.logger.info(f"PERMISSION_CHANGE - Admin: {admin_id}, User: {user_id}, Permission: {permission}, Action: {action}")
    
    def log_login_attempt(self, user_id: str, ip_address: str, success: bool, method: str = "password"):
        """Log login attempt"""
        status = "SUCCESS" if success else "FAILED"
        self.logger.info(f"LOGIN_ATTEMPT - User: {user_id}, IP: {ip_address}, Status: {status}, Method: {method}")
    
    def log_export(self, user_id: str, data_type: str, record_count: int, format: str):
        """Log data export"""
        self.logger.info(f"DATA_EXPORT - User: {user_id}, Type: {data_type}, Count: {record_count}, Format: {format}")
    
    def log_deletion(self, user_id: str, data_type: str, record_id: str, reason: str):
        """Log data deletion"""
        self.logger.info(f"DATA_DELETION - User: {user_id}, Type: {data_type}, Record: {record_id}, Reason: {reason}")


class PerformanceLogger:
    """Performance logger for monitoring system performance"""
    
    def __init__(self, name: str = "performance"):
        self.logger = logging.getLogger(name)
        self.setup_performance_logger()
    
    def setup_performance_logger(self):
        """Setup performance-specific logger"""
        # Create performance log file
        perf_log_file = "performance.log"
        
        # Create file handler for performance events
        perf_handler = logging.handlers.RotatingFileHandler(
            perf_log_file, maxBytes=20*1024*1024, backupCount=5
        )
        
        # Create formatter for performance events
        perf_formatter = logging.Formatter(
            '%(asctime)s - PERF - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        perf_handler.setFormatter(perf_formatter)
        perf_handler.setLevel(logging.INFO)
        
        self.logger.addHandler(perf_handler)
        self.logger.setLevel(logging.INFO)
    
    def log_scan_performance(self, target: str, scan_type: str, duration: float, vulnerabilities: int):
        """Log scan performance"""
        self.logger.info(f"SCAN_PERF - Target: {target}, Type: {scan_type}, Duration: {duration:.2f}s, Vulnerabilities: {vulnerabilities}")
    
    def log_analysis_performance(self, code_path: str, analysis_type: str, duration: float, files: int):
        """Log analysis performance"""
        self.logger.info(f"ANALYSIS_PERF - Path: {code_path}, Type: {analysis_type}, Duration: {duration:.2f}s, Files: {files}")
    
    def log_exploit_performance(self, exploit_id: str, generation_time: float, test_time: float):
        """Log exploit performance"""
        self.logger.info(f"EXPLOIT_PERF - ID: {exploit_id}, Generation: {generation_time:.2f}s, Test: {test_time:.2f}s")
    
    def log_api_performance(self, endpoint: str, method: str, duration: float, status_code: int):
        """Log API performance"""
        self.logger.info(f"API_PERF - Endpoint: {endpoint}, Method: {method}, Duration: {duration:.2f}s, Status: {status_code}")
    
    def log_database_performance(self, operation: str, table: str, duration: float, records: int):
        """Log database performance"""
        self.logger.info(f"DB_PERF - Operation: {operation}, Table: {table}, Duration: {duration:.2f}s, Records: {records}")
    
    def log_memory_usage(self, component: str, memory_mb: float, threshold_mb: float):
        """Log memory usage"""
        self.logger.info(f"MEMORY_USAGE - Component: {component}, Memory: {memory_mb:.2f}MB, Threshold: {threshold_mb}MB")
    
    def log_cpu_usage(self, component: str, cpu_percent: float, duration: float):
        """Log CPU usage"""
        self.logger.info(f"CPU_USAGE - Component: {component}, CPU: {cpu_percent:.2f}%, Duration: {duration:.2f}s")


# Global logger instances
security_logger = SecurityLogger()
audit_logger = AuditLogger()
performance_logger = PerformanceLogger()

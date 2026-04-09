"""
Configuration management for cybersecurity agent
"""

import os
import logging
from typing import Dict, Any, Optional
from dataclasses import dataclass


@dataclass
class Config:
    """Configuration class for cybersecurity agent"""
    
    # Database configuration
    database_url: str = "sqlite:///cybersecurity_agent.db"
    
    # Scanning configuration
    max_scan_threads: int = 50
    scan_timeout: int = 30
    scan_delay: float = 0.1
    
    # Analysis configuration
    max_analysis_threads: int = 20
    analysis_timeout: int = 60
    
    # Fuzzing configuration
    max_fuzz_threads: int = 10
    fuzz_timeout: int = 10
    fuzz_delay: float = 0.5
    
    # Exploit configuration
    max_exploit_threads: int = 5
    exploit_timeout: int = 30
    
    # Web interface configuration
    web_host: str = "0.0.0.0"
    web_port: int = 8080
    web_debug: bool = False
    
    # API configuration
    api_timeout: int = 30
    api_rate_limit: int = 100
    
    # Logging configuration
    log_level: str = "INFO"
    log_file: str = "cybersecurity_agent.log"
    log_max_size: int = 10 * 1024 * 1024  # 10MB
    log_backup_count: int = 5
    
    # Security configuration
    enable_authentication: bool = False
    secret_key: str = "your-secret-key-change-this"
    session_timeout: int = 3600
    
    # External API configuration
    virustotal_api_key: Optional[str] = None
    shodan_api_key: Optional[str] = None
    censys_api_key: Optional[str] = None
    
    # Report configuration
    report_output_dir: str = "reports"
    report_retention_days: int = 90
    
    # Notification configuration
    enable_notifications: bool = False
    email_smtp_server: Optional[str] = None
    email_smtp_port: int = 587
    email_username: Optional[str] = None
    email_password: Optional[str] = None
    
    def __init__(self, config_file: Optional[str] = None):
        """Initialize configuration"""
        self.load_config(config_file)
    
    def load_config(self, config_file: Optional[str] = None):
        """Load configuration from file and environment variables"""
        # Load from environment variables first
        self._load_from_env()
        
        # Load from config file if provided
        if config_file and os.path.exists(config_file):
            self._load_from_file(config_file)
        
        # Validate configuration
        self._validate_config()
    
    def _load_from_env(self):
        """Load configuration from environment variables"""
        # Database
        self.database_url = os.getenv("DATABASE_URL", self.database_url)
        
        # Scanning
        self.max_scan_threads = int(os.getenv("MAX_SCAN_THREADS", self.max_scan_threads))
        self.scan_timeout = int(os.getenv("SCAN_TIMEOUT", self.scan_timeout))
        self.scan_delay = float(os.getenv("SCAN_DELAY", self.scan_delay))
        
        # Analysis
        self.max_analysis_threads = int(os.getenv("MAX_ANALYSIS_THREADS", self.max_analysis_threads))
        self.analysis_timeout = int(os.getenv("ANALYSIS_TIMEOUT", self.analysis_timeout))
        
        # Fuzzing
        self.max_fuzz_threads = int(os.getenv("MAX_FUZZ_THREADS", self.max_fuzz_threads))
        self.fuzz_timeout = int(os.getenv("FUZZ_TIMEOUT", self.fuzz_timeout))
        self.fuzz_delay = float(os.getenv("FUZZ_DELAY", self.fuzz_delay))
        
        # Exploit
        self.max_exploit_threads = int(os.getenv("MAX_EXPLOIT_THREADS", self.max_exploit_threads))
        self.exploit_timeout = int(os.getenv("EXPLOIT_TIMEOUT", self.exploit_timeout))
        
        # Web interface
        self.web_host = os.getenv("WEB_HOST", self.web_host)
        self.web_port = int(os.getenv("WEB_PORT", self.web_port))
        self.web_debug = os.getenv("WEB_DEBUG", "false").lower() == "true"
        
        # API
        self.api_timeout = int(os.getenv("API_TIMEOUT", self.api_timeout))
        self.api_rate_limit = int(os.getenv("API_RATE_LIMIT", self.api_rate_limit))
        
        # Logging
        self.log_level = os.getenv("LOG_LEVEL", self.log_level)
        self.log_file = os.getenv("LOG_FILE", self.log_file)
        self.log_max_size = int(os.getenv("LOG_MAX_SIZE", self.log_max_size))
        self.log_backup_count = int(os.getenv("LOG_BACKUP_COUNT", self.log_backup_count))
        
        # Security
        self.enable_authentication = os.getenv("ENABLE_AUTHENTICATION", "false").lower() == "true"
        self.secret_key = os.getenv("SECRET_KEY", self.secret_key)
        self.session_timeout = int(os.getenv("SESSION_TIMEOUT", self.session_timeout))
        
        # External APIs
        self.virustotal_api_key = os.getenv("VIRUSTOTAL_API_KEY")
        self.shodan_api_key = os.getenv("SHODAN_API_KEY")
        self.censys_api_key = os.getenv("CENSYS_API_KEY")
        
        # Reports
        self.report_output_dir = os.getenv("REPORT_OUTPUT_DIR", self.report_output_dir)
        self.report_retention_days = int(os.getenv("REPORT_RETENTION_DAYS", self.report_retention_days))
        
        # Notifications
        self.enable_notifications = os.getenv("ENABLE_NOTIFICATIONS", "false").lower() == "true"
        self.email_smtp_server = os.getenv("EMAIL_SMTP_SERVER")
        self.email_smtp_port = int(os.getenv("EMAIL_SMTP_PORT", self.email_smtp_port))
        self.email_username = os.getenv("EMAIL_USERNAME")
        self.email_password = os.getenv("EMAIL_PASSWORD")
    
    def _load_from_file(self, config_file: str):
        """Load configuration from file"""
        try:
            import json
            
            with open(config_file, 'r') as f:
                config_data = json.load(f)
            
            # Update configuration with file values
            for key, value in config_data.items():
                if hasattr(self, key):
                    setattr(self, key, value)
                    
        except Exception as e:
            logging.error(f"Error loading config file {config_file}: {str(e)}")
    
    def _validate_config(self):
        """Validate configuration values"""
        # Validate numeric values
        if self.max_scan_threads < 1 or self.max_scan_threads > 1000:
            self.max_scan_threads = 50
        
        if self.scan_timeout < 1 or self.scan_timeout > 300:
            self.scan_timeout = 30
        
        if self.web_port < 1 or self.web_port > 65535:
            self.web_port = 8080
        
        # Validate log level
        valid_log_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
        if self.log_level not in valid_log_levels:
            self.log_level = "INFO"
        
        # Validate directories
        if not os.path.exists(self.report_output_dir):
            os.makedirs(self.report_output_dir, exist_ok=True)
    
    def get_database_url(self) -> str:
        """Get database URL"""
        return self.database_url
    
    def get_web_config(self) -> Dict[str, Any]:
        """Get web interface configuration"""
        return {
            "host": self.web_host,
            "port": self.web_port,
            "debug": self.web_debug,
            "secret_key": self.secret_key,
            "enable_authentication": self.enable_authentication,
            "session_timeout": self.session_timeout
        }
    
    def get_api_config(self) -> Dict[str, Any]:
        """Get API configuration"""
        return {
            "timeout": self.api_timeout,
            "rate_limit": self.api_rate_limit,
            "virustotal_api_key": self.virustotal_api_key,
            "shodan_api_key": self.shodan_api_key,
            "censys_api_key": self.censys_api_key
        }
    
    def get_logging_config(self) -> Dict[str, Any]:
        """Get logging configuration"""
        return {
            "level": self.log_level,
            "file": self.log_file,
            "max_size": self.log_max_size,
            "backup_count": self.log_backup_count
        }
    
    def get_scan_config(self) -> Dict[str, Any]:
        """Get scanning configuration"""
        return {
            "max_threads": self.max_scan_threads,
            "timeout": self.scan_timeout,
            "delay": self.scan_delay
        }
    
    def get_analysis_config(self) -> Dict[str, Any]:
        """Get analysis configuration"""
        return {
            "max_threads": self.max_analysis_threads,
            "timeout": self.analysis_timeout
        }
    
    def get_fuzz_config(self) -> Dict[str, Any]:
        """Get fuzzing configuration"""
        return {
            "max_threads": self.max_fuzz_threads,
            "timeout": self.fuzz_timeout,
            "delay": self.fuzz_delay
        }
    
    def get_exploit_config(self) -> Dict[str, Any]:
        """Get exploit configuration"""
        return {
            "max_threads": self.max_exploit_threads,
            "timeout": self.exploit_timeout
        }
    
    def get_notification_config(self) -> Dict[str, Any]:
        """Get notification configuration"""
        return {
            "enable": self.enable_notifications,
            "smtp_server": self.email_smtp_server,
            "smtp_port": self.email_smtp_port,
            "username": self.email_username,
            "password": self.email_password
        }
    
    def save_config(self, config_file: str):
        """Save configuration to file"""
        try:
            import json
            
            config_data = {}
            for attr in dir(self):
                if not attr.startswith('_') and not callable(getattr(self, attr)):
                    config_data[attr] = getattr(self, attr)
            
            with open(config_file, 'w') as f:
                json.dump(config_data, f, indent=2)
                
        except Exception as e:
            logging.error(f"Error saving config file {config_file}: {str(e)}")
    
    def update_config(self, **kwargs):
        """Update configuration values"""
        for key, value in kwargs.items():
            if hasattr(self, key):
                setattr(self, key, value)
        
        # Re-validate after update
        self._validate_config()
    
    def is_production(self) -> bool:
        """Check if running in production mode"""
        return os.getenv("ENVIRONMENT", "development").lower() == "production"
    
    def is_debug(self) -> bool:
        """Check if debug mode is enabled"""
        return self.web_debug or not self.is_production()
    
    def get_env(self) -> str:
        """Get current environment"""
        return os.getenv("ENVIRONMENT", "development")

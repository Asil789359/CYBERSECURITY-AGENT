"""
Database models for cybersecurity agent
"""

import time
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from sqlalchemy import Column, Integer, String, Text, Float, DateTime, Boolean, JSON
from sqlalchemy.ext.declarative import declarative_base

Base = declarative_base()


class ScanResult(Base):
    """Database model for scan results"""
    __tablename__ = 'scan_results'
    
    id = Column(Integer, primary_key=True)
    scan_id = Column(String(100), unique=True, nullable=False)
    target = Column(String(500), nullable=False)
    scan_type = Column(String(50), nullable=False)
    status = Column(String(20), default='completed')
    start_time = Column(DateTime, nullable=False)
    end_time = Column(DateTime, nullable=False)
    duration = Column(Float, nullable=False)
    total_vulnerabilities = Column(Integer, default=0)
    critical_vulnerabilities = Column(Integer, default=0)
    high_vulnerabilities = Column(Integer, default=0)
    medium_vulnerabilities = Column(Integer, default=0)
    low_vulnerabilities = Column(Integer, default=0)
    info_vulnerabilities = Column(Integer, default=0)
    scan_data = Column(JSON, nullable=True)
    metadata = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=time.time)
    updated_at = Column(DateTime, default=time.time, onupdate=time.time)


class Vulnerability(Base):
    """Database model for vulnerabilities"""
    __tablename__ = 'vulnerabilities'
    
    id = Column(Integer, primary_key=True)
    vulnerability_id = Column(String(100), nullable=False)
    scan_id = Column(String(100), nullable=False)
    target = Column(String(500), nullable=False)
    vulnerability_type = Column(String(100), nullable=False)
    severity = Column(String(20), nullable=False)
    confidence = Column(String(20), nullable=True)
    description = Column(Text, nullable=True)
    evidence = Column(Text, nullable=True)
    file_path = Column(String(1000), nullable=True)
    line_number = Column(Integer, nullable=True)
    column_number = Column(Integer, nullable=True)
    port = Column(Integer, nullable=True)
    service = Column(String(100), nullable=True)
    protocol = Column(String(20), nullable=True)
    payload = Column(Text, nullable=True)
    cwe_id = Column(String(20), nullable=True)
    owasp_category = Column(String(100), nullable=True)
    cvss_score = Column(Float, nullable=True)
    exploit_available = Column(Boolean, default=False)
    remediation = Column(Text, nullable=True)
    references = Column(JSON, nullable=True)
    metadata = Column(JSON, nullable=True)
    status = Column(String(20), default='open')
    assigned_to = Column(String(100), nullable=True)
    fixed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=time.time)
    updated_at = Column(DateTime, default=time.time, onupdate=time.time)


class AnalysisResult(Base):
    """Database model for code analysis results"""
    __tablename__ = 'analysis_results'
    
    id = Column(Integer, primary_key=True)
    analysis_id = Column(String(100), unique=True, nullable=False)
    code_path = Column(String(1000), nullable=False)
    analysis_type = Column(String(50), nullable=False)
    language = Column(String(50), nullable=True)
    status = Column(String(20), default='completed')
    start_time = Column(DateTime, nullable=False)
    end_time = Column(DateTime, nullable=False)
    duration = Column(Float, nullable=False)
    total_vulnerabilities = Column(Integer, default=0)
    files_analyzed = Column(Integer, default=0)
    lines_of_code = Column(Integer, default=0)
    complexity_score = Column(Float, nullable=True)
    analysis_data = Column(JSON, nullable=True)
    metrics = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=time.time)
    updated_at = Column(DateTime, default=time.time, onupdate=time.time)


class ExploitResult(Base):
    """Database model for exploit results"""
    __tablename__ = 'exploit_results'
    
    id = Column(Integer, primary_key=True)
    exploit_id = Column(String(100), unique=True, nullable=False)
    vulnerability_id = Column(String(100), nullable=False)
    target = Column(String(500), nullable=False)
    exploit_type = Column(String(100), nullable=False)
    status = Column(String(20), default='generated')
    success_rate = Column(Float, nullable=True)
    exploit_code = Column(Text, nullable=True)
    test_results = Column(JSON, nullable=True)
    execution_time = Column(Float, nullable=True)
    risk_level = Column(String(20), nullable=True)
    payload = Column(Text, nullable=True)
    technique = Column(String(100), nullable=True)
    metadata = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=time.time)
    updated_at = Column(DateTime, default=time.time, onupdate=time.time)


class RecheckResult(Base):
    """Database model for recheck results"""
    __tablename__ = 'recheck_results'
    
    id = Column(Integer, primary_key=True)
    recheck_id = Column(String(100), unique=True, nullable=False)
    original_scan_id = Column(String(100), nullable=False)
    new_scan_id = Column(String(100), nullable=False)
    target = Column(String(500), nullable=False)
    status = Column(String(20), default='completed')
    start_time = Column(DateTime, nullable=False)
    end_time = Column(DateTime, nullable=False)
    duration = Column(Float, nullable=False)
    new_vulnerabilities = Column(Integer, default=0)
    fixed_vulnerabilities = Column(Integer, default=0)
    persistent_vulnerabilities = Column(Integer, default=0)
    severity_changes = Column(Integer, default=0)
    comparison_data = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=time.time)
    updated_at = Column(DateTime, default=time.time, onupdate=time.time)


class Report(Base):
    """Database model for reports"""
    __tablename__ = 'reports'
    
    id = Column(Integer, primary_key=True)
    report_id = Column(String(100), unique=True, nullable=False)
    report_type = Column(String(50), nullable=False)
    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    target = Column(String(500), nullable=True)
    scan_ids = Column(JSON, nullable=True)
    analysis_ids = Column(JSON, nullable=True)
    format = Column(String(20), nullable=False)
    status = Column(String(20), default='generated')
    file_path = Column(String(1000), nullable=True)
    file_size = Column(Integer, nullable=True)
    generated_at = Column(DateTime, nullable=False)
    expires_at = Column(DateTime, nullable=True)
    download_count = Column(Integer, default=0)
    metadata = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=time.time)
    updated_at = Column(DateTime, default=time.time, onupdate=time.time)


class Target(Base):
    """Database model for targets"""
    __tablename__ = 'targets'
    
    id = Column(Integer, primary_key=True)
    target_id = Column(String(100), unique=True, nullable=False)
    name = Column(String(500), nullable=False)
    type = Column(String(50), nullable=False)  # web, network, code, api
    address = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    owner = Column(String(100), nullable=True)
    tags = Column(JSON, nullable=True)
    metadata = Column(JSON, nullable=True)
    last_scanned = Column(DateTime, nullable=True)
    scan_count = Column(Integer, default=0)
    vulnerability_count = Column(Integer, default=0)
    risk_score = Column(Float, nullable=True)
    status = Column(String(20), default='active')
    created_at = Column(DateTime, default=time.time)
    updated_at = Column(DateTime, default=time.time, onupdate=time.time)


class User(Base):
    """Database model for users"""
    __tablename__ = 'users'
    
    id = Column(Integer, primary_key=True)
    user_id = Column(String(100), unique=True, nullable=False)
    username = Column(String(100), nullable=False)
    email = Column(String(255), nullable=False)
    role = Column(String(50), default='analyst')
    permissions = Column(JSON, nullable=True)
    preferences = Column(JSON, nullable=True)
    last_login = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=time.time)
    updated_at = Column(DateTime, default=time.time, onupdate=time.time)


class Configuration(Base):
    """Database model for configuration"""
    __tablename__ = 'configurations'
    
    id = Column(Integer, primary_key=True)
    config_id = Column(String(100), unique=True, nullable=False)
    name = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    category = Column(String(50), nullable=False)
    config_data = Column(JSON, nullable=False)
    is_active = Column(Boolean, default=True)
    version = Column(String(20), nullable=True)
    created_by = Column(String(100), nullable=True)
    created_at = Column(DateTime, default=time.time)
    updated_at = Column(DateTime, default=time.time, onupdate=time.time)


class AuditLog(Base):
    """Database model for audit logs"""
    __tablename__ = 'audit_logs'
    
    id = Column(Integer, primary_key=True)
    log_id = Column(String(100), unique=True, nullable=False)
    user_id = Column(String(100), nullable=True)
    action = Column(String(100), nullable=False)
    resource_type = Column(String(50), nullable=False)
    resource_id = Column(String(100), nullable=False)
    details = Column(JSON, nullable=True)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(500), nullable=True)
    timestamp = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=time.time)


# Data class equivalents for non-database operations
@dataclass
class ScanResultData:
    """Data class for scan results"""
    scan_id: str
    target: str
    scan_type: str
    status: str
    start_time: float
    end_time: float
    duration: float
    total_vulnerabilities: int
    critical_vulnerabilities: int
    high_vulnerabilities: int
    medium_vulnerabilities: int
    low_vulnerabilities: int
    info_vulnerabilities: int
    scan_data: Dict[str, Any]
    metadata: Dict[str, Any]


@dataclass
class VulnerabilityData:
    """Data class for vulnerability data"""
    vulnerability_id: str
    scan_id: str
    target: str
    vulnerability_type: str
    severity: str
    confidence: str
    description: str
    evidence: str
    file_path: Optional[str]
    line_number: Optional[int]
    column_number: Optional[int]
    port: Optional[int]
    service: Optional[str]
    protocol: Optional[str]
    payload: Optional[str]
    cwe_id: Optional[str]
    owasp_category: Optional[str]
    cvss_score: Optional[float]
    exploit_available: bool
    remediation: str
    references: List[str]
    metadata: Dict[str, Any]
    status: str
    assigned_to: Optional[str]
    fixed_at: Optional[float]


@dataclass
class AnalysisResultData:
    """Data class for analysis results"""
    analysis_id: str
    code_path: str
    analysis_type: str
    language: str
    status: str
    start_time: float
    end_time: float
    duration: float
    total_vulnerabilities: int
    files_analyzed: int
    lines_of_code: int
    complexity_score: Optional[float]
    analysis_data: Dict[str, Any]
    metrics: Dict[str, Any]


@dataclass
class ExploitResultData:
    """Data class for exploit results"""
    exploit_id: str
    vulnerability_id: str
    target: str
    exploit_type: str
    status: str
    success_rate: Optional[float]
    exploit_code: str
    test_results: Dict[str, Any]
    execution_time: Optional[float]
    risk_level: str
    payload: Optional[str]
    technique: str
    metadata: Dict[str, Any]


@dataclass
class RecheckResultData:
    """Data class for recheck results"""
    recheck_id: str
    original_scan_id: str
    new_scan_id: str
    target: str
    status: str
    start_time: float
    end_time: float
    duration: float
    new_vulnerabilities: int
    fixed_vulnerabilities: int
    persistent_vulnerabilities: int
    severity_changes: int
    comparison_data: Dict[str, Any]


@dataclass
class ReportData:
    """Data class for report data"""
    report_id: str
    report_type: str
    title: str
    description: str
    target: Optional[str]
    scan_ids: List[str]
    analysis_ids: List[str]
    format: str
    status: str
    file_path: Optional[str]
    file_size: Optional[int]
    generated_at: float
    expires_at: Optional[float]
    download_count: int
    metadata: Dict[str, Any]

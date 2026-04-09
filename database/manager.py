"""
Database manager for cybersecurity agent
"""

import asyncio
import logging
import time
import uuid
from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime, timedelta

from sqlalchemy import create_engine, and_, or_, desc, func
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.exc import SQLAlchemyError

from .models import (
    Base, ScanResult, Vulnerability, AnalysisResult, ExploitResult, 
    RecheckResult, Report, Target, User, Configuration, AuditLog,
    ScanResultData, VulnerabilityData, AnalysisResultData, 
    ExploitResultData, RecheckResultData, ReportData
)
from utils.config import Config


class DatabaseManager:
    """Database manager for cybersecurity agent"""
    
    def __init__(self, database_url: str):
        """Initialize database manager"""
        self.database_url = database_url
        self.logger = logging.getLogger(__name__)
        
        # Create database engine
        self.engine = create_engine(database_url, echo=False)
        self.SessionLocal = sessionmaker(bind=self.engine)
        
        # Create tables
        self._create_tables()
    
    def _create_tables(self):
        """Create database tables"""
        try:
            Base.metadata.create_all(bind=self.engine)
            self.logger.info("Database tables created successfully")
        except Exception as e:
            self.logger.error(f"Error creating database tables: {str(e)}")
            raise
    
    def get_session(self) -> Session:
        """Get database session"""
        return self.SessionLocal()
    
    async def store_scan_results(self, target: str, recon_data: Dict[str, Any], vulnerability_data: List[Dict[str, Any]]) -> str:
        """Store scan results in database"""
        scan_id = f"scan_{int(time.time())}_{uuid.uuid4().hex[:8]}"
        
        try:
            with self.get_session() as session:
                # Create scan result record
                scan_result = ScanResult(
                    scan_id=scan_id,
                    target=target,
                    scan_type="vulnerability",
                    status="completed",
                    start_time=time.time(),
                    end_time=time.time(),
                    duration=0.0,
                    total_vulnerabilities=len(vulnerability_data),
                    scan_data={
                        "reconnaissance": recon_data,
                        "vulnerabilities": vulnerability_data
                    }
                )
                
                # Count vulnerabilities by severity
                severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
                for vuln in vulnerability_data:
                    severity = vuln.get("severity", "info").lower()
                    if severity in severity_counts:
                        severity_counts[severity] += 1
                
                scan_result.critical_vulnerabilities = severity_counts["critical"]
                scan_result.high_vulnerabilities = severity_counts["high"]
                scan_result.medium_vulnerabilities = severity_counts["medium"]
                scan_result.low_vulnerabilities = severity_counts["low"]
                scan_result.info_vulnerabilities = severity_counts["info"]
                
                session.add(scan_result)
                
                # Store individual vulnerabilities
                for vuln_data in vulnerability_data:
                    vulnerability = Vulnerability(
                        vulnerability_id=f"vuln_{uuid.uuid4().hex[:8]}",
                        scan_id=scan_id,
                        target=target,
                        vulnerability_type=vuln_data.get("name", "Unknown"),
                        severity=vuln_data.get("severity", "info"),
                        description=vuln_data.get("description", ""),
                        evidence=vuln_data.get("description", ""),
                        port=vuln_data.get("port"),
                        service=vuln_data.get("service"),
                        protocol=vuln_data.get("protocol"),
                        payload=vuln_data.get("payload"),
                        cwe_id=vuln_data.get("cve_id"),
                        cvss_score=vuln_data.get("cvss_score"),
                        exploit_available=vuln_data.get("exploit_available", False),
                        remediation="Review and fix the identified vulnerability.",
                        references=vuln_data.get("references", [])
                    )
                    session.add(vulnerability)
                
                session.commit()
                self.logger.info(f"Stored scan results for {target}, scan ID: {scan_id}")
                return scan_id
                
        except Exception as e:
            self.logger.error(f"Error storing scan results: {str(e)}")
            raise
    
    async def store_analysis_results(self, code_path: str, analysis_type: str, results: Dict[str, Any]) -> str:
        """Store code analysis results in database"""
        analysis_id = f"analysis_{int(time.time())}_{uuid.uuid4().hex[:8]}"
        
        try:
            with self.get_session() as session:
                # Create analysis result record
                analysis_result = AnalysisResult(
                    analysis_id=analysis_id,
                    code_path=code_path,
                    analysis_type=analysis_type,
                    language=results.get("language", "unknown"),
                    status="completed",
                    start_time=time.time(),
                    end_time=time.time(),
                    duration=results.get("analysis_time", 0.0),
                    total_vulnerabilities=len(results.get("vulnerabilities", [])),
                    files_analyzed=1,
                    analysis_data=results,
                    metrics=results.get("metrics", {})
                )
                
                session.add(analysis_result)
                session.commit()
                
                self.logger.info(f"Stored analysis results for {code_path}, analysis ID: {analysis_id}")
                return analysis_id
                
        except Exception as e:
            self.logger.error(f"Error storing analysis results: {str(e)}")
            raise
    
    async def store_recheck_results(self, original_scan_id: str, comparison_data: Dict[str, Any]) -> str:
        """Store recheck results in database"""
        recheck_id = f"recheck_{int(time.time())}_{uuid.uuid4().hex[:8]}"
        
        try:
            with self.get_session() as session:
                # Get original scan data
                original_scan = session.query(ScanResult).filter_by(scan_id=original_scan_id).first()
                if not original_scan:
                    raise ValueError(f"Original scan not found: {original_scan_id}")
                
                # Create recheck result record
                recheck_result = RecheckResult(
                    recheck_id=recheck_id,
                    original_scan_id=original_scan_id,
                    new_scan_id=comparison_data.get("new_scan_id", ""),
                    target=original_scan.target,
                    status="completed",
                    start_time=time.time(),
                    end_time=time.time(),
                    duration=0.0,
                    new_vulnerabilities=len(comparison_data.get("new_vulnerabilities", [])),
                    fixed_vulnerabilities=len(comparison_data.get("fixed_vulnerabilities", [])),
                    persistent_vulnerabilities=len(comparison_data.get("persistent_vulnerabilities", [])),
                    comparison_data=comparison_data
                )
                
                session.add(recheck_result)
                session.commit()
                
                self.logger.info(f"Stored recheck results, recheck ID: {recheck_id}")
                return recheck_id
                
        except Exception as e:
            self.logger.error(f"Error storing recheck results: {str(e)}")
            raise
    
    async def store_exploit(self, vulnerability_id: str, exploit_code: str, test_results: Dict[str, Any]) -> str:
        """Store exploit results in database"""
        exploit_id = f"exploit_{int(time.time())}_{uuid.uuid4().hex[:8]}"
        
        try:
            with self.get_session() as session:
                # Get vulnerability data
                vulnerability = session.query(Vulnerability).filter_by(vulnerability_id=vulnerability_id).first()
                if not vulnerability:
                    raise ValueError(f"Vulnerability not found: {vulnerability_id}")
                
                # Create exploit result record
                exploit_result = ExploitResult(
                    exploit_id=exploit_id,
                    vulnerability_id=vulnerability_id,
                    target=vulnerability.target,
                    exploit_type="proof_of_concept",
                    status="generated",
                    exploit_code=exploit_code,
                    test_results=test_results,
                    risk_level="medium",
                    technique="automated_generation"
                )
                
                session.add(exploit_result)
                session.commit()
                
                self.logger.info(f"Stored exploit results, exploit ID: {exploit_id}")
                return exploit_id
                
        except Exception as e:
            self.logger.error(f"Error storing exploit results: {str(e)}")
            raise
    
    async def get_scan_results(self, scan_id: str) -> Optional[Dict[str, Any]]:
        """Get scan results by ID"""
        try:
            with self.get_session() as session:
                scan_result = session.query(ScanResult).filter_by(scan_id=scan_id).first()
                if scan_result:
                    return {
                        "scan_id": scan_result.scan_id,
                        "target": scan_result.target,
                        "scan_type": scan_result.scan_type,
                        "status": scan_result.status,
                        "start_time": scan_result.start_time.timestamp(),
                        "end_time": scan_result.end_time.timestamp(),
                        "duration": scan_result.duration,
                        "total_vulnerabilities": scan_result.total_vulnerabilities,
                        "critical_vulnerabilities": scan_result.critical_vulnerabilities,
                        "high_vulnerabilities": scan_result.high_vulnerabilities,
                        "medium_vulnerabilities": scan_result.medium_vulnerabilities,
                        "low_vulnerabilities": scan_result.low_vulnerabilities,
                        "info_vulnerabilities": scan_result.info_vulnerabilities,
                        "scan_data": scan_result.scan_data
                    }
                return None
                
        except Exception as e:
            self.logger.error(f"Error getting scan results: {str(e)}")
            return None
    
    async def get_vulnerability(self, vulnerability_id: str) -> Optional[Dict[str, Any]]:
        """Get vulnerability by ID"""
        try:
            with self.get_session() as session:
                vulnerability = session.query(Vulnerability).filter_by(vulnerability_id=vulnerability_id).first()
                if vulnerability:
                    return {
                        "vulnerability_id": vulnerability.vulnerability_id,
                        "scan_id": vulnerability.scan_id,
                        "target": vulnerability.target,
                        "vulnerability_type": vulnerability.vulnerability_type,
                        "severity": vulnerability.severity,
                        "description": vulnerability.description,
                        "evidence": vulnerability.evidence,
                        "port": vulnerability.port,
                        "service": vulnerability.service,
                        "protocol": vulnerability.protocol,
                        "payload": vulnerability.payload,
                        "cwe_id": vulnerability.cwe_id,
                        "cvss_score": vulnerability.cvss_score,
                        "exploit_available": vulnerability.exploit_available,
                        "remediation": vulnerability.remediation,
                        "references": vulnerability.references
                    }
                return None
                
        except Exception as e:
            self.logger.error(f"Error getting vulnerability: {str(e)}")
            return None
    
    async def get_vulnerabilities_by_target(self, target: str, severity: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get vulnerabilities by target"""
        try:
            with self.get_session() as session:
                query = session.query(Vulnerability).filter_by(target=target)
                
                if severity:
                    query = query.filter_by(severity=severity)
                
                vulnerabilities = query.all()
                
                return [
                    {
                        "vulnerability_id": vuln.vulnerability_id,
                        "scan_id": vuln.scan_id,
                        "target": vuln.target,
                        "vulnerability_type": vuln.vulnerability_type,
                        "severity": vuln.severity,
                        "description": vuln.description,
                        "evidence": vuln.evidence,
                        "port": vuln.port,
                        "service": vuln.service,
                        "protocol": vuln.protocol,
                        "payload": vuln.payload,
                        "cwe_id": vuln.cwe_id,
                        "cvss_score": vuln.cvss_score,
                        "exploit_available": vuln.exploit_available,
                        "remediation": vuln.remediation,
                        "references": vuln.references,
                        "status": vuln.status,
                        "created_at": vuln.created_at.timestamp()
                    }
                    for vuln in vulnerabilities
                ]
                
        except Exception as e:
            self.logger.error(f"Error getting vulnerabilities by target: {str(e)}")
            return []
    
    async def get_recent_scans(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get recent scans"""
        try:
            with self.get_session() as session:
                scans = session.query(ScanResult).order_by(desc(ScanResult.created_at)).limit(limit).all()
                
                return [
                    {
                        "scan_id": scan.scan_id,
                        "target": scan.target,
                        "scan_type": scan.scan_type,
                        "status": scan.status,
                        "total_vulnerabilities": scan.total_vulnerabilities,
                        "critical_vulnerabilities": scan.critical_vulnerabilities,
                        "high_vulnerabilities": scan.high_vulnerabilities,
                        "medium_vulnerabilities": scan.medium_vulnerabilities,
                        "low_vulnerabilities": scan.low_vulnerabilities,
                        "info_vulnerabilities": scan.info_vulnerabilities,
                        "created_at": scan.created_at.timestamp()
                    }
                    for scan in scans
                ]
                
        except Exception as e:
            self.logger.error(f"Error getting recent scans: {str(e)}")
            return []
    
    async def get_vulnerability_statistics(self) -> Dict[str, Any]:
        """Get vulnerability statistics"""
        try:
            with self.get_session() as session:
                # Total counts
                total_vulnerabilities = session.query(Vulnerability).count()
                total_scans = session.query(ScanResult).count()
                
                # Severity breakdown
                severity_stats = session.query(
                    Vulnerability.severity,
                    func.count(Vulnerability.id)
                ).group_by(Vulnerability.severity).all()
                
                severity_breakdown = {severity: count for severity, count in severity_stats}
                
                # Type breakdown
                type_stats = session.query(
                    Vulnerability.vulnerability_type,
                    func.count(Vulnerability.id)
                ).group_by(Vulnerability.vulnerability_type).limit(20).all()
                
                type_breakdown = {vuln_type: count for vuln_type, count in type_stats}
                
                # Recent trends (last 30 days)
                thirty_days_ago = datetime.now() - timedelta(days=30)
                recent_vulns = session.query(Vulnerability).filter(
                    Vulnerability.created_at >= thirty_days_ago
                ).count()
                
                return {
                    "total_vulnerabilities": total_vulnerabilities,
                    "total_scans": total_scans,
                    "severity_breakdown": severity_breakdown,
                    "type_breakdown": type_breakdown,
                    "recent_vulnerabilities": recent_vulns
                }
                
        except Exception as e:
            self.logger.error(f"Error getting vulnerability statistics: {str(e)}")
            return {}
    
    async def update_vulnerability_status(self, vulnerability_id: str, status: str, assigned_to: Optional[str] = None) -> bool:
        """Update vulnerability status"""
        try:
            with self.get_session() as session:
                vulnerability = session.query(Vulnerability).filter_by(vulnerability_id=vulnerability_id).first()
                if vulnerability:
                    vulnerability.status = status
                    if assigned_to:
                        vulnerability.assigned_to = assigned_to
                    if status == "fixed":
                        vulnerability.fixed_at = datetime.now()
                    
                    session.commit()
                    return True
                return False
                
        except Exception as e:
            self.logger.error(f"Error updating vulnerability status: {str(e)}")
            return False
    
    async def search_vulnerabilities(self, query: str, filters: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Search vulnerabilities"""
        try:
            with self.get_session() as session:
                query_filter = session.query(Vulnerability)
                
                # Text search
                if query:
                    search_filter = or_(
                        Vulnerability.description.ilike(f"%{query}%"),
                        Vulnerability.vulnerability_type.ilike(f"%{query}%"),
                        Vulnerability.target.ilike(f"%{query}%")
                    )
                    query_filter = query_filter.filter(search_filter)
                
                # Apply filters
                if filters:
                    if "severity" in filters:
                        query_filter = query_filter.filter(Vulnerability.severity == filters["severity"])
                    if "target" in filters:
                        query_filter = query_filter.filter(Vulnerability.target == filters["target"])
                    if "status" in filters:
                        query_filter = query_filter.filter(Vulnerability.status == filters["status"])
                    if "date_from" in filters:
                        query_filter = query_filter.filter(Vulnerability.created_at >= filters["date_from"])
                    if "date_to" in filters:
                        query_filter = query_filter.filter(Vulnerability.created_at <= filters["date_to"])
                
                vulnerabilities = query_filter.order_by(desc(Vulnerability.created_at)).limit(100).all()
                
                return [
                    {
                        "vulnerability_id": vuln.vulnerability_id,
                        "scan_id": vuln.scan_id,
                        "target": vuln.target,
                        "vulnerability_type": vuln.vulnerability_type,
                        "severity": vuln.severity,
                        "description": vuln.description,
                        "evidence": vuln.evidence,
                        "port": vuln.port,
                        "service": vuln.service,
                        "protocol": vuln.protocol,
                        "payload": vuln.payload,
                        "cwe_id": vuln.cwe_id,
                        "cvss_score": vuln.cvss_score,
                        "exploit_available": vuln.exploit_available,
                        "remediation": vuln.remediation,
                        "references": vuln.references,
                        "status": vuln.status,
                        "assigned_to": vuln.assigned_to,
                        "created_at": vuln.created_at.timestamp()
                    }
                    for vuln in vulnerabilities
                ]
                
        except Exception as e:
            self.logger.error(f"Error searching vulnerabilities: {str(e)}")
            return []
    
    async def cleanup_old_data(self, days: int = 90) -> int:
        """Clean up old data"""
        try:
            cutoff_date = datetime.now() - timedelta(days=days)
            
            with self.get_session() as session:
                # Delete old scan results
                old_scans = session.query(ScanResult).filter(ScanResult.created_at < cutoff_date).all()
                scan_ids = [scan.scan_id for scan in old_scans]
                
                # Delete related vulnerabilities
                session.query(Vulnerability).filter(Vulnerability.scan_id.in_(scan_ids)).delete(synchronize_session=False)
                
                # Delete old scans
                deleted_scans = session.query(ScanResult).filter(ScanResult.created_at < cutoff_date).delete(synchronize_session=False)
                
                # Delete old analysis results
                deleted_analyses = session.query(AnalysisResult).filter(AnalysisResult.created_at < cutoff_date).delete(synchronize_session=False)
                
                # Delete old reports
                deleted_reports = session.query(Report).filter(Report.created_at < cutoff_date).delete(synchronize_session=False)
                
                session.commit()
                
                total_deleted = deleted_scans + deleted_analyses + deleted_reports
                self.logger.info(f"Cleaned up {total_deleted} old records")
                
                return total_deleted
                
        except Exception as e:
            self.logger.error(f"Error cleaning up old data: {str(e)}")
            return 0
    
    async def backup_database(self, backup_path: str) -> bool:
        """Backup database"""
        try:
            # This would implement database-specific backup logic
            # For now, just log the request
            self.logger.info(f"Database backup requested to: {backup_path}")
            return True
            
        except Exception as e:
            self.logger.error(f"Error backing up database: {str(e)}")
            return False
    
    async def restore_database(self, backup_path: str) -> bool:
        """Restore database from backup"""
        try:
            # This would implement database-specific restore logic
            # For now, just log the request
            self.logger.info(f"Database restore requested from: {backup_path}")
            return True
            
        except Exception as e:
            self.logger.error(f"Error restoring database: {str(e)}")
            return False

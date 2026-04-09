"""
Reporter module for generating security reports
"""

import json
import logging
import time
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from pathlib import Path

import jinja2
import matplotlib.pyplot as plt
import seaborn as sns
import pandas as pd

from utils.config import Config


@dataclass
class ReportData:
    """Data class for report generation"""
    report_id: str
    report_type: str
    title: str
    description: str
    target: Optional[str]
    scan_data: Dict[str, Any]
    vulnerability_data: List[Dict[str, Any]]
    analysis_data: List[Dict[str, Any]]
    metadata: Dict[str, Any]


class Reporter:
    """Security report generator"""
    
    def __init__(self, config: Config):
        """Initialize the reporter"""
        self.config = config
        self.logger = logging.getLogger(__name__)
        
        # Setup Jinja2 environment
        template_dir = Path(__file__).parent.parent / "templates"
        self.jinja_env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(str(template_dir)),
            autoescape=True
        )
        
        # Report formats
        self.supported_formats = ['json', 'html', 'pdf', 'xml', 'csv']
    
    async def generate_report(self, report_data: ReportData, format: str = 'json') -> str:
        """Generate security report in specified format"""
        if format not in self.supported_formats:
            raise ValueError(f"Unsupported format: {format}")
        
        self.logger.info(f"Generating {format} report: {report_data.report_id}")
        
        try:
            if format == 'json':
                return await self._generate_json_report(report_data)
            elif format == 'html':
                return await self._generate_html_report(report_data)
            elif format == 'pdf':
                return await self._generate_pdf_report(report_data)
            elif format == 'xml':
                return await self._generate_xml_report(report_data)
            elif format == 'csv':
                return await self._generate_csv_report(report_data)
            else:
                raise ValueError(f"Unsupported format: {format}")
                
        except Exception as e:
            self.logger.error(f"Error generating report: {str(e)}")
            raise
    
    async def _generate_json_report(self, report_data: ReportData) -> str:
        """Generate JSON report"""
        report = {
            "report_id": report_data.report_id,
            "report_type": report_data.report_type,
            "title": report_data.title,
            "description": report_data.description,
            "target": report_data.target,
            "generated_at": time.time(),
            "summary": self._generate_summary(report_data),
            "scan_results": report_data.scan_data,
            "vulnerabilities": report_data.vulnerability_data,
            "analysis_results": report_data.analysis_data,
            "recommendations": self._generate_recommendations(report_data),
            "metadata": report_data.metadata
        }
        
        return json.dumps(report, indent=2, default=str)
    
    async def _generate_html_report(self, report_data: ReportData) -> str:
        """Generate HTML report"""
        try:
            template = self.jinja_env.get_template('security_report.html')
            
            # Generate charts
            charts = await self._generate_charts(report_data)
            
            # Prepare template data
            template_data = {
                "report": report_data,
                "summary": self._generate_summary(report_data),
                "vulnerabilities": report_data.vulnerability_data,
                "analysis_results": report_data.analysis_data,
                "recommendations": self._generate_recommendations(report_data),
                "charts": charts,
                "generated_at": time.strftime("%Y-%m-%d %H:%M:%S")
            }
            
            return template.render(**template_data)
            
        except Exception as e:
            self.logger.error(f"Error generating HTML report: {str(e)}")
            # Fallback to simple HTML
            return self._generate_simple_html_report(report_data)
    
    async def _generate_pdf_report(self, report_data: ReportData) -> str:
        """Generate PDF report"""
        try:
            # Generate HTML first
            html_content = await self._generate_html_report(report_data)
            
            # Convert to PDF (would need a library like weasyprint or reportlab)
            # For now, return HTML as placeholder
            self.logger.warning("PDF generation not fully implemented, returning HTML")
            return html_content
            
        except Exception as e:
            self.logger.error(f"Error generating PDF report: {str(e)}")
            raise
    
    async def _generate_xml_report(self, report_data: ReportData) -> str:
        """Generate XML report"""
        try:
            xml_content = f"""<?xml version="1.0" encoding="UTF-8"?>
<security_report>
    <report_id>{report_data.report_id}</report_id>
    <report_type>{report_data.report_type}</report_type>
    <title>{report_data.title}</title>
    <description>{report_data.description}</description>
    <target>{report_data.target or 'N/A'}</target>
    <generated_at>{time.time()}</generated_at>
    <summary>
        <total_vulnerabilities>{len(report_data.vulnerability_data)}</total_vulnerabilities>
        <critical_vulnerabilities>{len([v for v in report_data.vulnerability_data if v.get('severity') == 'critical'])}</critical_vulnerabilities>
        <high_vulnerabilities>{len([v for v in report_data.vulnerability_data if v.get('severity') == 'high'])}</high_vulnerabilities>
        <medium_vulnerabilities>{len([v for v in report_data.vulnerability_data if v.get('severity') == 'medium'])}</medium_vulnerabilities>
        <low_vulnerabilities>{len([v for v in report_data.vulnerability_data if v.get('severity') == 'low'])}</low_vulnerabilities>
    </summary>
    <vulnerabilities>
"""
            
            for vuln in report_data.vulnerability_data:
                xml_content += f"""        <vulnerability>
            <id>{vuln.get('id', 'N/A')}</id>
            <type>{vuln.get('type', 'N/A')}</type>
            <severity>{vuln.get('severity', 'N/A')}</severity>
            <description>{vuln.get('description', 'N/A')}</description>
            <port>{vuln.get('port', 'N/A')}</port>
            <service>{vuln.get('service', 'N/A')}</service>
            <cwe_id>{vuln.get('cwe_id', 'N/A')}</cwe_id>
            <cvss_score>{vuln.get('cvss_score', 'N/A')}</cvss_score>
        </vulnerability>
"""
            
            xml_content += """    </vulnerabilities>
</security_report>"""
            
            return xml_content
            
        except Exception as e:
            self.logger.error(f"Error generating XML report: {str(e)}")
            raise
    
    async def _generate_csv_report(self, report_data: ReportData) -> str:
        """Generate CSV report"""
        try:
            import csv
            import io
            
            output = io.StringIO()
            
            if report_data.vulnerability_data:
                fieldnames = ['id', 'type', 'severity', 'description', 'port', 'service', 'cwe_id', 'cvss_score']
                writer = csv.DictWriter(output, fieldnames=fieldnames)
                writer.writeheader()
                
                for vuln in report_data.vulnerability_data:
                    writer.writerow({
                        'id': vuln.get('id', ''),
                        'type': vuln.get('type', ''),
                        'severity': vuln.get('severity', ''),
                        'description': vuln.get('description', ''),
                        'port': vuln.get('port', ''),
                        'service': vuln.get('service', ''),
                        'cwe_id': vuln.get('cwe_id', ''),
                        'cvss_score': vuln.get('cvss_score', '')
                    })
            
            return output.getvalue()
            
        except Exception as e:
            self.logger.error(f"Error generating CSV report: {str(e)}")
            raise
    
    def _generate_summary(self, report_data: ReportData) -> Dict[str, Any]:
        """Generate report summary"""
        vulnerabilities = report_data.vulnerability_data
        
        total_vulns = len(vulnerabilities)
        critical_vulns = len([v for v in vulnerabilities if v.get('severity') == 'critical'])
        high_vulns = len([v for v in vulnerabilities if v.get('severity') == 'high'])
        medium_vulns = len([v for v in vulnerabilities if v.get('severity') == 'medium'])
        low_vulns = len([v for v in vulnerabilities if v.get('severity') == 'low'])
        
        # Risk score calculation
        risk_score = (critical_vulns * 10 + high_vulns * 5 + medium_vulns * 2 + low_vulns * 1) / max(total_vulns, 1)
        
        return {
            "total_vulnerabilities": total_vulns,
            "critical_vulnerabilities": critical_vulns,
            "high_vulnerabilities": high_vulns,
            "medium_vulnerabilities": medium_vulns,
            "low_vulnerabilities": low_vulns,
            "risk_score": round(risk_score, 2),
            "risk_level": self._calculate_risk_level(risk_score),
            "scan_count": len(report_data.scan_data),
            "analysis_count": len(report_data.analysis_data)
        }
    
    def _calculate_risk_level(self, risk_score: float) -> str:
        """Calculate risk level from risk score"""
        if risk_score >= 8:
            return "Critical"
        elif risk_score >= 6:
            return "High"
        elif risk_score >= 4:
            return "Medium"
        elif risk_score >= 2:
            return "Low"
        else:
            return "Informational"
    
    def _generate_recommendations(self, report_data: ReportData) -> List[Dict[str, Any]]:
        """Generate security recommendations"""
        recommendations = []
        vulnerabilities = report_data.vulnerability_data
        
        # Analyze vulnerability patterns
        vuln_types = [v.get('type', 'unknown') for v in vulnerabilities]
        severity_counts = {}
        
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'low')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        # Generate recommendations based on findings
        if severity_counts.get('critical', 0) > 0:
            recommendations.append({
                "priority": "Critical",
                "category": "Immediate Action",
                "title": "Address Critical Vulnerabilities",
                "description": f"Found {severity_counts['critical']} critical vulnerabilities that require immediate attention.",
                "actions": [
                    "Patch or mitigate critical vulnerabilities immediately",
                    "Implement temporary controls if patches are not available",
                    "Monitor for exploitation attempts"
                ]
            })
        
        if severity_counts.get('high', 0) > 0:
            recommendations.append({
                "priority": "High",
                "category": "Short-term",
                "title": "Address High-Risk Vulnerabilities",
                "description": f"Found {severity_counts['high']} high-risk vulnerabilities that should be addressed soon.",
                "actions": [
                    "Plan remediation within 30 days",
                    "Assess business impact and exposure",
                    "Implement compensating controls if needed"
                ]
            })
        
        # Type-specific recommendations
        if 'SQL Injection' in vuln_types:
            recommendations.append({
                "priority": "High",
                "category": "Secure Coding",
                "title": "Implement Secure Database Access",
                "description": "SQL injection vulnerabilities detected. Implement parameterized queries.",
                "actions": [
                    "Use parameterized queries/prepared statements",
                    "Implement input validation and sanitization",
                    "Apply least privilege database access"
                ]
            })
        
        if 'Cross-Site Scripting (XSS)' in vuln_types:
            recommendations.append({
                "priority": "Medium",
                "category": "Web Security",
                "title": "Implement XSS Protection",
                "description": "Cross-site scripting vulnerabilities detected. Implement proper output encoding.",
                "actions": [
                    "Implement Content Security Policy (CSP)",
                    "Use output encoding for user input",
                    "Sanitize and validate all user input"
                ]
            })
        
        # General recommendations
        recommendations.append({
            "priority": "Medium",
            "category": "Security Program",
            "title": "Implement Security Testing Program",
            "description": "Establish regular security testing to catch vulnerabilities early.",
            "actions": [
                "Implement regular vulnerability scanning",
                "Conduct periodic penetration testing",
                "Establish secure coding practices",
                "Provide security training for developers"
            ]
        })
        
        return recommendations
    
    async def _generate_charts(self, report_data: ReportData) -> Dict[str, str]:
        """Generate charts for report"""
        charts = {}
        
        try:
            # Severity distribution chart
            vulnerabilities = report_data.vulnerability_data
            severity_counts = {}
            
            for vuln in vulnerabilities:
                severity = vuln.get('severity', 'low')
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
            
            if severity_counts:
                plt.figure(figsize=(8, 6))
                colors = ['#d32f2f', '#f57c00', '#fbc02d', '#388e3c', '#1976d2']
                labels = list(severity_counts.keys())
                sizes = list(severity_counts.values())
                
                plt.pie(sizes, labels=labels, colors=colors[:len(labels)], autopct='%1.1f%%', startangle=90)
                plt.title('Vulnerability Severity Distribution')
                
                # Save chart to base64
                import io
                import base64
                buffer = io.BytesIO()
                plt.savefig(buffer, format='png', bbox_inches='tight')
                buffer.seek(0)
                chart_data = base64.b64encode(buffer.getvalue()).decode()
                charts['severity_distribution'] = f"data:image/png;base64,{chart_data}"
                plt.close()
            
            # Vulnerability types chart
            type_counts = {}
            for vuln in vulnerabilities:
                vuln_type = vuln.get('type', 'unknown')
                type_counts[vuln_type] = type_counts.get(vuln_type, 0) + 1
            
            if type_counts:
                plt.figure(figsize=(10, 6))
                types = list(type_counts.keys())
                counts = list(type_counts.values())
                
                plt.bar(types, counts, color='#2196f3')
                plt.title('Vulnerability Types')
                plt.xlabel('Vulnerability Type')
                plt.ylabel('Count')
                plt.xticks(rotation=45)
                
                # Save chart to base64
                buffer = io.BytesIO()
                plt.savefig(buffer, format='png', bbox_inches='tight')
                buffer.seek(0)
                chart_data = base64.b64encode(buffer.getvalue()).decode()
                charts['vulnerability_types'] = f"data:image/png;base64,{chart_data}"
                plt.close()
                
        except Exception as e:
            self.logger.error(f"Error generating charts: {str(e)}")
        
        return charts
    
    def _generate_simple_html_report(self, report_data: ReportData) -> str:
        """Generate simple HTML report as fallback"""
        summary = self._generate_summary(report_data)
        recommendations = self._generate_recommendations(report_data)
        
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>{report_data.title}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .header {{ background-color: #f5f5f5; padding: 20px; border-radius: 5px; }}
        .summary {{ margin: 20px 0; }}
        .vulnerability {{ border: 1px solid #ddd; margin: 10px 0; padding: 15px; border-radius: 5px; }}
        .critical {{ border-left: 5px solid #d32f2f; }}
        .high {{ border-left: 5px solid #f57c00; }}
        .medium {{ border-left: 5px solid #fbc02d; }}
        .low {{ border-left: 5px solid #388e3c; }}
        .recommendation {{ background-color: #e3f2fd; padding: 15px; margin: 10px 0; border-radius: 5px; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>{report_data.title}</h1>
        <p>{report_data.description}</p>
        <p><strong>Target:</strong> {report_data.target or 'N/A'}</p>
        <p><strong>Generated:</strong> {time.strftime("%Y-%m-%d %H:%M:%S")}</p>
    </div>
    
    <div class="summary">
        <h2>Summary</h2>
        <p><strong>Total Vulnerabilities:</strong> {summary['total_vulnerabilities']}</p>
        <p><strong>Critical:</strong> {summary['critical_vulnerabilities']}</p>
        <p><strong>High:</strong> {summary['high_vulnerabilities']}</p>
        <p><strong>Medium:</strong> {summary['medium_vulnerabilities']}</p>
        <p><strong>Low:</strong> {summary['low_vulnerabilities']}</p>
        <p><strong>Risk Score:</strong> {summary['risk_score']} ({summary['risk_level']})</p>
    </div>
    
    <div>
        <h2>Vulnerabilities</h2>
"""
        
        for vuln in report_data.vulnerability_data:
            severity = vuln.get('severity', 'low')
            html += f"""
        <div class="vulnerability {severity}">
            <h3>{vuln.get('type', 'Unknown')}</h3>
            <p><strong>Severity:</strong> {severity}</p>
            <p><strong>Description:</strong> {vuln.get('description', 'N/A')}</p>
            <p><strong>Port:</strong> {vuln.get('port', 'N/A')}</p>
            <p><strong>Service:</strong> {vuln.get('service', 'N/A')}</p>
            <p><strong>CWE ID:</strong> {vuln.get('cwe_id', 'N/A')}</p>
        </div>
"""
        
        html += """
    </div>
    
    <div>
        <h2>Recommendations</h2>
"""
        
        for rec in recommendations:
            html += f"""
        <div class="recommendation">
            <h3>{rec['title']}</h3>
            <p><strong>Priority:</strong> {rec['priority']}</p>
            <p><strong>Category:</strong> {rec['category']}</p>
            <p>{rec['description']}</p>
            <ul>
"""
            for action in rec['actions']:
                html += f"                <li>{action}</li>"
            
            html += """
            </ul>
        </div>
"""
        
        html += """
    </div>
</body>
</html>
"""
        
        return html
    
    async def generate_executive_summary(self, report_data: ReportData) -> str:
        """Generate executive summary report"""
        summary = self._generate_summary(report_data)
        recommendations = self._generate_recommendations(report_data)
        
        # Focus on high-level information for executives
        executive_summary = f"""
# Executive Security Report

## Overview
{report_data.title}

**Target:** {report_data.target or 'Multiple Targets'}
**Assessment Date:** {time.strftime("%Y-%m-%d")}

## Key Findings
- **Total Vulnerabilities:** {summary['total_vulnerabilities']}
- **Critical Issues:** {summary['critical_vulnerabilities']}
- **High-Risk Issues:** {summary['high_vulnerabilities']}
- **Overall Risk Level:** {summary['risk_level']}

## Risk Assessment
The current security posture presents a **{summary['risk_level'].lower()}** risk level to the organization.

"""
        
        if summary['critical_vulnerabilities'] > 0:
            executive_summary += f"""
### Immediate Concerns
- {summary['critical_vulnerabilities']} critical vulnerabilities require immediate attention
- These issues could lead to system compromise and data breach
- Recommend emergency patch deployment within 24-48 hours

"""
        
        if summary['high_vulnerabilities'] > 0:
            executive_summary += f"""
### High-Priority Issues
- {summary['high_vulnerabilities']} high-risk vulnerabilities should be addressed within 30 days
- These issues present significant security risks
- Recommend prioritized remediation plan

"""
        
        executive_summary += """
## Business Impact
- **Data Protection:** Vulnerabilities may expose sensitive data to unauthorized access
- **Compliance:** Issues may impact regulatory compliance requirements
- **Reputation:** Security incidents could damage organizational reputation
- **Operations:** Exploitation could disrupt business operations

## Recommendations
"""
        
        # Add top 3 recommendations
        for i, rec in enumerate(recommendations[:3], 1):
            executive_summary += f"""
{i}. **{rec['title']}** ({rec['priority']} Priority)
   {rec['description']}
"""
        
        executive_summary += """

## Next Steps
1. Review detailed technical findings with security team
2. Develop remediation timeline and resource allocation
3. Implement immediate mitigations for critical issues
4. Establish ongoing security monitoring program

## Conclusion
Proactive security measures are essential to protect organizational assets and maintain stakeholder trust. 
We recommend addressing identified vulnerabilities according to the prioritized timeline above.
"""
        
        return executive_summary

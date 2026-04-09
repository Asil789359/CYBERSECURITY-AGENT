"""
Dashboard routes for cybersecurity agent
"""

import logging
from flask import Blueprint, render_template, request, jsonify
from flask_login import login_required
from datetime import datetime, timedelta

dashboard_bp = Blueprint('dashboard', __name__)
logger = logging.getLogger(__name__)


@dashboard_bp.route('/')
@login_required
def dashboard_home():
    """Main dashboard page"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return render_template('error.html', error="Agent not available")
        
        # Get statistics
        stats = agent.db_manager.get_vulnerability_statistics()
        
        # Get recent scans
        recent_scans = agent.db_manager.get_recent_scans(limit=10)
        
        # Get recent vulnerabilities
        recent_vulns = agent.db_manager.get_vulnerabilities_by_target("", "")
        recent_vulns = recent_vulns[:10]
        
        # Get severity breakdown for charts
        severity_breakdown = stats.get('severity_breakdown', {})
        
        return render_template('dashboard/index.html',
                             stats=stats,
                             recent_scans=recent_scans,
                             recent_vulns=recent_vulns,
                             severity_breakdown=severity_breakdown,
                             agent=agent)
        
    except Exception as e:
        logger.error(f"Error loading dashboard: {str(e)}")
        return render_template('error.html', error=str(e))


@dashboard_bp.route('/overview')
@login_required
def dashboard_overview():
    """Overview dashboard"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Get comprehensive statistics
        stats = agent.db_manager.get_vulnerability_statistics()
        
        # Get trend data (last 30 days)
        thirty_days_ago = datetime.now() - timedelta(days=30)
        
        # This would get trend data from database
        # For now, return mock trend data
        trend_data = {
            'scans_per_day': [5, 8, 12, 7, 15, 9, 11, 13, 6, 8, 10, 14, 7, 9, 12, 16, 8, 11, 13, 9, 7, 10, 12, 15, 8, 11, 14, 9, 13],
            'vulnerabilities_per_day': [12, 15, 18, 10, 22, 14, 16, 20, 8, 12, 15, 18, 11, 13, 16, 24, 10, 14, 18, 12, 9, 14, 17, 21, 11, 15, 19, 12, 16]
        }
        
        return jsonify({
            'stats': stats,
            'trends': trend_data
        })
        
    except Exception as e:
        logger.error(f"Error loading overview: {str(e)}")
        return jsonify({'error': str(e)}), 500


@dashboard_bp.route('/scans')
@login_required
def dashboard_scans():
    """Scans dashboard"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Get scan statistics
        recent_scans = agent.db_manager.get_recent_scans(limit=100)
        
        # Calculate scan statistics
        total_scans = len(recent_scans)
        
        if total_scans > 0:
            avg_vulnerabilities = sum(scan['total_vulnerabilities'] for scan in recent_scans) / total_scans
            avg_duration = sum(scan.get('duration', 0) for scan in recent_scans) / total_scans
        else:
            avg_vulnerabilities = 0
            avg_duration = 0
        
        # Scan type distribution
        scan_types = {}
        for scan in recent_scans:
            scan_type = scan.get('scan_type', 'unknown')
            scan_types[scan_type] = scan_types.get(scan_type, 0) + 1
        
        return jsonify({
            'total_scans': total_scans,
            'avg_vulnerabilities': avg_vulnerabilities,
            'avg_duration': avg_duration,
            'scan_types': scan_types,
            'recent_scans': recent_scans[:20]  # Return last 20 scans
        })
        
    except Exception as e:
        logger.error(f"Error loading scans dashboard: {str(e)}")
        return jsonify({'error': str(e)}), 500


@dashboard_bp.route('/vulnerabilities')
@login_required
def dashboard_vulnerabilities():
    """Vulnerabilities dashboard"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Get vulnerability statistics
        stats = agent.db_manager.get_vulnerability_statistics()
        
        # Get recent vulnerabilities
        recent_vulns = agent.db_manager.get_vulnerabilities_by_target("", "")
        
        # Calculate vulnerability trends
        severity_trends = {}
        for vuln in recent_vulns:
            severity = vuln.get('severity', 'unknown')
            severity_trends[severity] = severity_trends.get(severity, 0) + 1
        
        # Get top vulnerability types
        type_counts = {}
        for vuln in recent_vulns:
            vuln_type = vuln.get('vulnerability_type', 'unknown')
            type_counts[vuln_type] = type_counts.get(vuln_type, 0) + 1
        
        # Sort by count and get top 10
        top_types = sorted(type_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        
        return jsonify({
            'total_vulnerabilities': stats.get('total_vulnerabilities', 0),
            'severity_breakdown': stats.get('severity_breakdown', {}),
            'severity_trends': severity_trends,
            'top_types': top_types,
            'recent_vulnerabilities': recent_vulns[:20]
        })
        
    except Exception as e:
        logger.error(f"Error loading vulnerabilities dashboard: {str(e)}")
        return jsonify({'error': str(e)}), 500


@dashboard_bp.route('/reports')
@login_required
def dashboard_reports():
    """Reports dashboard"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Get report statistics
        # This would get report data from database
        # For now, return mock data
        
        reports_data = {
            'total_reports': 45,
            'reports_this_month': 12,
            'reports_by_type': {
                'vulnerability': 25,
                'compliance': 15,
                'executive': 5
            },
            'reports_by_format': {
                'pdf': 20,
                'html': 15,
                'json': 10
            },
            'recent_reports': [
                {
                    'id': 'report_001',
                    'title': 'Monthly Security Report',
                    'type': 'vulnerability',
                    'format': 'pdf',
                    'created_at': '2024-01-15T10:30:00Z',
                    'size': 1024000
                },
                {
                    'id': 'report_002',
                    'title': 'Compliance Assessment',
                    'type': 'compliance',
                    'format': 'html',
                    'created_at': '2024-01-14T14:20:00Z',
                    'size': 512000
                }
            ]
        }
        
        return jsonify(reports_data)
        
    except Exception as e:
        logger.error(f"Error loading reports dashboard: {str(e)}")
        return jsonify({'error': str(e)}), 500


@dashboard_bp.route('/threats')
@login_required
def dashboard_threats():
    """Threat intelligence dashboard"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Get threat intelligence data
        # This would integrate with threat intelligence APIs
        # For now, return mock data
        
        threats_data = {
            'total_threats': 156,
            'critical_threats': 23,
            'threats_by_type': {
                'malware': 45,
                'phishing': 32,
                'sql_injection': 28,
                'xss': 25,
                'command_injection': 15,
                'buffer_overflow': 11
            },
            'threats_by_severity': {
                'critical': 23,
                'high': 45,
                'medium': 58,
                'low': 30
            },
            'recent_threats': [
                {
                    'id': 'threat_001',
                    'type': 'malware',
                    'severity': 'critical',
                    'description': 'New ransomware variant detected',
                    'first_seen': '2024-01-15T08:45:00Z',
                    'affected_systems': 12
                },
                {
                    'id': 'threat_002',
                    'type': 'sql_injection',
                    'severity': 'high',
                    'description': 'SQL injection attack pattern identified',
                    'first_seen': '2024-01-14T16:30:00Z',
                    'affected_systems': 5
                }
            ]
        }
        
        return jsonify(threats_data)
        
    except Exception as e:
        logger.error(f"Error loading threats dashboard: {str(e)}")
        return jsonify({'error': str(e)}), 500


@dashboard_bp.route('/performance')
@login_required
def dashboard_performance():
    """Performance dashboard"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Get performance metrics
        # This would get performance data from monitoring system
        # For now, return mock data
        
        performance_data = {
            'system_metrics': {
                'cpu_usage': 45.2,
                'memory_usage': 62.8,
                'disk_usage': 38.5,
                'network_io': 12.3
            },
            'scan_performance': {
                'avg_scan_time': 125.5,
                'avg_vulnerabilities_per_scan': 8.2,
                'scan_success_rate': 98.5
            },
            'analysis_performance': {
                'avg_analysis_time': 45.8,
                'avg_files_per_analysis': 15.3,
                'analysis_success_rate': 99.2
            },
            'api_performance': {
                'avg_response_time': 125.5,
                'requests_per_minute': 45.2,
                'error_rate': 0.8
            },
            'database_performance': {
                'avg_query_time': 12.5,
                'connections_active': 8,
                'queries_per_minute': 125.8
            }
        }
        
        return jsonify(performance_data)
        
    except Exception as e:
        logger.error(f"Error loading performance dashboard: {str(e)}")
        return jsonify({'error': str(e)}), 500


@dashboard_bp.route('/alerts')
@login_required
def dashboard_alerts():
    """Alerts dashboard"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Get alert data
        # This would get alerts from monitoring system
        # For now, return mock data
        
        alerts_data = {
            'total_alerts': 23,
            'critical_alerts': 5,
            'alerts_by_severity': {
                'critical': 5,
                'high': 8,
                'medium': 7,
                'low': 3
            },
            'alerts_by_type': {
                'vulnerability': 12,
                'system': 6,
                'performance': 3,
                'security': 2
            },
            'recent_alerts': [
                {
                    'id': 'alert_001',
                    'type': 'vulnerability',
                    'severity': 'critical',
                    'message': 'Critical SQL injection vulnerability detected',
                    'created_at': '2024-01-15T09:15:00Z',
                    'acknowledged': False
                },
                {
                    'id': 'alert_002',
                    'type': 'system',
                    'severity': 'high',
                    'message': 'High CPU usage detected on scan server',
                    'created_at': '2024-01-15T08:30:00Z',
                    'acknowledged': True
                }
            ]
        }
        
        return jsonify(alerts_data)
        
    except Exception as e:
        logger.error(f"Error loading alerts dashboard: {str(e)}")
        return jsonify({'error': str(e)}), 500


@dashboard_bp.route('/widgets')
@login_required
def dashboard_widgets():
    """Dashboard widgets"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Get widget data
        stats = agent.db_manager.get_vulnerability_statistics()
        
        widgets = {
            'vulnerability_summary': {
                'total': stats.get('total_vulnerabilities', 0),
                'critical': stats.get('severity_breakdown', {}).get('critical', 0),
                'high': stats.get('severity_breakdown', {}).get('high', 0),
                'medium': stats.get('severity_breakdown', {}).get('medium', 0),
                'low': stats.get('severity_breakdown', {}).get('low', 0)
            },
            'scan_summary': {
                'total_scans': stats.get('total_scans', 0),
                'recent_scans': 5,
                'avg_vulnerabilities': 8.2
            },
            'threat_summary': {
                'total_threats': 156,
                'critical_threats': 23,
                'new_threats_today': 3
            },
            'system_health': {
                'status': 'healthy',
                'cpu_usage': 45.2,
                'memory_usage': 62.8,
                'disk_usage': 38.5
            },
            'recent_activity': [
                {
                    'type': 'scan',
                    'message': 'Completed scan of 192.168.1.1',
                    'timestamp': '2024-01-15T10:30:00Z'
                },
                {
                    'type': 'vulnerability',
                    'message': 'New critical vulnerability found',
                    'timestamp': '2024-01-15T09:15:00Z'
                },
                {
                    'type': 'report',
                    'message': 'Monthly security report generated',
                    'timestamp': '2024-01-15T08:45:00Z'
                }
            ]
        }
        
        return jsonify(widgets)
        
    except Exception as e:
        logger.error(f"Error loading dashboard widgets: {str(e)}")
        return jsonify({'error': str(e)}), 500

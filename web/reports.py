"""
Reports routes for cybersecurity agent
"""

import logging
from flask import Blueprint, render_template, request, jsonify, send_file
from flask_login import login_required
import os
from datetime import datetime

reports_bp = Blueprint('reports', __name__)
logger = logging.getLogger(__name__)


@reports_bp.route('/')
@login_required
def reports_home():
    """Reports home page"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return render_template('error.html', error="Agent not available")
        
        # Get available reports
        reports = _get_available_reports(agent)
        
        return render_template('reports/index.html', reports=reports, agent=agent)
        
    except Exception as e:
        logger.error(f"Error loading reports home: {str(e)}")
        return render_template('error.html', error=str(e))


@reports_bp.route('/generate')
@login_required
def reports_generate():
    """Generate report page"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return render_template('error.html', error="Agent not available")
        
        # Get available scans for report generation
        recent_scans = agent.db_manager.get_recent_scans(limit=50)
        
        return render_template('reports/generate.html', scans=recent_scans, agent=agent)
        
    except Exception as e:
        logger.error(f"Error loading generate report page: {str(e)}")
        return render_template('error.html', error=str(e))


@reports_bp.route('/list')
@login_required
def reports_list():
    """List reports"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Get reports from database
        # This would get reports from database
        # For now, return mock data
        
        reports = [
            {
                'id': 'report_001',
                'title': 'Monthly Security Report',
                'type': 'vulnerability',
                'format': 'pdf',
                'created_at': '2024-01-15T10:30:00Z',
                'size': 1024000,
                'status': 'completed'
            },
            {
                'id': 'report_002',
                'title': 'Compliance Assessment',
                'type': 'compliance',
                'format': 'html',
                'created_at': '2024-01-14T14:20:00Z',
                'size': 512000,
                'status': 'completed'
            }
        ]
        
        return jsonify({'reports': reports})
        
    except Exception as e:
        logger.error(f"Error listing reports: {str(e)}")
        return jsonify({'error': str(e)}), 500


@reports_bp.route('/<report_id>')
@login_required
def reports_view(report_id):
    """View report"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return render_template('error.html', error="Agent not available")
        
        # Get report details
        report = _get_report_details(report_id, agent)
        
        if not report:
            return render_template('error.html', error="Report not found")
        
        return render_template('reports/view.html', report=report, agent=agent)
        
    except Exception as e:
        logger.error(f"Error viewing report: {str(e)}")
        return render_template('error.html', error=str(e))


@reports_bp.route('/<report_id>/download')
@login_required
def reports_download(report_id):
    """Download report"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Get report file path
        report = _get_report_details(report_id, agent)
        
        if not report:
            return jsonify({'error': 'Report not found'}), 404
        
        file_path = report.get('file_path')
        if not file_path or not os.path.exists(file_path):
            return jsonify({'error': 'Report file not found'}), 404
        
        return send_file(file_path, as_attachment=True, download_name=f"{report_id}.{report.get('format', 'pdf')}")
        
    except Exception as e:
        logger.error(f"Error downloading report: {str(e)}")
        return jsonify({'error': str(e)}), 500


@reports_bp.route('/<report_id>/delete', methods=['POST'])
@login_required
def reports_delete(report_id):
    """Delete report"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Get report details
        report = _get_report_details(report_id, agent)
        
        if not report:
            return jsonify({'error': 'Report not found'}), 404
        
        # Delete report file
        file_path = report.get('file_path')
        if file_path and os.path.exists(file_path):
            os.remove(file_path)
        
        # Delete from database (would be implemented)
        
        return jsonify({'success': True})
        
    except Exception as e:
        logger.error(f"Error deleting report: {str(e)}")
        return jsonify({'error': str(e)}), 500


def _get_available_reports(agent):
    """Get available report types"""
    return [
        {
            'id': 'vulnerability',
            'name': 'Vulnerability Report',
            'description': 'Comprehensive vulnerability assessment report',
            'formats': ['pdf', 'html', 'json', 'xml'],
            'icon': 'fa-bug'
        },
        {
            'id': 'compliance',
            'name': 'Compliance Report',
            'description': 'Regulatory compliance assessment report',
            'formats': ['pdf', 'html', 'json'],
            'icon': 'fa-shield-alt'
        },
        {
            'id': 'executive',
            'name': 'Executive Summary',
            'description': 'High-level security overview for executives',
            'formats': ['pdf', 'html'],
            'icon': 'fa-chart-line'
        },
        {
            'id': 'trend',
            'name': 'Trend Analysis',
            'description': 'Security trends and metrics over time',
            'formats': ['pdf', 'html', 'json'],
            'icon': 'fa-chart-area'
        },
        {
            'id': 'audit',
            'name': 'Audit Report',
            'description': 'Detailed security audit findings',
            'formats': ['pdf', 'html', 'json'],
            'icon': 'fa-clipboard-check'
        }
    ]


def _get_report_details(report_id, agent):
    """Get report details"""
    # This would get report details from database
    # For now, return mock data
    
    reports = {
        'report_001': {
            'id': 'report_001',
            'title': 'Monthly Security Report',
            'type': 'vulnerability',
            'format': 'pdf',
            'created_at': '2024-01-15T10:30:00Z',
            'size': 1024000,
            'status': 'completed',
            'file_path': 'reports/report_001.pdf',
            'description': 'Comprehensive vulnerability assessment for January 2024',
            'author': 'Security Team',
            'tags': ['vulnerability', 'monthly', 'assessment']
        },
        'report_002': {
            'id': 'report_002',
            'title': 'Compliance Assessment',
            'type': 'compliance',
            'format': 'html',
            'created_at': '2024-01-14T14:20:00Z',
            'size': 512000,
            'status': 'completed',
            'file_path': 'reports/report_002.html',
            'description': 'Regulatory compliance assessment for Q4 2023',
            'author': 'Compliance Team',
            'tags': ['compliance', 'regulatory', 'assessment']
        }
    }
    
    return reports.get(report_id)

"""
API endpoints for cybersecurity agent
"""

import logging
from flask import Blueprint, request, jsonify, session
from flask_login import login_required, current_user
import asyncio
from datetime import datetime, timedelta

api_bp = Blueprint('api', __name__)
logger = logging.getLogger(__name__)


@api_bp.route('/scan', methods=['POST'])
def api_scan():
    """Start vulnerability scan"""
    try:
        data = request.get_json()
        target = data.get('target')
        comprehensive = data.get('comprehensive', False)
        
        if not target:
            return jsonify({'error': 'Target is required'}), 400
        
        # Get agent instance
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Start scan
        result = asyncio.run(agent.scan_target(target, comprehensive))
        
        return jsonify({
            'success': True,
            'scan_id': result['scan_id'],
            'target': result['target'],
            'vulnerabilities': len(result['vulnerabilities']),
            'duration': result['scan_duration']
        })
        
    except Exception as e:
        logger.error(f"Error in API scan: {str(e)}")
        return jsonify({'error': str(e)}), 500


@api_bp.route('/scan/<scan_id>')
def api_get_scan(scan_id):
    """Get scan results"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        scan_results = agent.db_manager.get_scan_results(scan_id)
        if not scan_results:
            return jsonify({'error': 'Scan not found'}), 404
        
        return jsonify(scan_results)
        
    except Exception as e:
        logger.error(f"Error getting scan results: {str(e)}")
        return jsonify({'error': str(e)}), 500


@api_bp.route('/scans')
def api_list_scans():
    """List recent scans"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        limit = request.args.get('limit', 50, type=int)
        scans = agent.db_manager.get_recent_scans(limit)
        
        return jsonify({
            'scans': scans,
            'count': len(scans)
        })
        
    except Exception as e:
        logger.error(f"Error listing scans: {str(e)}")
        return jsonify({'error': str(e)}), 500


@api_bp.route('/analyze', methods=['POST'])
def api_analyze():
    """Start code analysis"""
    try:
        data = request.get_json()
        code_path = data.get('code_path')
        language = data.get('language')
        
        if not code_path:
            return jsonify({'error': 'Code path is required'}), 400
        
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        results = asyncio.run(agent.analyze_code(code_path, language))
        
        total_vulnerabilities = sum(len(result.vulnerabilities) for result in results)
        
        return jsonify({
            'success': True,
            'analysis_id': results[0].analysis_id if results else None,
            'code_path': code_path,
            'language': language,
            'files_analyzed': len(results),
            'vulnerabilities': total_vulnerabilities,
            'results': [
                {
                    'file_path': result.file_path,
                    'language': result.language,
                    'vulnerabilities': len(result.vulnerabilities),
                    'metrics': result.metrics
                }
                for result in results
            ]
        })
        
    except Exception as e:
        logger.error(f"Error in API analyze: {str(e)}")
        return jsonify({'error': str(e)}), 500


@api_bp.route('/vulnerabilities')
def api_list_vulnerabilities():
    """List vulnerabilities"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        target = request.args.get('target')
        severity = request.args.get('severity')
        limit = request.args.get('limit', 100, type=int)
        
        vulnerabilities = agent.db_manager.get_vulnerabilities_by_target(target or '', severity)
        
        # Apply limit
        if limit and len(vulnerabilities) > limit:
            vulnerabilities = vulnerabilities[:limit]
        
        return jsonify({
            'vulnerabilities': vulnerabilities,
            'count': len(vulnerabilities)
        })
        
    except Exception as e:
        logger.error(f"Error listing vulnerabilities: {str(e)}")
        return jsonify({'error': str(e)}), 500


@api_bp.route('/vulnerability/<vulnerability_id>')
def api_get_vulnerability(vulnerability_id):
    """Get vulnerability details"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        vulnerability = agent.db_manager.get_vulnerability(vulnerability_id)
        if not vulnerability:
            return jsonify({'error': 'Vulnerability not found'}), 404
        
        return jsonify(vulnerability)
        
    except Exception as e:
        logger.error(f"Error getting vulnerability: {str(e)}")
        return jsonify({'error': str(e)}), 500


@api_bp.route('/vulnerability/<vulnerability_id>/update', methods=['PUT'])
@login_required
def api_update_vulnerability(vulnerability_id):
    """Update vulnerability status"""
    try:
        data = request.get_json()
        status = data.get('status')
        assigned_to = data.get('assigned_to')
        
        if not status:
            return jsonify({'error': 'Status is required'}), 400
        
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        success = agent.db_manager.update_vulnerability_status(vulnerability_id, status, assigned_to)
        
        if success:
            return jsonify({'success': True})
        else:
            return jsonify({'error': 'Failed to update vulnerability'}), 500
        
    except Exception as e:
        logger.error(f"Error updating vulnerability: {str(e)}")
        return jsonify({'error': str(e)}), 500


@api_bp.route('/exploit/generate', methods=['POST'])
@login_required
def api_generate_exploit():
    """Generate exploit"""
    try:
        data = request.get_json()
        vulnerability_id = data.get('vulnerability_id')
        
        if not vulnerability_id:
            return jsonify({'error': 'Vulnerability ID is required'}), 400
        
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        vulnerability = agent.db_manager.get_vulnerability(vulnerability_id)
        if not vulnerability:
            return jsonify({'error': 'Vulnerability not found'}), 404
        
        exploit = asyncio.run(agent.exploit_generator.generate(vulnerability))
        
        # Store exploit
        exploit_id = asyncio.run(agent.db_manager.store_exploit(
            vulnerability_id, exploit.exploit_code, {}
        ))
        
        return jsonify({
            'success': True,
            'exploit_id': exploit_id,
            'exploit_type': exploit.exploit_type,
            'technique': exploit.technique,
            'risk_level': exploit.risk_level,
            'success_probability': exploit.success_probability
        })
        
    except Exception as e:
        logger.error(f"Error generating exploit: {str(e)}")
        return jsonify({'error': str(e)}), 500


@api_bp.route('/exploit/<exploit_id>/test', methods=['POST'])
@login_required
def api_test_exploit(exploit_id):
    """Test exploit"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Get exploit details
        # This would need to be implemented to retrieve exploit from database
        # For now, return a mock response
        
        return jsonify({
            'success': True,
            'test_results': {
                'success': False,
                'execution_time': 0.5,
                'risk_assessment': 'medium',
                'recommendations': ['Test in safe environment']
            }
        })
        
    except Exception as e:
        logger.error(f"Error testing exploit: {str(e)}")
        return jsonify({'error': str(e)}), 500


@api_bp.route('/report/generate', methods=['POST'])
def api_generate_report():
    """Generate report"""
    try:
        data = request.get_json()
        report_type = data.get('report_type')
        format_type = data.get('format', 'json')
        target = data.get('target')
        scan_ids = data.get('scan_ids', [])
        
        if not report_type:
            return jsonify({'error': 'Report type is required'}), 400
        
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Generate report data
        from database.reporter import ReportData
        import uuid
        
        report_id = f"report_{uuid.uuid4().hex[:8]}"
        
        # Get scan data
        scan_data = {}
        vulnerability_data = []
        
        for scan_id in scan_ids:
            scan_result = agent.db_manager.get_scan_results(scan_id)
            if scan_result:
                scan_data[scan_id] = scan_result
                
                vulns = agent.db_manager.get_vulnerabilities_by_target(
                    scan_result['target'], None
                )
                vulnerability_data.extend(vulns)
        
        # Create report data
        report_data = ReportData(
            report_id=report_id,
            report_type=report_type,
            title=f"{report_type.title()} Report",
            description=f"Generated {report_type} report",
            target=target,
            scan_data=scan_data,
            vulnerability_data=vulnerability_data,
            analysis_data=[],
            metadata={}
        )
        
        # Generate report
        reporter = agent.db_manager.reporter
        report_content = asyncio.run(reporter.generate_report(report_data, format_type))
        
        # Save report
        import os
        report_dir = agent.config.report_output_dir
        if not os.path.exists(report_dir):
            os.makedirs(report_dir, exist_ok=True)
        
        report_file = os.path.join(report_dir, f"{report_id}.{format_type}")
        with open(report_file, 'w') as f:
            f.write(report_content)
        
        return jsonify({
            'success': True,
            'report_id': report_id,
            'file_path': report_file,
            'format': format_type
        })
        
    except Exception as e:
        logger.error(f"Error generating report: {str(e)}")
        return jsonify({'error': str(e)}), 500


@api_bp.route('/statistics')
def api_statistics():
    """Get statistics"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        stats = agent.db_manager.get_vulnerability_statistics()
        
        return jsonify(stats)
        
    except Exception as e:
        logger.error(f"Error getting statistics: {str(e)}")
        return jsonify({'error': str(e)}), 500


@api_bp.route('/search')
def api_search():
    """Search vulnerabilities"""
    try:
        query = request.args.get('q', '')
        filters = {
            'severity': request.args.get('severity'),
            'target': request.args.get('target'),
            'status': request.args.get('status')
        }
        
        # Remove None values
        filters = {k: v for k, v in filters.items() if v is not None}
        
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        vulnerabilities = agent.db_manager.search_vulnerabilities(query, filters)
        
        return jsonify({
            'vulnerabilities': vulnerabilities,
            'count': len(vulnerabilities),
            'query': query,
            'filters': filters
        })
        
    except Exception as e:
        logger.error(f"Error searching vulnerabilities: {str(e)}")
        return jsonify({'error': str(e)}), 500


@api_bp.route('/health')
def api_health():
    """Health check endpoint"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        health_status = {
            'status': 'healthy',
            'timestamp': datetime.utcnow().isoformat(),
            'agent_available': agent is not None,
            'database_connected': False
        }
        
        if agent:
            try:
                # Test database connection
                stats = agent.db_manager.get_vulnerability_statistics()
                health_status['database_connected'] = True
            except Exception as e:
                health_status['database_connected'] = False
                health_status['database_error'] = str(e)
        
        return jsonify(health_status)
        
    except Exception as e:
        logger.error(f"Error in health check: {str(e)}")
        return jsonify({
            'status': 'unhealthy',
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }), 500


@api_bp.route('/config')
@login_required
def api_get_config():
    """Get configuration"""
    try:
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        config = agent.config
        
        # Return non-sensitive configuration
        safe_config = {
            'max_scan_threads': config.max_scan_threads,
            'scan_timeout': config.scan_timeout,
            'max_analysis_threads': config.max_analysis_threads,
            'analysis_timeout': config.analysis_timeout,
            'max_fuzz_threads': config.max_fuzz_threads,
            'fuzz_timeout': config.fuzz_timeout,
            'max_exploit_threads': config.max_exploit_threads,
            'exploit_timeout': config.exploit_timeout,
            'web_host': config.web_host,
            'web_port': config.web_port,
            'log_level': config.log_level,
            'report_output_dir': config.report_output_dir,
            'report_retention_days': config.report_retention_days
        }
        
        return jsonify(safe_config)
        
    except Exception as e:
        logger.error(f"Error getting configuration: {str(e)}")
        return jsonify({'error': str(e)}), 500


@api_bp.route('/config', methods=['PUT'])
@login_required
def api_update_config():
    """Update configuration"""
    try:
        data = request.get_json()
        
        from flask import current_app
        agent = current_app.agent
        
        if not agent:
            return jsonify({'error': 'Agent not available'}), 500
        
        # Update configuration
        agent.config.update_config(**data)
        
        return jsonify({'success': True})
        
    except Exception as e:
        logger.error(f"Error updating configuration: {str(e)}")
        return jsonify({'error': str(e)}), 500


# Error handlers
@api_bp.errorhandler(400)
def api_bad_request(error):
    """400 error handler"""
    return jsonify({'error': 'Bad request', 'message': str(error)}), 400


@api_bp.errorhandler(401)
def api_unauthorized(error):
    """401 error handler"""
    return jsonify({'error': 'Unauthorized', 'message': str(error)}), 401


@api_bp.errorhandler(403)
def api_forbidden(error):
    """403 error handler"""
    return jsonify({'error': 'Forbidden', 'message': str(error)}), 403


@api_bp.errorhandler(404)
def api_not_found(error):
    """404 error handler"""
    return jsonify({'error': 'Not found', 'message': str(error)}), 404


@api_bp.errorhandler(500)
def api_internal_error(error):
    """500 error handler"""
    logger.error(f"Internal server error in API: {str(error)}")
    return jsonify({'error': 'Internal server error', 'message': str(error)}), 500

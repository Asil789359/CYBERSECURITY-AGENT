"""
Flask web application for cybersecurity agent
"""

import logging
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, flash
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import os
from datetime import datetime, timedelta

from .api import api_bp
from .dashboard import dashboard_bp
from .reports import reports_bp
from utils.config import Config
from utils.logger import setup_logging


def create_app(agent_instance=None):
    """Create Flask application"""
    app = Flask(__name__)
    
    # Load configuration
    config = Config()
    app.config.from_mapping(config.get_web_config())
    
    # Setup logging
    setup_logging(config.get_logging_config())
    logger = logging.getLogger(__name__)
    
    # Initialize Flask-Login
    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = 'auth.login'
    login_manager.login_message = 'Please log in to access this page.'
    
    # Store agent instance
    app.agent = agent_instance
    
    @login_manager.user_loader
    def load_user(user_id):
        """Load user from session"""
        # This would load user from database
        # For now, return a simple user object
        from dataclasses import dataclass
        
        @dataclass
        class User:
            id: str
            username: str
            email: str
            role: str
            
            def is_authenticated(self):
                return True
                
            def is_active(self):
                return True
                
            def is_anonymous(self):
                return False
                
            def get_id(self):
                return self.id
        
        # Mock user for demo
        if user_id == "admin":
            return User("admin", "admin", "admin@example.com", "admin")
        return None
    
    # Register blueprints
    app.register_blueprint(api_bp, url_prefix='/api')
    app.register_blueprint(dashboard_bp, url_prefix='/dashboard')
    app.register_blueprint(reports_bp, url_prefix='/reports')
    
    # Main routes
    @app.route('/')
    def index():
        """Main page"""
        if not app.agent:
            return render_template('error.html', error="Cybersecurity Agent not initialized")
        
        # Get recent scan statistics
        try:
            stats = app.agent.db_manager.get_vulnerability_statistics()
            recent_scans = app.agent.db_manager.get_recent_scans(limit=10)
            
            return render_template('index.html', 
                                 stats=stats, 
                                 recent_scans=recent_scans,
                                 agent=app.agent)
        except Exception as e:
            logger.error(f"Error loading dashboard: {str(e)}")
            return render_template('error.html', error=str(e))
    
    @app.route('/scan')
    def scan_page():
        """Scan page"""
        return render_template('scan.html', agent=app.agent)
    
    @app.route('/analyze')
    def analyze_page():
        """Code analysis page"""
        return render_template('analyze.html', agent=app.agent)
    
    @app.route('/exploits')
    def exploits_page():
        """Exploits page"""
        return render_template('exploits.html', agent=app.agent)
    
    @app.route('/vulnerabilities')
    def vulnerabilities_page():
        """Vulnerabilities page"""
        try:
            vulnerabilities = app.agent.db_manager.get_vulnerabilities_by_target("", "")
            return render_template('vulnerabilities.html', 
                                 vulnerabilities=vulnerabilities,
                                 agent=app.agent)
        except Exception as e:
            logger.error(f"Error loading vulnerabilities: {str(e)}")
            return render_template('error.html', error=str(e))
    
    @app.route('/reports')
    def reports_page():
        """Reports page"""
        return render_template('reports.html', agent=app.agent)
    
    @app.route('/settings')
    def settings_page():
        """Settings page"""
        return render_template('settings.html', agent=app.agent)
    
    # Authentication routes
    @app.route('/login', methods=['GET', 'POST'])
    def login():
        """Login page"""
        if request.method == 'POST':
            username = request.form.get('username')
            password = request.form.get('password')
            
            # Simple authentication for demo
            if username == 'admin' and password == 'admin':
                user = load_user('admin')
                login_user(user)
                flash('Logged in successfully!', 'success')
                return redirect(url_for('index'))
            else:
                flash('Invalid credentials', 'error')
        
        return render_template('auth/login.html')
    
    @app.route('/logout')
    @login_required
    def logout():
        """Logout"""
        logout_user()
        flash('Logged out successfully!', 'info')
        return redirect(url_for('index'))
    
    # Scan routes
    @app.route('/scan/start', methods=['POST'])
    def start_scan():
        """Start vulnerability scan"""
        try:
            target = request.form.get('target')
            scan_type = request.form.get('scan_type', 'basic')
            comprehensive = request.form.get('comprehensive') == 'on'
            
            if not target:
                return jsonify({'error': 'Target is required'}), 400
            
            # Start scan
            import asyncio
            result = asyncio.run(app.agent.scan_target(target, comprehensive))
            
            return jsonify({
                'success': True,
                'scan_id': result['scan_id'],
                'vulnerabilities': len(result['vulnerabilities'])
            })
            
        except Exception as e:
            logger.error(f"Error starting scan: {str(e)}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/scan/status/<scan_id>')
    def scan_status(scan_id):
        """Get scan status"""
        try:
            scan_results = app.agent.db_manager.get_scan_results(scan_id)
            if scan_results:
                return jsonify({
                    'status': scan_results['status'],
                    'vulnerabilities': scan_results['total_vulnerabilities']
                })
            else:
                return jsonify({'error': 'Scan not found'}), 404
                
        except Exception as e:
            logger.error(f"Error getting scan status: {str(e)}")
            return jsonify({'error': str(e)}), 500
    
    # Analysis routes
    @app.route('/analyze/start', methods=['POST'])
    def start_analysis():
        """Start code analysis"""
        try:
            code_path = request.form.get('code_path')
            language = request.form.get('language')
            
            if not code_path:
                return jsonify({'error': 'Code path is required'}), 400
            
            # Start analysis
            import asyncio
            results = asyncio.run(app.agent.analyze_code(code_path, language))
            
            total_vulnerabilities = sum(len(result.vulnerabilities) for result in results)
            
            return jsonify({
                'success': True,
                'analysis_id': results[0].analysis_id if results else None,
                'files_analyzed': len(results),
                'vulnerabilities': total_vulnerabilities
            })
            
        except Exception as e:
            logger.error(f"Error starting analysis: {str(e)}")
            return jsonify({'error': str(e)}), 500
    
    # Exploit routes
    @app.route('/exploit/generate', methods=['POST'])
    def generate_exploit():
        """Generate exploit"""
        try:
            vulnerability_id = request.form.get('vulnerability_id')
            
            if not vulnerability_id:
                return jsonify({'error': 'Vulnerability ID is required'}), 400
            
            # Get vulnerability details
            vulnerability = app.agent.db_manager.get_vulnerability(vulnerability_id)
            if not vulnerability:
                return jsonify({'error': 'Vulnerability not found'}), 404
            
            # Generate exploit
            import asyncio
            exploit = asyncio.run(app.agent.exploit_generator.generate(vulnerability))
            
            # Store exploit
            exploit_id = asyncio.run(app.agent.db_manager.store_exploit(
                vulnerability_id, exploit.exploit_code, {}
            ))
            
            return jsonify({
                'success': True,
                'exploit_id': exploit_id,
                'exploit_type': exploit.exploit_type,
                'risk_level': exploit.risk_level
            })
            
        except Exception as e:
            logger.error(f"Error generating exploit: {str(e)}")
            return jsonify({'error': str(e)}), 500
    
    # Vulnerability routes
    @app.route('/vulnerability/<vulnerability_id>')
    def vulnerability_detail(vulnerability_id):
        """Vulnerability detail page"""
        try:
            vulnerability = app.agent.db_manager.get_vulnerability(vulnerability_id)
            if not vulnerability:
                return render_template('error.html', error='Vulnerability not found')
            
            return render_template('vulnerability_detail.html', 
                                 vulnerability=vulnerability,
                                 agent=app.agent)
            
        except Exception as e:
            logger.error(f"Error loading vulnerability: {str(e)}")
            return render_template('error.html', error=str(e))
    
    @app.route('/vulnerability/<vulnerability_id>/update', methods=['POST'])
    def update_vulnerability(vulnerability_id):
        """Update vulnerability status"""
        try:
            status = request.form.get('status')
            assigned_to = request.form.get('assigned_to')
            
            success = app.agent.db_manager.update_vulnerability_status(
                vulnerability_id, status, assigned_to
            )
            
            if success:
                flash('Vulnerability updated successfully!', 'success')
            else:
                flash('Failed to update vulnerability', 'error')
            
            return redirect(url_for('vulnerability_detail', vulnerability_id=vulnerability_id))
            
        except Exception as e:
            logger.error(f"Error updating vulnerability: {str(e)}")
            flash(f'Error updating vulnerability: {str(e)}', 'error')
            return redirect(url_for('vulnerability_detail', vulnerability_id=vulnerability_id))
    
    # Report routes
    @app.route('/report/generate', methods=['POST'])
    def generate_report():
        """Generate report"""
        try:
            report_type = request.form.get('report_type')
            format_type = request.form.get('format', 'json')
            target = request.form.get('target')
            scan_ids = request.form.getlist('scan_ids')
            
            if not report_type:
                return jsonify({'error': 'Report type is required'}), 400
            
            # Generate report data
            from database.reporter import ReportData
            import time
            import uuid
            
            report_id = f"report_{uuid.uuid4().hex[:8]}"
            
            # Get scan data
            scan_data = {}
            vulnerability_data = []
            
            for scan_id in scan_ids:
                scan_result = app.agent.db_manager.get_scan_results(scan_id)
                if scan_result:
                    scan_data[scan_id] = scan_result
                    
                    # Get vulnerabilities for this scan
                    vulns = app.agent.db_manager.get_vulnerabilities_by_target(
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
            reporter = app.agent.db_manager.reporter
            report_content = asyncio.run(reporter.generate_report(report_data, format_type))
            
            # Save report
            report_file = f"reports/{report_id}.{format_type}"
            with open(report_file, 'w') as f:
                f.write(report_content)
            
            return jsonify({
                'success': True,
                'report_id': report_id,
                'file_path': report_file
            })
            
        except Exception as e:
            logger.error(f"Error generating report: {str(e)}")
            return jsonify({'error': str(e)}), 500
    
    # Error handlers
    @app.errorhandler(404)
    def not_found(error):
        """404 error handler"""
        return render_template('error.html', error='Page not found'), 404
    
    @app.errorhandler(500)
    def internal_error(error):
        """500 error handler"""
        logger.error(f"Internal server error: {str(error)}")
        return render_template('error.html', error='Internal server error'), 500
    
    # Context processors
    @app.context_processor
    def inject_agent():
        """Inject agent into templates"""
        return {'agent': app.agent}
    
    @app.context_processor
    def inject_now():
        """Inject current time into templates"""
        return {'now': datetime.utcnow()}
    
    # Template filters
    @app.template_filter('datetime')
    def datetime_filter(value):
        """Format datetime"""
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value).strftime('%Y-%m-%d %H:%M:%S')
        return str(value)
    
    @app.template_filter('severity_color')
    def severity_color_filter(severity):
        """Get color for severity level"""
        colors = {
            'critical': 'danger',
            'high': 'warning',
            'medium': 'info',
            'low': 'success',
            'info': 'secondary'
        }
        return colors.get(severity.lower(), 'secondary')
    
    return app

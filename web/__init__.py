"""
Web interface module for cybersecurity agent
Contains Flask web application and API endpoints
"""

from .app import create_app
from .api import api_bp
from .dashboard import dashboard_bp
from .reports import reports_bp

__all__ = [
    'create_app',
    'api_bp',
    'dashboard_bp',
    'reports_bp'
]

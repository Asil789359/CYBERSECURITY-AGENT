#!/usr/bin/env python3
"""
Cybersecurity Agent - AI-Powered Vulnerability Detection & Automation
Main entry point for the cybersecurity agent application
"""

import argparse
import asyncio
import logging
import sys
from pathlib import Path
from typing import Optional

from scanner.engine import VulnerabilityScanner
from analyzer.static_analyzer import StaticAnalyzer
from analyzer.dynamic_analyzer import DynamicAnalyzer
from exploit.exploit_generator import ExploitGenerator
from database.manager import DatabaseManager
from web.app import create_app
from utils.config import Config
from utils.logger import setup_logging


class CyberSecurityAgent:
    """Main cybersecurity agent class"""
    
    def __init__(self, config_path: Optional[str] = None):
        """Initialize the cybersecurity agent"""
        self.config = Config(config_path)
        self.db_manager = DatabaseManager(self.config.database_url)
        self.scanner = VulnerabilityScanner(self.config)
        self.static_analyzer = StaticAnalyzer(self.config)
        self.dynamic_analyzer = DynamicAnalyzer(self.config)
        self.exploit_generator = ExploitGenerator(self.config)
        
        setup_logging(self.config.log_level)
        self.logger = logging.getLogger(__name__)
    
    async def scan_target(self, target: str, comprehensive: bool = False) -> dict:
        """Scan a target for vulnerabilities"""
        self.logger.info(f"Starting scan of target: {target}")
        
        try:
            # Perform initial reconnaissance
            recon_results = await self.scanner.reconnaissance(target)
            
            # Perform vulnerability scanning
            vuln_results = await self.scanner.scan_vulnerabilities(target, comprehensive)
            
            # Store results in database
            scan_id = await self.db_manager.store_scan_results(
                target=target,
                recon_data=recon_results,
                vulnerability_data=vuln_results
            )
            
            self.logger.info(f"Scan completed for {target}, scan ID: {scan_id}")
            return {
                "scan_id": scan_id,
                "target": target,
                "reconnaissance": recon_results,
                "vulnerabilities": vuln_results
            }
            
        except Exception as e:
            self.logger.error(f"Error scanning target {target}: {str(e)}")
            raise
    
    async def analyze_code(self, code_path: str, language: Optional[str] = None) -> dict:
        """Analyze code for security vulnerabilities"""
        self.logger.info(f"Starting code analysis of: {code_path}")
        
        try:
            # Static code analysis
            static_results = await self.static_analyzer.analyze(code_path, language)
            
            # Store results
            analysis_id = await self.db_manager.store_analysis_results(
                code_path=code_path,
                analysis_type="static",
                results=static_results
            )
            
            self.logger.info(f"Code analysis completed for {code_path}, ID: {analysis_id}")
            return {
                "analysis_id": analysis_id,
                "code_path": code_path,
                "results": static_results
            }
            
        except Exception as e:
            self.logger.error(f"Error analyzing code {code_path}: {str(e)}")
            raise
    
    async def recheck_vulnerabilities(self, scan_id: str) -> dict:
        """Recheck and validate previously found vulnerabilities"""
        self.logger.info(f"Rechecking vulnerabilities for scan ID: {scan_id}")
        
        try:
            # Get previous scan results
            previous_results = await self.db_manager.get_scan_results(scan_id)
            
            if not previous_results:
                raise ValueError(f"No results found for scan ID: {scan_id}")
            
            # Re-scan target
            target = previous_results["target"]
            current_results = await self.scan_target(target, comprehensive=True)
            
            # Compare results and identify changes
            comparison = await self.scanner.compare_results(
                previous_results, current_results
            )
            
            # Store recheck results
            recheck_id = await self.db_manager.store_recheck_results(
                original_scan_id=scan_id,
                comparison_data=comparison
            )
            
            self.logger.info(f"Vulnerability recheck completed, ID: {recheck_id}")
            return {
                "recheck_id": recheck_id,
                "original_scan_id": scan_id,
                "comparison": comparison
            }
            
        except Exception as e:
            self.logger.error(f"Error rechecking vulnerabilities: {str(e)}")
            raise
    
    async def generate_exploit(self, vulnerability_id: str) -> dict:
        """Generate proof-of-concept exploit for a vulnerability"""
        self.logger.info(f"Generating exploit for vulnerability ID: {vulnerability_id}")
        
        try:
            # Get vulnerability details
            vulnerability = await self.db_manager.get_vulnerability(vulnerability_id)
            
            if not vulnerability:
                raise ValueError(f"Vulnerability not found: {vulnerability_id}")
            
            # Generate exploit
            exploit = await self.exploit_generator.generate(vulnerability)
            
            # Test exploit in safe environment
            test_results = await self.exploit_generator.test(exploit)
            
            # Store exploit
            exploit_id = await self.db_manager.store_exploit(
                vulnerability_id=vulnerability_id,
                exploit_code=exploit,
                test_results=test_results
            )
            
            self.logger.info(f"Exploit generated successfully, ID: {exploit_id}")
            return {
                "exploit_id": exploit_id,
                "vulnerability_id": vulnerability_id,
                "exploit": exploit,
                "test_results": test_results
            }
            
        except Exception as e:
            self.logger.error(f"Error generating exploit: {str(e)}")
            raise
    
    async def run_web_server(self, host: str = "0.0.0.0", port: int = 8080):
        """Run the web interface"""
        self.logger.info(f"Starting web server on {host}:{port}")
        
        app = create_app(self)
        
        # Run with uvicorn for async support
        import uvicorn
        await uvicorn.run(app, host=host, port=port)


async def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description="Cybersecurity Agent - AI-Powered Vulnerability Detection")
    parser.add_argument("command", choices=["scan", "analyze", "recheck", "exploit", "web", "report"],
                       help="Command to execute")
    parser.add_argument("--target", help="Target IP, domain, or URL")
    parser.add_argument("--path", help="Path to code or file to analyze")
    parser.add_argument("--scan-id", help="Scan ID for rechecking")
    parser.add_argument("--vuln-id", help="Vulnerability ID for exploit generation")
    parser.add_argument("--comprehensive", action="store_true", help="Run comprehensive scan")
    parser.add_argument("--language", help="Programming language for code analysis")
    parser.add_argument("--host", default="0.0.0.0", help="Host for web server")
    parser.add_argument("--port", type=int, default=8080, help="Port for web server")
    parser.add_argument("--config", help="Path to configuration file")
    parser.add_argument("--output", help="Output file for reports")
    parser.add_argument("--format", choices=["json", "xml", "html", "pdf"], default="json",
                       help="Report format")
    
    args = parser.parse_args()
    
    # Initialize agent
    agent = CyberSecurityAgent(args.config)
    
    try:
        if args.command == "scan":
            if not args.target:
                print("Error: --target is required for scan command")
                sys.exit(1)
            
            results = await agent.scan_target(args.target, args.comprehensive)
            print(f"Scan completed. Scan ID: {results['scan_id']}")
            
        elif args.command == "analyze":
            if not args.path:
                print("Error: --path is required for analyze command")
                sys.exit(1)
            
            results = await agent.analyze_code(args.path, args.language)
            print(f"Analysis completed. Analysis ID: {results['analysis_id']}")
            
        elif args.command == "recheck":
            if not args.scan_id:
                print("Error: --scan-id is required for recheck command")
                sys.exit(1)
            
            results = await agent.recheck_vulnerabilities(args.scan_id)
            print(f"Recheck completed. Recheck ID: {results['recheck_id']}")
            
        elif args.command == "exploit":
            if not args.vuln_id:
                print("Error: --vuln-id is required for exploit command")
                sys.exit(1)
            
            results = await agent.generate_exploit(args.vuln_id)
            print(f"Exploit generated. Exploit ID: {results['exploit_id']}")
            
        elif args.command == "web":
            await agent.run_web_server(args.host, args.port)
            
        elif args.command == "report":
            # Report generation logic would go here
            print("Report generation not yet implemented")
            
    except KeyboardInterrupt:
        print("\nOperation cancelled by user")
        sys.exit(0)
    except Exception as e:
        print(f"Error: {str(e)}")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())

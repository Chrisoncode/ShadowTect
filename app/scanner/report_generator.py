"""
Report generator for scan results (HTML/JSON)
"""
import json
from datetime import datetime
from typing import Dict, Any
import html
from app.scanner.models import ScanResult
from app.paths import reports_dir

class ReportGenerator:
    """Generate reports from scan results"""
    
    @staticmethod
    def generate(scan_data: Dict[str, Any], format: str = "html") -> str:
        """Generate report in specified format"""
        if format == "html":
            return ReportGenerator._generate_html(scan_data)
        elif format == "json":
            return ReportGenerator._generate_json(scan_data)
        else:
            raise ValueError(f"Unsupported format: {format}")
    
    @staticmethod
    def _generate_html(scan_data: Dict[str, Any]) -> str:
        """Generate HTML report"""
        scan = scan_data.get('scan', {})
        vulnerabilities = scan_data.get('vulnerabilities', [])
        
        # Count vulnerabilities by severity
        severity_counts = {}
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'info')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        # Generate HTML
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>ShadowTect Scan Report - {scan.get('target_url', 'Unknown')}</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
                .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
                h1 {{ color: #333; border-bottom: 3px solid #4CAF50; padding-bottom: 10px; }}
                h2 {{ color: #555; margin-top: 30px; }}
                .summary {{ background: #f9f9f9; padding: 20px; border-radius: 5px; margin: 20px 0; }}
                .severity-critical {{ color: #d32f2f; font-weight: bold; }}
                .severity-high {{ color: #f57c00; }}
                .severity-medium {{ color: #ffa000; }}
                .severity-low {{ color: #388e3c; }}
                .severity-info {{ color: #1976d2; }}
                .vulnerability {{ border: 1px solid #ddd; margin: 10px 0; padding: 15px; border-radius: 5px; }}
                table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
                th, td {{ border: 1px solid #ddd; padding: 12px; text-align: left; }}
                th {{ background-color: #4CAF50; color: white; }}
                tr:nth-child(even) {{ background-color: #f9f9f9; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1> ShadowTect Security Scan Report</h1>
                
                <div class="summary">
                    <h2>Scan Summary</h2>
                    <p><strong>Target URL:</strong> {html.escape(scan.get('target_url', 'N/A'))}</p>
                    <p><strong>Scan ID:</strong> {html.escape(scan.get('scan_id', 'N/A'))}</p>
                    <p><strong>Status:</strong> {html.escape(scan.get('status', 'N/A'))}</p>
                    <p><strong>Start Time:</strong> {html.escape(str(scan.get('start_time', 'N/A')))}</p>
                    <p><strong>End Time:</strong> {html.escape(str(scan.get('end_time', 'N/A')))}</p>
                    <p><strong>Duration:</strong> {html.escape(str(round(scan.get('scan_duration', 0), 2)))} seconds</p>
                    <p><strong>URLs Discovered:</strong> {scan.get('total_urls_discovered', 0)}</p>
                </div>
                
                <h2>⚠️ Vulnerability Summary</h2>
                <table>
                    <tr>
                        <th>Severity</th>
                        <th>Count</th>
                    </tr>
        """
        
        for severity, count in severity_counts.items():
            html_content += f"""
                    <tr>
                        <td class="severity-{severity}">{severity.upper()}</td>
                        <td>{count}</td>
                    </tr>
            """
        
        html_content += f"""
                </table>
                <p><strong>Total Vulnerabilities Found:</strong> {len(vulnerabilities)}</p>
                
                <h2>Detailed Vulnerabilities</h2>
        """
        
        if vulnerabilities:
            for i, vuln in enumerate(vulnerabilities, 1):
                html_content += f"""
                <div class="vulnerability">
                    <h3 class="severity-{vuln.get('severity', 'info')}">
                        {i}. {html.escape(vuln.get('type', 'Unknown').upper())} ({vuln.get('severity', 'info').upper()})
                    </h3>
                    <p><strong>URL:</strong> {html.escape(vuln.get('url', 'N/A'))}</p>
                    <p><strong>Description:</strong> {html.escape(vuln.get('description', 'N/A'))}</p>
                    <p><strong>Confidence:</strong> {html.escape(vuln.get('confidence', 'N/A'))}</p>
                    {f'<p><strong>Parameter:</strong> {html.escape(vuln.get("parameter", ""))}</p>' if vuln.get('parameter') else ''}
                    {f'<p><strong>Payload:</strong> <code>{html.escape(vuln.get("payload", ""))}</code></p>' if vuln.get('payload') else ''}
                </div>
                """
        else:
            html_content += "<p>No vulnerabilities found. 🎉</p>"
        
        html_content += """
                <div style="margin-top: 40px; padding-top: 20px; border-top: 1px solid #ddd; color: #777; font-size: 12px;">
                    <p>Generated by ShadowTect Security Scanner on """ + datetime.now().strftime("%Y-%m-%d %H:%M:%S") + """</p>
                </div>
            </div>
        </body>
        </html>
        """
        
        # Save to file
        directory = reports_dir()
        directory.mkdir(parents=True, exist_ok=True)
        filename = directory / f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return str(filename)
    
    @staticmethod
    def _generate_json(scan_data: Dict[str, Any]) -> str:
        """Generate JSON report"""
        directory = reports_dir()
        directory.mkdir(parents=True, exist_ok=True)
        filename = directory / f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        with open(filename, 'w') as f:
            json.dump(scan_data, f, indent=2, default=str)
        
        return str(filename)
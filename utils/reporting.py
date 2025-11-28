import os
from datetime import datetime

class Reporting:
    def __init__(self, context):
        self.context = context

    def generate_report(self):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"report_{timestamp}.html"
        report_dir = "reports"
        
        if not os.path.exists(report_dir):
            os.makedirs(report_dir)
            
        filepath = os.path.join(report_dir, filename)

        html_content = f"""
        <html>
        <head>
            <title>Depi Framework Scan Report</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 40px; }}
                h1 {{ color: #2c3e50; }}
                .vuln {{ border: 1px solid #e74c3c; background-color: #fadbd8; padding: 15px; margin-bottom: 10px; border-radius: 5px; }}
                .safe {{ border: 1px solid #27ae60; background-color: #abebc6; padding: 15px; }}
            </style>
        </head>
        <body>
            <h1>Depi Framework - Security Scan Report</h1>
            <p><strong>Target:</strong> {self.context.target_url}</p>
            <p><strong>Date:</strong> {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
            <hr>
            <h2>Findings</h2>
        """

        if not self.context.vulnerabilities:
            html_content += "<div class='safe'>No critical vulnerabilities detected by the selected modules.</div>"
        else:
            for vuln in self.context.vulnerabilities:
                html_content += f"""
                <div class='vuln'>
                    <h3>{vuln['module']}</h3>
                    <p><strong>Details:</strong> {vuln['details']}</p>
                </div>
                """

        html_content += "</body></html>"

        with open(filepath, "w") as f:
            f.write(html_content)
            
        return filepath

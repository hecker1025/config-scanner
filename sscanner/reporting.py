"""
Report generation module
"""
import json
from typing import Dict, Any

def generate_report(scan_result: dict, format: str = 'text') -> str:
    """
    Generate a report from scan results.
    """
    if format == 'json':
        return json.dumps(scan_result, indent=2)
    elif format == 'html':
        return _generate_html_report(scan_result)
    else:  # text
        return _generate_text_report(scan_result)

def _generate_text_report(scan_result: dict) -> str:
    lines = []
    file_path = scan_result.get('file', 'unknown')
    lines.append(f"Security Scan Report for: {file_path}")
    lines.append("=" * (len(file_path) + 28))

    if 'error' in scan_result:
        lines.append(f"ERROR: {scan_result['error']}")
        return "\n".join(lines)

    issues = scan_result.get('issues', [])
    if not issues:
        lines.append("\nNo security issues found.")
        return "\n".join(lines)

    # Sort by severity: HIGH > MEDIUM > LOW > UNKNOWN
    severity_order = {'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'UNKNOWN': 0}
    issues_sorted = sorted(issues, key=lambda x: severity_order.get(x.get('severity', 'UNKNOWN'), 0), reverse=True)

    for issue in issues_sorted:
        severity = issue.get('severity', 'UNKNOWN')
        msg = issue.get('message', '')
        fix = issue.get('fix', '')
        why = issue.get('why', '')
        line = issue.get('line')

        lines.append(f"\n[{severity}] {msg}")
        if line is not None:
            lines.append(f"  Line: {line}")
        if fix:
            lines.append(f"  Fix: {fix}")
        if why:
            lines.append(f"  Why: {why}")

    return "\n".join(lines)

def _generate_html_report(scan_result: dict) -> str:
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Security Scan Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        h1 {{ color: #2c3e50; }}
        .issue {{ border-left: 4px solid #ccc; padding-left: 10px; margin: 15px 0; }}
        .high {{ border-color: #e74c3c; }}
        .medium {{ border-color: #f39c12; }}
        .low {{ border-color: #2ecc71; }}
        .severity {{ font-weight: bold; text-transform: uppercase; }}
        .meta {{ color: #7f8c8d; font-size: 0.9em; }}
    </style>
</head>
<body>
    <h1>Security Scan Report</h1>
    <p><strong>File:</strong> {scan_result.get('file', 'unknown')}</p>
"""
    if 'error' in scan_result:
        html += f'<p style="color:red;"><strong>Error:</strong> {scan_result["error"]}</p>'
    else:
        issues = scan_result.get('issues', [])
        if not issues:
            html += '<p>No security issues found.</p>'
        else:
            for issue in issues:
                severity = issue.get('severity', 'UNKNOWN').lower()
                msg = issue.get('message', '')
                fix = issue.get('fix', '')
                why = issue.get('why', '')
                line = issue.get('line')
                html += f'<div class="issue {severity}">'
                html += f'<span class="severity">[{severity.upper()}]</span> {msg}'
                if line is not None:
                    html += f'<span class="meta"> (line {line})</span>'
                html += '<br>'
                if fix:
                    html += f'<strong>Fix:</strong> {fix}<br>'
                if why:
                    html += f'<span class="meta">Why: {why}</span>'
                html += '</div>'
    html += "</body></html>"
    return html
"""
Nginx configuration scanner
"""
import re
from pathlib import Path
from typing import List, Dict, Any

def scan_nginx(file_path: Path) -> dict:
    """
    Scan an nginx.conf file for security issues.
    Returns a dict with 'file' and 'issues' list.
    """
    issues = []
    try:
        content = file_path.read_text()
    except Exception as e:
        return {
            "file": str(file_path),
            "error": f"Failed to read file: {e}",
            "issues": []
        }

    # Normalize line endings and remove comments? We'll keep simple regex patterns.
    lines = content.splitlines()

    # Helper to add issue
    def add_issue(msg, severity, fix, why, line=None):
        issue = {
            "message": msg,
            "severity": severity,
            "fix": fix,
            "why": why
        }
        if line is not None:
            issue["line"] = line
        issues.append(issue)

    # Check for server_tokens on
    # pattern: server_tokens on;
    if re.search(r'server_tokens\s+on', content, re.IGNORECASE):
        add_issue(
            "server_tokens directive set to 'on'",
            "LOW",
            "Set `server_tokens off;` to hide nginx version",
            "Hiding nginx version reduces information leakage.",
            line=_find_line(lines, r'server_tokens\s+on')
        )

    # Check for missing SSL protocols (if SSL is configured)
    # Look for ssl_protocols line
    ssl_match = re.search(r'ssl_protocols\s+([^;]+);', content, re.IGNORECASE)
    if ssl_match:
        protocols = ssl_match.group(1).strip()
        # Check for weak protocols like SSLv2, SSLv3, TLSv1, TLSv1.1
        weak = re.compile(r'SSLv[23]|TLSv1\.?[01]', re.IGNORECASE)
        if weak.search(protocols):
            add_issue(
                f"Weak SSL/TLS protocols enabled: {protocols}",
                "HIGH",
                "Use `ssl_protocols TLSv1.2 TLSv1.3;` (or at least TLSv1.1 and TLSv1.2)",
                "Weak protocols are vulnerable to known attacks (POODLE, BEAST).",
                line=_find_line(lines, r'ssl_protocols')
            )
    else:
        # If there are any SSL-related directives, we might expect ssl_protocols
        if re.search(r'ssl_certificate|ssl_certificate_key', content, re.IGNORECASE):
            add_issue(
                "SSL is configured but ssl_protocols not explicitly set",
                "MEDIUM",
                "Explicitly set `ssl_protocols TLSv1.2 TLSv1.3;`",
                "Older defaults may include insecure protocols.",
                line=None
            )

    # Check for weak SSL ciphers
    cipher_match = re.search(r'ssl_ciphers\s+([^;]+);', content, re.IGNORECASE)
    if cipher_match:
        ciphers = cipher_match.group(1).strip()
        # Check for presence of weak ciphers like NULL, EXPORT, DES, RC4, MD5
        weak_cipher = re.compile(r'(NULL|EXPORT|DES|RC4|MD5)', re.IGNORECASE)
        if weak_cipher.search(ciphers):
            add_issue(
                f"Weak SSL ciphers enabled: {ciphers}",
                "HIGH",
                "Use strong cipher suite, e.g., `ssl_ciphers EECDH+AESGCM:EDH+AESGCM;`",
                "Weak ciphers can be broken, exposing encrypted traffic.",
                line=_find_line(lines, r'ssl_ciphers')
            )

    # Check for client body size too large (potential DoS)
    client_body_match = re.search(r'client_max_body_size\s+([^;]+);', content, re.IGNORECASE)
    if client_body_match:
        value = client_body_match.group(1).strip()
        # Convert to bytes for comparison; simple check for large values like 100m
        if value.endswith('m'):
            try:
                num = int(value[:-1])
                if num > 10:  # more than 10 MB
                    add_issue(
                        f"client_max_body_size is large ({value})",
                        "LOW",
                        "Set to a reasonable limit (e.g., 1m or 2m) unless needed for file uploads",
                        "Large body size can allow DoS via large uploads.",
                        line=_find_line(lines, r'client_max_body_size')
                    )
            except ValueError:
                pass

    # Check for autoindex on
    if re.search(r'autoindex\s+on', content, re.IGNORECASE):
        add_issue(
            "autoindex directive set to 'on'",
            "MEDIUM",
            "Set `autoindex off;` to disable directory listings",
            "Directory listings can expose sensitive files.",
            line=_find_line(lines, r'autoindex\s+on')
        )

    # Check for missing security headers (more complex; we'll just note if add_header not present)
    # This is a simplistic check: if there's a server block and no add_header lines, suggest.
    # We'll skip for brevity.

    return {
        "file": str(file_path),
        "issues": issues
    }

def _find_line(lines, pattern):
    """Return line number (1-based) where pattern first appears, else None."""
    for i, line in enumerate(lines):
        if re.search(pattern, line, re.IGNORECASE):
            return i + 1
    return None
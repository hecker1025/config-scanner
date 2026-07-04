#!/usr/bin/env python3
"""
Configuration Security Scanner
A CLI tool to scan configuration files for security misconfigurations.
"""
import argparse
import sys
import json
from pathlib import Path

from .scanners.docker_compose import scan_docker_compose
from .scanners.nginx import scan_nginx
from .reporting import generate_report

def main():
    parser = argparse.ArgumentParser(description='Scan configuration files for security issues.')
    parser.add_argument('file', type=str, help='Path to the configuration file to scan')
    parser.add_argument('-f', '--format', choices=['json', 'text', 'html'], default='text',
                        help='Output format (default: text)')
    parser.add_argument('-o', '--output', type=str, help='Output file (default: stdout)')
    args = parser.parse_args()

    file_path = Path(args.file)
    if not file_path.is_file():
        print(f"Error: File '{file_path}' not found.", file=sys.stderr)
        sys.exit(1)

    # Determine scanner based on file extension or content
    suffix = file_path.suffix.lower()
    if suffix in ('.yaml', '.yml'):
        # Could be docker-compose or k8s; we'll check content for docker-compose key
        scan_results = scan_docker_compose(file_path)
    elif suffix in ('.conf', '.txt') or suffix == '':
        # Assume nginx config; could also be other .conf files
        scan_results = scan_nginx(file_path)
    else:
        print(f"Unsupported file type: {suffix}", file=sys.stderr)
        sys.exit(1)

    # Generate report
    report = generate_report(scan_results, format=args.format)

    # Output
    if args.output:
        try:
            with open(args.output, 'w') as f:
                f.write(report)
            print(f"Report written to {args.output}")
        except Exception as e:
            print(f"Failed to write output file: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print(report)

if __name__ == '__main__':
    main()
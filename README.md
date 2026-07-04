# Configuration Security Scanner

A Python CLI tool to scan configuration files (Docker Compose, Kubernetes, Nginx, etc.) for security misconfigurations based on industry best practices.

## Features

- Scans Docker Compose files for common issues (root user, latest tag, privileged containers, etc.)
- Scans Nginx configurations for weak SSL settings, information disclosure, etc.
- Outputs reports in JSON, plain text, or HTML format
- Extensible design for adding new configuration types
- No external network calls - operates purely on local files

## Installation

```bash
git clone https://github.com/hecker1025/config-scanner.git
cd config-scanner
pip install -r requirements.txt
```

## Usage

Scan a Docker Compose file:

```bash
python -m sscanner.main docker-compose.yml
```

Scan with JSON output:

```bash
python -m sscanner.main docker-compose.yml -f json > report.json
```

Scan Nginx config and save HTML report:

```bash
python -m sscanner.main nginx.conf -f html -o report.html
```

## Supported File Types

- Docker Compose (`.yaml`, `.yml`)
- Nginx configuration (`.conf`)
- (Planned) Kubernetes manifests, AWS CloudFormation, etc.

## Example Output

```
$ python -m sscanner.example docker-compose.yml
Scan results for docker-compose.yml:
  [HIGH] Service 'web' runs as root user
    Fix: Add a non-root user, e.g., `user: "1000:1000"`
    Why: Running as root inside a container increases the impact of a container breakout.
  [MEDIUM] Service 'db' uses 'latest' tag
    Fix: Pin to a specific version, e.g., `image: postgres:15-alpine`
    Why: Using 'latest' can lead to unexpected updates and incompatibilities.
```

## Extending

To add a new scanner:
1. Create a new module in `sscanner/scanners/` (e.g., `k8s.py`)
2. Implement a `scan_<type>(file_path)` function returning a dict with `file` and `issues`
3. Update `main.py` to detect and route to the new scanner
4. Add any required dependencies to `requirements.txt`

## License

MIT

## Disclaimer

This tool is for defensive security purposes only. Only scan systems you own or have explicit authorization to test.
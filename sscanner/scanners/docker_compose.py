"""
Docker-compose scanner
"""
import yaml
from pathlib import Path
from typing import List, Dict, Any

def scan_docker_compose(file_path: Path) -> dict:
    """
    Scan a docker-compose.yaml file for security issues.
    Returns a dict with 'file' and 'issues' list.
    """
    # DEBUG
    # print(f"[DEBUG] Scanning {file_path}")
    issues = []
    try:
        with open(file_path, 'r') as f:
            data = yaml.safe_load(f)
    except Exception as e:
        return {
            "file": str(file_path),
            "error": f"Failed to parse YAML: {e}",
            "issues": []
        }

    if not isinstance(data, dict):
        return {
            "file": str(file_path),
            "error": "Invalid docker-compose format: top level not a mapping",
            "issues": []
        }

    services = data.get('services', {})
    if not isinstance(services, dict):
        services = {}

    for service_name, service_config in services.items():
        if not isinstance(service_config, dict):
            continue

        # Check for root user
        user = service_config.get('user')
        if user is None or user == '0' or user == 'root' or (isinstance(user, str) and user.lower() == 'root'):
            issues.append({
                "id": "DC001",
                "service": service_name,
                "message": "Service runs as root user",
                "severity": "HIGH",
                "fix": "Add a non-root user, e.g., `user: \"1000:1000\"`",
                "why": "Running as root inside a container increases the impact of a container breakout."
            })

        # Check for latest tag
        image = service_config.get('image')
        if isinstance(image, str):
            if image.endswith(':latest') or ':' not in image:
                issues.append({
                    "id": "DC002",
                    "service": service_name,
                    "message": f"Image '{image}' uses 'latest' tag or no tag",
                    "severity": "MEDIUM",
                    "fix": "Pin to a specific version, e.g., `image: nginx:1.25.3`",
                    "why": "Using 'latest' can lead to unexpected updates and incompatibilities."
                })

        # Check for privileged mode
        priv = service_config.get('privileged')
        if priv is True:
            issues.append({
                "id": "DC003",
                "service": service_name,
                "message": "Service runs in privileged mode",
                "severity": "HIGH",
                "fix": "Remove `privileged: true` unless absolutely necessary",
                "why": "Privileged containers have access to all host devices and can compromise the host."
            })

        # Check for missing read-only root filesystem
        read_only = service_config.get('read_only')
        if read_only is not True:
            issues.append({
                "id": "DC004",
                "service": service_name,
                "message": "Root filesystem is not read-only",
                "severity": "MEDIUM",
                "fix": "Add `read_only: true` to make the container's root filesystem read-only",
                "why": "A read-only root filesystem prevents attackers from persisting changes to the container image."
            })

        # Check for missing resource limits
        deploy = service_config.get('deploy')
        if isinstance(deploy, dict):
            resources = deploy.get('resources')
            limits = resources.get('limits') if isinstance(resources, dict) else None
        else:
            # Also check under 'deploy' for newer compose versions
            resources = None
            limits = None

        if not limits:
            # Also check legacy 'mem_limit' etc? We'll keep simple.
            issues.append({
                "id": "DC005",
                "service": service_name,
                "message": "No resource limits defined",
                "severity": "MEDIUM",
                "fix": "Add resource limits under `deploy.resources.limits`",
                "why": "Without resource limits, a container can consume all host resources, leading to DoS."
            })

        # Check for exposed sensitive ports (e.g., 22, 3306, 5432, 6379, etc.)
        ports = service_config.get('ports', [])
        if isinstance(ports, list):
            sensitive_ports = {22, 3306, 5432, 6379, 27017, 9200, 9300}
            for port_entry in ports:
                # port_entry can be string like "8080:80" or just "80"
                if isinstance(port_entry, str):
                    parts = port_entry.split(':')
                    container_port = parts[0] if len(parts) == 1 else parts[1]
                elif isinstance(port_entry, dict):
                    container_port = str(port_entry.get('container_port', ''))
                else:
                    continue
                try:
                    port_num = int(container_port)
                    if port_num in sensitive_ports:
                        issues.append({
                            "id": "DC006",
                            "service": service_name,
                            "message": f"Sensitive port {port_num} exposed",
                            "severity": "HIGH",
                            "fix": "Avoid exposing internal service ports directly; use internal networks or a reverse proxy",
                            "why": "Exposing internal ports like databases can lead to unauthorized access."
                        })
                except ValueError:
                    pass

    return {
        "file": str(file_path),
        "issues": issues
    }
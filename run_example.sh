#!/bin/bash
# run_example.sh - Demonstration script for the Configuration Security Scanner

echo "=== Configuration Security Scanner Demo ==="
echo

echo "Scanning docker-compose.yml..."
echo "--------------------------------"
python3 sscanner/main.py sample_configs/docker-compose.yml
echo

echo "Scanning nginx.conf..."
echo "----------------------"
python3 sscanner/main.py sample_configs/nginx.conf
echo

echo "Demo complete."
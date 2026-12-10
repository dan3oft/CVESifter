December 10th, 2026

Trivy Version: 0.77.0
Grype Version: 0.122.1

Trivy:
trivy image --platform linux/amd64 --format json --output tests\fixtures\scanners\trivy_alpine.json alpine:latest
trivy image --platform linux/amd64 --format json --output tests\fixtures\scanners\trivy_python39.json python:3.9-slim
trivy image --platform linux/amd64 --format json --output tests\fixtures\scanners\trivy_log4shell.json ghcr.io/christophetd/log4shell-vulnerable-app:latest

Grype:
grype registry:alpine:latest --platform linux/amd64 -o json --file tests\fixtures\scanners\grype_alpine.json
grype registry:python:3.9-slim --platform linux/amd64 -o json --file tests\fixtures\scanners\grype_python39.json
grype registry:ghcr.io/christophetd/log4shell-vulnerable-app:latest --platform linux/amd64 -o json --file tests\fixtures\scanners\grype_log4shell.json
"""Domain core.

Hexagonal rule (statement Section 19): this package imports only the Python
standard library and other modules inside chabagan.core. No framework,
database driver, HTTP client, LLM SDK, telemetry client, YAML parser, Git or
Kubernetes library. tests/test_architecture.py enforces this.
"""

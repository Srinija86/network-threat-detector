#!/usr/bin/env python3
"""
Setup script for Network Traffic Analyzer & Threat Detection System
"""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="network-threat-detector",
    version="1.0.0",
    author="Security Analyst Portfolio",
    author_email="your.email@example.com",
    description="A comprehensive network traffic analyzer and threat detection system",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/network-threat-detector",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Topic :: System :: Networking :: Monitoring",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
    ],
    python_requires=">=3.7",
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "network-threat-detector=main:main",
        ],
    },
    keywords="cybersecurity, network-security, threat-detection, network-monitoring, security-analysis",
    project_urls={
        "Bug Reports": "https://github.com/yourusername/network-threat-detector/issues",
        "Source": "https://github.com/yourusername/network-threat-detector",
        "Documentation": "https://github.com/yourusername/network-threat-detector#readme",
    },
)

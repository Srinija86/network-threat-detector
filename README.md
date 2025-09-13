# Network Traffic Analyzer & Threat Detection System

A comprehensive Python-based tool for real-time network traffic monitoring and cybersecurity threat detection. This project demonstrates core security analyst skills including network monitoring, threat detection, incident response, and security reporting.

## 🔍 Features

- **Real-time Network Monitoring**: Captures and analyzes network packets in real-time
- **Threat Detection Engine**: Identifies multiple types of security threats:
  - Port scanning attacks
  - SYN flood attacks
  - Suspicious port access
  - External network intrusions
- **Automated Alerting**: Generates detailed security alerts with severity levels
- **Comprehensive Reporting**: Creates JSON reports and visual dashboards
- **Traffic Analysis**: Provides statistical analysis of network patterns
- **Professional Logging**: Structured logging for security operations

## 🛡️ Security Threats Detected

| Threat Type | Description | Severity |
|-------------|-------------|----------|
| Port Scan | Detects reconnaissance attempts across multiple ports | HIGH |
| SYN Flood | Identifies potential DoS attacks via SYN flooding | CRITICAL |
| Suspicious Port Access | Monitors access to high-risk ports (RDP, SMB, etc.) | MEDIUM |
| External Access | Flags external IPs accessing internal networks | MEDIUM |

## 🚀 Installation

### Prerequisites
- Python 3.7 or higher
- Administrator/sudo privileges (required for packet capture)
- Network interface access

### Setup Instructions

1. **Clone the repository**:
   ```bash
   git clone https://github.com/yourusername/network-threat-detector.git
   cd network-threat-detector
   ```

2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Verify installation**:
   ```bash
   python main.py --list-interfaces
   ```

## 📖 Usage

### Basic Usage

**List available network interfaces**:
```bash
python main.py --list-interfaces
```

**Start monitoring (requires sudo/admin)**:
```bash
sudo python main.py -i eth0
```

**Monitor for specific duration**:
```bash
sudo python main.py -i eth0 -t 300  # Monitor for 5 minutes
```

**Custom output file**:
```bash
sudo python main.py -i eth0 -o my_security_report.json
```

### Command Line Options

| Option | Description | Example |
|--------|-------------|---------|
| `-i, --interface` | Network interface to monitor | `-i eth0` |
| `-t, --time` | Monitoring duration in seconds (0 = continuous) | `-t 600` |
| `-o, --output` | Output file for threat report | `-o report.json` |
| `--list-interfaces` | Show available network interfaces | `--list-interfaces` |

### Example Commands

```bash
# Monitor WiFi interface for 10 minutes
sudo python main.py -i wlan0 -t 600

# Continuous monitoring with custom report name
sudo python main.py -i eth0 -o security_audit_2024.json

# Quick interface check (no sudo required)
python main.py --list-interfaces
```

## 📊 Output Files

The tool generates several output files:

1. **`threat_report.json`**: Comprehensive security analysis report
2. **`network_analysis_dashboard.png`**: Visual analytics dashboard
3. **`network_analysis.log`**: Detailed application logs

### Sample Report Structure

```json
{
  "analysis_summary": {
    "total_packets_analyzed": 1500,
    "total_threats_detected": 3,
    "timestamp": "2024-01-15T10:30:00"
  },
  "alerts": [
    {
      "timestamp": "2024-01-15T10:25:30",
      "type": "Port Scan",
      "severity": "HIGH",
      "source_ip": "192.168.1.100",
      "description": "Potential port scan detected",
      "ports_scanned": [22, 80, 443, 8080]
    }
  ],
  "statistics": {
    "top_source_ips": {"192.168.1.1": 450, "10.0.0.1": 320},
    "protocol_distribution": {"TCP": 800, "UDP": 500, "ICMP": 200}
  }
}
```

## 🔧 Technical Implementation

### Architecture Overview

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Packet        │    │   Threat         │    │   Report        │
│   Capture       │───▶│   Detection      │───▶│   Generation    │
│   (Scapy)       │    │   Engine         │    │   (JSON/Visual) │
└─────────────────┘    └──────────────────┘    └─────────────────┘
```

### Key Components

- **ThreatDetector Class**: Main detection engine
- **Packet Handler**: Real-time packet processing
- **Alert System**: Threat classification and reporting
- **Statistics Engine**: Traffic pattern analysis
- **Visualization Module**: Dashboard generation

### Detection Algorithms

1. **Port Scan Detection**: Tracks unique ports accessed per IP within time window
2. **SYN Flood Detection**: Monitors SYN packet frequency per source IP
3. **Suspicious Traffic Analysis**: Evaluates packet patterns and destinations
4. **Network Boundary Monitoring**: Identifies external-to-internal communications

## 🎯 Skills Demonstrated

This project showcases essential cybersecurity skills:

- **Network Security**: Understanding of TCP/IP, packet analysis, network protocols
- **Threat Detection**: Implementation of common attack detection algorithms
- **Incident Response**: Automated alerting and threat classification
- **Security Operations**: Log analysis, reporting, and monitoring workflows
- **Python Programming**: Object-oriented design, threading, data analysis
- **Data Visualization**: Security metrics and dashboard creation

## 🔒 Security Considerations

- **Privileges**: Requires elevated privileges for packet capture
- **Network Impact**: Minimal performance impact on monitored networks
- **Data Privacy**: Captures packet headers only, not payload data
- **False Positives**: Tunable thresholds to reduce false alerts

## 🛠️ Customization

### Adjusting Detection Thresholds

Edit the following parameters in `main.py`:

```python
self.port_scan_threshold = 10    # Ports scanned before alert
self.port_scan_window = 60       # Time window in seconds
self.syn_flood_threshold = 100   # SYN packets per minute
self.connection_threshold = 50   # Max connections per IP
```

### Adding New Threat Types

Extend the `detect_suspicious_traffic()` method to include additional detection logic.

## 📝 Troubleshooting

### Common Issues

**Permission Denied Error**:
```bash
# Solution: Run with elevated privileges
sudo python main.py -i eth0
```

**No Interface Found**:
```bash
# Solution: List and select correct interface
python main.py --list-interfaces
```

**Missing Dependencies**:
```bash
# Solution: Install all requirements
pip install -r requirements.txt
```

## 🤝 Contributing

This is a portfolio project, but suggestions for improvements are welcome:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 👨‍💻 Author

**Your Name**  
Security Analyst | Cybersecurity Professional  
📧 your.email@example.com  
🔗 [LinkedIn](https://linkedin.com/in/yourprofile)  
🐙 [GitHub](https://github.com/yourusername)

## 🎓 Educational Purpose

This project is designed to demonstrate cybersecurity skills for portfolio purposes. It implements industry-standard threat detection techniques and follows security best practices for network monitoring tools.

---

*Built with Python, Scapy, and a passion for cybersecurity* 🛡️

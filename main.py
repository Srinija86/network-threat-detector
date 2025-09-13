#!/usr/bin/env python3
"""
Network Traffic Analyzer & Threat Detection System
A comprehensive tool for monitoring network traffic and detecting security threats.

Author: Security Analyst Portfolio Project
License: MIT
"""

import argparse
import json
import logging
import signal
import sys
import time
from datetime import datetime
from collections import defaultdict, deque
from threading import Thread, Lock
import ipaddress

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, get_if_list
    import pandas as pd
    import matplotlib.pyplot as plt
    import seaborn as sns
except ImportError as e:
    print(f"Missing required dependencies: {e}")
    print("Please install requirements: pip install -r requirements.txt")
    sys.exit(1)


class ThreatDetector:
    """Main class for network threat detection and analysis."""
    
    def __init__(self, interface=None, log_file="network_analysis.log"):
        self.interface = interface
        self.running = False
        self.packets_analyzed = 0
        self.threats_detected = 0
        self.lock = Lock()
        
        # Threat detection parameters
        self.port_scan_threshold = 10  # ports scanned within time window
        self.port_scan_window = 60     # seconds
        self.syn_flood_threshold = 100 # SYN packets per minute
        self.connection_threshold = 50  # connections per IP
        
        # Data storage
        self.connection_tracker = defaultdict(set)  # IP -> set of ports
        self.syn_tracker = defaultdict(deque)       # IP -> deque of timestamps
        self.packet_data = []
        self.alerts = []
        
        # Setup logging
        self.setup_logging(log_file)
        
    def setup_logging(self, log_file):
        """Configure logging for the application."""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler(sys.stdout)
            ]
        )
        self.logger = logging.getLogger(__name__)
        
    def detect_port_scan(self, src_ip, dst_port):
        """Detect potential port scanning activity."""
        current_time = time.time()
        
        # Add port to connection tracker
        self.connection_tracker[src_ip].add(dst_port)
        
        # Check if threshold exceeded
        if len(self.connection_tracker[src_ip]) >= self.port_scan_threshold:
            alert = {
                'timestamp': datetime.now().isoformat(),
                'type': 'Port Scan',
                'severity': 'HIGH',
                'source_ip': src_ip,
                'description': f'Potential port scan detected from {src_ip}. '
                              f'{len(self.connection_tracker[src_ip])} ports accessed.',
                'ports_scanned': list(self.connection_tracker[src_ip])
            }
            self.alerts.append(alert)
            self.threats_detected += 1
            self.logger.warning(f"PORT SCAN DETECTED: {src_ip} -> {len(self.connection_tracker[src_ip])} ports")
            return True
        return False
    
    def detect_syn_flood(self, src_ip):
        """Detect potential SYN flood attacks."""
        current_time = time.time()
        
        # Add timestamp to SYN tracker
        self.syn_tracker[src_ip].append(current_time)
        
        # Remove old timestamps outside the window
        while (self.syn_tracker[src_ip] and 
               current_time - self.syn_tracker[src_ip][0] > 60):
            self.syn_tracker[src_ip].popleft()
        
        # Check if threshold exceeded
        if len(self.syn_tracker[src_ip]) >= self.syn_flood_threshold:
            alert = {
                'timestamp': datetime.now().isoformat(),
                'type': 'SYN Flood',
                'severity': 'CRITICAL',
                'source_ip': src_ip,
                'description': f'Potential SYN flood attack from {src_ip}. '
                              f'{len(self.syn_tracker[src_ip])} SYN packets in 60 seconds.',
                'packet_count': len(self.syn_tracker[src_ip])
            }
            self.alerts.append(alert)
            self.threats_detected += 1
            self.logger.critical(f"SYN FLOOD DETECTED: {src_ip} -> {len(self.syn_tracker[src_ip])} packets/min")
            return True
        return False
    
    def detect_suspicious_traffic(self, packet):
        """Analyze packet for suspicious patterns."""
        alerts_generated = []
        
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            
            # Check for private IP communicating with external
            try:
                src_private = ipaddress.ip_address(src_ip).is_private
                dst_private = ipaddress.ip_address(dst_ip).is_private
                
                if src_private and not dst_private:
                    # Internal to external communication - normal but log
                    pass
                elif not src_private and dst_private:
                    # External to internal - potentially suspicious
                    alert = {
                        'timestamp': datetime.now().isoformat(),
                        'type': 'External Access',
                        'severity': 'MEDIUM',
                        'source_ip': src_ip,
                        'destination_ip': dst_ip,
                        'description': f'External IP {src_ip} accessing internal network {dst_ip}'
                    }
                    alerts_generated.append(alert)
            except ValueError:
                pass  # Invalid IP address
            
            # TCP-specific analysis
            if TCP in packet:
                dst_port = packet[TCP].dport
                flags = packet[TCP].flags
                
                # Detect port scanning
                if self.detect_port_scan(src_ip, dst_port):
                    alerts_generated.append(self.alerts[-1])
                
                # Detect SYN flood (SYN flag set, no ACK)
                if flags & 0x02 and not (flags & 0x10):  # SYN flag set, ACK not set
                    if self.detect_syn_flood(src_ip):
                        alerts_generated.append(self.alerts[-1])
                
                # Check for suspicious ports
                suspicious_ports = [23, 135, 139, 445, 1433, 3389, 5900]
                if dst_port in suspicious_ports:
                    alert = {
                        'timestamp': datetime.now().isoformat(),
                        'type': 'Suspicious Port Access',
                        'severity': 'MEDIUM',
                        'source_ip': src_ip,
                        'destination_ip': dst_ip,
                        'destination_port': dst_port,
                        'description': f'Access to suspicious port {dst_port} from {src_ip}'
                    }
                    alerts_generated.append(alert)
        
        return alerts_generated
    
    def packet_handler(self, packet):
        """Process each captured packet."""
        with self.lock:
            self.packets_analyzed += 1
            
            # Extract packet information
            packet_info = {
                'timestamp': datetime.now().isoformat(),
                'protocol': packet.name if hasattr(packet, 'name') else 'Unknown'
            }
            
            if IP in packet:
                packet_info.update({
                    'src_ip': packet[IP].src,
                    'dst_ip': packet[IP].dst,
                    'length': len(packet)
                })
                
                if TCP in packet:
                    packet_info.update({
                        'src_port': packet[TCP].sport,
                        'dst_port': packet[TCP].dport,
                        'flags': packet[TCP].flags
                    })
                elif UDP in packet:
                    packet_info.update({
                        'src_port': packet[UDP].sport,
                        'dst_port': packet[UDP].dport
                    })
            
            self.packet_data.append(packet_info)
            
            # Perform threat detection
            new_alerts = self.detect_suspicious_traffic(packet)
            for alert in new_alerts:
                if alert not in self.alerts:  # Avoid duplicates
                    self.alerts.append(alert)
            
            # Print summary every 100 packets
            if self.packets_analyzed % 100 == 0:
                self.logger.info(f"Analyzed {self.packets_analyzed} packets, "
                               f"detected {self.threats_detected} threats")
    
    def start_monitoring(self):
        """Start network traffic monitoring."""
        self.running = True
        self.logger.info(f"Starting network monitoring on interface: {self.interface}")
        
        try:
            # Start packet capture
            sniff(iface=self.interface, prn=self.packet_handler, stop_filter=lambda x: not self.running)
        except PermissionError:
            self.logger.error("Permission denied. Please run with sudo/administrator privileges.")
            sys.exit(1)
        except Exception as e:
            self.logger.error(f"Error during packet capture: {e}")
            sys.exit(1)
    
    def stop_monitoring(self):
        """Stop network traffic monitoring."""
        self.running = False
        self.logger.info("Stopping network monitoring...")
    
    def generate_report(self, output_file="threat_report.json"):
        """Generate a comprehensive threat analysis report."""
        report = {
            'analysis_summary': {
                'total_packets_analyzed': self.packets_analyzed,
                'total_threats_detected': self.threats_detected,
                'analysis_duration': time.time(),
                'timestamp': datetime.now().isoformat()
            },
            'alerts': self.alerts,
            'statistics': self.generate_statistics()
        }
        
        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        self.logger.info(f"Threat analysis report saved to {output_file}")
        return report
    
    def generate_statistics(self):
        """Generate traffic statistics."""
        if not self.packet_data:
            return {}
        
        df = pd.DataFrame(self.packet_data)
        
        stats = {
            'top_source_ips': df['src_ip'].value_counts().head(10).to_dict() if 'src_ip' in df.columns else {},
            'top_destination_ports': df['dst_port'].value_counts().head(10).to_dict() if 'dst_port' in df.columns else {},
            'protocol_distribution': df['protocol'].value_counts().to_dict() if 'protocol' in df.columns else {},
            'alert_types': {}
        }
        
        # Alert type distribution
        alert_types = [alert['type'] for alert in self.alerts]
        for alert_type in set(alert_types):
            stats['alert_types'][alert_type] = alert_types.count(alert_type)
        
        return stats
    
    def create_visualizations(self):
        """Create visualization charts for the analysis."""
        if not self.packet_data:
            self.logger.warning("No packet data available for visualization")
            return
        
        df = pd.DataFrame(self.packet_data)
        
        # Set up the plotting style
        try:
            plt.style.use('seaborn-v0_8')
        except OSError:
            # Fallback if seaborn style not available
            plt.style.use('default')
        fig, axes = plt.subplots(2, 2, figsize=(15, 10))
        fig.suptitle('Network Traffic Analysis Dashboard', fontsize=16)
        
        # Top source IPs
        if 'src_ip' in df.columns:
            top_ips = df['src_ip'].value_counts().head(10)
            axes[0, 0].bar(range(len(top_ips)), top_ips.values)
            axes[0, 0].set_title('Top Source IPs')
            axes[0, 0].set_xlabel('IP Address')
            axes[0, 0].set_ylabel('Packet Count')
            axes[0, 0].tick_params(axis='x', rotation=45)
        
        # Protocol distribution
        if 'protocol' in df.columns:
            protocol_counts = df['protocol'].value_counts()
            axes[0, 1].pie(protocol_counts.values, labels=protocol_counts.index, autopct='%1.1f%%')
            axes[0, 1].set_title('Protocol Distribution')
        
        # Alert severity distribution
        if self.alerts:
            severities = [alert['severity'] for alert in self.alerts]
            severity_counts = pd.Series(severities).value_counts()
            axes[1, 0].bar(severity_counts.index, severity_counts.values, 
                          color=['red', 'orange', 'yellow'])
            axes[1, 0].set_title('Alert Severity Distribution')
            axes[1, 0].set_xlabel('Severity Level')
            axes[1, 0].set_ylabel('Alert Count')
        
        # Packets over time (simplified)
        axes[1, 1].plot(range(len(self.packet_data)), [1] * len(self.packet_data))
        axes[1, 1].set_title('Packet Capture Timeline')
        axes[1, 1].set_xlabel('Time')
        axes[1, 1].set_ylabel('Cumulative Packets')
        
        plt.tight_layout()
        plt.savefig('network_analysis_dashboard.png', dpi=300, bbox_inches='tight')
        plt.close()
        
        self.logger.info("Visualization dashboard saved as 'network_analysis_dashboard.png'")


def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully."""
    print("\nShutting down gracefully...")
    detector.stop_monitoring()
    sys.exit(0)


def main():
    """Main function to run the network threat detector."""
    parser = argparse.ArgumentParser(description='Network Traffic Analyzer & Threat Detection System')
    parser.add_argument('-i', '--interface', help='Network interface to monitor')
    parser.add_argument('-t', '--time', type=int, default=0, 
                       help='Monitoring duration in seconds (0 for continuous)')
    parser.add_argument('-o', '--output', default='threat_report.json',
                       help='Output file for threat report')
    parser.add_argument('--list-interfaces', action='store_true',
                       help='List available network interfaces')
    
    args = parser.parse_args()
    
    if args.list_interfaces:
        print("Available network interfaces:")
        for iface in get_if_list():
            print(f"  - {iface}")
        sys.exit(0)
    
    # Initialize detector
    global detector
    detector = ThreatDetector(interface=args.interface)
    
    # Setup signal handler for graceful shutdown
    signal.signal(signal.SIGINT, signal_handler)
    
    # Start monitoring in a separate thread
    monitor_thread = Thread(target=detector.start_monitoring)
    monitor_thread.daemon = True
    monitor_thread.start()
    
    try:
        if args.time > 0:
            # Monitor for specified duration
            time.sleep(args.time)
            detector.stop_monitoring()
        else:
            # Monitor continuously until interrupted
            while detector.running:
                time.sleep(1)
    except KeyboardInterrupt:
        detector.stop_monitoring()
    
    # Generate final report and visualizations
    print("\nGenerating analysis report...")
    detector.generate_report(args.output)
    detector.create_visualizations()
    
    print(f"\nAnalysis Complete!")
    print(f"Total packets analyzed: {detector.packets_analyzed}")
    print(f"Threats detected: {detector.threats_detected}")
    print(f"Report saved to: {args.output}")


if __name__ == "__main__":
    main()

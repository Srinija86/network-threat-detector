#!/usr/bin/env python3
"""
Demo script for Network Traffic Analyzer & Threat Detection System
Simulates network traffic for testing purposes without requiring actual network access.

This script is useful for:
- Testing the threat detection algorithms
- Demonstrating the tool's capabilities
- Portfolio presentations
"""

import json
import time
import random
from datetime import datetime
from collections import namedtuple

# Mock packet structure for demonstration
MockPacket = namedtuple('MockPacket', ['src', 'dst', 'sport', 'dport', 'flags', 'proto'])

class NetworkDemo:
    """Demonstration class that simulates network traffic scenarios."""
    
    def __init__(self):
        self.demo_scenarios = {
            'port_scan': self.simulate_port_scan,
            'syn_flood': self.simulate_syn_flood,
            'normal_traffic': self.simulate_normal_traffic,
            'mixed_threats': self.simulate_mixed_threats
        }
    
    def simulate_port_scan(self):
        """Simulate a port scanning attack."""
        print("🔍 Simulating Port Scan Attack...")
        
        attacker_ip = "203.0.113.100"  # Example external IP
        target_ip = "192.168.1.50"     # Internal target
        
        # Simulate scanning common ports
        common_ports = [22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 1433, 3389, 5900]
        
        packets = []
        for port in random.sample(common_ports, 12):  # Trigger threshold
            packet = {
                'timestamp': datetime.now().isoformat(),
                'src_ip': attacker_ip,
                'dst_ip': target_ip,
                'src_port': random.randint(1024, 65535),
                'dst_port': port,
                'protocol': 'TCP',
                'flags': 2  # SYN flag
            }
            packets.append(packet)
        
        return packets
    
    def simulate_syn_flood(self):
        """Simulate a SYN flood attack."""
        print("⚡ Simulating SYN Flood Attack...")
        
        attacker_ip = "198.51.100.200"
        target_ip = "192.168.1.10"
        target_port = 80
        
        packets = []
        # Generate 150 SYN packets to trigger threshold
        for _ in range(150):
            packet = {
                'timestamp': datetime.now().isoformat(),
                'src_ip': attacker_ip,
                'dst_ip': target_ip,
                'src_port': random.randint(1024, 65535),
                'dst_port': target_port,
                'protocol': 'TCP',
                'flags': 2  # SYN flag only
            }
            packets.append(packet)
        
        return packets
    
    def simulate_normal_traffic(self):
        """Simulate normal network traffic."""
        print("✅ Simulating Normal Traffic...")
        
        internal_ips = ["192.168.1.10", "192.168.1.20", "192.168.1.30"]
        external_ips = ["8.8.8.8", "1.1.1.1", "cloudflare.com"]
        common_ports = [80, 443, 53, 25, 110, 143]
        
        packets = []
        for _ in range(50):
            src_ip = random.choice(internal_ips)
            dst_ip = random.choice(external_ips)
            dst_port = random.choice(common_ports)
            
            packet = {
                'timestamp': datetime.now().isoformat(),
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': random.randint(1024, 65535),
                'dst_port': dst_port,
                'protocol': random.choice(['TCP', 'UDP']),
                'flags': random.choice([2, 18, 16])  # Various TCP flags
            }
            packets.append(packet)
        
        return packets
    
    def simulate_mixed_threats(self):
        """Simulate a mix of normal traffic and threats."""
        print("🎭 Simulating Mixed Traffic Scenario...")
        
        all_packets = []
        all_packets.extend(self.simulate_normal_traffic())
        all_packets.extend(self.simulate_port_scan())
        all_packets.extend(self.simulate_syn_flood())
        
        # Shuffle to make it more realistic
        random.shuffle(all_packets)
        return all_packets
    
    def run_demo(self, scenario='mixed_threats'):
        """Run a specific demonstration scenario."""
        print(f"\n🚀 Starting Network Threat Detection Demo")
        print(f"📊 Scenario: {scenario.replace('_', ' ').title()}")
        print("=" * 60)
        
        if scenario not in self.demo_scenarios:
            print(f"❌ Unknown scenario: {scenario}")
            print(f"Available scenarios: {list(self.demo_scenarios.keys())}")
            return
        
        # Generate demo packets
        packets = self.demo_scenarios[scenario]()
        
        # Create demo report
        demo_report = {
            'demo_info': {
                'scenario': scenario,
                'timestamp': datetime.now().isoformat(),
                'total_packets': len(packets),
                'description': f'Demonstration of {scenario.replace("_", " ")} scenario'
            },
            'simulated_packets': packets[:10],  # Show first 10 packets
            'analysis_summary': {
                'packet_count': len(packets),
                'unique_sources': len(set(p['src_ip'] for p in packets)),
                'unique_destinations': len(set(p['dst_ip'] for p in packets)),
                'protocols': list(set(p['protocol'] for p in packets))
            }
        }
        
        # Save demo report
        demo_file = f'demo_report_{scenario}.json'
        with open(demo_file, 'w') as f:
            json.dump(demo_report, f, indent=2)
        
        print(f"📄 Demo report saved to: {demo_file}")
        print(f"📦 Generated {len(packets)} simulated packets")
        
        # Display sample analysis
        self.display_analysis(packets)
        
        return demo_report
    
    def display_analysis(self, packets):
        """Display analysis of the simulated packets."""
        print("\n📈 Quick Analysis:")
        print("-" * 40)
        
        # Count by source IP
        src_counts = {}
        dst_port_counts = {}
        protocol_counts = {}
        
        for packet in packets:
            src_ip = packet['src_ip']
            dst_port = packet.get('dst_port', 'N/A')
            protocol = packet['protocol']
            
            src_counts[src_ip] = src_counts.get(src_ip, 0) + 1
            if dst_port != 'N/A':
                dst_port_counts[dst_port] = dst_port_counts.get(dst_port, 0) + 1
            protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1
        
        print("🔍 Top Source IPs:")
        for ip, count in sorted(src_counts.items(), key=lambda x: x[1], reverse=True)[:5]:
            print(f"   {ip}: {count} packets")
        
        print("\n🎯 Top Destination Ports:")
        for port, count in sorted(dst_port_counts.items(), key=lambda x: x[1], reverse=True)[:5]:
            print(f"   Port {port}: {count} connections")
        
        print("\n📊 Protocol Distribution:")
        for proto, count in protocol_counts.items():
            print(f"   {proto}: {count} packets")
        
        # Identify potential threats
        print("\n⚠️  Potential Threats Detected:")
        
        # Check for port scanning (multiple ports from same IP)
        for src_ip, count in src_counts.items():
            unique_ports = set()
            for packet in packets:
                if packet['src_ip'] == src_ip and 'dst_port' in packet:
                    unique_ports.add(packet['dst_port'])
            
            if len(unique_ports) >= 10:
                print(f"   🚨 Port Scan: {src_ip} accessed {len(unique_ports)} different ports")
        
        # Check for SYN flood (high packet count from single IP)
        for src_ip, count in src_counts.items():
            if count >= 100:
                syn_count = sum(1 for p in packets if p['src_ip'] == src_ip and p.get('flags') == 2)
                if syn_count >= 50:
                    print(f"   🚨 SYN Flood: {src_ip} sent {syn_count} SYN packets")


def main():
    """Main function for running the demo."""
    demo = NetworkDemo()
    
    print("🛡️  Network Threat Detection System - Demo Mode")
    print("=" * 60)
    
    scenarios = ['normal_traffic', 'port_scan', 'syn_flood', 'mixed_threats']
    
    print("Available demo scenarios:")
    for i, scenario in enumerate(scenarios, 1):
        print(f"  {i}. {scenario.replace('_', ' ').title()}")
    
    try:
        choice = input("\nSelect scenario (1-4) or press Enter for mixed threats: ").strip()
        
        if choice == "":
            selected_scenario = 'mixed_threats'
        elif choice.isdigit() and 1 <= int(choice) <= 4:
            selected_scenario = scenarios[int(choice) - 1]
        else:
            print("Invalid choice. Using mixed threats scenario.")
            selected_scenario = 'mixed_threats'
        
        demo.run_demo(selected_scenario)
        
        print("\n" + "=" * 60)
        print("✅ Demo completed successfully!")
        print("💡 To run the actual network monitor, use: sudo python main.py -i <interface>")
        print("📚 Check the README.md for detailed usage instructions")
        
    except KeyboardInterrupt:
        print("\n\n👋 Demo interrupted by user")
    except Exception as e:
        print(f"\n❌ Demo error: {e}")


if __name__ == "__main__":
    main()

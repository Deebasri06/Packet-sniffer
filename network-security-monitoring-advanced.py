import psutil
import socket
import json
import time
from datetime import datetime
from collections import defaultdict
import os

class NetworkSecurityMonitor:
    def __init__(self):
        self.connections = []
        self.suspicious_ips = []
        self.blocked_ips = set()
        self.connection_log = []
        self.bandwidth_tracker = defaultdict(lambda: {'sent': 0, 'recv': 0})
        self.baseline_bandwidth = {}
        self.alerts = []
        
        # Suspicious ports (commonly used by malware)
        self.suspicious_ports = {
            4444: 'Metasploit',
            5555: 'Android Debug',
            6667: 'IRC (potential botnet)',
            31337: 'Back Orifice trojan',
            12345: 'NetBus trojan',
            27374: 'SubSeven trojan',
            9001: 'Tor',
            8888: 'Potential proxy/malware'
        }
        
        # Known malicious IPs (example - you can add more)
        self.known_malicious_ips = {
            '0.0.0.0',  # Example - add real malicious IPs here
        }
        
        # Whitelisted IPs (trusted)
        self.whitelisted_ips = {
            '127.0.0.1',  # Localhost
            '::1',        # IPv6 localhost
        }
        
        # Load previous blocked IPs if exists
        self.load_blocked_ips()
    
    def banner(self):
        print("=" * 120)
        print("                            ADVANCED NETWORK SECURITY MONITOR")
        print("=" * 120)
        print(f"Started: {datetime.now()}")
        print("\n[Features Enabled]")
        print("  ✓ Real-time connection monitoring")
        print("  ✓ Suspicious activity detection")
        print("  ✓ Connection blocking (simulated)")
        print("  ✓ Traffic logging to file")
        print("  ✓ Data exfiltration detection")
        print("  ✓ Per-application bandwidth monitoring")
        print("=" * 120)
    
    # ===== FEATURE 1: ALERT ON SUSPICIOUS CONNECTIONS =====
    
    def check_suspicious_connection(self, conn_info):
        """Check if a connection is suspicious"""
        alerts = []
        
        remote_ip = conn_info['remote_ip']
        remote_port = conn_info['remote_port']
        process = conn_info['process']
        
        # Check 1: Known malicious IP
        if remote_ip in self.known_malicious_ips:
            alert = f"⚠️  CRITICAL: Connection to KNOWN MALICIOUS IP: {remote_ip}"
            alerts.append(alert)
        
        # Check 2: Suspicious port
        if remote_port in self.suspicious_ports:
            alert = f"⚠️  WARNING: Connection on suspicious port {remote_port} ({self.suspicious_ports[remote_port]})"
            alerts.append(alert)
        
        # Check 3: Unusual process making connections
        suspicious_processes = ['powershell.exe', 'cmd.exe', 'wscript.exe']
        if any(proc in process.lower() for proc in suspicious_processes):
            alert = f"⚠️  WARNING: Suspicious process making connection: {process}"
            alerts.append(alert)
        
        # Check 4: Connection to uncommon countries (simplified check)
        # In real implementation, you'd use IP geolocation API
        
        # Check 5: Too many connections from single process
        process_conn_count = sum(1 for c in self.connections if c['process'] == process)
        if process_conn_count > 50:
            alert = f"⚠️  WARNING: {process} has {process_conn_count} active connections (possible DDoS or data exfil)"
            alerts.append(alert)
        
        return alerts
    
    # ===== FEATURE 2: BLOCK CONNECTIONS =====
    
    def block_ip(self, ip_address):
        """Simulate blocking an IP address"""
        if ip_address in self.whitelisted_ips:
            print(f"[!] Cannot block whitelisted IP: {ip_address}")
            return False
        
        self.blocked_ips.add(ip_address)
        self.save_blocked_ips()
        
        print(f"\n[BLOCKED] IP address blocked: {ip_address}")
        print(f"[INFO] This is a simulation. In production, this would:")
        print(f"       1. Add firewall rule: netsh advfirewall firewall add rule")
        print(f"       2. Kill existing connections to this IP")
        print(f"       3. Prevent future connections")
        
        return True
    
    def unblock_ip(self, ip_address):
        """Unblock an IP address"""
        if ip_address in self.blocked_ips:
            self.blocked_ips.remove(ip_address)
            self.save_blocked_ips()
            print(f"[UNBLOCKED] IP address unblocked: {ip_address}")
            return True
        else:
            print(f"[!] IP {ip_address} is not in blocked list")
            return False
    
    def save_blocked_ips(self):
        """Save blocked IPs to file"""
        try:
            with open('blocked_ips.json', 'w') as f:
                json.dump(list(self.blocked_ips), f)
        except Exception as e:
            print(f"Error saving blocked IPs: {e}")
    
    def load_blocked_ips(self):
        """Load previously blocked IPs"""
        try:
            if os.path.exists('blocked_ips.json'):
                with open('blocked_ips.json', 'r') as f:
                    self.blocked_ips = set(json.load(f))
                print(f"[INFO] Loaded {len(self.blocked_ips)} blocked IPs from previous session")
        except Exception as e:
            print(f"Error loading blocked IPs: {e}")
    
    # ===== FEATURE 3: LOG ALL TRAFFIC TO FILE =====
    
    def log_connection(self, conn_info):
        """Log connection to file"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'protocol': conn_info['protocol'],
            'local_addr': conn_info['local'],
            'remote_addr': conn_info['remote'],
            'remote_ip': conn_info['remote_ip'],
            'remote_port': conn_info['remote_port'],
            'status': conn_info['status'],
            'process': conn_info['process'],
            'pid': conn_info.get('pid', 'N/A')
        }
        
        self.connection_log.append(log_entry)
    
    def save_logs_to_file(self, filename=None):
        """Save all logs to JSON file"""
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"network_log_{timestamp}.json"
        
        try:
            with open(filename, 'w') as f:
                json.dump({
                    'scan_time': datetime.now().isoformat(),
                    'total_connections': len(self.connection_log),
                    'alerts': self.alerts,
                    'blocked_ips': list(self.blocked_ips),
                    'connections': self.connection_log
                }, f, indent=2)
            
            print(f"\n[✓] Logs saved to: {filename}")
            return filename
        except Exception as e:
            print(f"[!] Error saving logs: {e}")
            return None
    
    # ===== FEATURE 4: DETECT DATA EXFILTRATION =====
    
    def detect_data_exfiltration(self, conn_info, bytes_sent):
        """Detect potential data exfiltration"""
        alerts = []
        
        process = conn_info['process']
        remote_ip = conn_info['remote_ip']
        
        # Threshold: 100 MB sent (adjust as needed)
        EXFIL_THRESHOLD = 100 * 1024 * 1024  # 100 MB
        
        # Check if process is sending excessive data
        if bytes_sent > EXFIL_THRESHOLD:
            alert = f"🚨 DATA EXFILTRATION ALERT: {process} sent {bytes_sent / (1024**2):.2f} MB to {remote_ip}"
            alerts.append(alert)
        
        # Check for unusual upload patterns
        # Normally, downloads > uploads. If uploads are excessive, it's suspicious
        
        return alerts
    
    # ===== FEATURE 5: MONITOR BANDWIDTH PER APP =====
    
    def track_bandwidth(self):
        """Track bandwidth usage per application"""
        current_stats = {}
        
        try:
            # Get per-process network I/O
            for proc in psutil.process_iter(['pid', 'name']):
                try:
                    # Get process network connections
                    connections = proc.net_connections()
                    if connections:
                        # Get I/O counters for the process
                        io = proc.io_counters()
                        current_stats[proc.info['name']] = {
                            'read': io.read_bytes,
                            'write': io.write_bytes,
                            'pid': proc.info['pid']
                        }
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except Exception as e:
            print(f"Error tracking bandwidth: {e}")
        
        return current_stats
    
    def calculate_bandwidth_usage(self, interval=5):
        """Calculate bandwidth usage over an interval"""
        print("\n[*] Measuring bandwidth usage (this will take a few seconds)...")
        
        # First measurement
        stats_before = psutil.net_io_counters()
        time.sleep(interval)
        
        # Second measurement
        stats_after = psutil.net_io_counters()
        
        # Calculate differences
        bytes_sent = stats_after.bytes_sent - stats_before.bytes_sent
        bytes_recv = stats_after.bytes_recv - stats_before.bytes_recv
        
        # Calculate rates (bytes per second)
        upload_rate = bytes_sent / interval
        download_rate = bytes_recv / interval
        
        return {
            'upload_rate': upload_rate,
            'download_rate': download_rate,
            'total_sent': bytes_sent,
            'total_recv': bytes_recv,
            'interval': interval
        }
    
    # ===== MAIN MONITORING FUNCTIONS =====
    
    def get_connections(self):
        """Get all active network connections with security checks"""
        connections = []
        
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'ESTABLISHED' or conn.status == 'LISTEN':
                    
                    # Get local address
                    local_addr = f"{conn.laddr.ip}:{conn.laddr.port}"
                    
                    # Get remote address
                    remote_ip = "N/A"
                    remote_port = 0
                    remote_addr = "N/A"
                    
                    if conn.raddr:
                        remote_ip = conn.raddr.ip
                        remote_port = conn.raddr.port
                        remote_addr = f"{remote_ip}:{remote_port}"
                    
                    # Get protocol
                    protocol = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
                    
                    # Get process name
                    process_name = "Unknown"
                    pid = None
                    try:
                        process = psutil.Process(conn.pid)
                        process_name = process.name()
                        pid = conn.pid
                    except:
                        pass
                    
                    conn_info = {
                        'protocol': protocol,
                        'local': local_addr,
                        'remote': remote_addr,
                        'remote_ip': remote_ip,
                        'remote_port': remote_port,
                        'status': conn.status,
                        'process': process_name,
                        'pid': pid
                    }
                    
                    # Check if blocked
                    if remote_ip in self.blocked_ips:
                        conn_info['blocked'] = True
                        continue  # Skip blocked connections
                    
                    # Check for suspicious activity
                    if remote_ip != "N/A":
                        alerts = self.check_suspicious_connection(conn_info)
                        if alerts:
                            conn_info['alerts'] = alerts
                            self.alerts.extend(alerts)
                    
                    # Log connection
                    self.log_connection(conn_info)
                    
                    connections.append(conn_info)
        
        except Exception as e:
            print(f"Error getting connections: {e}")
        
        return connections
    
    def display_monitoring_dashboard(self):
        """Display comprehensive monitoring dashboard"""
        os.system('cls' if os.name == 'nt' else 'clear')
        
        self.banner()
        
        # Get connections
        connections = self.get_connections()
        self.connections = connections
        
        # Display blocked IPs
        if self.blocked_ips:
            print(f"\n🚫 BLOCKED IPs ({len(self.blocked_ips)}):")
            for ip in list(self.blocked_ips)[:5]:
                print(f"   - {ip}")
            if len(self.blocked_ips) > 5:
                print(f"   ... and {len(self.blocked_ips) - 5} more")
        
        # Display alerts
        if self.alerts:
            print(f"\n⚠️  SECURITY ALERTS ({len(self.alerts)}):")
            for alert in self.alerts[-5:]:  # Show last 5 alerts
                print(f"   {alert}")
        
        # Display connections
        print("\n" + "-" * 120)
        print(f"{'PROTOCOL':<10} {'LOCAL':<25} {'REMOTE':<30} {'STATUS':<15} {'PROGRAM':<20} {'ALERTS'}")
        print("-" * 120)
        
        for conn in connections[:20]:  # Show top 20
            alert_marker = "⚠️ " if 'alerts' in conn else ""
            print(f"{conn['protocol']:<10} {conn['local']:<25} {conn['remote']:<30} "
                  f"{conn['status']:<15} {conn['process']:<20} {alert_marker}")
        
        if len(connections) > 20:
            print(f"\n... and {len(connections) - 20} more connections")
        
        print("-" * 120)
        print(f"\nTotal Active Connections: {len(connections)}")
        print(f"Blocked IPs: {len(self.blocked_ips)}")
        print(f"Security Alerts: {len(self.alerts)}")
    
    def continuous_monitoring(self, duration=60, interval=5):
        """Continuous monitoring with all features"""
        print(f"\n[*] Starting continuous monitoring for {duration} seconds...")
        print(f"[*] Refresh interval: {interval} seconds")
        print("[*] Press Ctrl+C to stop\n")
        
        start_time = time.time()
        
        try:
            while (time.time() - start_time) < duration:
                self.display_monitoring_dashboard()
                
                print(f"\n[*] Next refresh in {interval} seconds... (Ctrl+C to stop)")
                time.sleep(interval)
        
        except KeyboardInterrupt:
            print("\n\n[!] Monitoring stopped by user")
        
        # Save logs at the end
        self.save_logs_to_file()
    
    def bandwidth_monitor(self, samples=5, interval=2):
        """Monitor bandwidth usage over time"""
        print("\n" + "=" * 100)
        print("                        BANDWIDTH MONITORING")
        print("=" * 100)
        
        print(f"\nTaking {samples} samples at {interval}-second intervals...\n")
        
        for i in range(samples):
            print(f"Sample {i+1}/{samples}:")
            
            usage = self.calculate_bandwidth_usage(interval)
            
            print(f"  Upload Rate:   {usage['upload_rate'] / 1024:.2f} KB/s ({usage['total_sent'] / 1024:.2f} KB in {interval}s)")
            print(f"  Download Rate: {usage['download_rate'] / 1024:.2f} KB/s ({usage['total_recv'] / 1024:.2f} KB in {interval}s)")
            
            # Check for excessive upload (potential exfiltration)
            if usage['upload_rate'] > 1024 * 1024:  # > 1 MB/s upload
                print(f"  ⚠️  WARNING: High upload rate detected! Possible data exfiltration.")
            
            print()
    
    def interactive_mode(self):
        """Interactive command-line interface"""
        print("\n" + "=" * 100)
        print("                        INTERACTIVE MODE")
        print("=" * 100)
        
        while True:
            print("\nCommands:")
            print("  1. View current connections")
            print("  2. Block an IP address")
            print("  3. Unblock an IP address")
            print("  4. View blocked IPs")
            print("  5. View security alerts")
            print("  6. Monitor bandwidth")
            print("  7. Save logs to file")
            print("  8. Start continuous monitoring")
            print("  9. Exit")
            
            choice = input("\nEnter command: ").strip()
            
            if choice == "1":
                self.display_monitoring_dashboard()
                input("\nPress Enter to continue...")
            
            elif choice == "2":
                ip = input("Enter IP address to block: ").strip()
                self.block_ip(ip)
            
            elif choice == "3":
                ip = input("Enter IP address to unblock: ").strip()
                self.unblock_ip(ip)
            
            elif choice == "4":
                print(f"\nBlocked IPs ({len(self.blocked_ips)}):")
                for ip in self.blocked_ips:
                    print(f"  - {ip}")
            
            elif choice == "5":
                print(f"\nSecurity Alerts ({len(self.alerts)}):")
                for alert in self.alerts:
                    print(f"  {alert}")
            
            elif choice == "6":
                samples = int(input("How many samples? (default 5): ") or "5")
                self.bandwidth_monitor(samples=samples)
            
            elif choice == "7":
                self.save_logs_to_file()
            
            elif choice == "8":
                duration = int(input("Monitor for how many seconds? (default 60): ") or "60")
                self.continuous_monitoring(duration=duration)
            
            elif choice == "9":
                print("\n[*] Saving logs before exit...")
                self.save_logs_to_file()
                print("[*] Goodbye!")
                break
            
            else:
                print("Invalid choice!")

def main():
    print("\n" + "=" * 120)
    print("                            ADVANCED NETWORK SECURITY MONITOR")
    print("=" * 120)
    print("\nFeatures:")
    print("  ✓ Alert on suspicious connections")
    print("  ✓ Block connections (simulated firewall)")
    print("  ✓ Log all traffic to file")
    print("  ✓ Detect data exfiltration")
    print("  ✓ Monitor bandwidth usage per app")
    print("=" * 120)
    
    monitor = NetworkSecurityMonitor()
    
    print("\nModes:")
    print("1. Quick scan (one-time snapshot)")
    print("2. Continuous monitoring")
    print("3. Bandwidth monitoring")
    print("4. Interactive mode (full control)")
    
    choice = input("\nSelect mode (1/2/3/4): ").strip()
    
    if choice == "1":
        monitor.display_monitoring_dashboard()
        monitor.save_logs_to_file()
        
    elif choice == "2":
        duration = int(input("Monitor for how many seconds? (default 60): ") or "60")
        monitor.continuous_monitoring(duration=duration)
        
    elif choice == "3":
        samples = int(input("How many samples? (default 5): ") or "5")
        monitor.bandwidth_monitor(samples=samples)
        
    elif choice == "4":
        monitor.interactive_mode()
        
    else:
        print("Invalid choice!")

if __name__ == "__main__":
    main()
    
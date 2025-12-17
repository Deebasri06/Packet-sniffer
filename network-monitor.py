import socket
import psutil
from datetime import datetime
import time

class NetworkMonitor:
    def __init__(self):
        self.connections = []
        
    def banner(self):
        print("=" * 100)
        print("                           NETWORK CONNECTION MONITOR")
        print("=" * 100)
        print(f"Started: {datetime.now()}")
        print("\nMonitoring active network connections on your computer...\n")
        print("-" * 100)
        print(f"{'PROTOCOL':<10} {'LOCAL ADDRESS':<30} {'REMOTE ADDRESS':<30} {'STATUS':<15} {'PROGRAM'}")
        print("-" * 100)
    
    def get_service_name(self, port):
        """Get common service names"""
        services = {
            80: 'HTTP',
            443: 'HTTPS',
            53: 'DNS',
            22: 'SSH',
            21: 'FTP',
            25: 'SMTP',
            3306: 'MySQL',
            3389: 'RDP',
            8080: 'HTTP-Alt',
            5432: 'PostgreSQL',
            1521: 'Oracle',
            9080: 'WebSphere',
            9443: 'WebSphere-SSL'
        }
        return services.get(port, '')
    
    def get_connections(self):
        """Get all active network connections"""
        connections = []
        
        try:
            # Get all network connections
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'ESTABLISHED' or conn.status == 'LISTEN':
                    
                    # Get local address
                    local_addr = f"{conn.laddr.ip}:{conn.laddr.port}"
                    
                    # Get remote address
                    if conn.raddr:
                        remote_addr = f"{conn.raddr.ip}:{conn.raddr.port}"
                        service = self.get_service_name(conn.raddr.port)
                        if service:
                            remote_addr += f" [{service}]"
                    else:
                        remote_addr = "N/A"
                    
                    # Get protocol
                    protocol = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
                    
                    # Get process name
                    try:
                        process = psutil.Process(conn.pid)
                        process_name = process.name()
                    except:
                        process_name = "Unknown"
                    
                    connections.append({
                        'protocol': protocol,
                        'local': local_addr,
                        'remote': remote_addr,
                        'status': conn.status,
                        'process': process_name
                    })
        
        except Exception as e:
            print(f"Error getting connections: {e}")
        
        return connections
    
    def display_connections(self):
        """Display active connections"""
        self.banner()
        
        connections = self.get_connections()
        
        if not connections:
            print("No active connections found.")
            return
        
        for conn in connections:
            print(f"{conn['protocol']:<10} {conn['local']:<30} {conn['remote']:<30} "
                  f"{conn['status']:<15} {conn['process']}")
        
        print("-" * 100)
        print(f"\nTotal connections: {len(connections)}")
    
    def monitor_continuously(self, interval=2, duration=30):
        """Monitor connections continuously"""
        print("=" * 100)
        print("                    CONTINUOUS NETWORK MONITORING")
        print("=" * 100)
        print(f"Monitoring for {duration} seconds (refreshing every {interval} seconds)")
        print("Press Ctrl+C to stop early\n")
        
        start_time = time.time()
        
        try:
            while (time.time() - start_time) < duration:
                # Clear screen (works on Windows)
                import os
                os.system('cls' if os.name == 'nt' else 'clear')
                
                self.display_connections()
                
                print(f"\n[*] Next refresh in {interval} seconds... (Ctrl+C to stop)")
                time.sleep(interval)
        
        except KeyboardInterrupt:
            print("\n\n[!] Monitoring stopped by user")
    
    def analyze_traffic(self):
        """Analyze current network traffic"""
        print("=" * 100)
        print("                        NETWORK TRAFFIC ANALYSIS")
        print("=" * 100)
        
        connections = self.get_connections()
        
        # Count by protocol
        tcp_count = sum(1 for c in connections if c['protocol'] == 'TCP')
        udp_count = sum(1 for c in connections if c['protocol'] == 'UDP')
        
        print(f"\nConnection Statistics:")
        print(f"  Total connections: {len(connections)}")
        print(f"  TCP connections:   {tcp_count}")
        print(f"  UDP connections:   {udp_count}")
        
        # Count by process
        process_count = {}
        for conn in connections:
            proc = conn['process']
            process_count[proc] = process_count.get(proc, 0) + 1
        
        print(f"\nTop Programs Using Network:")
        for proc, count in sorted(process_count.items(), key=lambda x: x[1], reverse=True)[:10]:
            print(f"  {proc:<30} - {count} connections")
        
        # Detect common services
        print(f"\nDetected Services:")
        services_found = set()
        for conn in connections:
            if '[' in conn['remote']:
                service = conn['remote'].split('[')[1].split(']')[0]
                services_found.add(service)
        
        if services_found:
            for service in sorted(services_found):
                print(f"  - {service}")
        else:
            print("  No common services detected")

def get_network_stats():
    """Get overall network statistics"""
    print("\n" + "=" * 100)
    print("                        NETWORK INTERFACE STATISTICS")
    print("=" * 100)
    
    # Get network I/O statistics
    net_io = psutil.net_io_counters()
    
    print(f"\nBytes Sent:     {net_io.bytes_sent:,} bytes ({net_io.bytes_sent / (1024**2):.2f} MB)")
    print(f"Bytes Received: {net_io.bytes_recv:,} bytes ({net_io.bytes_recv / (1024**2):.2f} MB)")
    print(f"Packets Sent:   {net_io.packets_sent:,}")
    print(f"Packets Recv:   {net_io.packets_recv:,}")
    
    if net_io.errin > 0 or net_io.errout > 0:
        print(f"\n⚠️  Errors detected:")
        print(f"  Input errors:  {net_io.errin}")
        print(f"  Output errors: {net_io.errout}")

def main():
    print("\n" + "=" * 100)
    print("                    NETWORK MONITORING TOOL")
    print("=" * 100)
    print("\nNo administrator privileges required!")
    print("-" * 100)
    
    monitor = NetworkMonitor()
    
    print("\nOptions:")
    print("1. View current connections (snapshot)")
    print("2. Monitor continuously (real-time)")
    print("3. Analyze network traffic")
    print("4. View network statistics")
    
    choice = input("\nEnter choice (1/2/3/4): ").strip()
    
    if choice == "1":
        monitor.display_connections()
        
    elif choice == "2":
        try:
            duration = int(input("Monitor for how many seconds? (default 30): ") or "30")
        except ValueError:
            duration = 30
        monitor.monitor_continuously(interval=2, duration=duration)
        
    elif choice == "3":
        monitor.analyze_traffic()
        
    elif choice == "4":
        get_network_stats()
        
    else:
        print("Invalid choice!")

if __name__ == "__main__":
    main()
    
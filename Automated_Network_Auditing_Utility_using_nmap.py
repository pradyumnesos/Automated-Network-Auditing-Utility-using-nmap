import nmap
import sys

def run_scan(target_ip):
    """
    Runs an Nmap scan on the given target IP address.
    """
    print(f"[+] Starting scan on target: {target_ip}...")
    
    try:
        # Initialize the PortScanner
        nm = nmap.PortScanner()
    except nmap.PortScannerError:
        print("Error: Nmap not found. Please make sure it's installed and in your system's PATH.")
        return
    except Exception as e:
        print(f"An unexpected error occurred during initialization: {e}")
        return

    # Define the arguments for the scan
    # -sV: Probes open ports to determine service/version info
    # -O:  Enables OS detection
    # -sS: TCP SYN (stealth) scan (requires admin)
    # -sC: Runs default Nmap scripts
    # -T4: Aggressive (faster) timing template
    scan_args = '-sS -sV -O -sC -T4'
    
    try:
        # Run the scan
        # Note: This may require administrator/root privileges to perform OS detection (-O)
        nm.scan(hosts=target_ip, arguments=scan_args)
        
    except nmap.PortScannerError as e:
        print(f"Error during scan: {e}")
        print("This script may require 'sudo' or administrator privileges to run all scans (like OS detection).")
        return
    except Exception as e:
        print(f"An unexpected error occurred during the scan: {e}")
        return

    print(f"[+] Scan complete for: {target_ip}")
    print("-" * 40)

    # Process and print the results
    if not nm.all_hosts():
        print("No hosts found or target is down.")
        return

    for host in nm.all_hosts():
        print(f"Host: {host} ({nm[host].hostname()})")
        
        # Print host state
        if 'status' in nm[host]:
            print(f"  State: {nm[host]['status']['state']}")
        
        # Print OS information
        if 'osmatch' in nm[host] and nm[host]['osmatch']:
            print("  OS Detection:")
            for os_match in nm[host]['osmatch']:
                print(f"    - Name: {os_match['name']} (Accuracy: {os_match['accuracy']}%)")
        else:
            print("  OS Detection: Not found (Scan may have lacked permissions or target was unresponsive).")

        # Print protocol information (TCP, UDP, etc.)
        for proto in nm[host].all_protocols():
            print("-" * 20)
            print(f"  Protocol: {proto.upper()}")

            ports = nm[host][proto].keys()
            sorted_ports = sorted(ports)
            
            if not sorted_ports:
                print("    No open ports found for this protocol.")
                continue

            for port in sorted_ports:
                port_info = nm[host][proto][port]
                print(f"    Port: {port}")
                print(f"      State: {port_info['state']}")
                print(f"      Service: {port_info['name']}")
                if 'product' in port_info and port_info['product']:
                    print(f"      Product: {port_info['product']}")
                if 'version' in port_info and port_info['version']:
                    print(f"      Version: {port_info['version']}")
                if 'extrainfo' in port_info and port_info['extrainfo']:
                    print(f"      Extra Info: {port_info['extrainfo']}")

        print("-" * 40)

def main():
    try:
        # Get target IP from user input
        target_ip = input("Enter target IP address or network (e.g., 192.168.1.1 or 192.168.1.0/24): ")
        if not target_ip:
            print("Error: No target IP provided.")
            return
            
        run_scan(target_ip)
        
    except KeyboardInterrupt:
        print("\nScan aborted by user.")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")

if __name__ == "__main__":
    main()



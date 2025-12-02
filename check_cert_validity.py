#!/usr/bin/env python3

import sys
import socket
import ssl
import argparse
from datetime import datetime, timezone
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
import ipaddress

def parse_ip_range(ip_range_str):
    """
    Parses an IP range string (CIDR or dashed range) and yields ipaddress.IPv4Address objects.
    Examples:
    - 192.168.1.0/24 (CIDR)
    - 192.168.1.0-192.168.1.255 (full range)
    - 192.168.1.0-255 (shorthand for last octet)
    - 192.168.1.0-2.255 (shorthand for last two octets)
    """
    if '/' in ip_range_str:
        # CIDR notation
        try:
            network = ipaddress.ip_network(ip_range_str, strict=False)
            for ip in network.hosts():
                yield ip
        except ValueError:
            print(f"Error: Invalid CIDR notation '{ip_range_str}'", file=sys.stderr)
            sys.exit(1)
    elif '-' in ip_range_str:
        # Dashed range notation
        parts = ip_range_str.split('-')
        if len(parts) != 2:
            print(f"Error: Invalid dashed IP range format '{ip_range_str}'", file=sys.stderr)
            sys.exit(1)

        start_ip_str = parts[0]
        end_ip_str = parts[1]

        try:
            start_ip = ipaddress.ip_address(start_ip_str)
        except ValueError:
            print(f"Error: Invalid start IP in range '{start_ip_str}'", file=sys.stderr)
            sys.exit(1)

        # Handle shorthand for end_ip_str
        start_ip_octets = str(start_ip).split('.')
        end_ip_octets = end_ip_str.split('.')

        # Fill in missing octets for end_ip_str
        if len(end_ip_octets) < 4:
            end_ip_octets = start_ip_octets[:4 - len(end_ip_octets)] + end_ip_octets
        
        end_ip_str_full = ".".join(end_ip_octets)

        try:
            end_ip = ipaddress.ip_address(end_ip_str_full)
        except ValueError:
            print(f"Error: Invalid end IP in range '{end_ip_str_full}'", file=sys.stderr)
            sys.exit(1)

        if start_ip > end_ip:
            print(f"Error: Start IP '{start_ip}' cannot be greater than End IP '{end_ip}'", file=sys.stderr)
            sys.exit(1)

        current_ip = start_ip
        while current_ip <= end_ip:
            yield current_ip
            # Increment IP address
            current_ip_int = int(current_ip)
            if current_ip_int + 1 > int(ipaddress.IPv4Address('255.255.255.255')):
                break # Avoid overflow
            current_ip = ipaddress.IPv4Address(current_ip_int + 1)
    else:
        # Single hostname or IP
        try:
            yield ipaddress.ip_address(ip_range_str)
        except ValueError:
            # It's a hostname, not an IP, yield as is for get_certificate_info
            yield ip_range_str

def is_ip_address(address):
    """Checks if the given string is a valid IP address."""
    try:
        ipaddress.ip_address(address)
        return True
    except ValueError:
        return False

def get_certificate_info(hostname: str, port: int, min_tls_version: ssl.TLSVersion):
    """
    Connects to a server with a minimum TLS version and retrieves the certificate.
    """
    try:
        # Create a context with secure defaults, then customize the TLS version
        context = ssl.create_default_context()
        context.minimum_version = min_tls_version

        print(f"Attempting connection with {min_tls_version.name} or higher...")

        is_ip = is_ip_address(hostname)

        # Conditionally set server_hostname for SNI. If it's an IP, don't use SNI.
        if is_ip:
            wrapped_server_hostname = None
            context.check_hostname = False  # Disable hostname checking for IP addresses
            print(f"Connecting to IP address {hostname}. SNI will not be used.")
        else:
            wrapped_server_hostname = hostname

        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=wrapped_server_hostname) as sslsock:
                print(f"Successfully connected using: {sslsock.version()}")
                der_cert = sslsock.getpeercert(binary_form=True)
                if not der_cert:
                    print(f"Error: Could not retrieve certificate from {hostname}", file=sys.stderr)
                    return None
                return x509.load_der_x509_certificate(der_cert)
    except socket.gaierror:
        print(f"Error: Hostname '{hostname}' could not be resolved.", file=sys.stderr)
    except (socket.timeout, ConnectionRefusedError):
        print(f"Error: Connection to {hostname}:{port} timed out or was refused.", file=sys.stderr)
    except ssl.SSLError as e:
        # This can happen if the server doesn't support the requested minimum TLS version
        print(f"Error: SSL handshake failed. The server may not support {min_tls_version.name} or higher.", file=sys.stderr)
        print(f"  Details: {e}", file=sys.stderr)
    except Exception as e:
        print(f"An unexpected error occurred: {e}", file=sys.stderr)
    return None

def get_all_hostnames(cert: x509.Certificate):
    """
    Extracts the Common Name (CN) and all Subject Alternative Names (SANs).
    """
    hostnames = set()
    try:
        subject_attributes = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if subject_attributes:
            hostnames.add(subject_attributes[0].value)
    except x509.ExtensionNotFound:
        pass
    try:
        san_extension = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        hostnames.update(san_extension.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass
    return sorted(list(hostnames))

def check_certificate_validity(cert: x509.Certificate):
    """
    Checks the certificate's validity period and returns a status code.
    """
    now = datetime.now(timezone.utc)
    start_date = cert.not_valid_before_utc
    end_date = cert.not_valid_after_utc

    print(f"\nValidity Period:")
    print(f"  Not valid before: {start_date.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    print(f"  Not valid after:  {end_date.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    print(f"  Current time:     {now.strftime('%Y-%m-%d %H:%M:%S %Z')}")

    if now < start_date:
        print("\nStatus: ⚠️ Certificate is NOT YET VALID.")
        return 1
    elif now > end_date:
        print("\nStatus: ❌ Certificate has EXPIRED.")
        return -1
    else:
        print("\nStatus: ✅ Certificate is VALID.")
        return 0

def main():
    """
    Main function to run the certificate check.
    """
    parser = argparse.ArgumentParser(description="Check the validity of a server's TLS certificate.")
    parser.add_argument("target", help="The hostname, IP address, or IP range (CIDR or dashed, e.g., 192.168.1.0/24 or 192.168.1.0-255) to check.")
    parser.add_argument("port", type=int, nargs="?", default=443, help="The port to connect to (default: 443).")
    parser.add_argument(
        "--tls-version",
        choices=['1.2', '1.3'],
        default='1.2',
        help="Set the minimum required TLS version (default: 1.2)."
    )
    args = parser.parse_args()

    # Map string argument to ssl.TLSVersion enum
    tls_version_map = {
        '1.2': ssl.TLSVersion.TLSv1_2,
        '1.3': ssl.TLSVersion.TLSv1_3,
    }
    min_tls_version = tls_version_map[args.tls_version]

    targets_to_check = []
    # Check if the target is a single IP/hostname or an IP range
    if '/' in args.target or '-' in args.target:
        # It's an IP range, use parse_ip_range
        for ip_obj in parse_ip_range(args.target):
            targets_to_check.append(str(ip_obj))
    else:
        # It's a single hostname or IP
        targets_to_check.append(args.target)

    if not targets_to_check:
        print("No valid targets to check.", file=sys.stderr)
        sys.exit(1)

    for target_hostname in targets_to_check:
        print(f"\n--- Checking certificate for {target_hostname}:{args.port} ---")

        cert = get_certificate_info(target_hostname, args.port, min_tls_version)
        if not cert:
            print(f"Skipping further checks for {target_hostname} due to connection/certificate error.")
            continue

        hostnames = get_all_hostnames(cert)
        if hostnames:
            print("\nFound Hostnames (CN and SANs):")
            for name in hostnames:
                print(f"  - {name}")
        else:
            print("\nNo hostnames found in certificate's CN or SAN fields.")

        status_code = check_certificate_validity(cert)
        # In a loop, we don't want to exit immediately, just report status
        if status_code == 1:
            print(f"Result for {target_hostname}: ⚠️ NOT YET VALID.")
        elif status_code == -1:
            print(f"Result for {target_hostname}: ❌ EXPIRED.")
        else:
            print(f"Result for {target_hostname}: ✅ VALID.")

    sys.exit(0) # Exit successfully after checking all targets

if __name__ == "__main__":
    main()

#!/usr/bin/env python3

import sys
import socket
import ssl
import argparse
from datetime import datetime, timezone
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
import ipaddress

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
    parser.add_argument("hostname", help="The hostname to check.")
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

    print(f"Checking certificate for {args.hostname}:{args.port}...")
    
    cert = get_certificate_info(args.hostname, args.port, min_tls_version)
    if not cert:
        sys.exit(2)

    hostnames = get_all_hostnames(cert)
    if hostnames:
        print("\nFound Hostnames (CN and SANs):")
        for name in hostnames:
            print(f"  - {name}")
    else:
        print("\nNo hostnames found in certificate's CN or SAN fields.")

    status_code = check_certificate_validity(cert)
    sys.exit(status_code)

if __name__ == "__main__":
    main()


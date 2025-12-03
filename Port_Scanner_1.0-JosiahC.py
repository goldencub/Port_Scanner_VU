"""
Script name: tcp_port_scanner.py
Author:      Josiah Cowan
Version:     1.0
Purpose:     Scan a range of TCP ports on a target IP address or hostname
             and report which ports are open. Results are logged to a file.
Date started: 25.11.25
Date finished: 4.12.25
"""

import socket
from datetime import datetime


LOG_FILE = "scan_log.txt"


def log_message(message: str) -> None:
    """
    Append a message with timestamp to the log file.
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a", encoding="utf-8") as log:
        log.write(f"[{timestamp}] {message}\n")


def get_target() -> str:
    """
    Prompt the user for an IP address or hostname and validate it.

    Returns:
        The resolved IP address as a string.
    """
    while True:
        target_input = input("Enter target IP address or hostname: ").strip()

        try:
            # Try to resolve to an IP address
            target_ip = socket.gethostbyname(target_input)
        except socket.gaierror:
            print("Error: invalid or unreachable IP/hostname. Please try again.")
            continue

        print(f"Target resolved to IP: {target_ip}")
        return target_ip


def get_port_range() -> tuple[int, int]:
    """
    Prompt the user for a start and end port and validate them.

    Returns:
        A tuple containing (start_port, end_port).
    """
    while True:
        start_input = input("Enter start port (1-65535): ").strip()
        end_input = input("Enter end port (1-65535): ").strip()

        try:
            start_port = int(start_input)
            end_port = int(end_input)
        except ValueError:
            print("Error: ports must be whole numbers. Please try again.\n")
            continue

        if start_port < 1 or end_port > 65535:
            print("Error: ports must be between 1 and 65535. Please try again.\n")
            continue

        if start_port > end_port:
            print("Error: start port cannot be greater than end port. Please try again.\n")
            continue

        return start_port, end_port


def scan_ports(target_ip: str, start_port: int, end_port: int) -> None:
    """
    Scan the specified range of TCP ports on the target IP address.

    Args:
        target_ip: Target IP address as a string.
        start_port: First port in the range.
        end_port: Last port in the range.
    """
    print(f"\nStarting scan on {target_ip} from port {start_port} to {end_port}...")
    log_message(
        f"Scan started on {target_ip}, ports {start_port}-{end_port}"
    )

    open_ports = []

    for port in range(start_port, end_port + 1):
        # Create a TCP socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            # Set a timeout so we do not hang on each port
            sock.settimeout(0.5)

            try:
                result = sock.connect_ex((target_ip, port))
                # connect_ex returns 0 if the connection was successful
                if result == 0:
                    print(f"Port {port} OPEN")
                    log_message(f"[OPEN] Port {port} on {target_ip}")
                    open_ports.append(port)
                # else: treat as closed/filtered; we don't have to print every one
            except socket.error as error:
                # Handle any other socket-related errors
                print(f"Error scanning port {port}: {error}")
                log_message(f"[ERROR] Port {port} on {target_ip}: {error}")

    # Summary
    print("\nScan complete.")
    print(f"Total ports scanned: {end_port - start_port + 1}")
    print(f"Open ports found: {len(open_ports)}")

    if open_ports:
        print("Open ports:", ", ".join(str(p) for p in open_ports))

    log_message(
        f"Scan finished on {target_ip}. Open ports: {open_ports if open_ports else 'None'}"
    )


def main() -> None:
    """
    Main program loop. Allows the user to perform repeated scans.
    """
    print("*---------------------------------------------------------------------*")
    print("| d8888b. d888888b  d888b  d888888b  .o88b.  .d88b.  d8888b. d88888b |")
    print("| 88  `8D   `88'   88' Y8b   `88'   d8P  Y8 .8P  Y8. 88  `8D 88'     |")
    print("| 88   88    88    88         88    8P      88    88 88oobY' 88ooooo |")
    print("| 88   88    88    88  ooo    88    8b      88    88 88`8b   88~~~~~ |")
    print("| 88  .8D   .88.   88. ~8~   .88.   Y8b  d8 `8b  d8' 88 `88. 88.     |")
    print("| Y8888D' Y888888P  Y888P  Y888888P  `Y88P'  `Y88P'  88   YD Y88888P |")
    print("*---------------------------------------------------------------------*")
    print("=== DigiCore TCP Port Scanner ===")

    while True:
        target_ip = get_target()
        start_port, end_port = get_port_range()
        scan_ports(target_ip, start_port, end_port)

        # Ask if the user wants to run another scan
        choice = input("\nRun another scan? (y/n): ").strip().lower()
        if choice != "y":
            print("Exiting scanner. Goodbye.")
            break


if __name__ == "__main__":
    main()

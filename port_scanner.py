import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MS RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5000: "Flask / UPnP",
    5432: "PostgreSQL",
    8080: "HTTP Alt",
}


def _check_port(ip: str, port: int, timeout: float = 0.3):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((ip, port)) == 0:
                return {
                    "port": port,
                    "status": "Open",
                    "service": COMMON_SERVICES.get(port, "Unknown / Custom"),
                }
    except OSError:
        pass
    return None


def scan_ports(ip: str, start_port: int, end_port: int, max_workers: int = 50):
    open_ports = []
    ports = range(start_port, end_port + 1)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(_check_port, ip, port) for port in ports]
        for future in as_completed(futures):
            entry = future.result()
            if entry:
                open_ports.append(entry)

    return sorted(open_ports, key=lambda item: item["port"])

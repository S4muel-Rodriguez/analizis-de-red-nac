#!/usr/bin/env python3
"""
NAC Defensivo CLI v0.1
Sistema simple pero efectivo de control de acceso a red con monitoreo en tiempo real.
Descubre dispositivos, genera alertas y exporta datos.

Instalación:
    pip install -r requirements.txt

Uso básico:
    python nac.py scan --network 192.168.1.0/24
    python nac.py monitor
    python nac.py devices
    python nac.py alerts
    python nac.py export --format json
"""

import json
import sqlite3
import sys
import subprocess
import time
import socket
import ipaddress
import re
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor

# Importar librerías opcionales
try:
    from scapy.all import arping
    SCAPY = True
except ImportError:
    SCAPY = False

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    RICH = True
except ImportError:
    RICH = False

# ============================================================================
# CONFIGURACIÓN
# ============================================================================

DB_PATH = Path("nac.db")
LOGS_DIR = Path("logs")
EXPORTS_DIR = Path("exports")

LOGS_DIR.mkdir(exist_ok=True)
EXPORTS_DIR.mkdir(exist_ok=True)

console = Console() if RICH else None

# ============================================================================
# DATACLASSES
# ============================================================================

@dataclass
class Device:
    ip: str
    mac: str
    hostname: Optional[str] = None
    os: Optional[str] = None
    vendor: Optional[str] = None
    status: str = "online"
    last_seen: str = ""
    ports: Optional[str] = None  # Puertos y servicios abiertos (ej: "22/SSH, 80/HTTP")

@dataclass
class Alert:
    timestamp: str
    device_ip: str
    message: str
    severity: str  # low, medium, high, critical

# ============================================================================
# LOGGING
# ============================================================================

def log_info(msg: str):
    if console:
        console.print(f"[green]✓[/green] {msg}")
    print(f"[{datetime.now().isoformat()}] {msg}")

def log_error(msg: str):
    if console:
        console.print(f"[red]✗[/red] {msg}")
    print(f"[ERROR] {msg}")

def log_event(event_type: str, device_ip: str, description: str):
    """Registrar evento en JSON."""
    event = {
        'timestamp': datetime.now().isoformat(),
        'type': event_type,
        'device_ip': device_ip,
        'description': description
    }
    with open(LOGS_DIR / 'events.log', 'a') as f:
        f.write(json.dumps(event) + '\n')

# ============================================================================
# BASE DE DATOS
# ============================================================================

def init_db():
    """Crear base de datos si no existe."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS devices (
        ip TEXT PRIMARY KEY,
        mac TEXT,
        hostname TEXT,
        os TEXT,
        vendor TEXT,
        status TEXT,
        first_seen TEXT,
        last_seen TEXT,
        ports TEXT
    )
    """)
    
    # Retrocompatibilidad: Agregar columna ports si la tabla ya existía sin ella
    try:
        cursor.execute("ALTER TABLE devices ADD COLUMN ports TEXT")
        conn.commit()
    except sqlite3.OperationalError:
        pass
    
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        device_ip TEXT,
        message TEXT,
        severity TEXT
    )
    """)
    
    conn.commit()
    conn.close()

def add_device(device: Device):
    """Agregar dispositivo a BD."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    now = datetime.now().isoformat()
    
    try:
        cursor.execute("""
        INSERT OR REPLACE INTO devices 
        (ip, mac, hostname, os, vendor, status, first_seen, last_seen, ports)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (device.ip, device.mac, device.hostname, device.os, 
              device.vendor, device.status, now, now, device.ports))
        conn.commit()
    finally:
        conn.close()

def get_devices() -> List[Device]:
    """Obtener todos los dispositivos."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    try:
        cursor.execute("SELECT * FROM devices")
        rows = cursor.fetchall()
        return [Device(ip=r['ip'], mac=r['mac'], hostname=r['hostname'],
                      os=r['os'], vendor=r['vendor'], status=r['status'],
                      last_seen=r['last_seen'], 
                      ports=r['ports'] if 'ports' in r.keys() else None) for r in rows]
    finally:
        conn.close()

def get_device(ip: str) -> Optional[Device]:
    """Obtener dispositivo específico."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    try:
        cursor.execute("SELECT * FROM devices WHERE ip = ?", (ip,))
        row = cursor.fetchone()
        if row:
            return Device(ip=row['ip'], mac=row['mac'], hostname=row['hostname'],
                          os=row['os'], vendor=row['vendor'], status=row['status'],
                          last_seen=row['last_seen'],
                          ports=row['ports'] if 'ports' in row.keys() else None)
    finally:
        conn.close()

def add_alert(alert: Alert):
    """Agregar alerta."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    try:
        cursor.execute("""
        INSERT INTO alerts (timestamp, device_ip, message, severity)
        VALUES (?, ?, ?, ?)
        """, (alert.timestamp, alert.device_ip, alert.message, alert.severity))
        conn.commit()
        
        # También guardar en log
        with open(LOGS_DIR / 'alerts.log', 'a') as f:
            f.write(json.dumps({
                'timestamp': alert.timestamp,
                'device': alert.device_ip,
                'message': alert.message,
                'severity': alert.severity
            }) + '\n')
    finally:
        conn.close()

def get_alerts(limit: int = 50) -> List[Alert]:
    """Obtener alertas recientes."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    try:
        cursor.execute("""
        SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?
        """, (limit,))
        rows = cursor.fetchall()
        return [Alert(timestamp=r['timestamp'], device_ip=r['device_ip'],
                     message=r['message'], severity=r['severity']) for r in rows]
    finally:
        conn.close()

# ============================================================================
# SCANNER
# ============================================================================

class Scanner:
    """Escanea y analiza redes locales o externas, servicios y puertos en paralelo."""
    
    VENDORS = {
        "00:1A:2B": "Cisco",
        "00:1F:29": "Apple",
        "00:50:F2": "Microsoft",
        "44:38:39": "Juniper",
        "08:00:27": "VirtualBox",
        "52:54:00": "QEMU",
    }
    
    COMMON_PORTS = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        139: "NetBIOS",
        443: "HTTPS",
        445: "SMB",
        1433: "MSSQL",
        3306: "MySQL",
        3389: "RDP",
        8080: "HTTP-Proxy"
    }
    
    def __init__(self, timeout: float = 0.5):
        self.timeout = timeout
    
    def get_vendor(self, mac: str) -> str:
        """Obtener vendor desde MAC address."""
        if not mac:
            return "Unknown"
        prefix = mac[:8].upper()
        return self.VENDORS.get(prefix, "Unknown")
    
    def detect_os(self, ip: str) -> str:
        """Detectar OS por TTL de ping compatible con Windows y Linux."""
        import platform
        try:
            is_windows = platform.system().lower() == "windows"
            cmd = ["ping", "-n", "1", "-w", "1000", ip] if is_windows else ["ping", "-c", "1", "-W", "1", ip]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                timeout=2
            )
            if result.returncode == 0:
                output = ""
                for encoding in ('utf-8', 'cp1252', 'latin-1'):
                    try:
                        output = result.stdout.decode(encoding)
                        break
                    except UnicodeDecodeError:
                        continue
                
                match = re.search(r'ttl=(\d+)', output, re.IGNORECASE)
                if match:
                    ttl = int(match.group(1))
                    if ttl <= 64:
                        return "Linux"
                    elif ttl <= 128:
                        return "Windows"
                    elif ttl <= 255:
                        return "Router/Network"
            return "Unknown"
        except:
            return "Unknown"
            
    def scan_single_port(self, ip: str, port: int) -> Optional[str]:
        """Escanear un puerto TCP específico e intentar obtener banner del servicio."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(self.timeout)
                result = s.connect_ex((ip, port))
                if result == 0:
                    banner = ""
                    try:
                        if port in (21, 22, 23, 25):
                            banner = s.recv(512).decode('utf-8', errors='ignore').strip()
                        elif port in (80, 8080):
                            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                            banner = s.recv(256).decode('utf-8', errors='ignore').split('\r\n')[0].strip()
                    except:
                        pass
                    return banner if banner else "Open"
        except:
            pass
        return None

    def scan_ports(self, ip: str) -> Dict[int, str]:
        """Escanear todos los puertos comunes en paralelo usando ThreadPoolExecutor."""
        open_services = {}
        with ThreadPoolExecutor(max_workers=len(self.COMMON_PORTS)) as executor:
            futures = {executor.submit(self.scan_single_port, ip, port): port for port in self.COMMON_PORTS}
            for future in futures:
                port = futures[future]
                res = future.result()
                if res is not None:
                    service_name = self.COMMON_PORTS[port]
                    if res != "Open" and len(res) > 2:
                        open_services[port] = f"{service_name} ({res[:40]})"
                    else:
                        open_services[port] = service_name
        return open_services

    def ping_check(self, ip: str) -> bool:
        """Comprobar de forma rápida si un host está activo (Ping o puertos abiertos)."""
        # 1. Intentar ping básico
        import platform
        try:
            is_windows = platform.system().lower() == "windows"
            cmd = ["ping", "-n", "1", "-w", "500", ip] if is_windows else ["ping", "-c", "1", "-W", "1", ip]
            result = subprocess.run(cmd, capture_output=True, timeout=1.5)
            if result.returncode == 0:
                return True
        except:
            pass
            
        # 2. Si el ping falla, verificar si responde en puertos comunes (ej: 80, 443, 22, 445)
        for port in (80, 443, 22, 445):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(0.3)
                    if s.connect_ex((ip, port)) == 0:
                        return True
            except:
                pass
        return False

    def scan(self, target: str) -> List[Device]:
        """Analizar red local, externa, dominios o IPs individuales."""
        devices = []
        hosts_to_scan = []
        
        log_info(f"Analizando objetivo: {target}...")
        
        # 1. Resolver y expandir objetivos
        is_cidr = "/" in target
        try:
            if is_cidr:
                # Target es un segmento de red (ej: 192.168.0.0/24)
                net = ipaddress.ip_network(target, strict=False)
                # Si es una red de tamaño razonable (<= /24), escaneamos todos
                if net.num_addresses <= 256:
                    hosts_to_scan = [str(ip) for ip in net.hosts()]
                else:
                    log_error(f"Red {target} muy grande. Reduciendo escaneo a los primeros 256 hosts.")
                    hosts_to_scan = [str(net[i]) for i in range(1, 256)]
            else:
                # Target es un dominio (ej: google.com) o IP individual (ej: 8.8.8.8)
                ip = socket.gethostbyname(target)
                hosts_to_scan = [ip]
                log_info(f"Objetivo resuelto a dirección IP: {ip}")
        except Exception as e:
            # Fallback en caso de error
            log_error(f"No se pudo resolver el objetivo '{target}': {e}")
            hosts_to_scan = [target]

        # 2. Escaneo de capa 2 (ARP) solo si Scapy está listo y es una red local
        arp_discovered = {}
        if SCAPY and is_cidr:
            try:
                log_info("Realizando escaneo ARP de alta velocidad...")
                answered, unanswered = arping(target, timeout=self.timeout, verbose=False)
                for sent, received in answered:
                    arp_discovered[received.psrc] = received.hwsrc
            except Exception as e:
                log_error(f"Escaneo ARP falló (puede requerir privilegios de Admin): {e}")

        # 3. Analizar hosts activos
        def analyze_host(ip: str) -> Optional[Device]:
            # Comprobar si responde a Ping o puertos abiertos
            mac = arp_discovered.get(ip, "Unknown")
            is_active = (mac != "Unknown") or self.ping_check(ip)
            
            if not is_active:
                return None
                
            log_info(f"Dispositivo activo encontrado: {ip}")
            
            # Obtener Nombre de Host (Reverse DNS)
            hostname = None
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except:
                pass
                
            # Detección de OS
            os_name = self.detect_os(ip)
            
            # Escaneo de servicios y puertos
            services = self.scan_ports(ip)
            ports_str = ""
            if services:
                ports_str = ", ".join([f"{port}/{name}" for port, name in sorted(services.items())])
                log_info(f"  Servicios abiertos en {ip}: {ports_str}")
            
            device = Device(
                ip=ip,
                mac=mac,
                hostname=hostname,
                vendor=self.get_vendor(mac) if mac != "Unknown" else "Generic/External",
                os=os_name,
                status="online",
                ports=ports_str if ports_str else "Ninguno"
            )
            
            # Guardar en base de datos
            add_device(device)
            log_event('discovery', ip, f"Descubierto: OS={os_name}, Puertos={ports_str or 'Ninguno'}")
            
            # Alertas por servicios o vulnerabilidad expuesta
            for port, name in services.items():
                if port == 23:
                    add_alert(Alert(
                        timestamp=datetime.now().isoformat(),
                        device_ip=ip,
                        message="Servicio inseguro Telnet (23) expuesto en el host",
                        severity="high"
                    ))
                elif port == 3389:
                    add_alert(Alert(
                        timestamp=datetime.now().isoformat(),
                        device_ip=ip,
                        message="Acceso remoto RDP (3389) expuesto",
                        severity="medium"
                    ))
                elif port == 445:
                    add_alert(Alert(
                        timestamp=datetime.now().isoformat(),
                        device_ip=ip,
                        message="Servicio SMB (445) compartido expuesto",
                        severity="medium"
                    ))
            
            return device

        # Escanear los hosts activos en paralelo
        log_info(f"Analizando actividad y servicios en {len(hosts_to_scan)} hosts potenciales...")
        with ThreadPoolExecutor(max_workers=50) as host_executor:
            results = list(host_executor.map(analyze_host, hosts_to_scan))
            devices = [d for d in results if d is not None]
            
        log_info(f"Análisis completado: {len(devices)} dispositivos analizados y registrados.")
        return devices

# ============================================================================
# COMANDOS CLI
# ============================================================================

def cmd_scan(network: str = "192.168.1.0/24"):
    """Escanear red."""
    init_db()
    scanner = Scanner()
    devices = scanner.scan(network)
    
    if console:
        table = Table(title=f"✓ Dispositivos encontrados: {len(devices)}")
        table.add_column("IP", style="cyan")
        table.add_column("MAC", style="magenta")
        table.add_column("Vendor", style="green")
        table.add_column("OS", style="yellow")
        table.add_column("Puertos/Servicios", style="blue")
        
        for device in devices:
            table.add_row(device.ip, device.mac, device.vendor, device.os or "Unknown", device.ports or "Ninguno")
        
        console.print(table)
    else:
        for device in devices:
            print(f"{device.ip:15} | {device.mac:17} | {device.vendor:20} | {device.os:10} | {device.ports}")

def cmd_monitor():
    """Monitorear dispositivos."""
    init_db()
    devices = get_devices()
    
    if console:
        table = Table(title=f"✓ Estado de dispositivos ({len(devices)})")
        table.add_column("IP", style="cyan")
        table.add_column("MAC", style="magenta")
        table.add_column("Vendor", style="green")
        table.add_column("Estado", style="yellow")
        table.add_column("Puertos/Servicios", style="blue")
        
        for device in devices:
            table.add_row(device.ip, device.mac, device.vendor, device.status, device.ports or "Ninguno")
        
        console.print(table)
    else:
        print(f"\nDispositivos online: {len(devices)}\n")
        for device in devices:
            print(f"{device.ip:15} | {device.mac:17} | {device.vendor:20} | {device.status:8} | {device.ports}")

def cmd_devices(ip: Optional[str] = None):
    """Ver dispositivos."""
    init_db()
    
    if ip:
        device = get_device(ip)
        if device:
            if console:
                table = Table(title=f"Detalles: {ip}")
                table.add_column("Propiedad", style="cyan")
                table.add_column("Valor", style="green")
                table.add_row("IP", device.ip)
                table.add_row("MAC", device.mac)
                table.add_row("Vendor", device.vendor)
                table.add_row("OS", device.os or "Unknown")
                table.add_row("Estado", device.status)
                table.add_row("Puertos/Servicios", device.ports or "Ninguno")
                console.print(table)
            else:
                print(f"\nDispositivo: {ip}")
                print(f"  MAC: {device.mac}")
                print(f"  Vendor: {device.vendor}")
                print(f"  OS: {device.os}")
                print(f"  Estado: {device.status}")
                print(f"  Puertos/Servicios: {device.ports or 'Ninguno'}")
        else:
            log_error(f"Dispositivo {ip} no encontrado")
    else:
        cmd_monitor()

def cmd_alerts(severity: Optional[str] = None):
    """Ver alertas."""
    init_db()
    alerts = get_alerts()
    
    if severity:
        alerts = [a for a in alerts if a.severity == severity]
    
    if console:
        table = Table(title=f"✓ Alertas ({len(alerts)})")
        table.add_column("Hora", style="yellow")
        table.add_column("Dispositivo", style="cyan")
        table.add_column("Severidad", style="red")
        table.add_column("Mensaje", style="white")
        
        for alert in alerts[:50]:
            sev_color = "red" if alert.severity == "critical" else "yellow" if alert.severity == "high" else "blue"
            table.add_row(
                alert.timestamp[-8:],
                alert.device_ip,
                f"[{sev_color}]{alert.severity.upper()}[/{sev_color}]",
                alert.message
            )
        
        console.print(table)
    else:
        print(f"\nAlertas: {len(alerts)}\n")
        for alert in alerts[:50]:
            print(f"{alert.timestamp[-8:]} | {alert.device_ip:15} | {alert.severity:8} | {alert.message}")

def cmd_export(format_type: str = "json"):
    """Exportar datos."""
    init_db()
    devices = get_devices()
    alerts = get_alerts(limit=1000)
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    if format_type == "json":
        data = {
            'scan_time': datetime.now().isoformat(),
            'total_devices': len(devices),
            'total_alerts': len(alerts),
            'devices': [{'ip': d.ip, 'mac': d.mac, 'os': d.os, 'vendor': d.vendor, 'ports': d.ports} for d in devices],
            'alerts': [{'timestamp': a.timestamp, 'device': a.device_ip, 'message': a.message, 'severity': a.severity} for a in alerts]
        }
        
        filename = EXPORTS_DIR / f"nac_{timestamp}.json"
        with open(filename, 'w') as f:
            json.dump(data, f, indent=2)
        
        log_info(f"Exportado a {filename}")
    
    elif format_type == "csv":
        import csv
        
        filename = EXPORTS_DIR / f"devices_{timestamp}.csv"
        with open(filename, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=['ip', 'mac', 'os', 'vendor', 'status', 'ports'])
            writer.writeheader()
            for d in devices:
                writer.writerow({'ip': d.ip, 'mac': d.mac, 'os': d.os, 'vendor': d.vendor, 'status': d.status, 'ports': d.ports})
        
        log_info(f"Dispositivos exportados a {filename}")

def cmd_status():
    """Ver estado del sistema."""
    init_db()
    devices = get_devices()
    alerts = get_alerts(limit=1000)
    
    if console:
        console.print(Panel(
            f"[bold cyan]NAC Status[/bold cyan]\n\n"
            f"Dispositivos: [yellow]{len(devices)}[/yellow]\n"
            f"Alertas: [yellow]{len(alerts)}[/yellow]\n"
            f"Base de datos: [cyan]{DB_PATH}[/cyan]"
        ))
    else:
        print(f"\n=== NAC Status ===")
        print(f"Dispositivos: {len(devices)}")
        print(f"Alertas: {len(alerts)}")

def print_help():
    """Mostrar ayuda."""
    help_text = """
NAC Defensivo v0.1
Sistema de control de acceso a red con monitoreo en tiempo real.

COMANDOS:
    scan [--network CIDR]      Escanear red local
    monitor                    Ver dispositivos conectados
    devices [--ip IP]          Listar dispositivos
    alerts [--severity LEVEL]  Ver alertas (critical, high, medium, low)
    export [--format FORMAT]   Exportar datos (json, csv)
    status                     Ver estado del sistema
    help                       Mostrar esta ayuda

EJEMPLOS:
    python nac.py scan --network 192.168.1.0/24
    python nac.py monitor
    python nac.py alerts --severity critical
    python nac.py export --format json
    python nac.py devices --ip 192.168.1.100

ARCHIVOS:
    nac.db          Base de datos SQLite
    logs/           Directorio de logs
    exports/        Directorio de exportaciones

Para más información, ver README.md
    """
    
    if console:
        console.print(help_text)
    else:
        print(help_text)

# ============================================================================
# MAIN
# ============================================================================

def main():
    """Punto de entrada principal."""
    init_db()
    
    if len(sys.argv) < 2:
        print_help()
        return
    
    command = sys.argv[1].lower()
    
    if command == "scan":
        network = "192.168.1.0/24"
        for i in range(2, len(sys.argv)):
            if sys.argv[i] == "--network" and i + 1 < len(sys.argv):
                network = sys.argv[i + 1]
        cmd_scan(network=network)
    
    elif command == "monitor":
        cmd_monitor()
    
    elif command == "devices":
        ip = None
        for i in range(2, len(sys.argv)):
            if sys.argv[i] == "--ip" and i + 1 < len(sys.argv):
                ip = sys.argv[i + 1]
        cmd_devices(ip=ip)
    
    elif command == "alerts":
        severity = None
        for i in range(2, len(sys.argv)):
            if sys.argv[i] == "--severity" and i + 1 < len(sys.argv):
                severity = sys.argv[i + 1]
        cmd_alerts(severity=severity)
    
    elif command == "export":
        format_type = "json"
        for i in range(2, len(sys.argv)):
            if sys.argv[i] == "--format" and i + 1 < len(sys.argv):
                format_type = sys.argv[i + 1]
        cmd_export(format_type=format_type)
    
    elif command == "status":
        cmd_status()
    
    elif command in ("help", "-h", "--help"):
        print_help()
    
    else:
        log_error(f"Comando desconocido: {command}")
        print_help()

if __name__ == "__main__":
    main()

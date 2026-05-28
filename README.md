# NAC Defensivo CLI v0.1

**Sistema simple y efectivo de control de acceso a red con monitoreo en tiempo real.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/S4muel-Rodriguez/analizis-de-red-nac/blob/main/LICENSE)

---

## 📋 Tabla de Contenidos

- [¿Qué es?](#qué-es)
- [Características](#características)
- [Instalación](#instalación)
- [Uso Rápido](#uso-rápido)
- [Comandos](#comandos)
- [Estructura](#estructura)
- [Ejemplos](#ejemplos)

---

## ¿Qué es?

NAC Defensivo es un sistema de línea de comandos que:

- **Descubre** todos los dispositivos en tu red local
- **Identifica** sistemas operativos y fabricantes
- **Genera alertas** sobre dispositivos sospechosos
- **Exporta datos** para análisis y compliance
- **Funciona 100% defensivo** (solo monitoreo, cero ataques)

---

## Características

✅ **Escaneo ARP** - Descubre dispositivos automáticamente
✅ **Detección OS** - Identifica Linux, Windows, routers, etc.
✅ **Alertas automáticas** - Genera alertas sobre anomalías
✅ **Base de datos** - SQLite integrada para historial
✅ **Monitoreo en vivo** - Visualización en tiempo real
✅ **Exportación** - JSON y CSV para auditoría
✅ **Logging** - Eventos en formato JSON
✅ **CLI profesional** - Tablas coloridas, salida clara

---

## Instalación

### 1. Clonar el repositorio

```bash
git clone https://github.com/S4muel-Rodriguez/analizis-de-red-nac.git
cd analizis-de-red-nac
```

### 2. Crear entorno virtual (recomendado)

```bash
python3 -m venv venv
source venv/bin/activate  # Linux/macOS
# o en Windows: venv\Scripts\activate
```

### 3. Instalar dependencias

```bash
pip install -r requirements.txt
```

### 4. Permisos de root (necesario para escaneo ARP)

```bash
sudo setcap cap_net_raw=ep /usr/bin/python3
# O ejecutar siempre con sudo: sudo python nac.py scan
```

---

## Uso Rápido

### Primer escaneo (descubre dispositivos)

```bash
sudo python nac.py scan --network 192.168.1.0/24
```

**Output:**
```
✓ Escaneando 192.168.1.0/24...

✓ Dispositivos encontrados: 5

┏━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━┓
┃ IP           ┃ MAC               ┃ Vendor  ┃ OS    ┃
┡━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━┩
│ 192.168.1.1  │ AA:BB:CC:DD:EE:FF │ Cisco   │ Linux │
│ 192.168.1.50 │ 11:22:33:44:55:66 │ Apple   │ macOS │
└──────────────┴───────────────────┴─────────┴───────┘
```

### Ver dispositivos

```bash
python nac.py devices
```

### Ver alertas

```bash
python nac.py alerts
```

### Exportar datos

```bash
python nac.py export --format json
python nac.py export --format csv
```

---

## Comandos

| Comando | Descripción | Ejemplo |
|---------|-------------|---------|
| `scan` | Escanear red local | `sudo python nac.py scan --network 192.168.1.0/24` |
| `monitor` | Ver dispositivos conectados | `python nac.py monitor` |
| `devices` | Listar o detallar dispositivo | `python nac.py devices --ip 192.168.1.100` |
| `alerts` | Ver alertas (filtrar por severidad) | `python nac.py alerts --severity critical` |
| `export` | Exportar a JSON/CSV | `python nac.py export --format json` |
| `status` | Ver estado del sistema | `python nac.py status` |
| `help` | Mostrar ayuda | `python nac.py help` |

---

## Estructura

```
analizis-de-red-nac/
├── nac.py                # Script principal (~650 líneas)
├── README.md             # Esta documentación
├── requirements.txt      # Dependencias Python
├── Dockerfile            # Contenerización opcional
├── docker-compose.yml    # Orquestación optional
│
├── nac.db               # [Generada] Base de datos SQLite
├── logs/                # [Generada] Archivos de log
│   ├── events.log       # Eventos en JSON
│   └── alerts.log       # Alertas en JSON
└── exports/             # [Generada] Exportaciones
    ├── devices.csv
    └── nac_TIMESTAMP.json
```

---

## Ejemplos

### Ejemplo 1: Escaneo básico

```bash
$ sudo python nac.py scan
✓ Escaneando 192.168.1.0/24...
✓ Escaneo completado: 5 dispositivos encontrados

IP              MAC                 VENDOR      OS
192.168.1.1     AA:BB:CC:DD:EE:FF   Cisco       Linux
192.168.1.50    11:22:33:44:55:66   Apple       macOS
```

### Ejemplo 2: Investigar dispositivo

```bash
$ python nac.py devices --ip 192.168.1.100

╭─ Detalles: 192.168.1.100 ─────────────────────╮
│ IP:       192.168.1.100                        │
│ MAC:      44:55:66:77:88:99                    │
│ Vendor:   Unknown                              │
│ OS:       Windows                              │
│ Estado:   online                               │
╰────────────────────────────────────────────────╯
```

### Ejemplo 3: Ver alertas

```bash
$ python nac.py alerts

✓ Alertas (2)

┏━━━━━━━━━━┳────────────────────┳───────────┳──────────────────────┓
┃ Hora     ┃ Dispositivo         ┃ Severidad ┃ Mensaje              ┃
┡━━━━━━━━━━╇════════════════════╇═══════════╇══════════════════════┩
│ 14:35:10 │ 192.168.1.150      │ MEDIUM    │ Vendor desconocido   │
│ 14:32:15 │ 192.168.1.100      │ MEDIUM    │ OS no detectado      │
└──────────┴────────────────────┴───────────┴──────────────────────┘
```

### Ejemplo 4: Exportar para análisis

```bash
$ python nac.py export --format json
✓ Exportado a exports/nac_20260115_143000.json

$ cat exports/nac_20260115_143000.json | python -m json.tool
{
  "scan_time": "2026-01-15T14:30:00",
  "total_devices": 5,
  "total_alerts": 2,
  "devices": [
    {
      "ip": "192.168.1.1",
      "mac": "AA:BB:CC:DD:EE:FF",
      "vendor": "Cisco",
      "os": "Linux"
    }
  ]
}
```

---

## Requisitos

- **Python:** 3.11 o superior
- **SO:** Linux, macOS, Windows (WSL2)
- **Privilegios:** sudo/root para escaneo ARP
- **Dependencias:**
  - `scapy` - Escaneo de red
  - `rich` - Formateo CLI

---

## Docker

Ejecutar en contenedor:

```bash
docker build -t nac .
docker run -it --privileged nac scan --network 192.168.1.0/24
```

O con Docker Compose:

```bash
docker-compose up -d
docker exec nac-defensivo python nac.py scan
```

---

## Troubleshooting

| Problema | Solución |
|----------|----------|
| "Permission denied" en escaneo | Usar `sudo` o ejecutar: `sudo setcap cap_net_raw=ep /usr/bin/python3` |
| "No module named scapy" | `pip install scapy>=2.5` |
| Escaneo muy lento | Redes más pequeñas: `sudo python nac.py scan --network 192.168.1.0/25` |
| Base de datos corrupta | `rm nac.db` (reinicia vacía) |

---

## ¿Cómo funciona?

1. **Scanner** - Envía solicitudes ARP a todos los IPs
2. **Detection** - Identifica OS por TTL y vendor por MAC
3. **Rules** - Genera alertas si hay anomalías
4. **Storage** - Guarda todo en SQLite + JSON logs
5. **Export** - Exporta para análisis externo

---

## Seguridad

⚠️ **DEFENSIVO 100%:** NAC es solo para monitoreo autorizado:
- ✅ Escanea redes que posees
- ✅ Genera alertas sobre anomalías
- ✅ Logging exhaustivo
- ❌ SIN ataques, exploits o malware

**Cumple leyes:** Solo úsalo en redes autorizadas.

---

## Funciones Implementadas

- [x] Escaneo ARP de red local
- [x] Detección automática de dispositivos
- [x] Identificación de OS (Linux, Windows, etc)
- [x] Mapeo de vendors
- [x] Motor de reglas para alertas
- [x] Base de datos SQLite
- [x] Exportación JSON/CSV
- [x] Logging en JSON
- [x] CLI profesional con tablas colorizadas

---

## Roadmap Futuro

Características planeadas para versiones futuras:

- **v1.0:** PostgreSQL + REST API + ML detection
- **v1.5:** Zeek DPI + RADIUS auth + Auto-remediation
- **v2.0:** Rust core + Full IDS/IPS + Kubernetes

---

## Licencia

MIT License - Ver archivo [LICENSE](https://github.com/S4muel-Rodriguez/analizis-de-red-nac/blob/main/LICENSE)

---

## Autores

- Arquitecto Senior de Ciberseguridad

---

## Contacto

- 📧 GitHub: [github.com/S4muel-Rodriguez](https://github.com/S4muel-Rodriguez)
- 🐛 Issues: [GitHub Issues](https://github.com/S4muel-Rodriguez/analizis-de-red-nac/issues)
- 💬 Discussions: [GitHub Discussions](https://github.com/S4muel-Rodriguez/analizis-de-red-nac/discussions)

---

**Versión:** 0.1
**Año:** 2026
**Estado:** Production Ready (MVP)

¡Comienza con: `python nac.py help` 🚀

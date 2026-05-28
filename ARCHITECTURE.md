# Arquitectura Técnica - NAC Defensivo CLI

## 📐 Índice

1. [Visión General](#visión-general)
2. [Componentes Principales](#componentes-principales)
3. [Flujo de Datos](#flujo-de-datos)
4. [Base de Datos](#base-de-datos)
5. [Motor de Reglas](#motor-de-reglas)
6. [Detección de Anomalías](#detección-de-anomalías)
7. [Logging y Eventos](#logging-y-eventos)
8. [Extensibilidad](#extensibilidad)

---

## Visión General

NAC Defensivo es un sistema modular basado en componentes desacoplados:

```
┌──────────────────────────────────────────────────────────┐
│                    CLI Interface Layer                   │
│              (Typer + Rich + AsyncIO)                    │
└─────────────────────┬──────────────────────────────────┘
                      │
        ┌─────────────┼─────────────┐
        │             │             │
        ▼             ▼             ▼
   ┌─────────┐  ┌──────────┐  ┌──────────────┐
   │ Scanner │  │ Rule     │  │  Anomaly     │
   │         │  │ Engine   │  │  Detector    │
   │ (Scapy) │  │(Eval)    │  │(Statistics) │
   └────┬────┘  └────┬─────┘  └──────┬───────┘
        │            │               │
        └────────────┼───────────────┘
                     │
                     ▼
         ┌──────────────────────┐
         │  Storage Layer       │
         │ (SQLite + JSON Logs) │
         └──────────┬───────────┘
                    │
        ┌───────────┼───────────┐
        ▼           ▼           ▼
    ┌────────┐ ┌────────┐ ┌──────────┐
    │ Events │ │Devices │ │  Alerts  │
    │ Table  │ │ Table  │ │  Table   │
    └────────┘ └────────┘ └──────────┘
```

---

## Componentes Principales

### 1. **CLI Handler** (`main()` function)

**Responsabilidad:** Parsear argumentos y enrutarlos a comandos.

**Ubicación en código:** Función `main()` línea ~900

**Flujo:**
```python
main()
  └─> parse_argv()
      └─> route_to_command()
          ├─> cmd_scan()
          ├─> cmd_monitor()
          ├─> cmd_devices()
          ├─> cmd_alerts()
          ├─> cmd_export()
          └─> cmd_logs()
```

**Características:**
- Manejo de argumentos sin librerías externas
- Fallback a Typer si está disponible
- Mensaje de ayuda automático

**Ejemplos de routing:**
```python
# Entrada: python nac.py scan --network 192.168.1.0/24
# Parsea:   command='scan', network='192.168.1.0/24'
# Llama:    cmd_scan(network='192.168.1.0/24', quick=False)
```

---

### 2. **NetworkScanner** (Clase ~200 líneas)

**Responsabilidad:** Descubrir dispositivos en red local usando ARP.

**Ubicación en código:** Líneas ~450-700

**Dependencias:**
- `scapy.all` para raw ARP packets
- `subprocess` para ping (OS fingerprinting)
- `socket` para resolución DNS (opcional)

**Métodos principales:**

#### `__init__(timeout=0.1)`
- Inicializa scanner
- Carga base de datos de vendors (OUI)
- Define timeout para requests ARP

#### `scan(network: str) -> List[Device]`
Algoritmo:
```
1. Para cada IP en rango CIDR:
   a. Construir ARP Request: "¿Quién es 192.168.1.X?"
   b. Enviar y esperar respuesta (timeout)
   c. Si respuesta recibida:
      - Extraer IP del respondedor
      - Extraer MAC address (hwsrc)
      - Obtener vendor desde OUI table
      - Detectar SO por ping + TTL analysis
      - Intentar resolución DNS
      d. Crear objeto Device
      e. Loguear como evento
   f. Agregar a lista

2. Retornar lista de Device objects
```

**Ejemplo de ejecución:**
```python
scanner = NetworkScanner(timeout=0.1)
devices = scanner.scan("192.168.1.0/24")

# Internamente:
# - Envía 256 ARP requests en paralelo
# - Recibe respuestas (típicamente 5-20)
# - Fingerprinting OS para cada uno
# - Tiempo total: 2-5 segundos
```

**Datos generados:**
```python
Device(
    ip="192.168.1.1",
    mac="AA:BB:CC:DD:EE:FF",
    hostname="router.local",  # Si resolve DNS
    os="Linux",               # Por TTL (64 es Linux)
    os_confidence=0.85,       # Porcentaje de confianza
    vendor="Cisco",           # Desde OUI DB
    risk_score=0.0,           # Por defecto 0
    first_seen="2024-01-15T14:32:10",
    last_seen="2024-01-15T14:32:10",
    status="online"
)
```

---

### 3. **RuleEngine** (Clase ~100 líneas)

**Responsabilidad:** Evaluar dispositivos contra reglas y generar alertas.

**Ubicación en código:** Líneas ~300-400

**Arquitectura:**

Rules se almacenan como dicts con estructura:
```python
{
    'id': 'rule_unique_id',
    'name': 'Human readable name',
    'condition': lambda device: <evaluation>,  # Función que retorna bool
    'severity': 'critical'|'high'|'medium'|'low',
    'action': 'alert'  # O en futuro: 'block', 'quarantine'
}
```

**Reglas Predefinidas (MVP):**

1. **suspicious_os** - OS no identificado (confidence == 0%)
   ```python
   lambda d: d.os_confidence == 0.0
   ```
   Severidad: MEDIUM
   Razón: Podría ser dispositivo desconocido/intruso

2. **new_device** - Dispositivo conectado hace <5 minutos
   ```python
   lambda d: (datetime.now() - datetime.fromisoformat(d.first_seen)).total_seconds() < 300
   ```
   Severidad: LOW
   Razón: Notificar de nuevos dispositivos

3. **high_risk_score** - Risk score > 50
   ```python
   lambda d: d.risk_score > 50
   ```
   Severidad: CRITICAL
   Razón: Dispositivo identificado como riesgoso

4. **unknown_vendor** - Vendor no mapeado
   ```python
   lambda d: d.vendor == 'Unknown'
   ```
   Severidad: LOW
   Razón: Puede ser dispositivo nuevo/custom

**Evaluación:**
```python
# Para cada dispositivo:
for rule in engine.rules:
    if rule['condition'](device):  # Evaluar lambda
        # Crear alerta
        alert = Alert(
            timestamp=now,
            device_ip=device.ip,
            rule_id=rule['id'],
            severity=rule['severity'],
            status='new',
            message=rule['name']
        )
        add_alert(alert)  # Guardar en BD
```

**Extensibilidad (v1.0):**
```yaml
# config/rules.yaml (futuro)
rules:
  - id: suspicious_ports
    name: "Too many open ports detected"
    condition: "new_open_ports > 10"
    severity: high
    action: alert

  - id: data_exfil
    name: "Large data transfer detected"
    condition: "bytes_sent > 1000000000"  # 1GB
    severity: critical
    action: quarantine
```

---

### 4. **AnomalyDetector** (Clase ~150 líneas)

**Responsabilidad:** Detectar comportamiento anómalo usando estadística.

**Ubicación en código:** Líneas ~200-350

**Método: Z-score (Desviación Estándar Normalizada)**

Teoría:
```
Para una distribución normal:
- z-score < 1.0  → 68% de datos (normal)
- z-score < 2.0  → 95% de datos (normal)
- z-score < 3.0  → 99.7% de datos (normal)
- z-score > 3.0  → ANOMALÍA (<0.3% probabilidad de ser normal)

Formula:
z = (valor_actual - media) / desviación_estándar

Ejemplo:
  Media de bytes_sent: 100MB
  Desv. estándar: 10MB
  Valor actual: 160MB
  z = (160-100)/10 = 6.0 → ANOMALÍA CLARA
```

**Flujo:**

1. **Recopilar histórico** (primeras 24h)
   ```python
   # En BD, tenemos eventos históricos con métricas
   valores = [event.metadata['bytes_sent'] for event in histórico]
   # valores = [95, 102, 98, 105, 99, ...]
   ```

2. **Calcular baseline**
   ```python
   mean = sum(valores) / len(valores)          # ~100
   stddev = sqrt(sum((v-mean)²) / len(valores)) # ~10
   ```

3. **Guardar baseline en BD**
   ```sql
   INSERT INTO baselines (device_ip, metric_name, mean, stddev, last_updated)
   VALUES ('192.168.1.1', 'bytes_sent', 100, 10, '2024-01-15T14:32:00')
   ```

4. **Detectar anomalía en tiempo real**
   ```python
   nuevo_valor = 160  # MB
   z = (160 - 100) / 10 = 6.0
   
   if z > 3.0:  # threshold
       ALERTA("Anomalía detectada!")
   ```

**Ventajas vs ML:**
- ✅ Requiere poco data (10+ samples vs 10000+)
- ✅ Interpretable (sabemos qué significa z-score)
- ✅ Rápido (O(n) vs O(n³))
- ✅ Sin overfitting
- ❌ Asume distribución normal

**Casos de uso (v1.5):**
```python
# Detectar:
is_anomaly, z_score = detector.is_anomalous(
    device_ip='192.168.1.100',
    metric_name='bytes_sent',
    value=500  # MB
)

# Resultado:
# is_anomaly=True, z_score=6.5 → ALERTA
```

---

## Base de Datos

### Schema SQLite

```sql
-- Tabla de dispositivos descubiertos
CREATE TABLE devices (
    id INTEGER PRIMARY KEY,
    ip TEXT UNIQUE,              -- 192.168.1.1
    mac TEXT,                    -- AA:BB:CC:DD:EE:FF
    hostname TEXT,               -- router.local
    os TEXT,                     -- Linux, Windows, etc
    os_confidence REAL,          -- 0.0 - 1.0
    vendor TEXT,                 -- Cisco, Apple, etc
    risk_score REAL,             -- 0.0 - 100.0
    first_seen TEXT,             -- ISO 8601
    last_seen TEXT,              -- ISO 8601
    status TEXT                  -- online, offline, quarantined
);

-- Tabla de eventos del sistema
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    timestamp TEXT,              -- ISO 8601
    device_ip TEXT,              -- 192.168.1.1
    event_type TEXT,             -- discovery, scan, anomaly, alert
    severity TEXT,               -- low, medium, high, critical
    description TEXT,            -- "Device discovered"
    metadata TEXT                -- JSON con datos adicionales
);

-- Tabla de alertas generadas por reglas
CREATE TABLE alerts (
    id INTEGER PRIMARY KEY,
    timestamp TEXT,              -- ISO 8601
    device_ip TEXT,              -- 192.168.1.1
    rule_id TEXT,                -- suspicious_os
    severity TEXT,               -- critical
    status TEXT,                 -- new, acknowledged, resolved
    message TEXT                 -- "Suspicious OS detected"
);

-- Tabla de baselines para anomaly detection
CREATE TABLE baselines (
    id INTEGER PRIMARY KEY,
    device_ip TEXT UNIQUE,       -- 192.168.1.1
    metric_name TEXT,            -- bytes_sent, packets_sent, etc
    mean REAL,                   -- Promedio
    stddev REAL,                 -- Desviación estándar
    sample_count INTEGER,        -- N de samples
    last_updated TEXT            -- ISO 8601
);
```

### Operaciones de BD

**CRUD Pattern:**

```python
# CREATE
device = Device(ip='192.168.1.1', ...)
add_device(device)

# READ
devices = get_devices()
device = get_device('192.168.1.1')

# UPDATE (via INSERT OR REPLACE)
device.risk_score = 50
add_device(device)  # Actualiza si IP existe

# DELETE (no implementado en MVP, pero trivial)
# conn.execute("DELETE FROM devices WHERE ip = ?", (ip,))
```

### Índices y Performance

En MVP usamos SQLite sin índices explícitos (autoindexa PRIMARY KEY).

Para v1.0 (PostgreSQL):
```sql
CREATE INDEX idx_devices_status ON devices(status);
CREATE INDEX idx_events_timestamp ON events(timestamp);
CREATE INDEX idx_alerts_device ON alerts(device_ip);
```

---

## Motor de Reglas

### v0.1 (MVP) - Reglas Hardcoded

Reglas definidas como lista de dicts en `RuleEngine._load_rules()`:

```python
def _load_rules(self) -> List[Dict]:
    return [
        {
            'id': 'suspicious_os',
            'name': 'Suspicious operating system',
            'condition': lambda d: d.os_confidence == 0.0,
            'severity': 'medium',
            'action': 'alert'
        },
        # ... más reglas
    ]
```

**Ventajas:**
- Simple, sin librerías externas
- Fácil debuggear
- Buen performance

**Desventajas:**
- No personalizable sin editar código
- Evaluación secuencial (O(n) reglas)

### v1.0 (Futuro) - YAML Rules

```yaml
# config/rules.yaml
rules:
  - id: suspicious_os
    name: "Suspicious OS"
    condition: "os_confidence == 0"
    severity: medium
    
  - id: data_exfil
    name: "Data exfiltration"
    condition: "bytes_sent > 1GB AND timestamp < 5m"
    severity: critical
```

Evaluador:
```python
from yaml import safe_load

def load_rules_from_yaml(path):
    with open(path) as f:
        config = safe_load(f)
    
    rules = []
    for rule_def in config['rules']:
        rule = {
            'id': rule_def['id'],
            'name': rule_def['name'],
            'condition': compile_expression(rule_def['condition']),
            'severity': rule_def['severity'],
        }
        rules.append(rule)
    return rules
```

---

## Detección de Anomalías

### Baseline Calculation

Calcula estadísticas de comportamiento normal:

```python
def update_baseline(device_ip: str, metric_name: str, value: float):
    # Obtener histórico de 7 días
    cutoff = (datetime.now() - timedelta(days=7)).isoformat()
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Query histórico
    cursor.execute("""
    SELECT metadata FROM events 
    WHERE device_ip = ? AND event_type = 'metric'
    AND timestamp > ?
    """, (device_ip, cutoff))
    
    # Extraer valores
    values = []
    for row in cursor.fetchall():
        meta = json.loads(row['metadata'])
        if metric_name in meta:
            values.append(meta[metric_name])
    
    values.append(value)  # Agregar nuevo valor
    
    if len(values) >= 10:  # Mínimo 10 samples
        mean_val = mean(values)
        stdev_val = stdev(values)
        
        # Guardar baseline
        cursor.execute("""
        INSERT OR REPLACE INTO baselines 
        (device_ip, metric_name, mean, stddev, sample_count, last_updated)
        VALUES (?, ?, ?, ?, ?, ?)
        """, (device_ip, metric_name, mean_val, stdev_val, len(values), 
              datetime.now().isoformat()))
        
        conn.commit()
```

### Anomaly Detection

Detecta valores fuera de lo normal:

```python
def is_anomalous(device_ip: str, metric_name: str, 
                 value: float, threshold=3.0) -> Tuple[bool, float]:
    
    key = f"{device_ip}:{metric_name}"
    
    if key not in self.baselines:
        return False, 0.0
    
    baseline = self.baselines[key]
    
    if baseline['stddev'] == 0:
        return False, 0.0
    
    # Calcular z-score
    z_score = abs((value - baseline['mean']) / baseline['stddev'])
    
    is_anomaly = z_score > threshold
    
    # Log para debugging
    logger.info("anomaly_check", 
        device_ip=device_ip,
        metric=metric_name,
        value=value,
        z_score=z_score,
        is_anomaly=is_anomaly
    )
    
    return is_anomaly, z_score
```

---

## Logging y Eventos

### Structured Logging (JSON Lines Format)

Cada evento es una línea JSON en `logs/events.log`:

```json
{"timestamp": "2024-01-15T14:32:10.123456", "device_ip": "192.168.1.1", "event_type": "discovery", "severity": "low", "description": "Device discovered: Cisco (Linux)", "metadata": {"mac": "AA:BB:CC:DD:EE:FF", "vendor": "Cisco", "os": "Linux"}}
{"timestamp": "2024-01-15T14:35:10.654321", "device_ip": "192.168.1.150", "event_type": "discovery", "severity": "low", "description": "Device discovered: Unknown (Unknown)", "metadata": {"mac": "99:88:77:66:55:44", "vendor": "Unknown", "os": "Unknown"}}
```

**Ventajas:**
- ✅ Estructura uniform
- ✅ Parseable con jq, logstash, etc
- ✅ Compatible con Elasticsearch
- ✅ Fácil análisis posterior

**Lectura:**
```bash
# Ver últimas 10 eventos
tail -10 logs/events.log | jq

# Filtrar por device IP
cat logs/events.log | jq 'select(.device_ip == "192.168.1.150")'

# Contar eventos por tipo
cat logs/events.log | jq -r '.event_type' | sort | uniq -c
```

---

### Log Rotation (Future v1.0)

```python
import logging.handlers

handler = logging.handlers.RotatingFileHandler(
    filename='logs/events.log',
    maxBytes=10_000_000,  # 10MB
    backupCount=10        # Mantener 10 archivos
)
```

---

## Extensibilidad

### Agregar Nueva Regla

**MVP (Hardcoded):**

En `RuleEngine._load_rules()`, agregar:

```python
{
    'id': 'my_rule',
    'name': 'My custom rule',
    'condition': lambda d: d.vendor == 'MyVendor',
    'severity': 'high',
    'action': 'alert'
}
```

### Agregar Nuevo Comando CLI

1. Crear función `cmd_mycommand()`
2. Agregar case en `main()`
3. Actualizar `print_help()`

```python
def cmd_mycommand(option1: str = "default"):
    """Comando personalizado."""
    init_db()
    # ... lógica
    log_info("Done")

# En main():
elif command == "mycommand":
    option1 = None
    for i in range(2, len(sys.argv)):
        if sys.argv[i] == "--option1" and i+1 < len(sys.argv):
            option1 = sys.argv[i+1]
    
    cmd_mycommand(option1=option1)
```

### Integración con Sistemas Externos (v1.0)

```python
# RADIUS integration
from pyradius import Client

client = Client("192.168.1.1", "secret")
if client.authenticate("user", "password"):
    # Usuario autenticado
    device.trust_score += 20

# Slack integration
import requests

def notify_slack(alert: Alert):
    payload = {
        'text': f"Alert: {alert.message}",
        'device': alert.device_ip,
        'severity': alert.severity
    }
    requests.post(SLACK_WEBHOOK_URL, json=payload)

# En add_alert():
if alert.severity == 'critical':
    notify_slack(alert)
```

---

## Performance

### Benchmark Esperado (MVP)

| Operación | Tiempo | Notas |
|-----------|--------|-------|
| Escaneo /24 (256 IPs) | 2-5s | Con timeout 0.1s |
| Detección OS | +0.1s por IP | Via ping |
| Evaluación reglas | <1ms | 4 reglas por device |
| Inserción BD | <1ms | SQLite en memoria |
| Monitor en vivo | ~100ms/refresh | Con Rich rendering |

### Mejoras en v1.0

- Paralelización de escaneos (4-8 workers)
- Caching de vendor DB (in-memory)
- Índices en PostgreSQL
- Connection pooling

---

## Debugging

### Modo Verbose

```python
# Agregar al inicio de nac.py
DEBUG = True

if DEBUG:
    def debug_log(msg):
        print(f"[DEBUG] {msg}")
else:
    def debug_log(msg):
        pass
```

### Profiling

```python
import cProfile
import pstats

profiler = cProfile.Profile()
profiler.enable()

# ... código a profilar

profiler.disable()
stats = pstats.Stats(profiler)
stats.sort_stats('cumulative')
stats.print_stats(10)
```

---

**Última actualización:** 2024-01-15
**Versión:** 0.1-MVP

# Quick Start - NAC en 5 Minutos

## 1️⃣ Instalación (1 minuto)

```bash
git clone https://github.com/S4muel-Rodriguez/analizis-de-red-nac.git
cd analizis-de-red-nac
pip install -r requirements.txt
```

## 2️⃣ Primer Escaneo (2 minutos)

```bash
sudo python nac.py scan --network 192.168.1.0/24
```

Verás una tabla con los dispositivos encontrados en tu red.

## 3️⃣ Ver Dispositivos (1 minuto)

```bash
python nac.py devices
```

Muestra todos los dispositivos descubiertos.

## 4️⃣ Ver Alertas (1 minuto)

```bash
python nac.py alerts
```

Muestra todas las alertas generadas (dispositivos sospechosos).

## 5️⃣ Exportar Datos (opcional)

```bash
python nac.py export --format json
python nac.py export --format csv
```

---

## Comandos Básicos

```bash
python nac.py scan                              # Escanear red
python nac.py monitor                           # Ver dispositivos
python nac.py devices --ip 192.168.1.100        # Ver detalles de uno
python nac.py alerts --severity critical        # Ver alertas críticas
python nac.py export --format json              # Exportar JSON
python nac.py status                            # Estado del sistema
python nac.py help                              # Mostrar ayuda
```

---

## Con Docker

```bash
docker-compose up -d
docker exec nac-defensivo python nac.py scan --network 192.168.1.0/24
```

---

¡Listo! Ya tienes NAC funcionando. 🚀

Para más detalles, ver [README.md](README.md)

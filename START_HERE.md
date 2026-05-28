# 🚀 NAC Defensivo - START HERE

Bienvenido al **Sistema Simple y Efectivo de Control de Acceso a Red**.

---

## 📦 ¿Qué tienes?

Un script Python (`nac.py`) que:
- ✅ Escanea tu red y descubre dispositivos
- ✅ Identifica sistemas operativos y fabricantes
- ✅ Genera alertas sobre anomalías
- ✅ Almacena datos en SQLite
- ✅ Exporta para análisis (JSON, CSV)
- ✅ **100% defensivo** - solo monitoreo

---

## ⚡ Instalación en 30 segundos

```bash
# 1. Clonar
git clone https://github.com/S4muel-Rodriguez/analizis-de-red-nac.git
cd analizis-de-red-nac

# 2. Instalar
pip install -r requirements.txt

# 3. Escanear
sudo python nac.py scan
```

---

## 📖 Documentación

| Archivo | Para quién | Tiempo |
|---------|-----------|--------|
| **[QUICKSTART.md](QUICKSTART.md)** | Usuarios con prisa | 5 min |
| **[README.md](README.md)** | Usuarios principales | 10 min |
| **[INSTALL.md](INSTALL.md)** | Instalación detallada | 15 min |

---

## 💻 Primeros Comandos

```bash
# Escanear red
sudo python nac.py scan --network 192.168.1.0/24

# Ver dispositivos
python nac.py devices

# Ver alertas
python nac.py alerts

# Exportar datos
python nac.py export --format json

# Ver estado
python nac.py status
```

---

## 📂 Archivos del Proyecto

```
analizis-de-red-nac/
├── nac.py              ← Script principal (el corazón)
├── README.md           ← Documentación oficial
├── QUICKSTART.md       ← Guía rápida
├── INSTALL.md          ← Instalación paso a paso
├── requirements.txt    ← Dependencias Python
├── Dockerfile          ← Para Docker
└── docker-compose.yml  ← Para Docker Compose
```

---

## 🎯 Flujos de Uso

### Flujo 1: "Quiero probar YA"
```
1. Ejecutar: pip install -r requirements.txt
2. Ejecutar: sudo python nac.py scan
3. Explorar: python nac.py devices, alerts, etc
```

### Flujo 2: "Quiero entender qué hace"
```
1. Leer: README.md (10 min)
2. Ejecutar: QUICKSTART.md
3. Profundizar: nac.py (código comentado)
```

### Flujo 3: "Quiero instalarlo correctamente"
```
1. Leer: INSTALL.md
2. Seguir pasos para tu SO
3. Ejecutar pruebas
```

---

## ✅ Características (Implementadas)

- [x] Escaneo ARP
- [x] Detección OS
- [x] Alertas automáticas
- [x] Base de datos SQLite
- [x] Exportación JSON/CSV
- [x] CLI profesional
- [x] Logging en JSON
- [x] Docker support

---

## 🔒 Seguridad

**NAC es 100% defensivo:**
- Solo monitoreo autorizado
- Cero ataques o exploits
- Logging exhaustivo
- Cumple normativas

⚠️ Úsalo solo en redes que poseas o tengas permiso.

---

## 🆘 ¿Problemas?

| Problema | Solución |
|----------|----------|
| "Permission denied" | Ver [INSTALL.md](INSTALL.md) sección "Permisos" |
| No ve dispositivos | Verificar red: `sudo python nac.py scan --network 10.0.0.0/24` |
| "No module scapy" | `pip install -r requirements.txt` |

---

## 📞 Contacto

- 🐛 **Issues:** [GitHub Issues](https://github.com/S4muel-Rodriguez/analizis-de-red-nac/issues)
- 💬 **Discussions:** [GitHub Discussions](https://github.com/S4muel-Rodriguez/analizis-de-red-nac/discussions)
- 👤 **Autor:** [S4muel-Rodriguez](https://github.com/S4muel-Rodriguez)

---

## 🚀 Próximo Paso

**Elige una opción:**

- 👉 [QUICKSTART.md](QUICKSTART.md) - Si tienes prisa (5 min)
- 👉 [README.md](README.md) - Si quieres documentación completa (10 min)
- 👉 `python nac.py scan` - Si quieres probar YA

---

**Versión:** 0.1 | **Año:** 2026 | **Estado:** Production Ready

¡Comienza ahora! 🎉

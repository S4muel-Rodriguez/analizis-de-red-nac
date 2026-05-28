# Instalación - NAC Defensivo

## Requisitos

- **Python:** 3.11 o superior
- **SO:** Linux, macOS, Windows (WSL2)
- **Privilegios:** sudo para escaneo ARP

---

## Linux / macOS

### 1. Clonar repositorio

```bash
git clone https://github.com/S4muel-Rodriguez/analizis-de-red-nac.git
cd analizis-de-red-nac
```

### 2. Verificar Python

```bash
python3 --version
# Debe ser 3.11 o superior
```

### 3. Crear entorno virtual

```bash
python3 -m venv venv
source venv/bin/activate
```

### 4. Instalar dependencias

```bash
pip install -r requirements.txt
```

### 5. Verificar instalación

```bash
python nac.py help
```

### 6. Dar permisos de escaneo

**Opción A: Con sudo (cada vez)**
```bash
sudo python nac.py scan --network 192.168.1.0/24
```

**Opción B: Permisos permanentes**
```bash
sudo setcap cap_net_raw=ep /usr/bin/python3
python nac.py scan  # Sin sudo ahora
```

---

## Windows (WSL2)

### 1. Instalar WSL2

```powershell
# En PowerShell como Admin
wsl --install -d Ubuntu-22.04
```

### 2. En Ubuntu (WSL2)

```bash
sudo apt-get update
sudo apt-get install python3.11 python3-pip

git clone https://github.com/S4muel-Rodriguez/analizis-de-red-nac.git
cd analizis-de-red-nac

python3 -m venv venv
source venv/bin/activate

pip install -r requirements.txt

sudo setcap cap_net_raw=ep /usr/bin/python3.11
```

---

## Docker

### Opción A: Docker Compose (recomendado)

```bash
docker-compose up -d
docker exec nac-defensivo python nac.py scan --network 192.168.1.0/24
docker logs -f nac-defensivo
```

### Opción B: Docker directo

```bash
docker build -t nac:0.1 .
docker run -it --privileged --network host nac:0.1 scan --network 192.168.1.0/24
```

---

## Verificar Instalación

```bash
# Verificar Python
python3 --version

# Verificar dependencias
python3 -c "import scapy, rich; print('OK')"

# Ver ayuda
python nac.py help

# Primer escaneo
sudo python nac.py scan
```

---

## Troubleshooting

### Error: "Permission denied"

```bash
sudo setcap cap_net_raw=ep /usr/bin/python3
```

### Error: "No module named scapy"

```bash
pip install -r requirements.txt
```

### Escaneo no encuentra dispositivos

- Verificar red correcta: `sudo python nac.py scan --network 10.0.0.0/24`
- Verificar conectividad: `ping 192.168.1.1`
- Esperar más tiempo (timeout más alto en escaneo)

---

## Desinstalación

```bash
# Remover permisos si los asignaste
sudo setcap -r /usr/bin/python3

# Eliminar carpeta
rm -rf ~/analizis-de-red-nac
```

---

¿Problemas? Ver [README.md](README.md) o abre un issue en GitHub.

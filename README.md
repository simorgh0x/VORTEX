## Screenshots

<div align="center">

### Main Interface

<img src="assets/screenshot-1.png" width="850">

### Wireless Network Discovery

<img src="assets/screenshot-2.png" width="850">

</div>

---

## Installation

Clone the repository:

```bash
git clone https://github.com/simorgh0x/VORTEX-WiFi.git
```

Navigate to the project directory:

```bash
cd VORTEX
```

Install dependencies:

```bash
sudo apt update
sudo apt install python3 python3-pip python3-scapy aircrack-ng iw iproute2 -y
```

## Usage

Run VORTEX:

```bash
sudo python3 vortex.py -i wlan0 -t 20
```

### Command Options

| Option | Description |
|---|---|
| `-i` | Wireless interface |
| `-t` | Scan duration in seconds |
| `-h` | Display help |

### Example

Scan for 30 seconds:

```bash
sudo python3 vortex.py -i wlan0 -t 30
```

Check available interfaces:

```bash
iw dev
```

## Requirements

- Linux
- Python 3
- Scapy
- Aircrack-ng
- Wireless adapter supporting monitor mode

## Disclaimer

VORTEX is intended for authorized wireless security research and controlled laboratory environments only.

Use only on networks and devices for which you have explicit authorization.

---

<div align="center">

**VORTEX — INTO THE WIRELESS STORM**

<img src="assets/logo.png" alt="VORTEX Logo" width="400">

</div>

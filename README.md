<div align="center">

<img src="app/static/icon-192.png" alt="Netwatch logo" width="96" height="96">

# Netwatch

**See every device on your home network, and get an alert when something joins, leaves or changes.**

![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-web%20app-000000?logo=flask&logoColor=white)
![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![ZimaOS / CasaOS](https://img.shields.io/badge/ZimaOS%20%2F%20CasaOS-ready-4c8bf5)

</div>

---

## Overview

Netwatch scans your local network at a regular interval with [nmap](https://nmap.org), keeps a record of every device it finds, and shows them in a clean dashboard. You can name each device, group it, mark it as known, and decide which devices should trigger alerts. Alerts are sent to a Discord channel through a webhook.

It also shows a topology map of your network, and tracks your public IP address so that you notice when your ISP changes it.

## Screenshots

| Device list | Topology map |
| :---: | :---: |
| ![Device list](docs/screenshots/devices.png) | ![Topology map](docs/screenshots/topology.png) |

![Login page](docs/screenshots/login.png)

> The screenshots use a sample network created for this documentation. Names, addresses and vendors are examples. The public IP address is hidden by default in the interface and can be revealed with the eye icon.

## Features

- Automatic network scans at an interval you choose (every 2 minutes by default).
- Device list with status, name, IP address, MAC address, vendor, group, online time and last seen.
- Device vendor lookup from the MAC address.
- Per-device settings: name, type, group, notes, vendor and MAC overrides.
- Per-device alert behaviour: **known**, **critical**, **muted** and **pinned**.
- Filter by text or group, show archived devices, and clean up devices that have not been seen for a long time.
- Topology map showing the internet, your router and every device, with zoom and pan.
- Public IP tracking, with an alert when it changes.
- Discord alerts for new devices, connections and disconnections.
- A daily network summary sent to Discord.
- Export the device list to CSV.
- Backup and restore of all device data as a file.
- IPv6 scanning (optional).
- Password-protected, with the password set on first visit or fixed through an environment variable. After repeated failed logins, further attempts are blocked for 15 minutes.
- Installable as a web app (manifest and service worker included).

## How it works

```mermaid
flowchart LR
    Timer["Scan timer<br/>every SCAN_INTERVAL seconds"] --> Scan["nmap ping sweep<br/>of your subnet"]
    Scan --> Compare["Compare with<br/>stored devices"]
    Compare --> DB[("SQLite database<br/>/data/netwatch.db")]
    Compare -->|"new, connected, disconnected"| Discord["Discord webhook"]
    IP["Public IP check<br/>every PUBLIC_IP_INTERVAL seconds"] -->|"IP changed"| Discord
    Daily["Daily summary"] --> Discord
    DB --> App["Flask web app<br/>port 8642"]
    App --> Browser["Browser<br/>device list and topology"]
```

### Which devices raise alerts

| Device setting | Effect |
| --- | --- |
| Not marked as known | Alerts when the device connects or disconnects. |
| **Known** | No connect or disconnect alerts. |
| **Critical** | Always alerts when the device disconnects, even if it is also known. |
| **Muted** | No notifications at all for this device. |

New devices that appear on the network always trigger an alert, unless they are muted.

## Project structure

```text
netwatch/
├── app/
│   ├── app.py                 Flask application, scanner and alerts
│   ├── requirements.txt       Python dependencies
│   ├── templates/
│   │   ├── index.html         Dashboard
│   │   └── login.html         Login page
│   └── static/
│       ├── app.js             Interface logic
│       ├── style.css          Styles
│       ├── fonts.css          Local font definitions
│       ├── fonts/             Bundled font files
│       ├── manifest.json      Web app manifest
│       ├── sw.js              Service worker
│       └── icon-192.png, icon-512.png, icon.svg
├── netwatch compose.yaml      Docker Compose file for ZimaOS / CasaOS
└── docs/
    └── screenshots/           Images used in this README
```

## Installation on ZimaOS or CasaOS

### 1. Copy the files to your server

Create the folder `/DATA/AppData/netwatch/app` on your server and copy the **contents** of the repository's `app` folder into it, so that `app.py` sits directly inside `/DATA/AppData/netwatch/app`. The `docs` folder and the compose file do not need to be copied.

```text
/DATA/AppData/netwatch/
├── app/
│   ├── app.py               <- copy
│   ├── requirements.txt     <- copy
│   ├── templates/           <- copy the whole folder
│   └── static/              <- copy the whole folder
└── data/                    <- created automatically
    └── netwatch.db              device history, settings and password hash
```

### 2. Edit the compose file

Open `netwatch compose.yaml` and set at least these values before installing:

| Variable | What to set |
| --- | --- |
| `SUBNET` | Your network range, for example `192.168.1.0/24`. |
| `DISCORD_WEBHOOK_URL` | Your Discord webhook address, or clear the value to turn alerts off. The file contains a placeholder. |
| `TZ` | Your time zone. The file is set to `Asia/Dhaka`. |
| `AUTH_PASSWORD` | Optional. Leave empty to create the password in the browser. |

### 3. Add the app

1. Open the **Custom Install** option in your ZimaOS or CasaOS dashboard.
2. Choose **Import** and paste the edited compose file.
3. Click **Install**.

The first start installs nmap and the Python packages inside the container, so it needs an internet connection and can take a few minutes. After that, open `http://<server-ip>:8642`.

> **Host networking:** Netwatch runs with `network_mode: host` so that nmap can see your real network, including MAC addresses. The app therefore listens directly on port `8642` of your server, and the `ports` entry in the compose file is not used.

## Configuration

All settings are environment variables in the compose file.

| Variable | Default | Description |
| --- | --- | --- |
| `SUBNET` | `192.168.1.0/24` | Network range to scan. |
| `SUBNET_V6` | empty | Optional IPv6 range to scan as well. |
| `GATEWAY_IP` | auto-detected | Address of your router, used for the topology map. |
| `SCAN_INTERVAL` | `120` | Seconds between scans. |
| `NMAP_ARGS` | `-sn` | Arguments passed to nmap. The default is a ping sweep with no port scan. |
| `DISCORD_WEBHOOK_URL` | empty in code, placeholder in compose | Discord webhook for alerts. Empty disables alerts. |
| `DB_PATH` | `/data/netwatch.db` | Location of the SQLite database. |
| `TZ` | `Asia/Dhaka` in compose | Container time zone. Timestamps are stored in UTC. |
| `PUBLIC_IP_ENABLED` | `true` | Track your public IP address. |
| `PUBLIC_IP_INTERVAL` | `600` | Seconds between public IP checks. |
| `AUTH_PASSWORD` | empty | Fixes the password through the environment. If empty, you create it in the browser on first visit. |
| `SECRET_KEY` | generated | Key used to sign login sessions. If empty, a random one is generated and kept. |
| `STALE_DAYS` | `30` | Days without being seen before a device is archived automatically. `0` turns this off. |
| `DAILY_DIGEST_ENABLED` | `true` | Send the daily summary to Discord. |
| `DAILY_DIGEST_INTERVAL` | `86400` | Seconds between daily summaries. |
| `VENDOR_LOOKUP_ENABLED` | `true` | Look up the vendor of each MAC address online. |

## Usage

1. Open the dashboard. The first scan runs shortly after start, and you can run one at any time with **Scan now**.
2. Click **edit** on a device to give it a name, type, group and notes, and to choose its alert behaviour.
3. Mark the devices you recognise as **known** so that you only get alerts about unexpected ones.
4. Open the **Topology** tab to see the network as a map. Click a device to edit it.
5. Use **Export CSV** to download the list, and **Backup** and **Restore** to save or reload all device data.

## Data and backups

Everything is stored in one SQLite file, `/DATA/AppData/netwatch/data/netwatch.db`. Copy that file to back it up, or use the **Backup** button in the interface.

## Security notes

- Use a strong password. The interface lists every device on your network.
- Vendor lookup sends the MAC address of each device to the public service api.macvendors.com. Set `VENDOR_LOOKUP_ENABLED=false` to prevent this.
- Public IP tracking contacts public IP services (ipify, icanhazip and ifconfig.me). Set `PUBLIC_IP_ENABLED=false` to prevent this.
- Your Discord webhook address works like a password. Do not share it or commit it to a public repository.
- If you expose the app outside your home network, put it behind HTTPS, for example with a reverse proxy.

## Run without Docker

You need Python 3.12 or newer and nmap installed on the machine.

```bash
cd app
pip install -r requirements.txt
SUBNET=192.168.1.0/24 DB_PATH=./netwatch.db python app.py
```

Open `http://localhost:8642`. Reading MAC addresses may require administrator rights, depending on your system.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| No devices appear | Check that `SUBNET` matches your real network, and that the container uses host networking. |
| Devices show no MAC address or vendor | MAC addresses are only visible for devices on the same subnet as the server. Vendor names also need `VENDOR_LOOKUP_ENABLED=true` and internet access. |
| No Discord alerts | Check that `DISCORD_WEBHOOK_URL` holds your real webhook address and not the placeholder. |
| The page does not load right after installing | The first start installs nmap and Python packages. Wait a few minutes and refresh. |
| "Too many attempts" at login | Wait 15 minutes and try again. |

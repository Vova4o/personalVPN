# Personal VPN: Dual SOCKS5 & HTTPS (over TLS) Proxy Server in Go

A lightweight, zero-dependency, high-performance proxy server solution written in Go. It runs two concurrent proxy listeners sharing the same user credential database:
1. **Native SOCKS5 Proxy** (Port `1080`): Fast, unencrypted RFC 1928 SOCKS5 proxy with username/password authentication (RFC 1929). Ideal for direct use in messaging clients like Telegram.
2. **Encrypted HTTPS Proxy** (Port `10443`): HTTP CONNECT tunnel wrapped inside a TLS 1.3 session. Fully compliant with Let's Encrypt certificates. Ideal for routing system-wide traffic via clients like Shadowrocket or web browsers without triggering protocol signatures on DPI/firewalls.

## Features

- **No external dependencies**: Pure Go implementation using only standard library packages.
- **Dual listeners**: Runs SOCKS5 and HTTPS (TLS) servers simultaneously on different ports in a single process.
- **Multi-user authentication**: Simple username/password authentication database configured via environment variables.
- **Graceful shutdown**: Listens for system signals (SIGINT, SIGTERM) to close listeners and drain connections cleanly without hangs.
- **Low footprint**: Starts in milliseconds and consumes less than 5MB of RAM under normal operations.

---

## Getting Started

### Prerequisites

- Go 1.20 or higher (if building from source)
- A Linux server (Debian/Ubuntu recommended)
- A domain name pointing to your server's IP address (e.g., `vpn.yourdomain.com`)

### 1. Build from Source

You can compile the binary locally for your server's architecture. 

**For Linux (amd64):**
```bash
GOOS=linux GOARCH=amd64 go build -o vpn-socks5 main.go httpproxy.go
```

**For macOS:**
```bash
go build -o vpn-socks5 main.go httpproxy.go
```

---

## Server Deployment

### 1. Upload Binary
Copy the compiled binary to your Linux server's `/usr/local/bin` folder:
```bash
scp vpn-socks5 user@YOUR_SERVER_IP:/usr/local/bin/
```

### 2. Obtain Let's Encrypt SSL Certificate
Log in to your server, install `certbot`, and request a certificate using standalone mode (make sure port `80` is open and not occupied by any other web server):

```bash
# Install Certbot
sudo apt-get update && sudo apt-get install -y certbot

# Allow HTTP and proxy ports in UFW firewall
sudo ufw allow 80/tcp
sudo ufw allow 1080/tcp
sudo ufw allow 10443/tcp

# Request certificate (replace vpn.yourdomain.com with your domain)
sudo certbot certonly --standalone -d vpn.yourdomain.com --non-interactive --agree-tos --register-unsafely-without-email
```

Certificates will be saved under `/etc/letsencrypt/live/YOUR_DOMAIN/`.

### 3. Setup Systemd Service
Create a systemd service file at `/etc/systemd/system/socks5.service`:

```ini
[Unit]
Description=Personal SOCKS5 & HTTPS Proxy Server
After=network.target

[Service]
Type=simple
User=root
Group=root
Environment="SOCKS_ADDR=:1080"
Environment="SOCKS_TLS_ADDR=:10443"
Environment="SOCKS_TLS_CERT=/etc/letsencrypt/live/vpn.yourdomain.com/fullchain.pem"
Environment="SOCKS_TLS_KEY=/etc/letsencrypt/live/vpn.yourdomain.com/privkey.pem"
Environment="SOCKS_USERS=admin:your_admin_password,ksenia:your_user_password"
ExecStart=/usr/local/bin/vpn-socks5
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

*Note: The service runs as root to access Let's Encrypt certificate files in `/etc/letsencrypt/live/`.*

### 4. Enable and Start the Service
```bash
sudo systemctl daemon-reload
sudo systemctl enable socks5
sudo systemctl start socks5
sudo systemctl status socks5
```

---

## Client Configuration

### 1. Telegram (Direct SOCKS5)
Add the proxy directly to your Telegram client for text/media routing:
- **Type**: `SOCKS5`
- **Server**: `vpn.yourdomain.com`
- **Port**: `1080`
- **Username**: `ksenia`
- **Password**: `your_user_password`

### 2. Shadowrocket (Encrypted HTTPS Tunnel)
To route and encrypt all device traffic using TLS 1.3:
- **Type**: `HTTPS`
- **Address**: `vpn.yourdomain.com`
- **Port**: `10443`
- **User**: `admin`
- **Password**: `your_admin_password`

---

## License

This project is open-source and available under the [MIT License](LICENSE).

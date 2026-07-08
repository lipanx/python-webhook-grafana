# Python Webhook Grafana

A small authenticated Flask webhook that starts a timed `tcpdump` capture when
a Grafana alert fires.

## Features

- HTTP Basic Authentication
- Configurable capture duration, interface, and BPF filter
- File-based cooldown to prevent duplicate captures
- Automatic removal of old `.pcap` files
- Health endpoint for monitoring
- Example `systemd` service

## Requirements

- Linux
- Python 3.10+
- `tcpdump`
- GNU `timeout`

## Installation

```bash
sudo apt install python3-venv tcpdump
sudo useradd --system --home /opt/python-webhook-grafana --shell /usr/sbin/nologin grafana-webhook
sudo git clone https://github.com/YOUR_USER/python-webhook-grafana.git /opt/python-webhook-grafana
cd /opt/python-webhook-grafana
sudo python3 -m venv .venv
sudo .venv/bin/pip install -r requirements.txt
sudo cp .env.example .env
sudo mkdir -p /var/tmp/tcpdumps
sudo chown -R grafana-webhook:grafana-webhook /opt/python-webhook-grafana /var/tmp/tcpdumps
```

Allow `tcpdump` to capture packets without running the web service as root:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/tcpdump
```

Edit `.env`, set strong Basic Auth credentials, and configure `TCPDUMP_FILTER`.
The filter uses standard `tcpdump` syntax:

```dotenv
TCPDUMP_FILTER=host 192.0.2.10 or host 192.0.2.20
```

## Running with systemd

```bash
sudo cp python-webhook-grafana.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now python-webhook-grafana
sudo systemctl status python-webhook-grafana
```

## Grafana configuration

Create a webhook contact point with:

- URL: `http://SERVER_IP:5000/webhook`
- HTTP method: `POST`
- Basic Auth user and password: the values from `.env`

Test the service:

```bash
curl http://SERVER_IP:5000/health
curl -u grafana:password -X POST http://SERVER_IP:5000/webhook \
  -H "Content-Type: application/json" \
  -d '{"test": true}'
```

A successful request returns HTTP `200`. Requests received during the cooldown
return HTTP `429` and include a `Retry-After` header.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `BASIC_AUTH_USER` | required | Basic Auth username |
| `BASIC_AUTH_PASSWORD` | required | Basic Auth password |
| `DUMP_DIR` | `/var/tmp/tcpdumps` | Capture directory |
| `DUMP_DURATION_SECONDS` | `180` | Capture duration |
| `COOLDOWN_SECONDS` | `240` | Minimum time between capture starts |
| `RETENTION_DAYS` | `7` | Age after which captures are removed |
| `TCPDUMP_BIN` | `/usr/bin/tcpdump` | Path to `tcpdump` |
| `TCPDUMP_INTERFACE` | `any` | Capture interface |
| `TCPDUMP_FILTER` | empty | BPF capture filter |
| `PORT` | `5000` | Development server port |
| `LOG_LEVEL` | `INFO` | Logging level |

## Security

Basic Auth does not encrypt credentials. Use this service only on a trusted
network or put it behind an HTTPS reverse proxy. Restrict port `5000` with a
firewall and use a dedicated service account.

The built-in Flask server is intended for development. The supplied `systemd`
unit runs the application through Gunicorn.

## License

MIT

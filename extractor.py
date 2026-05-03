# SOC Toolkit Web

A lightweight, secure web application for IOC enrichment across 20+ threat intelligence sources.
Built on top of the original [SOC Toolkit CLI](https://github.com/frkndncr/soc-toolkit) by Furkan Dinçer.

---

## Features

- **IP, Domain, URL, and Hash lookups** — auto-detected or manually selected
- **20+ free intelligence sources** — no API keys needed for most checks
- **3 premium providers** — VirusTotal, AbuseIPDB, AlienVault OTX (optional)
- **Parallel queries** — all sources queried concurrently, results in seconds
- **Secure settings page** — API keys stored server-side, never exposed to browser
- **Color-coded severity** — Clean / Low / Medium / High / Critical
- **Copy report** — one-click plaintext export of results
- **Defanged IOC support** — `1.1.1[.]1`, `hxxps://example[.]com` automatically refanged

---

## Quick Start

### 1. Clone / copy this directory to your server

```bash
git clone <your-repo> soc-web
cd soc-web
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run

```bash
python app.py
```

Open `http://localhost:5000` in your browser.

---

## Configuration

### API Keys (optional)

Navigate to **Settings** in the web UI, enter your API keys, and click **Save Configuration**.

Keys are stored in `config/keys.ini` on the server and are **never sent to the browser**.

| Provider       | Free Tier | Link |
|----------------|-----------|------|
| VirusTotal     | 500 req/day | https://www.virustotal.com/gui/join-us |
| AbuseIPDB      | 1000 req/day | https://www.abuseipdb.com/register |
| AlienVault OTX | Unlimited  | https://otx.alienvault.com |
| GreyNoise      | Community  | https://viz.greynoise.io/signup |
| URLScan.io     | Free tier  | https://urlscan.io/user/signup |
| IPInfo.io      | 50k/mo     | https://ipinfo.io/signup |

Alternatively, set environment variables before running:

```bash
export VIRUSTOTAL_API_KEY=your_key_here
export ABUSEIPDB_API_KEY=your_key_here
export OTX_API_KEY=your_key_here
python app.py
```

### Environment Variables

| Variable        | Default   | Description |
|----------------|-----------|-------------|
| `PORT`          | `5000`    | HTTP port   |
| `SECRET_KEY`    | random    | Flask session secret (set a stable value in production) |
| `DEBUG`         | `false`   | Enable Flask debug mode |

---

## Project Structure

```
soc-web/
├── app.py                  # Flask application (entry point)
├── requirements.txt
├── app/
│   ├── __init__.py
│   └── soc_toolkit/        # Original SOC Toolkit source (unmodified)
│       ├── core.py
│       ├── providers.py
│       ├── detectors.py
│       ├── enums.py
│       ├── config.py
│       └── ...
├── templates/
│   ├── index.html          # Main analyst dashboard
│   └── settings.html       # API key configuration page
├── static/
│   ├── css/main.css
│   └── js/main.js
└── config/
    └── keys.ini            # Auto-created on first save (gitignore this)
```

---

## API Endpoints

| Endpoint         | Method | Description |
|-----------------|--------|-------------|
| `/`             | GET    | Main dashboard |
| `/settings`     | GET    | Settings page |
| `/settings`     | POST   | Save API keys (form-encoded) |
| `/api/analyze`  | POST   | Analyze IOC — body: `{"ioc": "..."}` |
| `/api/detect`   | POST   | Detect IOC type — body: `{"ioc": "..."}` |
| `/api/providers`| GET    | Provider status (no key values) |

---

## Security Notes

- All IOC input is validated against strict regex patterns before any processing
- No shell commands are executed — all lookups use Python's `requests` library
- API keys are stored server-side and never included in API responses
- Output is sanitized (length-limited, HTML-escaped in the browser) before rendering
- The application does not store or log any IOC data beyond the current request

---

## Production Deployment (Linux VPS)

```bash
# Install gunicorn
pip install gunicorn

# Run with gunicorn (4 workers)
gunicorn -w 4 -b 0.0.0.0:5000 app:app

# Set a stable secret key
export SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
```

For HTTPS, place behind **nginx** with a TLS certificate (Let's Encrypt recommended).

---

## License

Web interface: MIT  
SOC Toolkit core: see original project license

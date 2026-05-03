"""
SOC Toolkit Web Application
Lightweight Flask web interface for IOC enrichment
"""

import os
import sys
import json
import re
import configparser
import logging
from pathlib import Path
from datetime import datetime
from functools import wraps

from flask import Flask, render_template, request, jsonify, session, redirect, url_for

# Add app directory to path so we can import soc_toolkit
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'app'))

from app.soc_toolkit.core import SOCToolkit
from app.soc_toolkit.enums import IOCType, ThreatLevel
from app.soc_toolkit.config import Config
from app.soc_toolkit.detectors import IOCDetector

# ─── App Setup ──────────────────────────────────────────────────────────────

app = Flask(__name__, template_folder='templates', static_folder='static')
app.secret_key = os.environ.get('SECRET_KEY', os.urandom(32))

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

CONFIG_PATH = Path(__file__).parent / 'config' / 'keys.ini'

# ─── Input Validation ────────────────────────────────────────────────────────

# Strict IOC pattern whitelist
VALID_IOC_RE = re.compile(
    r'^('
    # IPv4
    r'(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)'
    # Domain
    r'|(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}'
    # URL (http/https only)
    r'|https?://[^\s<>"\']{4,500}'
    # MD5
    r'|[a-fA-F0-9]{32}'
    # SHA1
    r'|[a-fA-F0-9]{40}'
    # SHA256
    r'|[a-fA-F0-9]{64}'
    r')$'
)

MAX_IOC_LENGTH = 600

def validate_ioc(ioc: str) -> tuple[bool, str]:
    """Validate IOC input strictly. Returns (is_valid, reason)."""
    if not ioc or not ioc.strip():
        return False, "Input is empty"
    ioc = ioc.strip()
    # Refang first
    ioc = IOCDetector.refang(ioc)
    if len(ioc) > MAX_IOC_LENGTH:
        return False, f"Input too long (max {MAX_IOC_LENGTH} chars)"
    if not VALID_IOC_RE.match(ioc):
        return False, "Input does not match a valid IOC format (IP, domain, URL, or hash)"
    return True, ioc


def sanitize_output(data) -> dict:
    """Recursively sanitize output to remove any sensitive info or unsafe content."""
    if isinstance(data, dict):
        return {str(k)[:100]: sanitize_output(v) for k, v in data.items()}
    elif isinstance(data, list):
        return [sanitize_output(i) for i in data]
    elif isinstance(data, str):
        # Truncate very long strings
        return data[:1000]
    elif isinstance(data, (int, float, bool)):
        return data
    elif data is None:
        return None
    return str(data)[:500]

# ─── Config Management ────────────────────────────────────────────────────────

API_KEY_FIELDS = {
    'virustotal': ('VIRUSTOTAL_API_KEY', 'VirusTotal'),
    'abuseipdb': ('ABUSEIPDB_API_KEY', 'AbuseIPDB'),
    'otx': ('OTX_API_KEY', 'AlienVault OTX'),
    'greynoise': ('GREYNOISE_API_KEY', 'GreyNoise'),
    'urlscan': ('URLSCAN_API_KEY', 'URLScan.io'),
    'ipinfo': ('IPINFO_API_KEY', 'IPInfo.io'),
}


def load_config():
    """Load API keys from config file and environment (env takes precedence)."""
    if CONFIG_PATH.exists():
        cfg = configparser.ConfigParser()
        cfg.read(CONFIG_PATH)
        if 'api_keys' in cfg:
            for key, (attr, _) in API_KEY_FIELDS.items():
                val = cfg['api_keys'].get(key, '')
                if val:
                    setattr(Config, attr, val)
    # Env always wins
    Config.load_from_env()


def save_config(keys: dict):
    """Persist API keys to config file. Never logs key values."""
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    cfg = configparser.ConfigParser()
    cfg['api_keys'] = {}
    for field_id, (attr, _) in API_KEY_FIELDS.items():
        val = keys.get(field_id, '').strip()
        # Basic key format check — alphanumeric + common punctuation, no shell chars
        if val and not re.match(r'^[A-Za-z0-9\-_.:+/=]{8,256}$', val):
            raise ValueError(f"Invalid key format for {field_id}")
        cfg['api_keys'][field_id] = val
        if val:
            setattr(Config, attr, val)
        else:
            setattr(Config, attr, '')
    with open(CONFIG_PATH, 'w') as f:
        cfg.write(f)
    logger.info("API keys configuration saved")


def get_provider_status() -> list:
    """Return provider config status for settings page (no key values)."""
    load_config()
    statuses = []
    for field_id, (attr, label) in API_KEY_FIELDS.items():
        val = getattr(Config, attr, '')
        statuses.append({
            'id': field_id,
            'label': label,
            'configured': bool(val),
        })
    return statuses


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/settings', methods=['GET', 'POST'])
def settings():
    if request.method == 'POST':
        try:
            keys = {k: request.form.get(k, '') for k in API_KEY_FIELDS}
            save_config(keys)
            return jsonify({'success': True, 'message': 'API keys saved successfully.'})
        except ValueError as e:
            return jsonify({'success': False, 'message': str(e)}), 400
        except Exception as e:
            logger.exception("Error saving config")
            return jsonify({'success': False, 'message': 'Failed to save configuration.'}), 500

    provider_status = get_provider_status()
    return render_template('settings.html', providers=provider_status, api_fields=API_KEY_FIELDS)


@app.route('/api/analyze', methods=['POST'])
def analyze():
    """Main IOC analysis endpoint."""
    try:
        data = request.get_json(force=True, silent=True)
        if not data:
            return jsonify({'error': 'Invalid request body'}), 400

        raw_ioc = data.get('ioc', '')
        ok, result = validate_ioc(str(raw_ioc))
        if not ok:
            return jsonify({'error': result}), 400

        clean_ioc = result  # validate_ioc returns the cleaned IOC on success

        # Reload config on each request to pick up any recent saves
        load_config()

        toolkit = SOCToolkit()
        report = toolkit.lookup(clean_ioc)

        # Serialize safely
        response = {
            'ioc': report.ioc,
            'ioc_type': report.ioc_type.value,
            'timestamp': report.timestamp,
            'overall_threat_level': report.overall_threat_level.value,
            'summary': report.summary,
            'results': [],
        }

        for r in sorted(report.results, key=lambda x: _threat_sort_key(x.threat_level), reverse=True):
            entry = {
                'source': r.source,
                'found': r.found,
                'threat_level': r.threat_level.value,
                'response_time': round(r.response_time, 2),
                'data': sanitize_output(r.data),
                'error': None,
            }
            # Only expose error type, not full stack trace
            if r.error:
                if 'API key' in str(r.error):
                    entry['error'] = 'not_configured'
                elif 'Timeout' in str(r.error) or 'timed out' in str(r.error).lower():
                    entry['error'] = 'timeout'
                else:
                    entry['error'] = 'provider_error'
            response['results'].append(entry)

        return jsonify(response)

    except Exception as e:
        logger.exception("Analysis error")
        return jsonify({'error': 'Analysis failed. Please try again.'}), 500


@app.route('/api/detect', methods=['POST'])
def detect_type():
    """Detect IOC type for UI auto-detection."""
    try:
        data = request.get_json(force=True, silent=True) or {}
        raw = str(data.get('ioc', ''))[:MAX_IOC_LENGTH]
        refanged = IOCDetector.refang(raw.strip())
        detected = IOCDetector.detect(refanged)
        return jsonify({'type': detected.value})
    except Exception:
        return jsonify({'type': 'unknown'})


@app.route('/api/providers', methods=['GET'])
def providers():
    """Return provider status (configured/not). Never returns key values."""
    load_config()
    toolkit = SOCToolkit()
    status = toolkit.get_provider_status()
    # Scrub any key info
    safe = {name: {
        'enabled': info.get('enabled'),
        'requires_api_key': info.get('requires_api_key'),
        'configured': info.get('has_api_key'),
        'supported_types': info.get('supported_types', []),
    } for name, info in status.items()}
    return jsonify(safe)


def _threat_sort_key(level: ThreatLevel) -> int:
    order = {
        ThreatLevel.CRITICAL: 5,
        ThreatLevel.HIGH: 4,
        ThreatLevel.MEDIUM: 3,
        ThreatLevel.LOW: 2,
        ThreatLevel.CLEAN: 1,
        ThreatLevel.UNKNOWN: 0,
    }
    return order.get(level, 0)


# ─── Error Handlers ───────────────────────────────────────────────────────────

@app.errorhandler(404)
def not_found(e):
    return render_template('index.html'), 404


@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({'error': 'Method not allowed'}), 405


@app.errorhandler(500)
def server_error(e):
    return jsonify({'error': 'Internal server error'}), 500


# ─── Entry Point ──────────────────────────────────────────────────────────────

if __name__ == '__main__':
    load_config()
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('DEBUG', 'false').lower() == 'true'
    logger.info(f"SOC Toolkit Web starting on port {port}")
    app.run(host='0.0.0.0', port=port, debug=debug)

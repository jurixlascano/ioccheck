<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SOC Toolkit — Settings</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=DM+Sans:wght@300;400;500;600&display=swap" rel="stylesheet" />
  <link rel="stylesheet" href="/static/css/main.css" />
</head>
<body>
  <div class="grid-bg" aria-hidden="true"></div>
  <div class="scanline" aria-hidden="true"></div>

  <header class="header">
    <div class="header-inner">
      <div class="logo">
        <span class="logo-bracket">[</span>
        <span class="logo-text">SOC</span>
        <span class="logo-sub">TOOLKIT</span>
        <span class="logo-bracket">]</span>
        <span class="logo-version">v2.1</span>
      </div>
      <nav class="nav">
        <a href="/" class="nav-item">ANALYZE</a>
        <span class="nav-item active">SETTINGS</span>
      </nav>
    </div>
  </header>

  <main class="main">
    <section class="settings-panel">
      <div class="panel-label">// API KEY CONFIGURATION</div>
      <p class="settings-desc">
        Keys are stored in <code>config/keys.ini</code> on the server and are never exposed in API responses.
        All premium providers below require API keys; free providers work without configuration.
      </p>

      <form id="settingsForm" novalidate>
        <div class="settings-grid">
          {% for field_id, (attr, label) in api_fields.items() %}
          {% set prov = providers | selectattr('id', 'equalto', field_id) | first %}
          <div class="key-card {% if prov.configured %}configured{% endif %}" id="card-{{ field_id }}">
            <div class="key-card-header">
              <div class="key-card-name">{{ label }}</div>
              <div class="key-status-badge {% if prov.configured %}ok{% else %}missing{% endif %}">
                {% if prov.configured %}CONFIGURED{% else %}NOT SET{% endif %}
              </div>
            </div>
            <div class="key-input-row">
              <input
                type="password"
                class="key-input"
                name="{{ field_id }}"
                id="key-{{ field_id }}"
                placeholder="Enter {{ label }} API key..."
                autocomplete="off"
                maxlength="256"
              />
              <button type="button" class="toggle-vis-btn" data-target="key-{{ field_id }}" title="Show/hide">👁</button>
            </div>
            <div class="key-card-footer">
              {% if field_id == 'virustotal' %}
                <a href="https://www.virustotal.com/gui/join-us" target="_blank" rel="noopener noreferrer" class="key-link">Get free key ↗</a>
              {% elif field_id == 'abuseipdb' %}
                <a href="https://www.abuseipdb.com/register" target="_blank" rel="noopener noreferrer" class="key-link">Get free key ↗</a>
              {% elif field_id == 'otx' %}
                <a href="https://otx.alienvault.com" target="_blank" rel="noopener noreferrer" class="key-link">Get free key ↗</a>
              {% elif field_id == 'greynoise' %}
                <a href="https://viz.greynoise.io/signup" target="_blank" rel="noopener noreferrer" class="key-link">Get free key ↗</a>
              {% elif field_id == 'urlscan' %}
                <a href="https://urlscan.io/user/signup" target="_blank" rel="noopener noreferrer" class="key-link">Get free key ↗</a>
              {% elif field_id == 'ipinfo' %}
                <a href="https://ipinfo.io/signup" target="_blank" rel="noopener noreferrer" class="key-link">Get free key ↗</a>
              {% endif %}
              <span class="key-note">Leave blank to skip this provider</span>
            </div>
          </div>
          {% endfor %}
        </div>

        <div class="settings-actions">
          <button type="submit" class="save-btn">SAVE CONFIGURATION</button>
          <a href="/" class="cancel-btn">CANCEL</a>
        </div>

        <div class="save-feedback" id="saveFeedback" role="alert"></div>
      </form>

      <div class="free-providers-section">
        <div class="panel-label">// FREE PROVIDERS (NO KEY REQUIRED)</div>
        <div class="free-provider-list">
          <div class="free-pill">Shodan InternetDB</div>
          <div class="free-pill">IP-API GeoIP</div>
          <div class="free-pill">GreyNoise Community</div>
          <div class="free-pill">StopForumSpam</div>
          <div class="free-pill">DNSBL</div>
          <div class="free-pill">Emerging Threats</div>
          <div class="free-pill">CINS Army</div>
          <div class="free-pill">Blocklist.de</div>
          <div class="free-pill">Feodo Tracker</div>
          <div class="free-pill">SSL Blacklist</div>
          <div class="free-pill">Tor Exit Nodes</div>
          <div class="free-pill">Spamhaus DROP</div>
          <div class="free-pill">Binary Defense</div>
          <div class="free-pill">GreenSnow</div>
          <div class="free-pill">IPsum L3</div>
          <div class="free-pill">DShield</div>
          <div class="free-pill">URLhaus</div>
          <div class="free-pill">MalwareBazaar</div>
          <div class="free-pill">PhishingDB</div>
          <div class="free-pill">OpenPhish</div>
          <div class="free-pill">CIRCL Hashlookup</div>
          <div class="free-pill">ThreatFox</div>
        </div>
      </div>
    </section>
  </main>

  <footer class="footer">
    <span>SOC TOOLKIT WEB</span>
    <span class="footer-sep">|</span>
    <span>CONFIGURATION</span>
  </footer>

  <script>
    // Toggle password visibility
    document.querySelectorAll('.toggle-vis-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const input = document.getElementById(btn.dataset.target);
        input.type = input.type === 'password' ? 'text' : 'password';
      });
    });

    // Settings form submission
    document.getElementById('settingsForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const form = e.target;
      const saveBtn = form.querySelector('.save-btn');
      const feedback = document.getElementById('saveFeedback');
      const data = {};
      new FormData(form).forEach((v, k) => data[k] = v);

      saveBtn.disabled = true;
      saveBtn.textContent = 'SAVING...';
      feedback.className = 'save-feedback';
      feedback.textContent = '';

      try {
        const res = await fetch('/settings', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams(data),
        });
        const json = await res.json();
        feedback.textContent = json.message;
        feedback.className = 'save-feedback ' + (json.success ? 'success' : 'error');
        if (json.success) {
          // Refresh to update badge states
          setTimeout(() => location.reload(), 1200);
        }
      } catch (err) {
        feedback.textContent = 'Network error. Please try again.';
        feedback.className = 'save-feedback error';
      } finally {
        saveBtn.disabled = false;
        saveBtn.textContent = 'SAVE CONFIGURATION';
      }
    });
  </script>
</body>
</html>

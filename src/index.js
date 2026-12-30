const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS
    }
  });
}

function htmlResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS
    }
  });
}

function base64UrlEncode(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function randomBase64Url(byteLen) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

async function generatePkceBundle(byteLen = 32) {
  const clamped = Math.max(32, Math.min(96, Number(byteLen) || 32));
  const code_verifier = randomBase64Url(clamped);
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(code_verifier));
  const code_challenge = base64UrlEncode(new Uint8Array(digest));
  const state = randomBase64Url(24);
  const nonce = randomBase64Url(24);
  return {
    code_verifier,
    code_challenge,
    code_challenge_method: 'S256',
    state,
    nonce,
    entropy_bits: clamped * 8
  };
}

function auditOAuthUrl(rawInput) {
  const trimmed = String(rawInput || '').trim();
  if (!trimmed) {
    return { error: 'Authorization URL is required.' };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch (_) {
    return { error: 'Invalid URL format. Provide a full http(s):// authorization URL.' };
  }

  const params = {};
  for (const [k, v] of parsed.searchParams.entries()) {
    params[k] = v;
  }

  const findings = [];
  const add = (severity, code, title, detail, remediation) => {
    findings.push({ severity, code, title, detail, remediation });
  };

  // 1. Authorization endpoint transport
  if (parsed.protocol !== 'https:') {
    add('CRITICAL', 'AUTH_INSECURE_TRANSPORT', 'Authorization endpoint is not HTTPS',
      'Using ' + parsed.protocol + ' exposes tokens, authorization codes, and user credentials to network interception.',
      'Serve the authorization endpoint exclusively over TLS (https://).');
  } else {
    add('PASS', 'AUTH_HTTPS', 'HTTPS authorization endpoint',
      'Authorization endpoint uses HTTPS transport.', 'None required.');
  }

  // 2. response_type (RFC 9700)
  const rt = (params.response_type || '').trim();
  const rtTokens = rt ? rt.split(/\s+/) : [];
  if (!rt) {
    add('HIGH', 'MISSING_RESPONSE_TYPE', 'Missing response_type parameter',
      'OAuth 2.0 requires response_type (typically code).',
      'Set response_type=code.');
  } else if (rtTokens.includes('token')) {
    add('CRITICAL', 'IMPLICIT_GRANT_DEPRECATED', 'Deprecated Implicit Grant (token) detected',
      'RFC 9700 deprecates response_type containing "token" because access tokens leak via browser history, Referer headers, and open redirectors.',
      'Migrate to Authorization Code flow (response_type=code) with PKCE (S256).');
  } else if (rt === 'code') {
    add('PASS', 'AUTH_CODE_FLOW', 'Authorization Code flow enabled',
      'response_type=code aligns with RFC 9700.', 'None required.');
  } else {
    add('MEDIUM', 'HYBRID_RESPONSE_TYPE', 'Non-standard or hybrid response_type: ' + rt,
      'Hybrid flows increase attack surface compared to pure Authorization Code + PKCE.',
      'Prefer response_type=code unless OIDC hybrid flow is strictly required.');
  }

  // 3. PKCE
  const challenge = params.code_challenge || '';
  const method = params.code_challenge_method || '';
  if (!challenge) {
    add('HIGH', 'MISSING_PKCE', 'Missing PKCE code_challenge',
      'Without PKCE, intercepted authorization codes can be replayed by malicious apps or attackers (RFC 9700).',
      'Generate a high-entropy code_verifier and send code_challenge with code_challenge_method=S256.');
  } else if (method !== 'S256') {
    add('MEDIUM', 'WEAK_PKCE_METHOD', 'PKCE method is not S256 (found: ' + (method || 'none/plain') + ')',
      'Plain PKCE does not protect against eavesdroppers who can observe the authorization request.',
      'Set code_challenge_method=S256 and compute BASE64URL(SHA256(code_verifier)).');
  } else if (!/^[A-Za-z0-9_-]{43}$/.test(challenge)) {
    add('MEDIUM', 'MALFORMED_PKCE_CHALLENGE', 'PKCE S256 code_challenge length/format mismatch',
      'A valid SHA-256 base64url digest is exactly 43 URL-safe characters without padding.',
      'Ensure SHA-256 digest is base64url-encoded with padding stripped.');
  } else {
    add('PASS', 'PKCE_S256_VALID', 'Valid PKCE S256 challenge',
      '43-character base64url S256 code_challenge detected.', 'None required.');
  }

  // 4. CSRF state
  const state = params.state || '';
  if (!state) {
    add('HIGH', 'MISSING_STATE', 'Missing CSRF state parameter',
      'Without an unguessable state token bound to the user session, attackers can mount login CSRF attacks.',
      'Include a cryptographically random state parameter (>= 128 bits of entropy).');
  } else if (state.length < 16) {
    add('MEDIUM', 'WEAK_STATE_LENGTH', 'Short state parameter (' + state.length + ' chars)',
      'Short or predictable state values are vulnerable to brute-force or guessing.',
      'Use at least 24 random base64url characters (>= 144 bits).');
  } else {
    add('PASS', 'STATE_PRESENT', 'CSRF state parameter present',
      'State length is ' + state.length + ' characters.', 'Verify strict server-side constant-time comparison on callback.');
  }

  // 5. redirect_uri
  const redir = params.redirect_uri || '';
  if (!redir) {
    add('MEDIUM', 'MISSING_REDIRECT_URI', 'Missing redirect_uri parameter',
      'Explicitly sending redirect_uri helps prevent redirect mismatches across multi-client configurations.',
      'Include an exact, pre-registered redirect_uri.');
  } else {
    try {
      const rUrl = new URL(redir);
      const isLocal = rUrl.hostname === 'localhost' || rUrl.hostname === '127.0.0.1' || rUrl.hostname === '[::1]';
      if (rUrl.protocol !== 'https:' && !isLocal) {
        add('CRITICAL', 'INSECURE_REDIRECT_URI', 'Non-HTTPS redirect_uri (' + rUrl.protocol + ')',
          'Authorization codes sent over plaintext HTTP can be intercepted in transit.',
          'Use https:// for all non-loopback redirect URIs.');
      } else if (rUrl.hash) {
        add('HIGH', 'REDIRECT_URI_FRAGMENT', 'redirect_uri contains a URL fragment (#)',
          'RFC 6749 forbids fragments in redirect_uri.',
          'Remove the #fragment component from redirect_uri.');
      } else if (rUrl.pathname.includes('..') || rUrl.username || rUrl.password) {
        add('HIGH', 'REDIRECT_URI_TRAVERSAL', 'Suspicious path traversal or userinfo in redirect_uri',
          'Path traversal (..) or embedded credentials (@) are common open-redirect bypass vectors.',
          'Normalize and strictly exact-match redirect_uri on the authorization server.');
      } else if (rUrl.search) {
        add('LOW', 'REDIRECT_URI_QUERY', 'redirect_uri contains query parameters',
          'Dynamic query parameters in redirect_uri weaken exact-match validation.',
          'Pass dynamic state via the state parameter instead of redirect_uri query params.');
      } else {
        add('PASS', 'REDIRECT_URI_CLEAN', 'Clean HTTPS/loopback redirect_uri',
          'redirect_uri uses ' + rUrl.protocol + '//' + rUrl.host + rUrl.pathname + '.', 'Enforce exact string matching on the server.');
      }
    } catch (_) {
      add('CRITICAL', 'INVALID_REDIRECT_URI', 'Malformed redirect_uri',
        'redirect_uri could not be parsed as an absolute URI.',
        'Provide a valid absolute URI.');
    }
  }

  // 6. OIDC nonce check
  const scopeList = (params.scope || '').trim().split(/\s+/).filter(Boolean);
  if (scopeList.includes('openid')) {
    if (!params.nonce) {
      add('MEDIUM', 'MISSING_OIDC_NONCE', 'OIDC scope without nonce parameter',
        'When requesting an ID Token (scope includes openid), nonce mitigates token replay attacks.',
        'Add a random nonce bound to the client session and verify the nonce claim in the ID Token.');
    } else {
      add('PASS', 'OIDC_NONCE_PRESENT', 'OIDC nonce present',
        'Nonce parameter is set for openid scope.', 'Verify nonce claim inside the returned JWT ID Token.');
    }
  }

  // 7. Scope hygiene
  const riskyScopes = scopeList.filter((s) => /^(admin|\*|all|write|root|offline_access)$/i.test(s) || s.includes('*'));
  if (riskyScopes.length > 0) {
    add('LOW', 'BROAD_SCOPES', 'High-privilege or wildcard scopes requested: ' + riskyScopes.join(', '),
      'Requesting broad or offline scopes increases blast radius if a token is compromised.',
      'Apply least privilege and request elevated scopes incrementally.');
  }

  // 8. client_id presence
  if (!params.client_id) {
    add('HIGH', 'MISSING_CLIENT_ID', 'Missing client_id parameter',
      'client_id is required by OAuth 2.0 to identify the relying party.',
      'Include your registered client_id.');
  }

  const weights = { CRITICAL: 30, HIGH: 18, MEDIUM: 10, LOW: 4, PASS: 0 };
  let score = 100;
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, PASS: 0 };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    score -= weights[f.severity] || 0;
  }
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    endpoint: parsed.origin + parsed.pathname,
    protocol: parsed.protocol,
    score,
    grade,
    counts,
    params,
    scopes: scopeList,
    findings
  };
}

const HTML = `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>OAuth Lens — RFC 9700 &amp; PKCE Auditor</title>
  <style>
    :root {
      --bg: #0b1020;
      --surface: #131a2e;
      --surface-2: #1a233d;
      --border: #283457;
      --text: #e8eefc;
      --muted: #98a6c9;
      --accent: #38bdf8;
      --accent-2: #818cf8;
      --pass: #22c55e;
      --low: #38bdf8;
      --med: #f59e0b;
      --high: #f97316;
      --crit: #ef4444;
    }
    [data-theme="light"] {
      --bg: #f4f7fc;
      --surface: #ffffff;
      --surface-2: #eef3fb;
      --border: #d5dfef;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0284c7;
      --accent-2: #4f46e5;
      --pass: #15803d;
      --low: #0369a1;
      --med: #b45309;
      --high: #c2410c;
      --crit: #b91c1c;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      max-width: 100%;
      overflow-x: hidden;
      background: var(--bg);
      color: var(--text);
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      line-height: 1.5;
    }
    .wrap {
      max-width: 1040px;
      margin: 0 auto;
      padding: 16px;
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 18px;
      padding-bottom: 14px;
      border-bottom: 1px solid var(--border);
    }
    .brand h1 {
      margin: 0;
      font-size: 1.35rem;
      letter-spacing: -0.02em;
    }
    .brand p {
      margin: 2px 0 0;
      font-size: 0.88rem;
      color: var(--muted);
    }
    .btn {
      appearance: none;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      padding: 8px 13px;
      border-radius: 8px;
      font-size: 0.88rem;
      font-weight: 600;
      cursor: pointer;
      transition: transform 0.08s ease, border-color 0.15s ease;
    }
    .btn:hover { border-color: var(--accent); }
    .btn:active { transform: translateY(1px); }
    .btn-primary {
      background: linear-gradient(135deg, var(--accent), var(--accent-2));
      border-color: transparent;
      color: #ffffff;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      margin-bottom: 16px;
    }
    .card h2 {
      margin: 0 0 10px;
      font-size: 1.05rem;
    }
    textarea {
      width: 100%;
      min-height: 104px;
      padding: 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.84rem;
      resize: vertical;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-top: 10px;
      align-items: center;
    }
    .grid-2 {
      display: grid;
      grid-template-columns: 1fr;
      gap: 16px;
    }
    @media (min-width: 780px) {
      .grid-2 { grid-template-columns: 1.2fr 0.8fr; }
    }
    .score-box {
      display: flex;
      align-items: center;
      gap: 14px;
      flex-wrap: wrap;
      padding: 12px;
      border-radius: 10px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      margin-bottom: 12px;
    }
    .grade {
      width: 54px;
      height: 54px;
      border-radius: 12px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 1.6rem;
      font-weight: 800;
      color: #fff;
      flex-shrink: 0;
    }
    .grade-A { background: var(--pass); }
    .grade-B { background: var(--low); }
    .grade-C { background: var(--med); }
    .grade-D { background: var(--high); }
    .grade-F { background: var(--crit); }
    .pill {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 700;
      letter-spacing: 0.03em;
      text-transform: uppercase;
      color: #fff;
    }
    .sev-CRITICAL { background: var(--crit); }
    .sev-HIGH { background: var(--high); }
    .sev-MEDIUM { background: var(--med); }
    .sev-LOW { background: var(--low); }
    .sev-PASS { background: var(--pass); }
    .finding {
      border: 1px solid var(--border);
      background: var(--surface-2);
      border-radius: 8px;
      padding: 10px 12px;
      margin-bottom: 8px;
    }
    .finding-head {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      margin-bottom: 4px;
    }
    .finding p {
      margin: 4px 0 0;
      font-size: 0.85rem;
      color: var(--muted);
      overflow-wrap: anywhere;
    }
    .kv-list {
      display: grid;
      gap: 8px;
    }
    .kv {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 10px;
    }
    .kv-k {
      font-size: 0.75rem;
      color: var(--muted);
      font-weight: 700;
      text-transform: uppercase;
    }
    .kv-v {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.8rem;
      word-break: break-all;
      overflow-wrap: anywhere;
      margin-top: 2px;
    }
    .status-msg {
      font-size: 0.85rem;
      color: var(--muted);
      margin-left: auto;
    }
    .error-banner {
      background: rgba(239, 68, 68, 0.14);
      border: 1px solid var(--crit);
      color: var(--text);
      padding: 10px 12px;
      border-radius: 8px;
      font-size: 0.88rem;
      margin-bottom: 10px;
      display: none;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>OAuth Lens</h1>
        <p>RFC 9700 Authorization URL Auditor &amp; WebCrypto S256 PKCE Generator</p>
      </div>
      <button id="themeBtn" class="btn" type="button">Toggle Theme</button>
    </header>

    <section class="card">
      <h2>1. Inspect OAuth 2.0 / OIDC Authorization URL</h2>
      <textarea id="urlInput" spellcheck="false" aria-label="OAuth Authorization URL"></textarea>
      <div class="row">
        <button id="auditBtn" class="btn btn-primary" type="button">Audit URL</button>
        <button id="presetGood" class="btn" type="button">Preset: Hardened PKCE</button>
        <button id="presetBad" class="btn" type="button">Preset: Vulnerable Implicit</button>
        <span id="statusMsg" class="status-msg">Ready</span>
      </div>
    </section>

    <div id="errBox" class="error-banner" role="alert"></div>

    <div class="grid-2">
      <section class="card">
        <h2>Security Audit Findings</h2>
        <div id="scoreArea"></div>
        <div id="findingsArea"></div>
      </section>

      <div>
        <section class="card">
          <h2>2. WebCrypto PKCE &amp; State Generator</h2>
          <p style="margin:0 0 10px;font-size:0.84rem;color:var(--muted);">Generate fresh RFC 7636 S256 PKCE verifier/challenge, CSRF state, and OIDC nonce on the edge.</p>
          <div class="row" style="margin-top:0;margin-bottom:10px;">
            <button id="genPkceBtn" class="btn btn-primary" type="button">Generate PKCE Bundle</button>
            <button id="injectBtn" class="btn" type="button">Inject into URL &amp; Audit</button>
          </div>
          <div id="pkceArea" class="kv-list"></div>
        </section>

        <section class="card">
          <h2>Parsed Parameters</h2>
          <div id="paramsArea" class="kv-list"></div>
        </section>
      </div>
    </div>
  </div>

  <script>
    (function () {
      var PRESET_GOOD = 'https://auth.example.com/oauth2/authorize?response_type=code&client_id=web_app_01&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid%20profile%20email&state=9f8e7d6c5b4a3210fedcba9876543210&nonce=a1b2c3d4e5f60718293a4b5c6d7e8f90&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256';
      var PRESET_BAD = 'http://legacy.example.com/authorize?response_type=token&client_id=old_spa&redirect_uri=http%3A%2F%2Fapp.example.com%2F..%2Fcb%23frag&scope=openid%20admin%20offline_access';

      var urlInput = document.getElementById('urlInput');
      var statusMsg = document.getElementById('statusMsg');
      var errBox = document.getElementById('errBox');
      var scoreArea = document.getElementById('scoreArea');
      var findingsArea = document.getElementById('findingsArea');
      var paramsArea = document.getElementById('paramsArea');
      var pkceArea = document.getElementById('pkceArea');
      var lastPkce = null;

      function esc(str) {
        return String(str == null ? '' : str)
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;');
      }

      function showError(msg) {
        if (!msg) {
          errBox.style.display = 'none';
          errBox.textContent = '';
          return;
        }
        errBox.style.display = 'block';
        errBox.textContent = msg;
      }

      function renderAudit(data) {
        scoreArea.innerHTML =
          '<div class="score-box">' +
            '<div class="grade grade-' + esc(data.grade) + '">' + esc(data.grade) + '</div>' +
            '<div>' +
              '<div style="font-weight:700;font-size:1.05rem;">Score: ' + esc(data.score) + ' / 100</div>' +
              '<div style="font-size:0.82rem;color:var(--muted);word-break:break-all;">' + esc(data.endpoint) + '</div>' +
              '<div style="font-size:0.78rem;color:var(--muted);margin-top:4px;">' +
                'Critical: ' + esc(data.counts.CRITICAL) + ' | High: ' + esc(data.counts.HIGH) +
                ' | Med: ' + esc(data.counts.MEDIUM) + ' | Low: ' + esc(data.counts.LOW) +
                ' | Pass: ' + esc(data.counts.PASS) +
              '</div>' +
            '</div>' +
          '</div>';

        var fHtml = '';
        for (var i = 0; i < data.findings.length; i++) {
          var f = data.findings[i];
          fHtml +=
            '<div class="finding">' +
              '<div class="finding-head">' +
                '<span class="pill sev-' + esc(f.severity) + '">' + esc(f.severity) + '</span>' +
                '<strong>' + esc(f.title) + '</strong>' +
              '</div>' +
              '<p>' + esc(f.detail) + '</p>' +
              '<p><strong>Fix:</strong> ' + esc(f.remediation) + '</p>' +
            '</div>';
        }
        findingsArea.innerHTML = fHtml;

        var pKeys = Object.keys(data.params || {});
        if (!pKeys.length) {
          paramsArea.innerHTML = '<div class="kv"><div class="kv-v">No query parameters found.</div></div>';
        } else {
          var pHtml = '';
          for (var j = 0; j < pKeys.length; j++) {
            var k = pKeys[j];
            pHtml += '<div class="kv"><div class="kv-k">' + esc(k) + '</div><div class="kv-v">' + esc(data.params[k]) + '</div></div>';
          }
          paramsArea.innerHTML = pHtml;
        }
      }

      function renderPkce(bundle) {
        lastPkce = bundle;
        var fields = [
          ['code_verifier (keep secret)', bundle.code_verifier],
          ['code_challenge (S256)', bundle.code_challenge],
          ['state (CSRF)', bundle.state],
          ['nonce (OIDC)', bundle.nonce]
        ];
        var html = '';
        for (var i = 0; i < fields.length; i++) {
          html += '<div class="kv"><div class="kv-k">' + esc(fields[i][0]) + '</div><div class="kv-v">' + esc(fields[i][1]) + '</div></div>';
        }
        pkceArea.innerHTML = html;
      }

      async function runAudit() {
        showError('');
        statusMsg.textContent = 'Auditing...';
        try {
          var res = await fetch('/api/audit', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: urlInput.value })
          });
          var data = await res.json();
          if (!res.ok || data.error) {
            showError(data.error || 'Audit failed');
            statusMsg.textContent = 'Error';
            return;
          }
          renderAudit(data);
          statusMsg.textContent = 'Audited (' + data.score + '/100)';
        } catch (err) {
          showError('Network error: ' + err.message);
          statusMsg.textContent = 'Error';
        }
      }

      async function runPkce() {
        showError('');
        try {
          var res = await fetch('/api/pkce', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ bytes: 32 })
          });
          var data = await res.json();
          renderPkce(data);
        } catch (err) {
          showError('PKCE generation failed: ' + err.message);
        }
      }

      document.getElementById('auditBtn').addEventListener('click', runAudit);
      document.getElementById('presetGood').addEventListener('click', function () {
        urlInput.value = PRESET_GOOD;
        runAudit();
      });
      document.getElementById('presetBad').addEventListener('click', function () {
        urlInput.value = PRESET_BAD;
        runAudit();
      });
      document.getElementById('genPkceBtn').addEventListener('click', runPkce);
      document.getElementById('injectBtn').addEventListener('click', async function () {
        if (!lastPkce) { await runPkce(); }
        try {
          var u = new URL(urlInput.value.trim());
          u.searchParams.set('response_type', 'code');
          u.searchParams.set('code_challenge', lastPkce.code_challenge);
          u.searchParams.set('code_challenge_method', 'S256');
          u.searchParams.set('state', lastPkce.state);
          u.searchParams.set('nonce', lastPkce.nonce);
          urlInput.value = u.toString();
          runAudit();
        } catch (_) {
          showError('Enter a valid base URL before injecting PKCE parameters.');
        }
      });

      var themeBtn = document.getElementById('themeBtn');
      var savedTheme = localStorage.getItem('oauth-lens-theme') || 'dark';
      document.documentElement.setAttribute('data-theme', savedTheme);
      themeBtn.addEventListener('click', function () {
        var cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        document.documentElement.setAttribute('data-theme', cur);
        localStorage.setItem('oauth-lens-theme', cur);
      });

      urlInput.value = PRESET_GOOD;
      runAudit();
      runPkce();
    })();
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true });
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return htmlResponse(HTML);
    }

    if (request.method === 'POST' && url.pathname === '/api/audit') {
      let body;
      try {
        body = await request.json();
      } catch (_) {
        return jsonResponse({ error: 'Invalid JSON body.' }, 400);
      }
      const result = auditOAuthUrl(body && body.url);
      if (result.error) {
        return jsonResponse(result, 400);
      }
      return jsonResponse(result, 200);
    }

    if (request.method === 'POST' && url.pathname === '/api/pkce') {
      let body = {};
      try {
        body = await request.json();
      } catch (_) {
        body = {};
      }
      const bundle = await generatePkceBundle(body && body.bytes);
      return jsonResponse(bundle, 200);
    }

    return jsonResponse({ error: 'Not found' }, 404);
  }
};
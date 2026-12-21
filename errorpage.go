package main

import (
	"html"
	"net"
	"strings"
)

// unavailablePageHTML is served for plain HTTP port 80 requests when SURFACE
// cannot resolve the destination or the origin service is unavailable. It is
// intentionally self-contained (no external assets) and bilingual EN/ES.
const unavailablePageHTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>Website unavailable · Sitio no disponible — SURFACE</title>
  <style>
    :root {
      --bg: #0b0f14;
      --card: #101720;
      --card-2: #131c27;
      --border: #1e2a38;
      --border-strong: #2a3a4d;
      --text: #e6edf3;
      --muted: #9fb0c2;
      --faint: #6f8296;
      --accent: #60a5fa;
      --ok: #22c55e;
      --ok-soft: rgba(34, 197, 94, .12);
      --ok-border: rgba(34, 197, 94, .35);
      --bad: #f97316;
      --bad-soft: rgba(249, 115, 22, .12);
      --bad-border: rgba(249, 115, 22, .4);
      --radius: 18px;
      --font: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto,
              "Helvetica Neue", Arial, sans-serif;
      --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }

    * { box-sizing: border-box; }
    html, body { min-height: 100%; }

    body {
      margin: 0;
      min-height: 100vh;
      padding: clamp(18px, 4vw, 48px) clamp(14px, 4vw, 32px);
      display: grid;
      place-items: center;
      color: var(--text);
      font-family: var(--font);
      background:
        radial-gradient(900px 520px at 50% -10%, rgba(96, 165, 250, .10), transparent 60%),
        radial-gradient(700px 420px at 85% 110%, rgba(249, 115, 22, .07), transparent 65%),
        var(--bg);
    }

    .card {
      width: min(940px, 100%);
      background: linear-gradient(180deg, rgba(19, 28, 39, .96), rgba(13, 20, 29, .96));
      border: 1px solid var(--border);
      border-radius: var(--radius);
      box-shadow: 0 24px 80px rgba(0, 0, 0, .45);
      overflow: hidden;
    }

    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
      flex-wrap: wrap;
      padding: 18px clamp(18px, 4vw, 34px);
      border-bottom: 1px solid var(--border);
      background: rgba(11, 15, 20, .55);
    }

    .brand { display: flex; align-items: center; gap: 12px; min-width: 0; }

    .brand-mark {
      width: 34px;
      height: 34px;
      flex: 0 0 auto;
      display: grid;
      place-items: center;
      border-radius: 10px;
      border: 1px solid rgba(96, 165, 250, .4);
      background: rgba(96, 165, 250, .1);
      color: var(--accent);
      font-weight: 800;
      font-size: 16px;
      letter-spacing: -.04em;
    }

    .brand-name { font-size: 13px; font-weight: 800; letter-spacing: .14em; }
    .brand-sub { margin-top: 2px; color: var(--faint); font-size: 11.5px; line-height: 1.35; }

    .pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 12px;
      border-radius: 999px;
      border: 1px solid var(--bad-border);
      background: var(--bad-soft);
      color: #fdba74;
      font-size: 12px;
      font-weight: 700;
      line-height: 1.25;
      text-align: left;
    }

    .pill-dot {
      width: 8px;
      height: 8px;
      flex: 0 0 auto;
      border-radius: 50%;
      background: var(--bad);
      box-shadow: 0 0 0 4px rgba(249, 115, 22, .14);
    }

    .hero { padding: clamp(28px, 5vw, 52px) clamp(18px, 4vw, 34px) 12px; text-align: center; }

    .hero-icon {
      width: 72px;
      height: 72px;
      margin: 0 auto 18px;
      display: grid;
      place-items: center;
      border-radius: 22px;
      border: 1px solid var(--bad-border);
      background:
        radial-gradient(circle at 35% 25%, rgba(249, 115, 22, .25), transparent 60%),
        var(--bad-soft);
      color: var(--bad);
    }

    .hero h1 { margin: 0; font-size: clamp(26px, 4.4vw, 40px); line-height: 1.14; letter-spacing: -.03em; }

    .hero h1 .es {
      display: block;
      margin-top: 8px;
      color: #cbd5e1;
      font-size: .72em;
      font-weight: 600;
      letter-spacing: -.015em;
    }

    .hero .lead {
      max-width: 660px;
      margin: 18px auto 0;
      color: var(--muted);
      font-size: clamp(14px, 1.7vw, 16px);
      line-height: 1.65;
    }

    .hero .lead .es { display: block; margin-top: 4px; color: var(--faint); }

    .route-wrap { padding: 26px clamp(18px, 4vw, 34px) 8px; }

    .route {
      display: grid;
      grid-template-columns: minmax(0, 1fr) 58px minmax(0, 1fr) 58px minmax(0, 1fr);
      align-items: stretch;
      gap: 0;
    }

    .node {
      min-width: 0;
      padding: 18px 14px;
      border: 1px solid var(--border);
      border-radius: 16px;
      background: linear-gradient(180deg, var(--card-2), var(--card));
      text-align: center;
    }

    .node.ok { border-color: var(--ok-border); }
    .node.bad {
      border-color: var(--bad-border);
      background:
        radial-gradient(circle at 50% 0%, rgba(249, 115, 22, .10), transparent 70%),
        linear-gradient(180deg, var(--card-2), var(--card));
    }

    .node-icon {
      width: 46px;
      height: 46px;
      margin: 0 auto 12px;
      display: grid;
      place-items: center;
      border-radius: 14px;
      background: rgba(255, 255, 255, .03);
      color: var(--muted);
    }

    .node.ok .node-icon { color: var(--ok); background: var(--ok-soft); }
    .node.bad .node-icon { color: var(--bad); background: var(--bad-soft); }

    .node-kicker {
      color: var(--faint);
      font-size: 10.5px;
      font-weight: 700;
      letter-spacing: .11em;
      text-transform: uppercase;
    }

    .node-title { margin: 8px 0 12px; font-size: 14px; font-weight: 750; line-height: 1.35; }

    .node-title .es {
      display: block;
      margin-top: 3px;
      color: var(--muted);
      font-size: 12.5px;
      font-weight: 500;
    }

    .badge {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      max-width: 100%;
      padding: 5px 9px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      line-height: 1.25;
    }

    .badge.ok { color: #86efac; background: var(--ok-soft); border: 1px solid var(--ok-border); }
    .badge.bad { color: #fdba74; background: var(--bad-soft); border: 1px solid var(--bad-border); }
    .badge .es { color: rgba(255, 255, 255, .62); font-weight: 500; }

    .connector { position: relative; display: flex; align-items: center; justify-content: center; }

    .connector::before {
      content: "";
      width: 100%;
      height: 2px;
      border-radius: 2px;
      background: var(--ok);
      opacity: .75;
    }

    .connector.bad::before {
      background: repeating-linear-gradient(90deg, var(--bad) 0 7px, transparent 7px 13px);
      opacity: .95;
    }

    .connector .break {
      position: absolute;
      width: 24px;
      height: 24px;
      display: grid;
      place-items: center;
      border-radius: 50%;
      border: 1px solid var(--bad-border);
      background: #1a1110;
      color: var(--bad);
      font-size: 13px;
      font-weight: 800;
      line-height: 1;
      box-shadow: 0 0 0 5px rgba(11, 15, 20, .9);
    }

    .connector .flow {
      position: absolute;
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--ok);
      box-shadow: 0 0 14px rgba(34, 197, 94, .9);
      animation: travel 2.4s ease-in-out infinite;
    }

    @keyframes travel {
      0%, 100% { transform: translateX(-18px); opacity: .35; }
      50% { transform: translateX(18px); opacity: 1; }
    }

    .details {
      margin: 22px clamp(18px, 4vw, 34px) 0;
      border: 1px solid var(--border);
      border-radius: 14px;
      overflow: hidden;
      background: rgba(11, 15, 20, .45);
    }

    .details-head {
      padding: 11px 15px;
      border-bottom: 1px solid var(--border);
      color: var(--faint);
      font-size: 11px;
      font-weight: 700;
      letter-spacing: .1em;
      text-transform: uppercase;
    }

    .details-head .es { color: var(--faint); font-weight: 500; letter-spacing: .02em; text-transform: none; }

    .detail-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }

    .detail {
      padding: 13px 15px;
      border-bottom: 1px solid var(--border);
      min-width: 0;
    }

    .detail:nth-child(odd) { border-right: 1px solid var(--border); }
    .detail:nth-last-child(-n+2) { border-bottom: 0; }

    .detail dt { margin: 0 0 4px; color: var(--faint); font-size: 11px; line-height: 1.35; }

    .detail dd {
      margin: 0;
      color: var(--text);
      font-size: 13px;
      line-height: 1.45;
      overflow-wrap: anywhere;
    }

    .detail dd .es { display: block; color: var(--muted); font-size: 12px; }
    .mono { font-family: var(--mono); font-size: 12.5px; }

    .help {
      margin: 18px clamp(18px, 4vw, 34px) 0;
      padding: 16px 18px;
      border: 1px solid var(--border);
      border-radius: 14px;
      background: rgba(11, 15, 20, .35);
    }

    .help h2 { margin: 0 0 10px; font-size: 13px; letter-spacing: .02em; }
    .help h2 .es { color: var(--muted); font-weight: 500; }

    .help ul { margin: 0; padding: 0; list-style: none; display: grid; gap: 9px; }

    .help li {
      display: grid;
      grid-template-columns: 18px minmax(0, 1fr);
      gap: 8px;
      color: var(--muted);
      font-size: 13px;
      line-height: 1.45;
    }

    .help li::before { content: "›"; color: var(--accent); font-weight: 800; }
    .help li .es { display: block; color: var(--faint); font-size: 12px; }

    .actions {
      display: flex;
      justify-content: center;
      gap: 10px;
      flex-wrap: wrap;
      padding: 22px clamp(18px, 4vw, 34px) 28px;
    }

    button {
      appearance: none;
      min-height: 44px;
      padding: 10px 18px;
      border-radius: 11px;
      border: 1px solid var(--border-strong);
      background: var(--card-2);
      color: var(--text);
      font: inherit;
      font-size: 13px;
      font-weight: 700;
      line-height: 1.25;
      cursor: pointer;
      transition: transform .15s ease, border-color .15s ease, background .15s ease;
    }

    button:hover { border-color: #3b516b; background: #172230; }
    button:active { transform: translateY(1px); }
    button:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    button .es { color: var(--muted); font-weight: 500; }

    button.primary {
      border-color: rgba(96, 165, 250, .55);
      background: linear-gradient(180deg, #2563eb, #1d4ed8);
      color: #fff;
    }

    button.primary:hover { background: linear-gradient(180deg, #3b82f6, #2563eb); }
    button.primary .es { color: rgba(255, 255, 255, .78); }

    .foot {
      padding: 13px clamp(18px, 4vw, 34px);
      border-top: 1px solid var(--border);
      color: var(--faint);
      font-size: 11px;
      text-align: center;
      background: rgba(11, 15, 20, .55);
    }

    .foot .es { color: #5f7185; }

    @media (max-width: 760px) {
      .route { grid-template-columns: minmax(0, 1fr); }

      .node {
        display: grid;
        grid-template-columns: 44px minmax(0, 1fr);
        column-gap: 12px;
        align-items: center;
        text-align: left;
        padding: 14px;
      }

      .node-icon { grid-row: 1 / span 3; width: 44px; height: 44px; margin: 0; }
      .node-kicker { align-self: end; }
      .node-title { margin: 4px 0 8px; align-self: start; }
      .badge { justify-self: start; grid-column: 2; }

      .connector { height: 34px; justify-content: flex-start; padding-left: 35px; }
      .connector::before { width: 2px; height: 100%; }
      .connector.bad::before {
        background: repeating-linear-gradient(180deg, var(--bad) 0 7px, transparent 7px 13px);
      }
      .connector .flow { animation: travel-y 2.2s ease-in-out infinite; }
      .connector .break { margin-left: 22px; }

      @keyframes travel-y {
        0%, 100% { transform: translateY(-12px); opacity: .35; }
        50% { transform: translateY(12px); opacity: 1; }
      }

      .detail-grid { grid-template-columns: minmax(0, 1fr); }
      .detail:nth-child(odd) { border-right: 0; }
      .detail:nth-last-child(-n+2) { border-bottom: 1px solid var(--border); }
      .detail:last-child { border-bottom: 0; }
      .actions { flex-direction: column; }
      .actions button { width: 100%; }
    }

    @media (prefers-reduced-motion: reduce) {
      .connector .flow { animation: none; opacity: .8; }
      button { transition: none; }
    }
  </style>
</head>
<body>
  <main class="card" aria-labelledby="main-title">
    <header class="topbar">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">S</div>
        <div>
          <div class="brand-name">SURFACE</div>
          <div class="brand-sub">Network diagnostics · Diagnóstico de red</div>
        </div>
      </div>
      <div class="pill" role="status">
        <span class="pill-dot" aria-hidden="true"></span>
        <span>
          SERVICE UNAVAILABLE
          <span style="display:block;color:#fbd0a5;font-weight:500;">SERVICIO NO DISPONIBLE</span>
        </span>
      </div>
    </header>

    <section class="hero">
      <div class="hero-icon" aria-hidden="true">
        <svg width="36" height="36" viewBox="0 0 24 24" fill="none"
             stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 3.5 21 19H3L12 3.5Z"/>
          <path d="M12 9v4.5"/>
          <path d="M12 16.5h.01"/>
        </svg>
      </div>
      <h1 id="main-title">
        This website is unavailable right now
        <span class="es" lang="es">Este sitio web no está disponible en este momento</span>
      </h1>
      <p class="lead">
        Your Internet connection and the SURFACE network are working.
        The origin service did not respond.
        <span class="es" lang="es">
          Tu conexión a Internet y la red SURFACE funcionan.
          El servicio de origen no respondió.
        </span>
      </p>
    </section>

    <section class="route-wrap" aria-label="Connection status / Estado de la conexión">
      <div class="route">
        <article class="node ok">
          <div class="node-icon" aria-hidden="true">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none"
                 stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
              <rect x="3" y="4" width="18" height="12" rx="2"/>
              <path d="M8 20h8"/>
              <path d="M12 16v4"/>
              <path d="m8.5 10 2.2 2.2 4.8-5"/>
            </svg>
          </div>
          <div class="node-kicker">Your connection</div>
          <div class="node-title">
            Internet connection is working
            <span class="es" lang="es">La conexión a Internet funciona</span>
          </div>
          <div class="badge ok">OK <span class="es" lang="es">Correcta</span></div>
        </article>

        <div class="connector ok" aria-hidden="true"><span class="flow"></span></div>

        <article class="node ok">
          <div class="node-icon" aria-hidden="true">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none"
                 stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="3"/>
              <circle cx="5" cy="5" r="2"/>
              <circle cx="19" cy="5" r="2"/>
              <circle cx="5" cy="19" r="2"/>
              <circle cx="19" cy="19" r="2"/>
              <path d="m6.7 6.7 2.8 2.8"/>
              <path d="m17.3 6.7-2.8 2.8"/>
              <path d="m6.7 17.3 2.8-2.8"/>
              <path d="m17.3 17.3-2.8-2.8"/>
            </svg>
          </div>
          <div class="node-kicker">SURFACE network</div>
          <div class="node-title">
            SURFACE network is working
            <span class="es" lang="es">La red SURFACE funciona</span>
          </div>
          <div class="badge ok">OK <span class="es" lang="es">Correcta</span></div>
        </article>

        <div class="connector bad" aria-hidden="true"><span class="break">×</span></div>

        <article class="node bad">
          <div class="node-icon" aria-hidden="true">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none"
                 stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="9"/>
              <path d="M3 12h18"/>
              <path d="M12 3a14 14 0 0 1 0 18"/>
              <path d="M12 3a14 14 0 0 0 0 18"/>
              <path d="m16 16 3 3"/>
              <path d="m19 16-3 3"/>
            </svg>
          </div>
          <div class="node-kicker">Origin website</div>
          <div class="node-title">
            Origin service is not responding
            <span class="es" lang="es">El servicio de origen no responde</span>
          </div>
          <div class="badge bad">Unavailable <span class="es" lang="es">No disponible</span></div>
        </article>
      </div>
    </section>

    <section class="details" aria-label="Connection details / Detalles de la conexión">
      <div class="details-head">Connection details <span class="es" lang="es">· Detalles de la conexión</span></div>
      <dl class="detail-grid">
        <div class="detail">
          <dt>Requested site · Sitio solicitado</dt>
          <dd class="mono" id="host-value" data-host="__HOST__">__HOST__</dd>
        </div>
        <div class="detail">
          <dt>Reason · Motivo</dt>
          <dd>
            Origin service did not respond
            <span class="es" lang="es">El servicio de origen no respondió</span>
          </dd>
        </div>
        <div class="detail">
          <dt>Error · Error</dt>
          <dd class="mono" id="error-value" data-error="__ERROR__">__ERROR__</dd>
        </div>
        <div class="detail">
          <dt>Time · Hora</dt>
          <dd id="time-value">—</dd>
        </div>
      </dl>
    </section>

    <section class="help">
      <h2>What can you do? <span class="es" lang="es">¿Qué puedes hacer?</span></h2>
      <ul>
        <li><span>Check that the address is spelled correctly.
          <span class="es" lang="es">Revisa que la dirección esté bien escrita.</span></span></li>
        <li><span>Try again in a few minutes.
          <span class="es" lang="es">Inténtalo de nuevo en unos minutos.</span></span></li>
        <li><span>If you run this service, check that it is running and registered on SURFACE.
          <span class="es" lang="es">Si administras este servicio, comprueba que esté activo y registrado en SURFACE.</span></span></li>
      </ul>
    </section>

    <div class="actions">
      <button type="button" class="primary" id="retry" data-url="__URL__">
        Try again <span class="es" lang="es">· Reintentar</span>
      </button>
      <button type="button" id="back">
        Go back <span class="es" lang="es">· Volver</span>
      </button>
    </div>

    <footer class="foot">
      SURFACE Network · Origin diagnostics
      <span class="es" lang="es"> · Diagnóstico del sitio de origen</span>
    </footer>
  </main>

  <script>
    (function () {
      var host = document.getElementById('host-value');
      var error = document.getElementById('error-value');
      var time = document.getElementById('time-value');
      var retry = document.getElementById('retry');
      var back = document.getElementById('back');

      if (host && host.dataset.host) host.textContent = host.dataset.host;
      if (error && error.dataset.error) error.textContent = error.dataset.error;
      if (time) {
        time.textContent = new Date().toLocaleString('en-GB', {
          day: '2-digit', month: 'short', year: 'numeric',
          hour: '2-digit', minute: '2-digit'
        });
      }

      retry.addEventListener('click', function () {
        var target = retry.dataset.url;
        if (target) location.href = target;
        else location.reload();
      });

      back.addEventListener('click', function () {
        if (history.length > 1) history.back();
        else location.href = 'about:blank';
      });
    })();
  </script>
</body>
</html>
`

func renderUnavailablePage(host, targetURL, errorText string) []byte {
	if strings.TrimSpace(host) == "" {
		host = "unknown"
	}
	if strings.TrimSpace(errorText) == "" {
		errorText = "502 · Origin unreachable / Origen inaccesible"
	}
	page := strings.NewReplacer(
		"__HOST__", html.EscapeString(host),
		"__URL__", html.EscapeString(targetURL),
		"__ERROR__", html.EscapeString(errorText),
	).Replace(unavailablePageHTML)
	return []byte(page)
}

func writeUnavailablePage(conn net.Conn, method, host, targetURL, errorText string) {
	body := renderUnavailablePage(host, targetURL, errorText)
	header := "HTTP/1.1 502 Bad Gateway\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n" +
		"Content-Length: " + itoa(len(body)) + "\r\n" +
		"Cache-Control: no-store\r\n" +
		"X-Content-Type-Options: nosniff\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := conn.Write([]byte(header)); err != nil {
		return
	}
	if method == "HEAD" {
		return
	}
	_, _ = conn.Write(body)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

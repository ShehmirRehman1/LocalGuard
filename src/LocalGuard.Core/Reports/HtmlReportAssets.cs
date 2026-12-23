namespace LocalGuard.Core.Reports;

/// <summary>Styles and script of the web page report. Both are inside the page, so it needs no internet.</summary>
internal static class HtmlReportAssets
{
    public const string Script = """
        (function () {
          var copyBtn = document.getElementById('copy-ai-btn');
          var copyStatus = document.getElementById('copy-status');
          var payloadEl = document.getElementById('lg-ai-brief-payload');

          function fallbackCopy(text) {
            var ta = document.createElement('textarea');
            ta.value = text;
            ta.setAttribute('readonly', '');
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            var ok = false;
            try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
            document.body.removeChild(ta);
            return ok;
          }

          if (copyBtn && payloadEl) {
            copyBtn.addEventListener('click', function () {
              var text = '';
              try { text = JSON.parse(payloadEl.textContent || '""'); } catch (e) { text = ''; }
              if (!text) return;
              var setDone = function () {
                if (copyStatus) {
                  copyStatus.textContent = 'Copied! Paste into ChatGPT, Claude, or Gemini';
                  copyStatus.classList.add('copied');
                }
                copyBtn.textContent = 'Copied AI Brief';
                setTimeout(function () { copyBtn.textContent = 'Copy AI Brief'; }, 2400);
              };
              if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(text).then(setDone, function () {
                  if (fallbackCopy(text)) setDone();
                });
              } else if (fallbackCopy(text)) {
                setDone();
              }
            });
          }

          var toggleBtn = document.getElementById('toggle-details-btn');
          if (toggleBtn) {
            var expanded = false;
            toggleBtn.addEventListener('click', function () {
              expanded = !expanded;
              var list = document.querySelectorAll('details.tech-details');
              for (var i = 0; i < list.length; i++) { list[i].open = expanded; }
              toggleBtn.textContent = expanded ? 'Collapse Technical Details' : 'Expand Technical Details';
            });
          }

          function bindFilter(inputId, tableId) {
            var input = document.getElementById(inputId);
            var table = document.getElementById(tableId);
            if (!input || !table) return;
            var rows = table.querySelectorAll('tbody tr');
            input.addEventListener('input', function () {
              var q = (input.value || '').trim().toLowerCase();
              for (var i = 0; i < rows.length; i++) {
                var txt = rows[i].getAttribute('data-filter') || '';
                rows[i].style.display = (!q || txt.indexOf(q) !== -1) ? '' : 'none';
              }
            });
          }
          bindFilter('updates-filter', 'updates-table');
          var everything = document.getElementById('everything-filter');
          if (everything) {
            everything.addEventListener('input', function () {
              var q = (everything.value || '').trim().toLowerCase();
              var rows = document.querySelectorAll('#everything tbody tr');
              for (var i = 0; i < rows.length; i++) {
                rows[i].style.display = (!q || rows[i].textContent.toLowerCase().indexOf(q) !== -1) ? '' : 'none';
              }
              var parts = document.querySelectorAll('#everything details');
              for (var k = 0; k < parts.length; k++) {
                var hit = !q || parts[k].textContent.toLowerCase().indexOf(q) !== -1;
                parts[k].style.display = hit ? '' : 'none';
                parts[k].open = !!q && hit;
              }
            });
          }
        })();
        """;

    public const string Styles = """
        :root {
          color-scheme: dark light;
          --bg: #000000;
          --sidebar: #0c0c0e;
          --card: #1c1c1e;
          --elevated: #2c2c2e;
          --border: #262629;
          --text: #f5f5f7;
          --body: #e5e5ea;
          --muted: #8e8e93;
          --accent: #0a84ff;
          --ok: #30d158;
          --warn: #ff9f0a;
          --crit: #ff453a;
          --info: #64d2ff;
          --neutral: #8e8e93;
        }
        @media (prefers-color-scheme: light) {
          :root {
            --bg: #f5f5f7;
            --sidebar: #ffffff;
            --card: #ffffff;
            --elevated: #f0f0f5;
            --border: #e5e5ea;
            --text: #1d1d1f;
            --body: #2c2c2e;
            --muted: #6e6e73;
            --accent: #0071e3;
            --ok: #1b873f;
            --warn: #b25e09;
            --crit: #c92a2a;
            --info: #0066cc;
            --neutral: #6e6e73;
          }
        }
        * { box-sizing: border-box; }
        html { scroll-behavior: smooth; }
        body {
          margin: 0;
          background: var(--bg);
          color: var(--body);
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
          font-size: 14px;
          line-height: 1.5;
          -webkit-font-smoothing: antialiased;
        }
        h1, h2, h3 { color: var(--text); margin: 0; font-weight: 600; letter-spacing: -0.015em; }
        h1 { font-size: 26px; font-weight: 700; }
        h2 { font-size: 18px; }
        h3 { font-size: 15px; margin-bottom: 8px; }
        .shell { display: flex; min-height: 100vh; }
        .toc {
          width: 236px;
          flex-shrink: 0;
          background: var(--sidebar);
          border-right: 1px solid var(--border);
          padding: 22px 14px;
          position: sticky;
          top: 0;
          height: 100vh;
          display: flex;
          flex-direction: column;
        }
        .brand { display: flex; flex-direction: column; padding: 0 10px 16px; border-bottom: 1px solid var(--border); margin-bottom: 12px; }
        .brand strong { color: var(--text); font-size: 16px; }
        .brand-sub { color: var(--muted); font-size: 12px; }
        .nav-links { display: flex; flex-direction: column; gap: 4px; flex: 1; }
        .nav-links a {
          display: flex;
          justify-content: space-between;
          align-items: center;
          color: var(--muted);
          text-decoration: none;
          padding: 8px 10px;
          border-radius: 8px;
          font-size: 13px;
          font-weight: 500;
        }
        .nav-links a:hover { background: var(--card); color: var(--text); }
        .cnt { background: var(--elevated); color: var(--body); padding: 1px 7px; border-radius: 6px; font-size: 11px; }
        .toc-footer { padding: 12px 10px 0; border-top: 1px solid var(--border); font-size: 11px; color: var(--muted); line-height: 1.5; }
        .content { flex: 1; max-width: 960px; margin: 0 auto; padding: 28px 34px 48px; }
        .section { margin-bottom: 30px; }
        .page-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; margin-bottom: 16px; flex-wrap: wrap; }
        .subtitle { margin: 4px 0 0; color: var(--muted); font-size: 13px; }
        .sec-head { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; margin-bottom: 10px; flex-wrap: wrap; }
        .hero-card {
          background: var(--card);
          border: 1px solid var(--border);
          border-radius: 14px;
          padding: 20px 22px;
          display: flex;
          align-items: center;
          gap: 18px;
          margin-bottom: 12px;
          flex-wrap: wrap;
        }
        .ring-wrap { position: relative; width: 68px; height: 68px; flex-shrink: 0; }
        .ring-score { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; font-size: 20px; font-weight: 700; color: var(--text); }
        .hero-text { flex: 1; min-width: 240px; }
        .hero-text p { margin: 4px 0 0; color: var(--muted); font-size: 13px; }
        .hero-actions { display: flex; gap: 8px; flex-wrap: wrap; }
        .btn { border-radius: 8px; padding: 8px 14px; font-size: 13px; font-weight: 600; cursor: pointer; border: 1px solid var(--border); }
        .btn-primary { background: var(--accent); color: #ffffff; border-color: var(--accent); }
        .btn-subtle { background: var(--elevated); color: var(--text); }
        .ai-banner {
          background: rgba(10, 132, 255, 0.08);
          border: 1px solid rgba(10, 132, 255, 0.3);
          border-radius: 10px;
          padding: 12px 16px;
          display: flex;
          justify-content: space-between;
          align-items: center;
          gap: 12px;
          margin-bottom: 16px;
          flex-wrap: wrap;
        }
        .ai-banner strong { color: var(--text); font-size: 13px; }
        .copy-status { font-size: 12px; color: var(--muted); font-weight: 600; }
        .copy-status.copied { color: var(--ok); }
        .kpi-strip {
          display: grid;
          grid-template-columns: repeat(4, minmax(140px, 1fr));
          border-top: 1px solid var(--border);
          border-bottom: 1px solid var(--border);
          padding: 12px 0;
        }
        .kpi-cell { padding: 4px 14px; border-right: 1px solid var(--border); }
        .kpi-cell:last-child { border-right: none; }
        .kpi-label { font-size: 12px; color: var(--muted); }
        .kpi-value { font-size: 22px; font-weight: 700; color: var(--text); margin: 2px 0; }
        .kpi-sub { font-size: 11px; color: var(--muted); }
        .card, .inset-group { background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }
        .card { padding: 16px 18px; margin-bottom: 14px; }
        .inset-row { padding: 13px 18px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }
        .inset-row:last-child { border-bottom: none; }
        .block-row { display: block; }
        .row-main { flex: 1; min-width: 240px; }
        .row-sub { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
        .row-meta { text-align: right; }
        .step-num { display: inline-flex; width: 20px; height: 20px; align-items: center; justify-content: center; border-radius: 999px; background: var(--elevated); font-size: 11px; font-weight: 700; color: var(--text); margin-right: 4px; }
        .click-path { font-size: 12px; color: var(--info); background: rgba(100, 210, 255, 0.1); border: 1px solid rgba(100, 210, 255, 0.25); padding: 3px 9px; border-radius: 6px; display: inline-block; }
        .finding-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; margin-bottom: 6px; }
        .finding-head h3 { margin-top: 6px; }
        .callout { background: var(--elevated); border-left: 2px solid var(--accent); padding: 8px 12px; border-radius: 6px; font-size: 12.5px; margin-top: 6px; }
        .exposure-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 10px; }
        .exposure-grid > div { background: var(--elevated); padding: 10px 12px; border-radius: 8px; }
        .exposure-grid strong { display: block; font-size: 18px; color: var(--text); }
        .exposure-grid span { font-size: 11.5px; color: var(--muted); }
        .toolbar-row { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 10px; flex-wrap: wrap; }
        .search-input { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 6px 10px; font-size: 13px; min-width: 240px; }
        table { width: 100%; border-collapse: collapse; font-size: 13px; }
        th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
        th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
        tr:last-child td { border-bottom: none; }
        .pill { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 600; border: 1px solid currentColor; }
        .pill-lg { padding: 4px 12px; font-size: 12.5px; }
        .tone-ok { --tone-color: var(--ok); color: var(--ok); background: rgba(48, 209, 88, 0.12); }
        .tone-warn { --tone-color: var(--warn); color: var(--warn); background: rgba(255, 159, 10, 0.12); }
        .tone-crit { --tone-color: var(--crit); color: var(--crit); background: rgba(255, 69, 58, 0.12); }
        .tone-info { --tone-color: var(--info); color: var(--info); background: rgba(100, 210, 255, 0.12); }
        .tone-neutral { --tone-color: var(--neutral); color: var(--neutral); background: rgba(142, 142, 147, 0.12); }
        .accent { color: var(--accent); font-weight: 600; }
        .muted { color: var(--muted); }
        .small { font-size: 11.5px; }
        .mono { font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; font-size: 12px; }
        details.tech-details { margin-top: 8px; }
        details.data > summary { font-size: 13px; color: var(--text); padding: 4px 0; }
        details.data details.data { margin-left: 14px; }
        .wide { overflow-x: auto; }
        .wide td { max-width: 420px; word-break: break-word; }
        table.facts th { width: 34%; text-transform: none; letter-spacing: 0; font-size: 12.5px; }
        .coverage { border-left: 3px solid var(--warn); }
        .coverage.complete { border-left-color: var(--ok); }
        ul.lines { margin: 6px 0 0; padding-left: 18px; }
        ul.lines li { margin-bottom: 4px; }
        details.tech-details summary { cursor: pointer; font-size: 12.5px; color: var(--muted); font-weight: 500; }
        pre { background: var(--bg); border: 1px solid var(--border); padding: 10px 12px; border-radius: 8px; font-size: 11.5px; white-space: pre-wrap; word-break: break-word; overflow-x: auto; margin: 8px 0 0; }
        .footer { text-align: center; color: var(--muted); font-size: 12px; padding-top: 14px; border-top: 1px solid var(--border); }
        @media (max-width: 960px) {
          .shell { flex-direction: column; }
          .toc { position: static; width: 100%; height: auto; border-right: none; border-bottom: 1px solid var(--border); }
          .nav-links { flex-direction: row; flex-wrap: wrap; }
          .kpi-strip, .exposure-grid { grid-template-columns: repeat(2, 1fr); }
        }
        @media print {
          .toc, .no-print { display: none !important; }
          .content { max-width: 100%; padding: 0; }
          details.tech-details[open] { break-inside: avoid; }
        }
        """;
}

package server

const dashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Supply Chain Gate - Audit Dashboard</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0f1117; color: #e1e1e1; }
  header { background: #1a1d2e; padding: 1rem 2rem; border-bottom: 1px solid #2d2f3e; display: flex; align-items: center; gap: 1rem; }
  header h1 { font-size: 1.25rem; font-weight: 600; color: #fff; }
  header .badge { font-size: 0.7rem; background: #3b82f6; color: #fff; padding: 0.2rem 0.5rem; border-radius: 4px; }
  .container { max-width: 1200px; margin: 0 auto; padding: 2rem; }
  .stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; margin-bottom: 2rem; }
  .stat-card { background: #1a1d2e; border-radius: 8px; padding: 1.25rem; border: 1px solid #2d2f3e; }
  .stat-card .label { font-size: 0.75rem; color: #888; text-transform: uppercase; letter-spacing: 0.05em; }
  .stat-card .value { font-size: 2rem; font-weight: 700; margin-top: 0.25rem; }
  .stat-card.approved .value { color: #22c55e; }
  .stat-card.denied .value { color: #ef4444; }
  .stat-card.total .value { color: #3b82f6; }
  .section-title { font-size: 0.875rem; font-weight: 600; color: #888; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.75rem; }
  .filters { display: flex; gap: 0.75rem; margin-bottom: 1.5rem; flex-wrap: wrap; }
  .filter-btn { padding: 0.4rem 0.9rem; border-radius: 6px; border: 1px solid #2d2f3e; background: #1a1d2e; color: #888; cursor: pointer; font-size: 0.8rem; transition: all 0.15s; }
  .filter-btn:hover, .filter-btn.active { background: #3b82f6; color: #fff; border-color: #3b82f6; }
  .decisions { display: flex; flex-direction: column; gap: 0.75rem; }
  .decision-card { background: #1a1d2e; border-radius: 8px; padding: 1rem 1.25rem; border: 1px solid #2d2f3e; border-left: 4px solid #2d2f3e; transition: border-color 0.15s; cursor: pointer; }
  .decision-card.approved { border-left-color: #22c55e; }
  .decision-card.denied { border-left-color: #ef4444; }
  .decision-card:hover { background: #1f2235; }
  .decision-header { display: flex; align-items: center; justify-content: space-between; gap: 1rem; }
  .decision-image { font-size: 0.875rem; font-family: monospace; color: #e1e1e1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 400px; }
  .decision-meta { display: flex; gap: 0.5rem; align-items: center; font-size: 0.75rem; color: #666; flex-shrink: 0; }
  .badge-env { padding: 0.15rem 0.4rem; border-radius: 4px; background: #2d2f3e; color: #aaa; }
  .badge-status { padding: 0.15rem 0.6rem; border-radius: 4px; font-weight: 600; }
  .badge-status.approved { background: #14532d; color: #22c55e; }
  .badge-status.denied { background: #450a0a; color: #ef4444; }
  .decision-reasons { margin-top: 0.5rem; font-size: 0.8rem; color: #f87171; }
  .decision-evidence { margin-top: 0.75rem; background: #0f1117; border-radius: 6px; padding: 0.75rem; font-size: 0.75rem; font-family: monospace; color: #888; display: none; }
  .decision-evidence.open { display: block; }
  .decision-id { font-size: 0.7rem; font-family: monospace; color: #444; margin-top: 0.25rem; }
  .empty { text-align: center; color: #555; padding: 3rem; font-size: 0.875rem; }
  .refresh-btn { margin-left: auto; padding: 0.4rem 0.9rem; border-radius: 6px; border: 1px solid #2d2f3e; background: #1a1d2e; color: #888; cursor: pointer; font-size: 0.8rem; }
  .refresh-btn:hover { background: #2d2f3e; color: #fff; }
  .loading { text-align: center; padding: 2rem; color: #555; }
</style>
</head>
<body>
<header>
  <h1>Supply Chain Gate</h1>
  <span class="badge">Audit Dashboard</span>
</header>
<div class="container">
  <div id="stats" class="stats">
    <div class="stat-card total"><div class="label">Total Decisions</div><div class="value" id="stat-total">—</div></div>
    <div class="stat-card approved"><div class="label">Approved</div><div class="value" id="stat-approved">—</div></div>
    <div class="stat-card denied"><div class="label">Denied</div><div class="value" id="stat-denied">—</div></div>
  </div>
  <div style="display:flex; align-items:center; margin-bottom:0.75rem;">
    <div class="section-title">Recent Decisions</div>
    <button class="refresh-btn" onclick="load()">Refresh</button>
  </div>
  <div class="filters">
    <button class="filter-btn active" onclick="setFilter(null, this)">All</button>
    <button class="filter-btn" onclick="setFilter('approved', this)">Approved</button>
    <button class="filter-btn" onclick="setFilter('denied', this)">Denied</button>
  </div>
  <div id="decisions" class="decisions"><div class="loading">Loading...</div></div>
</div>
<script>
let currentFilter = null;
function setFilter(f, btn) {
  currentFilter = f;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  load();
}
function fmt(ts) {
  const d = new Date(ts);
  return d.toLocaleString();
}
function shortImg(img) {
  const parts = img.split('@');
  if (parts.length > 1) return parts[0].split('/').slice(-2).join('/') + '@' + parts[1].slice(0,19) + '...';
  return img.split('/').slice(-2).join('/');
}
function load() {
  let url = '/v1/audit?limit=50';
  if (currentFilter === 'approved') url += '&approved=true';
  if (currentFilter === 'denied') url += '&approved=false';
  fetch(url).then(r => r.json()).then(data => {
    const s = data.stats || {};
    document.getElementById('stat-total').textContent = s.total ?? '0';
    document.getElementById('stat-approved').textContent = s.approved ?? '0';
    document.getElementById('stat-denied').textContent = s.denied ?? '0';
    const dec = data.decisions || [];
    const el = document.getElementById('decisions');
    if (!dec.length) { el.innerHTML = '<div class="empty">No decisions yet.</div>'; return; }
    el.innerHTML = dec.map(d => {
      const approved = d.approved;
      const reasons = (d.deny_reasons || []).map(r => '<div>' + escHtml(r) + '</div>').join('');
      const evidenceStr = JSON.stringify(d.evidence || {}, null, 2);
      return '<div class="decision-card ' + (approved ? 'approved' : 'denied') + '" onclick="toggleEvidence(this)">' +
        '<div class="decision-header">' +
          '<div>' +
            '<div class="decision-image">' + escHtml(shortImg(d.image_ref)) + '</div>' +
            '<div class="decision-id">' + escHtml(d.decision_id) + '</div>' +
          '</div>' +
          '<div class="decision-meta">' +
            '<span class="badge-env">' + escHtml(d.target_env) + '</span>' +
            '<span class="badge-status ' + (approved ? 'approved' : 'denied') + '">' + (approved ? 'APPROVED' : 'DENIED') + '</span>' +
            '<span>' + escHtml(fmt(d.timestamp)) + '</span>' +
          '</div>' +
        '</div>' +
        (!approved && reasons ? '<div class="decision-reasons">' + reasons + '</div>' : '') +
        '<div class="decision-evidence"><pre>' + escHtml(evidenceStr) + '</pre></div>' +
      '</div>';
    }).join('');
  }).catch(e => {
    document.getElementById('decisions').innerHTML = '<div class="empty">Error loading decisions: ' + escHtml(e.message) + '</div>';
  });
}
function toggleEvidence(card) {
  card.querySelector('.decision-evidence').classList.toggle('open');
}
function escHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
load();
setInterval(load, 30000);
</script>
</body>
</html>`

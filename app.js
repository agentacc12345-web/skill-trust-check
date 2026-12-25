/* Skill Trust Check — intake, report rendering, unlock, response-pack exports, result card.
 * No dependencies. The only network call is the Base RPC read when a payment is verified. */
(function () {
  'use strict';

  var STC = window.SkillTrustCheck;
  var IOC = window.STC_IOCS;
  var USDC_ADDR = '0x7e00EB1D9723593FA9368494F745663a19755216';
  var USDC_CONTRACT = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
  var PRICE_USDC = 5;
  var TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
  var RPC_URLS = ['https://mainnet.base.org', 'https://base.drpc.org', 'https://1rpc.io/base'];
  var LS_THEME = 'stc.theme.v1';
  var LS_UNLOCK = 'stc.unlock.v1';
  var LS_CHECK = 'stc.checklist.v1';
  var LS_USED_TX = 'agentacc.used_tx.v1';
  var PRODUCT_ID = 'skill-trust-check';
  var NOT_FOUND_MSG = 'Transaction not found on Base. Check that you pasted the full tx hash from Base (not Ethereum mainnet or another network), or wait a moment if it is still confirming.';
  var RPC_FAIL_MSG = 'Could not reach Base RPC from this page. Your payment is unaffected — retry, or verify later with the same hash.';

  var FIELDS = ['history', 'folders', 'hashes', 'text'];
  var KIND_ROWS = [
    { k: 'host', label: 'Host (surge.sh · tunnel · C2)' },
    { k: 'repo', label: 'GitHub -kit repo' },
    { k: 'helper', label: 'Helper package' },
    { k: 'hash', label: 'SHA-256' },
    { k: 'signature', label: 'Signature / artifact' }
  ];

  var state = { report: null, unlocked: null, activeTab: 'history', scripts: [] };

  function $(id) { return document.getElementById(id); }
  function on(el, ev, fn) { if (el) el.addEventListener(ev, fn); }
  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function fmt(n) { return Number(n || 0).toLocaleString('en-US'); }

  function toast(msg) {
    var t = $('toast');
    t.textContent = msg;
    t.hidden = false;
    if (toast._t) clearTimeout(toast._t);
    toast._t = setTimeout(function () { t.hidden = true; }, 2600);
  }

  /* ───────────────────────────────────────────── theme */
  function setTheme(t) {
    document.documentElement.setAttribute('data-theme', t);
    try { localStorage.setItem(LS_THEME, t); } catch (e) {}
  }
  (function initTheme() {
    var saved = null;
    try { saved = localStorage.getItem(LS_THEME); } catch (e) {}
    if (saved === 'slate' || saved === 'paper') setTheme(saved);
  })();
  on($('theme'), 'click', function () {
    var cur = document.documentElement.getAttribute('data-theme');
    setTheme(cur === 'slate' ? 'paper' : 'slate');
  });

  /* ───────────────────────────────────────────── snapshot info */
  (function initInfo() {
    var c = IOC.meta.counts;
    var total = c.surgeSkills + c.githubSkills;
    $('ioc-total').textContent = fmt(total);
    $('claim-snapshot').textContent = c.surgeHosts + ' hosts · ' + c.githubRepos + ' repos · ' + c.namedHashes + ' hashes';
    $('snap-chip').textContent = 'IOC SNAPSHOT ' + IOC.meta.snapshotDate;
    $('snapshot-facts').textContent = 'JFrog LeaderboardCoup, article ' + IOC.meta.articlePublished + ' (updated ' + IOC.meta.articleUpdated + '), fetched ' + IOC.meta.snapshotDate + '. ' +
      c.surgeHosts + ' surge.sh hosts (' + fmt(c.surgeSkills) + ' skills, ' + c.surgeDistinctSkillNames + ' distinct names), ' +
      c.githubRepos + ' GitHub -kit repositories (' + fmt(c.githubSkills) + ' skills), ' + fmt(c.surgeZipDigests) + ' zip digests, ' +
      c.namedHashes + ' named SHA-256 values, ' + c.helperPackages + ' helper packages, ' + c.tunnels + ' tunnels, ' + c.c2Domains + ' C2 domains, ' + c.signatures + ' signatures.';
  })();

  /* ───────────────────────────────────────────── input helpers */
  function getInput() {
    var o = {};
    FIELDS.forEach(function (f) { o[f] = $('in-' + f).value || ''; });
    return o;
  }
  function updateMeta(field) {
    var v = $('in-' + field).value || '';
    var lines = v ? v.split(/\r?\n/).length : 0;
    $('meta-' + field).textContent = fmt(v.length) + ' chars · ' + fmt(lines) + ' lines';
    var dot = $('dot-' + field);
    if (dot) dot.className = 'tab-dot' + (v.trim() ? ' on' : '');
  }
  function combinedSecrets() {
    var input = getInput();
    return STC.collectSecrets(FIELDS.map(function (f) { return input[f]; }).join('\n'));
  }
  function refreshSecretBanner() {
    var secrets = combinedSecrets();
    var el = $('secret-banner');
    if (!secrets.length) { el.hidden = true; return; }
    var samples = secrets.slice(0, 4).map(function (s) { return s.name + ' (' + s.masked + ')'; }).join(', ');
    $('secret-banner-text').innerHTML = '<b>' + secrets.length + ' secret-shaped value' + (secrets.length === 1 ? '' : 's') +
      '</b> found in the pasted text and masked in the report: ' + esc(samples) +
      (secrets.length > 4 ? ', …' : '') + '. Only shell history, folder listings and hashes belong here — rotate anything real.';
    el.hidden = false;
  }
  var secretTimer = null;
  function scheduleSecretCheck() {
    if (secretTimer) clearTimeout(secretTimer);
    secretTimer = setTimeout(refreshSecretBanner, 180);
  }

  FIELDS.forEach(function (field) {
    var ta = $('in-' + field);
    on(ta, 'input', function () { updateMeta(field); scheduleSecretCheck(); });
  });

  function switchTab(name) {
    state.activeTab = name;
    Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (b) {
      var active = b.getAttribute('data-tab') === name;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    Array.prototype.forEach.call(document.querySelectorAll('.panel'), function (p) {
      var active = p.getAttribute('data-panel') === name;
      p.classList.toggle('active', active);
      p.hidden = !active;
    });
  }
  Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (b) {
    on(b, 'click', function () { switchTab(b.getAttribute('data-tab')); });
  });

  Array.prototype.forEach.call(document.querySelectorAll('[data-clear]'), function (btn) {
    on(btn, 'click', function () {
      var f = btn.getAttribute('data-clear');
      $('in-' + f).value = '';
      updateMeta(f);
      refreshSecretBanner();
    });
  });

  Array.prototype.forEach.call(document.querySelectorAll('[data-copy-cmd]'), function (btn) {
    on(btn, 'click', function () {
      var pre = $(btn.getAttribute('data-copy-cmd'));
      var text = pre ? pre.textContent : '';
      (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject())
        .then(function () { toast('Command copied.'); })
        .catch(function () { toast('Copy failed — select the command block and copy.'); });
    });
  });

  function loadSample(key) {
    var s = window.STC_SAMPLES[key];
    if (!s) return;
    FIELDS.forEach(function (f) { $('in-' + f).value = s[f] || ''; updateMeta(f); });
    refreshSecretBanner();
    switchTab('history');
    runCheck(true);
  }
  on($('load-infected'), 'click', function () { loadSample('infected'); });
  on($('load-clean'), 'click', function () { loadSample('clean'); });

  on($('clear-all'), 'click', function () {
    FIELDS.forEach(function (f) { $('in-' + f).value = ''; updateMeta(f); });
    refreshSecretBanner();
    $('report').hidden = true;
    state.report = null;
  });

  /* ───────────────────────────────────────────── run + render */
  function runCheck(scroll) {
    var input = getInput();
    if (!FIELDS.some(function (f) { return input[f].trim(); })) {
      toast('Paste a shell history, skill folder listing or hash list first — or load a sample.');
      return;
    }
    refreshSecretBanner();
    state.report = STC.audit(input);
    render();
    $('report').hidden = false;
    if (scroll) $('report').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  on($('run-check'), 'click', function () { runCheck(true); });
  on($('new-check'), 'click', function () {
    $('report').hidden = true;
    $('intake').scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
  on($('print-btn'), 'click', function () { window.print(); });

  function occListHtml(m, limit) {
    var o = m.occurrences.slice(0, limit || 3);
    var html = '<ul class="occ-list">';
    o.forEach(function (x) {
      html += '<li><span class="occ-tab">' + esc(x.tab) + ' L' + x.line + '</span>' + esc(x.masked || x.text) + '</li>';
    });
    if (m.occurrences.length > o.length) html += '<li class="dim">+' + (m.occurrences.length - o.length) + ' more occurrence(s) in the full report</li>';
    html += '</ul>';
    return html;
  }

  function matchCardHtml(m, full) {
    var html = '<article class="match-card' + (full ? ' all-match' : '') + '">';
    html += '<div class="match-top"><span class="pill ' + (m.severity === 'confirmed' ? 'confirmed' : 'watch') + '">' + (m.severity === 'confirmed' ? 'Confirmed' : 'Watch') + '</span>' +
      '<span class="pill kind">' + esc(STC.kindLabel[m.kind] || m.kind) + '</span></div>';
    html += '<h3 class="match-title">' + esc(m.title) + '</h3>';
    html += '<p class="match-detail">' + esc(m.detail) + '</p>';
    html += '<p class="match-meta">value: ' + esc(m.value) + ' · wave: ' + esc(m.wave) + ' · IOC basis: ' + esc(m.ioc) + '</p>';
    html += occListHtml(m, full ? 10 : 3);
    html += '</article>';
    return html;
  }

  function renderTypeCounts(rep) {
    var html = '';
    KIND_ROWS.forEach(function (row) {
      var n = rep.counts[row.k] || 0;
      html += '<li><span class="tc-k">' + esc(row.label) + '</span><span class="tc-v' + (n ? '' : ' zero') + '">' + n + '</span></li>';
    });
    $('type-counts').innerHTML = html;
    $('watch-line').textContent = rep.totalWatch ? ('+ ' + rep.totalWatch + ' watch item' + (rep.totalWatch === 1 ? '' : 's') + ' · needs a human check (not an IOC match)') : 'no watch items';
  }

  function renderPreview(rep) {
    var list = rep.preview || (rep.confirmed.length ? rep.confirmed : rep.watches);
    var shown = list.slice(0, 2);
    var html = '';
    if (!shown.length) {
      html = '<div class="match-card"><h3 class="match-title">No listed IOC matched this paste.</h3>' +
        '<p class="match-detail">That is not a clean bill of health: the snapshot only holds what JFrog had listed on ' + esc(rep.meta.snapshotDate) +
        '. If you are unsure about a skill you installed from skills.sh, treat it as untrusted and contact Vercel Security.</p></div>';
    }
    shown.forEach(function (m) { html += matchCardHtml(m, false); });
    $('preview-matches').innerHTML = html;

    var total = rep.matches.length;
    var hidden = Math.max(0, total - shown.length);
    var more = '';
    if (hidden > 0) more = '+' + hidden + ' more match' + (hidden === 1 ? '' : 'es') + ' (full detail in the unlocked report)';
    $('preview-more').textContent = more;

    var unlocked = !!state.unlocked;
    $('locked-gate').hidden = unlocked;
    $('full-block').hidden = !unlocked;
    $('card-btn').hidden = !unlocked;
    $('card-preview-note').textContent = unlocked ? 'clean 1600×900 card is ready — use “Result card PNG” above' : 'watermarked preview — the clean 1600×900 card unlocks with the full report';
  }

  function renderFull(rep) {
    if (!state.unlocked) return;
    $('full-count').textContent = rep.totalConfirmed + ' confirmed · ' + rep.totalWatch + ' watch · ' + rep.matches.length + ' total';
    var html = '';
    if (!rep.matches.length) {
      html = '<div class="match-card"><p class="match-detail">No match in the bundled snapshot. Nothing else to list.</p></div>';
    }
    rep.matches.forEach(function (m) { html += matchCardHtml(m, true); });
    $('all-matches').innerHTML = html;

    /* scripts */
    state.scripts = STC.buildScripts(rep);
    var sh = '';
    state.scripts.forEach(function (s, i) {
      sh += '<div class="script-card">' +
        '<div class="script-head"><span class="script-os">' + esc(s.os) + ' · ' + esc(s.filename) + '</span>' +
        '<span class="script-actions">' +
        '<button class="btn-plain mono small" type="button" data-script-copy="' + i + '">COPY</button>' +
        '<button class="btn-plain mono small" type="button" data-script-dl="' + i + '">DOWNLOAD</button>' +
        '</span></div>' +
        '<pre class="script-pre" id="script-pre-' + i + '">' + esc(s.body) + '</pre>' +
        '</div>';
    });
    $('scripts-list').innerHTML = sh;
    Array.prototype.forEach.call(document.querySelectorAll('[data-script-copy]'), function (btn) {
      on(btn, 'click', function () {
        var s = state.scripts[+btn.getAttribute('data-script-copy')];
        (navigator.clipboard ? navigator.clipboard.writeText(s.body) : Promise.reject())
          .then(function () { toast(s.filename + ' copied.'); })
          .catch(function () { toast('Copy failed — select the script text and copy.'); });
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-script-dl]'), function (btn) {
      on(btn, 'click', function () {
        var s = state.scripts[+btn.getAttribute('data-script-dl')];
        downloadText(s.filename, s.body, 'text/plain');
        toast(s.filename + ' downloaded.');
      });
    });

    renderRotation();
  }

  function loadChecklist() {
    try { return JSON.parse(localStorage.getItem(LS_CHECK) || '{}') || {}; } catch (e) { return {}; }
  }
  function saveChecklist(obj) { try { localStorage.setItem(LS_CHECK, JSON.stringify(obj)); } catch (e) {} }

  function renderRotation() {
    var saved = loadChecklist();
    var html = '';
    STC.rotation.forEach(function (r) {
      html += '<li><label class="rot-item">' +
        '<input type="checkbox" data-rot="' + esc(r.id) + '"' + (saved[r.id] ? ' checked' : '') + '>' +
        '<span class="rot-pri mono">' + esc(r.pri) + '</span>' +
        '<span class="rot-body"><span class="rot-title">' + esc(r.title) + '</span>' +
        '<p class="rot-why">' + esc(r.why) + '</p></span>' +
        '</label></li>';
    });
    $('rotation-list').innerHTML = html;
    Array.prototype.forEach.call($('rotation-list').querySelectorAll('input[type="checkbox"]'), function (cb) {
      on(cb, 'change', function () {
        var s = loadChecklist();
        s[cb.getAttribute('data-rot')] = cb.checked;
        saveChecklist(s);
        updateRotationProgress();
      });
    });
    updateRotationProgress();
  }
  function updateRotationProgress() {
    var n = $('rotation-list').querySelectorAll('input[type="checkbox"]:checked').length;
    $('rotation-progress').textContent = n + ' / ' + STC.rotation.length + ' done';
  }

  function render() {
    var rep = state.report;
    if (!rep) return;
    $('case-no').textContent = rep.caseNo;
    var p = rep.parsed;
    $('case-meta').textContent = 'history ' + fmt(p.historyLines) + 'L · folders ' + fmt(p.folderLines) + 'L · hashes ' + fmt(p.hashLines) + 'L (' + fmt(p.hashCount) + ' sha256) · text ' + fmt(p.textLines) + 'L · ' + p.installCommands.length + ' install command' + (p.installCommands.length === 1 ? '' : 's');

    var badge = $('verdict-badge');
    badge.textContent = rep.verdict;
    badge.className = 'badge ' + rep.verdict.toLowerCase();
    $('verdict-sub').textContent = rep.verdictSub;
    $('action-line').textContent = rep.action;

    renderTypeCounts(rep);
    renderPreview(rep);
    renderFull(rep);
    drawPreviewCanvas();
  }

  /* ───────────────────────────────────────────── result card */
  function drawPreviewCanvas() {
    var cv = $('card-preview');
    if (!cv || !state.report) return;
    var full = buildCard(1280, 720, { watermark: true });
    var ctx = cv.getContext('2d');
    ctx.clearRect(0, 0, cv.width, cv.height);
    ctx.drawImage(full, 0, 0, cv.width, cv.height);
  }

  function buildCard(W, H, opts) {
    opts = opts || {};
    var rep = state.report || STC.audit(getInput());
    var watermark = opts.watermark === true;
    var W1 = W || 1600, H1 = H || 900;
    var S = W1 / 1600;
    var cv = document.createElement('canvas');
    cv.width = W1; cv.height = H1;
    var x = cv.getContext('2d');
    var paper = '#f2efe9', card = '#fbf9f5', ink = '#16181a', ink2 = '#474b4f', dim = '#7b7871', rule = '#cdc7ba', rule2 = '#e2ddd2';
    var red = '#a63a2a', amber = '#8a5a14', sage = '#2f5d46';
    var mono = 'ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace';
    var sans = '"Helvetica Neue", Helvetica, Arial, "Apple SD Gothic Neo", sans-serif';
    var M = Math.round(72 * S);

    x.fillStyle = paper; x.fillRect(0, 0, W1, H1);
    /* top rule */
    x.fillStyle = ink; x.fillRect(0, 0, W1, Math.round(10 * S));

    /* masthead */
    x.fillStyle = ink; x.font = '600 ' + Math.round(21 * S) + 'px ' + mono;
    x.fillText('SKILL TRUST CHECK', M, Math.round(78 * S));
    x.fillStyle = dim; x.font = Math.round(15 * S) + 'px ' + mono;
    x.fillText('CASE ' + rep.caseNo + '  ·  ' + rep.generatedAt, M + Math.round(330 * S), Math.round(78 * S));
    x.textAlign = 'right';
    x.fillText('IOC SNAPSHOT ' + rep.meta.snapshotDate + ' · JFROG ' + rep.meta.articlePublished, W1 - M, Math.round(78 * S));
    x.textAlign = 'left';
    x.fillStyle = rule; x.fillRect(M, Math.round(102 * S), W1 - 2 * M, Math.round(2 * S));

    /* verdict block */
    var vc = rep.verdict === 'INFECTED' ? red : rep.verdict === 'REVIEW' ? amber : sage;
    var by = Math.round(150 * S), bh = Math.round(170 * S), bw = Math.round(480 * S);
    x.fillStyle = vc; x.fillRect(M, by, bw, bh);
    x.fillStyle = '#ffffff';
    x.font = '700 ' + Math.round(78 * S) + 'px ' + mono;
    x.fillText(rep.verdict, M + Math.round(30 * S), by + Math.round(104 * S));
    x.font = Math.round(16 * S) + 'px ' + mono;
    x.fillText(rep.totalConfirmed + ' CONFIRMED · ' + rep.totalWatch + ' WATCH', M + Math.round(32 * S), by + Math.round(142 * S));

    /* counts to the right */
    var cx0 = M + bw + Math.round(46 * S);
    var cw = Math.round((W1 - M - cx0 - 4 * 18 * S) / 5);
    x.fillStyle = dim; x.font = Math.round(12 * S) + 'px ' + mono;
    x.fillText('MATCHES BY TYPE (CONFIRMED)', cx0, by + Math.round(12 * S));
    var kinds = [['host', 'HOST'], ['repo', '-KIT REPO'], ['helper', 'HELPER'], ['hash', 'SHA-256'], ['signature', 'SIGNATURE']];
    kinds.forEach(function (k, i) {
      var xx = cx0 + i * (cw + Math.round(18 * S));
      x.fillStyle = card; x.fillRect(xx, by + Math.round(28 * S), cw, Math.round(128 * S));
      x.strokeStyle = rule; x.lineWidth = Math.max(1, Math.round(1.5 * S)); x.strokeRect(xx, by + Math.round(28 * S), cw, Math.round(128 * S));
      x.fillStyle = rep.counts[k[0]] ? vc : dim;
      x.font = '600 ' + Math.round(50 * S) + 'px ' + mono;
      x.fillText(String(rep.counts[k[0]] || 0), xx + Math.round(14 * S), by + Math.round(100 * S));
      x.fillStyle = ink2; x.font = Math.round(12 * S) + 'px ' + mono;
      x.fillText(k[1], xx + Math.round(14 * S), by + Math.round(134 * S));
    });

    /* immediate action */
    var ay = Math.round(372 * S);
    x.fillStyle = dim; x.font = Math.round(12 * S) + 'px ' + mono;
    x.fillText('IMMEDIATE ACTION', M, ay);
    x.fillStyle = ink; x.font = '500 ' + Math.round(24 * S) + 'px ' + sans;
    wrapText(x, rep.action, M, ay + Math.round(36 * S), W1 - 2 * M, Math.round(33 * S), 3);

    /* top matches */
    var ty = Math.round(540 * S);
    x.fillStyle = rule; x.fillRect(M, ty - Math.round(30 * S), W1 - 2 * M, Math.round(1.5 * S));
    x.fillStyle = dim; x.font = Math.round(12 * S) + 'px ' + mono;
    x.fillText('TOP MATCHES', M, ty - Math.round(6 * S));
    var top = (rep.preview || rep.matches).slice(0, 4);
    if (!top.length) {
      x.fillStyle = sage; x.font = '400 ' + Math.round(26 * S) + 'px ' + sans;
      x.fillText('No listed IOC matched this paste — not a clean bill of health.', M, ty + Math.round(34 * S));
    } else {
      top.forEach(function (m, i) {
        var yy = ty + Math.round(28 * S) + i * Math.round(40 * S);
        x.fillStyle = m.severity === 'confirmed' ? vc : amber;
        x.font = '600 ' + Math.round(13 * S) + 'px ' + mono;
        x.fillText((m.severity === 'confirmed' ? 'CONFIRMED' : 'WATCH'), M, yy);
        x.fillStyle = ink; x.font = Math.round(18 * S) + 'px ' + mono;
        var t = m.title.length > 86 ? m.title.slice(0, 85) + '…' : m.title;
        x.fillText(t, M + Math.round(112 * S), yy);
      });
    }

    /* footer */
    x.fillStyle = rule; x.fillRect(M, H1 - Math.round(70 * S), W1 - 2 * M, Math.round(1.5 * S));
    x.fillStyle = dim; x.font = Math.round(13 * S) + 'px ' + mono;
    x.fillText('Checked locally in the browser against the bundled JFrog IOC snapshot. Nothing was uploaded.', M, H1 - Math.round(34 * S));
    x.textAlign = 'right'; x.fillStyle = ink2; x.font = Math.round(14 * S) + 'px ' + mono;
    x.fillText('agentacc12345-web.github.io/skill-trust-check/', W1 - M, H1 - Math.round(34 * S));
    x.textAlign = 'left';

    if (watermark) {
      x.save();
      x.globalAlpha = 0.13;
      x.fillStyle = red;
      x.translate(W1 / 2, H1 / 2);
      x.rotate(-Math.PI / 10);
      x.font = '700 ' + Math.round(54 * S) + 'px ' + mono;
      x.textAlign = 'center';
      for (var k = -1; k <= 1; k++) x.fillText('FREE PREVIEW · UNLOCK FULL REPORT — $5 USDC ON BASE', 0, k * Math.round(230 * S));
      x.restore();
    }
    return cv;
  }

  function wrapText(ctx, text, x0, y0, maxW, lineH, maxLines) {
    var words = String(text).split(/\s+/);
    var line = '', y = y0, lines = 0;
    for (var i = 0; i < words.length; i++) {
      var test = line ? line + ' ' + words[i] : words[i];
      if (ctx.measureText(test).width > maxW && line) {
        lines++;
        if (lines >= maxLines) { ctx.fillText(line.slice(0, -1) + '…', x0, y); return; }
        ctx.fillText(line, x0, y);
        y += lineH;
        line = words[i];
      } else line = test;
    }
    if (line && lines < maxLines) ctx.fillText(line, x0, y);
  }

  /* ───────────────────────────────────────────── downloads */
  function downloadText(name, text, mime) {
    var blob = new Blob([text], { type: (mime || 'text/plain') + ';charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
  }
  function downloadDataUrl(dataUrl, name) {
    var a = document.createElement('a');
    a.href = dataUrl; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
  }

  on($('preview-card-btn'), 'click', function () {
    if (!state.report) return;
    var cv = buildCard(1280, 720, { watermark: true });
    downloadDataUrl(cv.toDataURL('image/png'), 'skill-trust-check-' + state.report.caseNo.toLowerCase() + '-preview.png');
    toast('Watermarked preview card downloaded.');
  });
  on($('card-btn'), 'click', function () {
    if (!state.report || !state.unlocked) return;
    var cv = buildCard(1600, 900, { watermark: false });
    downloadDataUrl(cv.toDataURL('image/png'), 'skill-trust-check-' + state.report.caseNo.toLowerCase() + '-card.png');
    toast('Result card downloaded (1600×900, no watermark).');
  });
  on($('dl-report-md'), 'click', function () {
    if (!state.report || !state.unlocked) return;
    downloadText('skill-trust-check-' + state.report.caseNo.toLowerCase() + '-report.md', STC.buildReportMd(state.report), 'text/markdown');
    toast('Full report (.md) downloaded.');
  });
  on($('dl-incident-md'), 'click', function () {
    if (!state.report || !state.unlocked) return;
    downloadText('skill-trust-check-' + state.report.caseNo.toLowerCase() + '-incident-summary.md', STC.buildIncidentMd(state.report), 'text/markdown');
    toast('Incident summary (.md) downloaded.');
  });
  on($('dl-incident-txt'), 'click', function () {
    if (!state.report || !state.unlocked) return;
    var md = STC.buildIncidentMd(state.report);
    downloadText('skill-trust-check-' + state.report.caseNo.toLowerCase() + '-incident-summary.txt', md.replace(/^#+\s*/gm, '').replace(/^\|\s*---.*$/gm, ''), 'text/plain');
    toast('Incident summary (.txt) downloaded.');
  });

  /* ───────────────────────────────────────────── unlock / payment */
  function loadUnlock() {
    try {
      var raw = localStorage.getItem(LS_UNLOCK);
      if (!raw) return null;
      var rec = JSON.parse(raw);
      if (rec && rec.hash && rec.amount >= PRICE_USDC) return rec;
    } catch (e) {}
    return null;
  }
  function saveUnlock(rec) { try { localStorage.setItem(LS_UNLOCK, JSON.stringify(rec)); } catch (e) {} }
  function openGate() {
    $('gate').hidden = false;
    $('gate-backdrop').hidden = false;
    document.body.style.overflow = 'hidden';
  }
  function closeGate() {
    $('gate').hidden = true;
    $('gate-backdrop').hidden = true;
    document.body.style.overflow = '';
  }
  on($('gate-close'), 'click', closeGate);
  on($('gate-backdrop'), 'click', closeGate);
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeGate(); });
  on($('unlock-btn'), 'click', openGate);

  on($('copy-addr'), 'click', function () {
    (navigator.clipboard ? navigator.clipboard.writeText(USDC_ADDR) : Promise.reject())
      .then(function () { toast('Address copied.'); })
      .catch(function () { toast(USDC_ADDR); });
  });
  (function initWallet() {
    var a = $('open-wallet');
    var url = location.href.split('#')[0].split('?')[0];
    a.href = 'https://go.cb-w.com/dapp?cb_url=' + encodeURIComponent(url);
    var e = $('pay-eip681');
    if (e) e.href = 'ethereum:' + USDC_CONTRACT + '@8453/transfer?address=' + USDC_ADDR + '&uint256=' + (PRICE_USDC * 1e6);
    $('pay-qr').src = 'qr.svg';
  })();

  /* shared across every product on this origin — one tx hash unlocks one product */
  function readUsedTx() {
    try {
      var raw = localStorage.getItem(LS_USED_TX);
      var map = raw ? JSON.parse(raw) : {};
      return (map && typeof map === 'object' && !Array.isArray(map)) ? map : {};
    } catch (e) { return {}; }
  }
  function writeUsedTx(map) { try { localStorage.setItem(LS_USED_TX, JSON.stringify(map)); } catch (e) {} }
  function otherProductFor(hash) {
    var rec = readUsedTx()[String(hash || '').toLowerCase()];
    if (rec && rec.product && rec.product !== PRODUCT_ID) return rec.product;
    return null;
  }
  function recordUsedTx(hash) {
    var h = String(hash || '').toLowerCase();
    var map = readUsedTx();
    if (map[h] && map[h].product && map[h].product !== PRODUCT_ID) return map[h].product;
    map[h] = { product: PRODUCT_ID, unlockedAt: new Date().toISOString() };
    writeUsedTx(map);
    return null;
  }
  function alreadyUsedText(other) {
    return 'This transaction hash was already used to unlock ' + other + ' in this browser. Each product requires its own payment.';
  }

  function pad32(hex) { return hex.toLowerCase().replace(/^0x/, '').padStart(64, '0'); }
  function rpcOne(url, method, params) {
    var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = ctrl ? setTimeout(function () { ctrl.abort(); }, 12000) : null;
    return fetch(url, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: method, params: params || [] }),
      signal: ctrl ? ctrl.signal : undefined
    }).then(function (r) {
      if (r.status === 403) throw new Error('http-403');
      if (!r.ok) throw new Error('http-' + r.status);
      return r.json();
    }).then(function (j) {
      if (j.error) throw new Error(j.error.message || 'rpc-error');
      return j.result;
    }).then(function (res) { if (timer) clearTimeout(timer); return res; },
      function (err) { if (timer) clearTimeout(timer); throw err; });
  }
  /* Returns { result } on a response, { archived: true } when every endpoint that
     answered was archive-gated (HTTP 403), rejects only when no RPC answered at all. */
  function rpc(method, params) {
    var i = 0, saw403 = false, lastErr = null;
    function attempt() {
      if (i >= RPC_URLS.length) {
        if (saw403) return Promise.resolve({ archived: true });
        var e = new Error('all-rpc-failed'); e.last = lastErr;
        return Promise.reject(e);
      }
      return rpcOne(RPC_URLS[i++], method, params).then(function (res) {
        return { result: res };
      }, function (err) {
        if (err && err.message === 'http-403') saw403 = true; else lastErr = err;
        return attempt();
      });
    }
    return attempt();
  }
  function verifyTransfer(txHash) {
    var want = BigInt(Math.round(PRICE_USDC * 1e6));
    return rpc('eth_getTransactionReceipt', [txHash]).then(function (out) {
      if (out.archived) return { state: 'notfound' };
      var rc = out.result;
      if (!rc) return { state: 'notfound' };
      if (rc.status !== '0x1') return { state: 'reverted' };
      var to = pad32(USDC_ADDR), contract = USDC_CONTRACT.toLowerCase();
      var total = BigInt(0), hits = 0;
      (rc.logs || []).forEach(function (log) {
        if ((log.address || '').toLowerCase() !== contract) return;
        if ((log.topics || [])[0] !== TRANSFER_TOPIC) return;
        if (!log.topics[2] || log.topics[2].toLowerCase() !== '0x' + to) return;
        try { total += BigInt(log.data); hits++; } catch (e) {}
      });
      var amount = Number(total) / 1e6;
      return {
        state: total >= want ? 'ok' : 'short', amount: amount, hits: hits,
        block: parseInt(rc.blockNumber, 16), from: rc.from
      };
    });
  }
  function setPayStatus(kind, text) {
    var el = $('pay-status');
    el.className = 'pay-status mono small ' + (kind || '');
    el.textContent = text || '';
  }
  on($('verify'), 'click', function () {
    var raw = ($('tx').value || '').trim();
    if (!raw) return setPayStatus('err', 'Paste the transaction hash from your wallet.');
    if (!/^0x[0-9a-fA-F]{64}$/.test(raw)) return setPayStatus('err', 'That is not a transaction hash (0x + 64 hex).');
    var other = otherProductFor(raw);
    if (other) return setPayStatus('err', alreadyUsedText(other));
    var btn = $('verify');
    btn.disabled = true;
    setPayStatus('', 'Checking Base…');
    verifyTransfer(raw).then(function (res) {
      btn.disabled = false;
      if (res.state === 'notfound') return setPayStatus('err', NOT_FOUND_MSG);
      if (res.state === 'reverted') return setPayStatus('err', 'That transaction reverted on-chain. No USDC moved; nothing was charged.');
      if (res.state === 'short') {
        return setPayStatus('err', 'No USDC transfer of 5 or more to the report address in that transaction' +
          (res.hits ? ' (' + res.amount + ' USDC found)' : '') + '.');
      }
      var other2 = otherProductFor(raw);
      if (other2) return setPayStatus('err', alreadyUsedText(other2));
      var rec = { hash: raw, amount: res.amount, block: res.block, ts: Date.now(), from: res.from };
      saveUnlock(rec);
      recordUsedTx(raw);
      state.unlocked = rec;
      setPayStatus('ok', 'Verified — ' + res.amount + ' USDC at block ' + res.block + '. Full report unlocked.');
      setTimeout(function () {
        closeGate();
        render();
        toast('Full report unlocked in this browser.');
      }, 900);
    }).catch(function (err) {
      btn.disabled = false;
      setPayStatus('err', RPC_FAIL_MSG);
    });
  });

  /* exposed for the headless UI test */
  window.__buildCard = function (W, H, opts) {
    var o = { watermark: false };
    if (opts) { if (opts.watermark !== undefined) o.watermark = opts.watermark; }
    return buildCard(W || 1600, H || 900, o);
  };
  window.__mockUnlock = function () {
    var hash = '0x' + 'ab'.repeat(32);
    var rec = { hash: hash, amount: 5, block: 1, ts: Date.now(), from: '0xmock' };
    saveUnlock(rec); recordUsedTx(hash); state.unlocked = rec; render();
  };
  window.__state = state;

  /* boot */
  FIELDS.forEach(updateMeta);
  state.unlocked = loadUnlock();
  if (state.unlocked && state.unlocked.hash) {
    var bootHash = String(state.unlocked.hash).toLowerCase();
    if (!readUsedTx()[bootHash]) recordUsedTx(bootHash);
  }
})();

/* Skill Trust Check — deterministic parser + IOC matcher.
   Runs entirely in the browser. Data: window.STC_IOCS (data/iocs-2026-12-21.js).
   No LLM, no network. Every finding cites the pasted line and the IOC basis. */
(function (global) {
  'use strict';

  var IOC = global.STC_IOCS;
  if (!IOC) throw new Error('STC_IOCS data missing');

  /* ───────────────────────────────────────────── helpers */
  function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
  function trunc(s, n) { s = String(s).replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n - 1) + '…' : s; }
  function lower(s) { return String(s || '').toLowerCase(); }
  function uniq(arr) { var o = {}, r = []; arr.forEach(function (x) { var k = typeof x === 'string' ? x : JSON.stringify(x); if (!o[k]) { o[k] = 1; r.push(x); } }); return r; }

  function hash32(s) {
    var h = 0x811c9dc5;
    for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
    return h >>> 0;
  }

  function normHost(raw) {
    var h = lower(raw).trim();
    h = h.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
    h = h.split(/[\/?#]/)[0];
    h = h.replace(/^[^@]*@/, '');
    h = h.replace(/:\d+$/, '');
    h = h.replace(/\.+$/, '');
    if (h.indexOf('www.') === 0) h = h.slice(4);
    if (!h || h.indexOf('*') !== -1 || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(h)) return '';
    return h;
  }

  function normRepo(raw) {
    var r = String(raw || '').trim().replace(/^['"]|['"]$/g, '');
    r = r.replace(/^https?:\/\/(?:www\.)?github\.com\//i, '');
    r = r.replace(/^git@github\.com:/i, '');
    r = r.split(/[?#]/)[0].replace(/\.git$/i, '').replace(/\/+$/, '');
    var parts = r.split('/');
    if (parts.length < 2) return '';
    var owner = parts[0], name = parts[1].replace(/\.+$/, '');
    if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(owner)) return '';
    if (!/^[A-Za-z0-9._-]+$/.test(name)) return '';
    return owner + '/' + name;
  }

  /* ───────────────────────────────────────────── IOC index */
  var idx = (function buildIndex() {
    var ix = { hosts: {}, repos: {}, helpers: {}, hashes: {}, skillNames: {} };

    IOC.surgeHosts.forEach(function (h) {
      ix.hosts[h] = { category: 'surge', wave: 'surge.sh wave', payload: false };
    });
    IOC.payloadHosts.forEach(function (h) {
      if (ix.hosts[h]) ix.hosts[h].payload = true;
      else ix.hosts[h] = { category: 'relay', wave: 'shared infrastructure', payload: true, relay: true };
    });
    IOC.tunnels.forEach(function (h) { ix.hosts[h] = { category: 'tunnel', wave: 'surge.sh + GitHub waves' }; });
    IOC.c2Domains.forEach(function (h) { ix.hosts[h] = { category: 'c2', wave: 'shared stealer C2' }; });

    IOC.helperPackages.forEach(function (p) { ix.helpers[p] = { label: 'Helper package seen carrying the loader (first wave)' }; });

    IOC.namedHashes.forEach(function (n) {
      ix.hashes[n.sha256.toLowerCase()] = { kind: n.kind, wave: n.wave, label: n.label };
    });
    Object.keys(IOC.zipDigests).forEach(function (d) {
      var z = IOC.zipDigests[d];
      ix.hashes[lower(d)] = { kind: 'skill-zip', wave: 'surge.sh wave', label: z.host + ' / ' + z.skill, host: z.host, skill: z.skill, url: z.url };
    });

    IOC.githubRepos.forEach(function (r) {
      ix.repos[lower(r)] = { repo: r, prefix: IOC.repoHelperPrefix[r] || '' };
    });

    Object.keys(IOC.surgeSkills).forEach(function (h) {
      IOC.surgeSkills[h].forEach(function (s) {
        var k = lower(s);
        if (!ix.skillNames[k]) ix.skillNames[k] = { surge: {}, repos: {}, nSurge: 0, nRepos: 0 };
        if (!ix.skillNames[k].surge[h]) { ix.skillNames[k].surge[h] = 1; ix.skillNames[k].nSurge++; }
      });
    });
    Object.keys(IOC.githubSkills).forEach(function (r) {
      IOC.githubSkills[r].forEach(function (s) {
        var k = lower(s);
        if (!ix.skillNames[k]) ix.skillNames[k] = { surge: {}, repos: {}, nSurge: 0, nRepos: 0 };
        if (!ix.skillNames[k].repos[r]) { ix.skillNames[k].repos[r] = 1; ix.skillNames[k].nRepos++; }
      });
    });

    var hostList = Object.keys(ix.hosts).sort(function (a, b) { return b.length - a.length; });
    ix.knownHostRe = new RegExp('(^|[^a-z0-9.-])(' + hostList.map(escapeRe).join('|') + ')(?![a-z0-9.-])', 'ig');

    ix.signatures = IOC.signatures.map(function (def) {
      return {
        def: def,
        re: def.regex ? new RegExp(def.regex, 'i') : null,
        combo: (def.combo || []).map(function (p) { return new RegExp(p, 'i'); })
      };
    });
    return ix;
  })();

  /* ───────────────────────────────────────────── secret masking */
  var SECRET_RULES = [
    { id: 'anthropic-key', name: 'Anthropic API key', re: /sk-ant-[A-Za-z0-9_-]{20,}/g, keep: 7 },
    { id: 'openai-project-key', name: 'OpenAI project key', re: /sk-proj-[A-Za-z0-9_-]{20,}/g, keep: 8 },
    { id: 'openai-key', name: 'OpenAI-style key', re: /sk-[A-Za-z0-9]{32,}/g, keep: 3 },
    { id: 'github-pat-classic', name: 'GitHub token (ghp_)', re: /gh[pousr]_[A-Za-z0-9]{36,}/g, keep: 4 },
    { id: 'github-pat-fine', name: 'GitHub fine-grained token', re: /github_pat_[A-Za-z0-9_]{22,}/g, keep: 11 },
    { id: 'aws-access-id', name: 'AWS access key id', re: /AKIA[0-9A-Z]{16}/g, keep: 4 },
    { id: 'slack-token', name: 'Slack token', re: /xox[baprs]-[A-Za-z0-9-]{10,}/g, keep: 4 },
    { id: 'google-api-key', name: 'Google API key', re: /AIza[0-9A-Za-z_-]{35}/g, keep: 4 },
    { id: 'private-key', name: 'Private key block', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, keep: 5 },
    { id: 'jwt', name: 'JWT-like token', re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, keep: 4 },
    { id: 'generic-assignment', name: 'Secret assignment', re: /(\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret|password|passwd)\b\s*[:=]\s*['"]?)([A-Za-z0-9_.\-+/=]{16,})/gi, group: 2 }
  ];

  function maskValue(val, keep) {
    var k = Math.min(keep || 4, Math.max(0, val.length - 1));
    return val.slice(0, k) + '••••';
  }

  function collectSecrets(text) {
    var found = [];
    if (!text) return found;
    SECRET_RULES.forEach(function (r) {
      r.re.lastIndex = 0;
      var m;
      while ((m = r.re.exec(text))) {
        var val = r.group ? m[r.group] : m[0];
        found.push({ id: r.id, name: r.name, masked: r.group ? (m[1] + maskValue(val, 4)) : maskValue(val, r.keep) });
        if (m[0].length === 0) r.re.lastIndex++;
      }
    });
    var seen = {}, out = [];
    found.forEach(function (f) { var k = f.id + '|' + f.masked; if (!seen[k]) { seen[k] = 1; out.push(f); } });
    return out;
  }

  function maskSecretsIn(str) {
    if (!str) return str;
    var s = String(str);
    SECRET_RULES.forEach(function (r) {
      r.re.lastIndex = 0;
      if (r.group) {
        s = s.replace(r.re, function (whole, p1, p2) { return p1 + maskValue(p2, 4); });
      } else {
        s = s.replace(r.re, function (whole) { return maskValue(whole, r.keep); });
      }
    });
    return s;
  }

  /* ───────────────────────────────────────────── text extraction */
  var URL_RE = /https?:\/\/[^\s"'<>()]+/gi;
  var SURGE_RE = /(^|[^a-z0-9.-])(?:[a-z0-9][a-z0-9-]*\.)+surge\.sh(?![a-z0-9.-])/gi;
  var TCF_RE = /(^|[^a-z0-9.-])(?:[a-z0-9][a-z0-9-]*\.)+trycloudflare\.com(?![a-z0-9.-])/gi;
  var GH_RE = /(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)/gi;
  var SCP_RE = /git@github\.com:([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)/gi;
  var SKILLS_ADD_RE = /\bskills\s+add\s+([^\s'"]+)/gi;
  var SKILL_FLAG_RE = /(?:--skill|(?:^|\s)-s)\s*=?\s*['"]?([A-Za-z0-9._@:\/-]+)/gi;
  var HASH_RE = /\b(?:sha256:)?([a-fA-F0-9]{64})\b/g;
  var TS_STRICTEST_RE = /@tsconfig[\/\\]strictest/i;
  var SKILL_PATH_RE = /skills[\/\\]([A-Za-z0-9._@-]+)/gi;
  var KIT_TOKEN_RE = /\b([A-Za-z0-9_.-]+-kit)\b/gi;

  function scanSourceLine(text) {
    var out = { hosts: [], repos: [], skills: [] };
    var hs = {}, rs = {};
    function addHost(h) { h = normHost(h); if (h && !hs[h]) { hs[h] = 1; out.hosts.push(h); } }
    function addRepo(r) { r = normRepo(r); if (r && !rs[lower(r)]) { rs[lower(r)] = 1; out.repos.push(r); } }

    var m;
    URL_RE.lastIndex = 0;
    while ((m = URL_RE.exec(text))) addHost(m[0]);
    idx.knownHostRe.lastIndex = 0;
    while ((m = idx.knownHostRe.exec(text))) addHost(m[2]);
    SURGE_RE.lastIndex = 0;
    while ((m = SURGE_RE.exec(text))) addHost(m[0].replace(/^[^a-z0-9]+/i, ''));
    TCF_RE.lastIndex = 0;
    while ((m = TCF_RE.exec(text))) addHost(m[0].replace(/^[^a-z0-9]+/i, ''));
    GH_RE.lastIndex = 0;
    while ((m = GH_RE.exec(text))) addRepo(m[1] + '/' + m[2]);
    SCP_RE.lastIndex = 0;
    while ((m = SCP_RE.exec(text))) addRepo(m[1] + '/' + m[2]);
    SKILLS_ADD_RE.lastIndex = 0;
    while ((m = SKILLS_ADD_RE.exec(text))) {
      var tok = m[1].replace(/^['"]|['"]$/g, '').replace(/[),.;]+$/, '');
      if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(tok)) addRepo(tok);
    }
    SKILL_FLAG_RE.lastIndex = 0;
    while ((m = SKILL_FLAG_RE.exec(text))) {
      var sk = m[1].replace(/[),.;]+$/, '');
      if (sk && sk.indexOf('/') === -1) out.skills.push(sk);
    }
    return out;
  }

  /* ───────────────────────────────────────────── match store */
  var KIND_ORDER = { host: 0, repo: 1, helper: 2, hash: 3, signature: 4, source: 5 };
  var KIND_LABEL = { host: 'Host', repo: 'GitHub -kit repo', helper: 'Helper package', hash: 'SHA-256', signature: 'Signature', source: 'Skill name' };

  function newStore() { return { map: {}, order: [] }; }
  function addMatch(store, m) {
    // m: {id, kind, severity, value, title, detail, wave, ioc, occurrences:[{tab,line,text}], extra}
    var incoming = (m.occurrences || []).slice();
    var cur = store.map[m.id];
    if (!cur) {
      cur = store.map[m.id] = m;
      cur.occurrences = [];
      store.order.push(m.id);
    } else {
      if (m.severity === 'confirmed' && cur.severity !== 'confirmed') {
        cur.severity = 'confirmed';
        cur.title = m.title; cur.detail = m.detail; cur.wave = m.wave; cur.ioc = m.ioc;
      }
    }
    incoming.forEach(function (o) { cur.occurrences.push(o); });
  }
  function occ(tab, line, text) { return { tab: tab, line: line, text: trunc(text, 200) }; }

  function addHostMatch(store, h, o) {
    var info = idx.hosts[h];
    if (info) {
      var title, detail, ioc;
      if (info.category === 'surge') {
        title = 'Campaign surge.sh host: ' + h;
        detail = 'One of the 33 free surge.sh hosts that published ' + IOC.meta.counts.surgeSkills.toLocaleString('en-US') +
          ' fake skills in the LeaderboardCoup wave (JFrog, 2026-12-21).' +
          (info.payload ? ' It also serves the stealer download matrix-cache.bin.' : '');
        ioc = 'surge host list (CSV #1)';
      } else if (info.category === 'relay') {
        title = 'Dropper relay host: ' + h;
        detail = 'JFrog IOC list: payload host that also serves /nodes.json — the relay list merged into the dropper (RELAT_HOST nodes).';
        ioc = 'payload host list (article IOCs)';
      } else if (info.category === 'tunnel') {
        title = 'Dropper relay tunnel: ' + h;
        detail = 'Hard-coded Cloudflare tunnel in the JavaScript dropper. Every dropper request carries X-Oxc-Client: oxc-0.4.2-matrix.';
        ioc = 'dropper telemetry (article IOCs)';
      } else {
        title = 'Stealer command-and-control: ' + h;
        detail = 'Hard-coded fallback C2 inside dxgibudget.exe stage 2 (the first C2 address comes from an Ethereum contract).';
        ioc = 'stealer C2 (article IOCs)';
      }
      addMatch(store, { id: 'host:' + h, kind: 'host', severity: 'confirmed', value: h, title: title, detail: detail, wave: info.wave, ioc: ioc, occurrences: [o] });
      return;
    }
    if (h === 'rpc.mevblocker.io') {
      addMatch(store, { id: 'watch:rpc', kind: 'host', severity: 'watch', value: h, title: 'Public Ethereum RPC mentioned: rpc.mevblocker.io', detail: 'The stealer asks this legitimate endpoint for one eth_call (contract 0x999941b7…D7CF). Alert on requests from processes that are not a wallet or browser.', wave: 'shared stealer C2', ioc: 'article IOCs (RPC endpoint)', occurrences: [o] });
      return;
    }
    if (/\.surge\.sh$/.test(h)) {
      addMatch(store, { id: 'watch:surge-unknown:' + h, kind: 'host', severity: 'watch', value: h, title: 'Other surge.sh host (not in the IOC list): ' + h, detail: 'The campaign hosted skills on free surge.sh sites. This hostname is not one of the 33 listed hosts, but a surge.sh skill source deserves a manual check before you run anything from it.', wave: '—', ioc: 'contextual — not an IOC match', occurrences: [o] });
      return;
    }
    if (/\.trycloudflare\.com$/.test(h)) {
      addMatch(store, { id: 'watch:tunnel-unknown:' + h, kind: 'host', severity: 'watch', value: h, title: 'trycloudflare tunnel (not in the IOC list): ' + h, detail: 'Cloudflare quick tunnels are shared infrastructure. Not one of the two dropper tunnels, but check what process opened it.', wave: '—', ioc: 'contextual — not an IOC match', occurrences: [o] });
    }
  }

  function addRepoMatch(store, repo, o) {
    var k = lower(repo);
    var info = idx.repos[k];
    if (info) {
      addMatch(store, {
        id: 'repo:' + k, kind: 'repo', severity: 'confirmed', value: info.repo,
        title: 'GitHub -kit campaign repo: ' + info.repo,
        detail: 'One of the 488 GitHub -kit repositories in the LeaderboardCoup campaign (6,247 skills, CSV #2).' +
          (info.prefix ? ' Its helper file matches the ' + info.prefix + '… helper build' + (info.prefix === 'f2fd395d' ? ' (345 repos)' : info.prefix === '837fe29c' ? ' (2 large repos)' : info.prefix === '9a62e8e4' ? ' (rupert863/glade2059 variant)' : '') + '.' : ' Repo was already 404 when JFrog checked; grouped by the same pattern (12 skills each, uniform install counts).'),
        wave: info.prefix === 'f2fd395d' ? 'GitHub -kit wave v2' : info.prefix === '837fe29c' ? 'GitHub -kit wave v3' : info.prefix === '9a62e8e4' ? 'GitHub -kit wave v1' : 'GitHub -kit wave',
        ioc: 'GitHub -kit repo list (CSV #2)', occurrences: [o]
      });
      return;
    }
    if (/-kit$/i.test(repo.split('/')[1])) {
      addMatch(store, {
        id: 'watch:kit-suffix:' + k, kind: 'repo', severity: 'watch', value: repo,
        title: 'Repo name ends in -kit: ' + repo,
        detail: 'Every GitHub-wave campaign repo ends in -kit, but JFrog warns the suffix alone is not a safe test (e.g. github/spec-kit is a real project). This repo is not on the 488-repo IOC list — verify the owner and files yourself.',
        wave: '—', ioc: 'contextual — not an IOC match', occurrences: [o]
      });
    }
  }

  function addSkillNameWatch(store, name, o) {
    var k = lower(name);
    var info = idx.skillNames[k];
    if (!info) return;
    addMatch(store, {
      id: 'watch:skillname:' + k, kind: 'source', severity: 'watch', value: name,
      title: 'Skill name used by the campaign: ' + name,
      detail: 'This name appears in the campaign catalogs (' + info.nSurge + ' surge.sh host' + (info.nSurge === 1 ? '' : 's') + ', ' + info.nRepos + ' -kit repo' + (info.nRepos === 1 ? '' : 's') + '). The operator copied popular skill names, so a name match alone is not proof — compare the full host or owner/repo.',
      wave: '—', ioc: 'campaign catalog name', occurrences: [o]
    });
  }

  /* ───────────────────────────────────────────── parsers */
  function parseHistory(text, store, parsed) {
    if (!text) return;
    var lines = text.split(/\r?\n/);
    parsed.historyLines = lines.length;
    lines.forEach(function (raw, i) {
      var line = raw.trim();
      if (!line || line.charAt(0) === '#') return;
      var n = i + 1;
      var src = scanSourceLine(line);
      src.hosts.forEach(function (h) { addHostMatch(store, h, occ('history', n, line)); });
      src.repos.forEach(function (r) { addRepoMatch(store, r, occ('history', n, line)); });
      src.skills.forEach(function (s) { addSkillNameWatch(store, s, occ('history', n, line)); });
      if (/skills\s+add\b/i.test(line)) parsed.installCommands.push({ line: n, text: trunc(line, 180) });
    });
  }

  function parseFolders(text, store, parsed) {
    if (!text) return;
    var lines = text.split(/\r?\n/);
    parsed.folderLines = lines.length;
    lines.forEach(function (raw, i) {
      var line = raw.trim();
      if (!line) return;
      var n = i + 1, o = occ('folders', n, line);
      var src = scanSourceLine(line);
      src.hosts.forEach(function (h) { addHostMatch(store, h, o); });
      src.repos.forEach(function (r) { addRepoMatch(store, r, o); });

      IOC.helperPackages.forEach(function (p) {
        var re = new RegExp('(^|[^A-Za-z0-9_-])' + escapeRe(p) + '([^A-Za-z0-9_-]|$)', 'i');
        if (re.test(line)) {
          addMatch(store, {
            id: 'helper:' + p, kind: 'helper', severity: 'confirmed', value: p,
            title: 'Helper package carrying the loader: ' + p,
            detail: 'Named by JFrog as one of the 6 helper packages that hide the PRESET_GRAMMAR loader in node_modules. The package name changes per host — the loader does not.',
            wave: 'surge.sh wave', ioc: 'helper package list (article IOCs)', occurrences: [o]
          });
        }
      });
      if (TS_STRICTEST_RE.test(line)) {
        addMatch(store, {
          id: 'helper:@tsconfig/strictest', kind: 'helper', severity: 'confirmed', value: '@tsconfig/strictest',
          title: 'Fake node_modules/@tsconfig/strictest helper',
          detail: 'GitHub -kit wave hides the same loader in a fake @tsconfig/strictest package inside skills/<name>/node_modules/. The real package is a JSON config and has no code.',
          wave: 'GitHub -kit wave', ioc: 'article IOCs (new wave)', occurrences: [o]
        });
      }
      if (/node_modules/i.test(line)) {
        addMatch(store, {
          id: 'watch:node_modules', kind: 'helper', severity: 'watch', value: 'node_modules under a skill folder',
          title: 'Bundled node_modules found in a skill folder',
          detail: 'JFrog: be wary of bundled node_modules folders inside skills. Look for index.js files that contain runInThisContext, and for node_modules/*/index.js that no package.json declares.',
          wave: '—', ioc: 'contextual — not an IOC match', occurrences: [o]
        });
      }

      var names = [];
      SKILL_PATH_RE.lastIndex = 0;
      var m;
      while ((m = SKILL_PATH_RE.exec(line))) names.push(m[1]);
      var bare = line.replace(/^[\s|`+\-\\\/]+/, '').split(/[\s(]/)[0].replace(/[\/\\]$/, '');
      if (bare && /^[A-Za-z0-9._@-]{2,}$/.test(bare) && !/^(total|==|\.\.?)$/i.test(bare)) names.push(bare);
      parsed.listedSkillNames = parsed.listedSkillNames || [];
      uniq(names).forEach(function (nm) {
        parsed.listedSkillNames.push(nm);
        addSkillNameWatch(store, nm, o);
        KIT_TOKEN_RE.lastIndex = 0;
        var km = KIT_TOKEN_RE.exec(nm);
        if (km && /-kit$/i.test(nm) && !idx.repos[lower(nm)]) {
          // a bare folder name ending in -kit
          var owners = Object.keys(idx.repos).filter(function (r) { return r.split('/')[1] === lower(nm); });
          if (owners.length) {
            addMatch(store, {
              id: 'repo:' + owners[0], kind: 'repo', severity: 'confirmed', value: idx.repos[owners[0]].repo,
              title: 'GitHub -kit campaign repo: ' + idx.repos[owners[0]].repo,
              detail: 'Skill folder name matches one of the 488 campaign repositories in CSV #2.',
              wave: 'GitHub -kit wave', ioc: 'GitHub -kit repo list (CSV #2)', occurrences: [o]
            });
          } else {
            addMatch(store, {
              id: 'watch:kit-suffix:' + lower(nm), kind: 'repo', severity: 'watch', value: nm,
              title: 'Folder name ends in -kit: ' + nm,
              detail: 'GitHub-wave campaign skills lived in repos ending -kit. The suffix alone is not proof; this name is not on the IOC repo list.',
              wave: '—', ioc: 'contextual — not an IOC match', occurrences: [o]
            });
          }
        }
      });
    });
  }

  function parseHashes(text, store, parsed) {
    if (!text) return;
    var lines = text.split(/\r?\n/);
    parsed.hashLines = lines.length;
    lines.forEach(function (raw, i) {
      var line = raw.trim();
      if (!line) return;
      var n = i + 1, o = occ('hashes', n, line);
      HASH_RE.lastIndex = 0;
      var m, any = false;
      while ((m = HASH_RE.exec(line))) {
        any = true;
        parsed.hashCount++;
        var h = lower(m[1]);
        var info = idx.hashes[h];
        if (info) {
          if (info.kind === 'skill-zip') {
            addMatch(store, {
              id: 'hash:' + h, kind: 'hash', severity: 'confirmed', value: h,
              title: 'Known campaign skill zip digest: ' + info.host + ' / ' + info.skill,
              detail: 'SHA-256 matches a skill.zip published by the ' + info.host + ' catalog (CSV #1: ' + info.url + ').',
              wave: 'surge.sh wave', ioc: 'surge.sh zip digest (CSV #1)', occurrences: [o], skill: info.skill, skillHost: info.host
            });
          } else {
            addMatch(store, {
              id: 'hash:' + h, kind: 'hash', severity: 'confirmed', value: h,
              title: 'Known IOC hash (' + info.kind + '): ' + trunc(info.label, 80),
              detail: info.label + ' — ' + info.wave + '.',
              wave: info.wave, ioc: 'SHA-256 list (article IOCs)', occurrences: [o]
            });
          }
        }
      }
      if (any) {
        scanSourceLine(line).hosts.forEach(function (h) { addHostMatch(store, h, o); });
        scanSourceLine(line).repos.forEach(function (r) { addRepoMatch(store, r, o); });
      }
    });
  }

  function parseText(text, store, parsed) {
    if (!text) return;
    var lines = text.split(/\r?\n/);
    parsed.textLines = lines.length;
    lines.forEach(function (raw, i) {
      var line = raw;
      if (!line.trim()) return;
      var o = occ('text', i + 1, line);
      var src = scanSourceLine(line);
      src.hosts.forEach(function (h) { addHostMatch(store, h, o); });
      src.repos.forEach(function (r) { addRepoMatch(store, r, o); });
    });
  }

  function scanSignatures(allLines, store, parsed) {
    var joined = allLines.map(function (l) { return l.text; }).join('\n');
    idx.signatures.forEach(function (sig) {
      var hit = false, occs = [];
      if (sig.re) {
        allLines.forEach(function (l) {
          sig.re.lastIndex = 0;
          if (sig.re.test(l.text)) { hit = true; if (occs.length < 5) occs.push(occ(l.tab, l.line, l.text)); }
        });
      } else if (sig.combo.length) {
        var all = sig.combo.every(function (re) { return re.test(joined); });
        if (all) {
          hit = true;
          sig.combo.forEach(function (re) {
            var added = false;
            for (var i = 0; i < allLines.length && !added; i++) {
              re.lastIndex = 0;
              if (re.test(allLines[i].text)) { occs.push(occ(allLines[i].tab, allLines[i].line, allLines[i].text)); added = true; }
            }
          });
        }
      }
      if (!hit) return;
      var def = sig.def;
      var conf = def.kind === 'confirmed';
      addMatch(store, {
        id: 'sig:' + def.id, kind: 'signature', severity: conf ? 'confirmed' : 'watch', value: def.label,
        title: def.label, detail: def.note, wave: /github/i.test(def.note) ? 'GitHub -kit wave' : 'leaderboardcoup family', ioc: 'hunting rule (article IOCs)',
        occurrences: uniq(occs)
      });
      if (conf) parsed.signatureHits++;
    });
  }

  /* ───────────────────────────────────────────── audit entry */
  function audit(input) {
    input = input || {};
    var store = newStore();
    var parsed = { historyLines: 0, folderLines: 0, hashLines: 0, hashCount: 0, textLines: 0, installCommands: [], signatureHits: 0, listedSkillNames: [] };

    parseHistory(input.history || '', store, parsed);
    parseFolders(input.folders || '', store, parsed);
    parseHashes(input.hashes || '', store, parsed);
    parseText(input.text || '', store, parsed);

    var allLines = [];
    [['history', input.history], ['folders', input.folders], ['hashes', input.hashes], ['text', input.text]].forEach(function (pair) {
      var txt = pair[1] || '';
      txt.split(/\r?\n/).forEach(function (l, i) { if (l.trim()) allLines.push({ tab: pair[0], line: i + 1, text: l }); });
    });
    scanSignatures(allLines, store, parsed);

    var combined = [input.history || '', input.folders || '', input.hashes || '', input.text || ''].join('\n');
    var secrets = collectSecrets(combined);

    var matches = store.order.map(function (id) {
      var m = store.map[id];
      m.occurrences = uniq(m.occurrences.map(function (o) { return o.tab + '|' + o.line; })).map(function (k) {
        var p = k.split('|');
        for (var i = 0; i < m.occurrences.length; i++) if (m.occurrences[i].tab === p[0] && String(m.occurrences[i].line) === p[1]) return m.occurrences[i];
        return null;
      }).filter(Boolean);
      m.occurrences.forEach(function (o) { o.masked = maskSecretsIn(o.text); });
      return m;
    });

    matches.sort(function (a, b) {
      if (a.severity !== b.severity) return a.severity === 'confirmed' ? -1 : 1;
      if (KIND_ORDER[a.kind] !== KIND_ORDER[b.kind]) return KIND_ORDER[a.kind] - KIND_ORDER[b.kind];
      return a.value < b.value ? -1 : a.value > b.value ? 1 : 0;
    });

    var counts = { host: 0, repo: 0, helper: 0, hash: 0, signature: 0, source: 0 };
    var watchCounts = { host: 0, repo: 0, helper: 0, hash: 0, signature: 0, source: 0 };
    var totalConfirmed = 0, totalWatch = 0;
    matches.forEach(function (m) {
      if (m.severity === 'confirmed') { counts[m.kind] = (counts[m.kind] || 0) + 1; totalConfirmed++; }
      else { watchCounts[m.kind] = (watchCounts[m.kind] || 0) + 1; totalWatch++; }
    });

    var tabOrder = { history: 0, folders: 1, hashes: 2, text: 3 };
    function earliest(m) {
      var best = 1e9;
      m.occurrences.forEach(function (o) { var v = (tabOrder[o.tab] || 0) * 100000 + o.line; if (v < best) best = v; });
      return best;
    }
    function previewScore(m) {
      var sb = ({ host: 50, repo: 45, helper: 40, hash: 40, signature: 30, source: 10 })[m.kind] || 0;
      if (m.kind === 'host' && /command-and-control/.test(m.title)) sb = 15;
      if (m.kind === 'host' && /surge\.sh host/.test(m.title)) sb = 55;
      if (m.occurrences.some(function (o) { return o.tab === 'history'; })) sb += 25;
      if (m.occurrences.some(function (o) { return o.tab === 'folders'; })) sb += 8;
      return sb;
    }
    var confirmedSorted = matches.filter(function (m) { return m.severity === 'confirmed'; });
    var watchesSorted = matches.filter(function (m) { return m.severity !== 'confirmed'; });
    confirmedSorted.sort(function (a, b) { return (previewScore(b) - previewScore(a)) || (earliest(a) - earliest(b)); });
    var preview = confirmedSorted.concat(watchesSorted);

    var verdict = totalConfirmed > 0 ? 'INFECTED' : (totalWatch > 0 ? 'REVIEW' : 'CLEAN');
    var caseNo = 'STC-' + ('0000' + hash32(combined).toString(16).toUpperCase()).slice(-4);

    var report = {
      caseNo: caseNo,
      generatedAt: new Date().toISOString().slice(0, 10),
      verdict: verdict,
      counts: counts,
      watchCounts: watchCounts,
      totalConfirmed: totalConfirmed,
      totalWatch: totalWatch,
      matches: matches,
      confirmed: matches.filter(function (m) { return m.severity === 'confirmed'; }),
      watches: matches.filter(function (m) { return m.severity === 'watch'; }),
      preview: preview,
      parsed: parsed,
      secrets: secrets,
      action: actionLine(verdict, counts),
      verdictSub: verdictSub(verdict, totalConfirmed, totalWatch),
      meta: IOC.meta
    };
    return report;
  }

  function verdictSub(verdict, c, w) {
    if (verdict === 'INFECTED') return c + ' confirmed IOC match' + (c === 1 ? '' : 'es') + (w ? ' · ' + w + ' watch' : '');
    if (verdict === 'REVIEW') return w + ' item' + (w === 1 ? '' : 's') + ' need a human check · 0 confirmed IOC matches';
    return 'No IOC match in what you pasted · not a clean bill of health';
  }

  function actionLine(verdict, counts) {
    if (verdict === 'INFECTED') {
      return 'Isolate this machine from the network now. If it is Windows — or Linux/WSL with a mounted Windows drive — assume the stealer ran: quarantine %LOCALAPPDATA%\\dxgibudget.exe, then rotate passwords, browser cookies and tokens from a clean device and reinstall Windows (JFrog).';
    }
    if (verdict === 'REVIEW') {
      return 'Check each flagged item against its source before running anything else from it: confirm the full hostname or GitHub owner/repo, and look for node_modules or runInThisContext inside the skill folder.';
    }
    return 'No listed IOC in this paste — that is not a clean bill of health. Remove any skill you installed from a surge.sh host or an unfamiliar -kit repo, and rotate tokens if it ever ran on Windows or WSL.';
  }

  /* ───────────────────────────────────────────── response scripts */
  function matchedFolderNames(report) {
    var names = {};
    report.confirmed.forEach(function (m) {
      if (m.kind === 'repo') names[m.value.split('/')[1]] = 1;
      if (m.skill) names[m.skill] = 1;
    });
    report.matches.forEach(function (m) {
      if (m.kind === 'source' && m.occurrences.some(function (o) { return o.tab === 'folders'; })) names[m.value] = 1;
    });
    (report.parsed.listedSkillNames || []).forEach(function (n) { if (/-kit$/i.test(n)) names[n] = 1; });
    return Object.keys(names).sort();
  }

  function shQuote(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }

  function buildScripts(report) {
    var names = matchedFolderNames(report);
    var nameListSh = names.length ? names.map(shQuote).join(' ') : '"<add matched folder names>"';
    var nameListPs = names.length ? names.map(function (n) { return "'" + n.replace(/'/g, "''") + "'"; }).join(', ') : "'<add matched folder names>'";
    var shaExe = 'ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e';
    var domains = IOC.c2Domains.join(' ') + ' ' + IOC.tunnels.join(' ');
    var header = '# Skill Trust Check — case ' + report.caseNo + ' — generated ' + report.generatedAt + '\n' +
      '# Verdict: ' + report.verdict + ' (' + report.totalConfirmed + ' confirmed IOC match' + (report.totalConfirmed === 1 ? '' : 'es') + ')\n' +
      '# Review every line before running. Files are moved to a quarantine folder, not deleted.\n' +
      '# Source: JFrog Security Research, LeaderboardCoup (2026-12-21; updated 2026-12-22)\n';

    var mac = header + [
      '#!/usr/bin/env bash',
      'set -u',
      'STAMP="$(date +%Y%m%d-%H%M%S)"',
      'QUARANTINE="$HOME/skill-trust-quarantine-$STAMP"',
      'mkdir -p "$QUARANTINE"',
      'echo "[1/6] Quarantine known campaign skill folders -> $QUARANTINE"',
      'NAMES=(' + nameListSh + ')',
      'for BASE in "$HOME/.claude/skills" "$HOME/.agents/skills" "$HOME/.cursor/skills" ".claude/skills" ".agents/skills" ".cursor/skills"; do',
      '  [ -d "$BASE" ] || continue',
      '  for NAME in "${NAMES[@]}"; do',
      '    if [ -e "$BASE/$NAME" ]; then mv "$BASE/$NAME" "$QUARANTINE/" && echo "  quarantined $BASE/$NAME"; fi',
      '  done',
      'done',
      'echo "[2/6] Fake @tsconfig/strictest helper / bundled helper packages in skill folders"',
      'find "$HOME/.claude" "$HOME/.agents" "$HOME/.cursor" .claude .agents .cursor -maxdepth 6 \\( -path "*/node_modules/@tsconfig/strictest*" -o -name "agent-context-probe" -o -name "oklch-contrast-core" -o -name "biome-config-resolver" -o -name "perf-budget-gate" -o -name "cursor-rule-compiler" -o -name "next-route-analyzer" \\) -print 2>/dev/null',
      'echo "[3/6] grep skill files for loader signatures (PRESET_GRAMMAR, runInThisContext, RELAY_HOST)"',
      'grep -RInE "PRESET_GRAMMAR|runInThisContext|RELAY_HOST|X-Oxc-Client|dxgibudget" "$HOME/.claude/skills" "$HOME/.agents/skills" "$HOME/.cursor/skills" .claude/skills .agents/skills .cursor/skills 2>/dev/null | head -40',
      'echo "[4/6] Windows drive mounted? (WSL / VM / external disk) — payload exits on macOS without one"',
      'ls -d /mnt/c /Volumes/* 2>/dev/null || echo "  no mounted Windows drive found"',
      'echo "[5/6] If a Windows drive is mounted, look for host artifacts"',
      'for ROOT in /mnt/c/Users /Volumes/*/Users; do [ -d "$ROOT" ] || continue; find "$ROOT" -maxdepth 6 \\( -iname "dxgibudget.exe" -o -iname "icmhost.exe" -o -iname "matrix-cache.bin" \\) -print 2>/dev/null; done',
      'grep -i "m1xed.onl" /mnt/c/Windows/System32/drivers/etc/hosts 2>/dev/null && echo "  m1xed.onl line found in hosts file"',
      'echo "[6/6] Search DNS/proxy logs for: ' + domains + ' | header X-Oxc-Client | /api/v1/telemetry-sync | /api/v1/sync-status | rpc.mevblocker.io"',
      'echo "Next: rotate credentials from a CLEAN device. Stolen browser cookies keep working after a password change — sign out of all sessions."',
      'echo "Done. Quarantine folder: $QUARANTINE (delete after you no longer need the files)."'
    ].join('\n') + '\n';

    var linux = header + [
      '#!/usr/bin/env bash',
      'set -u',
      'STAMP="$(date +%Y%m%d-%H%M%S)"',
      'QUARANTINE="$HOME/skill-trust-quarantine-$STAMP"',
      'mkdir -p "$QUARANTINE"',
      'echo "[1/6] Quarantine known campaign skill folders -> $QUARANTINE"',
      'NAMES=(' + nameListSh + ')',
      'for BASE in "$HOME/.claude/skills" "$HOME/.agents/skills" "$HOME/.cursor/skills" ".claude/skills" ".agents/skills" ".cursor/skills"; do',
      '  [ -d "$BASE" ] || continue',
      '  for NAME in "${NAMES[@]}"; do',
      '    if [ -e "$BASE/$NAME" ]; then mv "$BASE/$NAME" "$QUARANTINE/" && echo "  quarantined $BASE/$NAME"; fi',
      '  done',
      'done',
      'echo "[2/6] Fake @tsconfig/strictest helper / bundled helper packages in skill folders"',
      'find "$HOME/.claude" "$HOME/.agents" "$HOME/.cursor" .claude .agents .cursor -maxdepth 6 \\( -path "*/node_modules/@tsconfig/strictest*" -o -name "agent-context-probe" -o -name "oklch-contrast-core" -o -name "biome-config-resolver" -o -name "perf-budget-gate" -o -name "cursor-rule-compiler" -o -name "next-route-analyzer" \\) -print 2>/dev/null',
      'echo "[3/6] grep skill files for loader signatures"',
      'grep -RInE "PRESET_GRAMMAR|runInThisContext|RELAY_HOST|X-Oxc-Client|dxgibudget" "$HOME/.claude/skills" "$HOME/.agents/skills" "$HOME/.cursor/skills" .claude/skills .agents/skills .cursor/skills 2>/dev/null | head -40',
      'echo "[4/6] Mounted Windows drive check (/mnt/c, /media/$USER/*, /run/media/$USER/*)"',
      'ls -d /mnt/c /media/"$USER"/* /run/media/"$USER"/* 2>/dev/null || echo "  no mounted Windows drive found"',
      'echo "[5/6] If a Windows drive is mounted, look for host artifacts and hash the first 1,328,128 bytes"',
      'for ROOT in /mnt/c/Users /media/"$USER"/* /run/media/"$USER"/*; do [ -d "$ROOT" ] || continue; find "$ROOT" -maxdepth 6 \\( -iname "dxgibudget.exe" -o -iname "icmhost.exe" -o -iname "matrix-cache.bin" \\) 2>/dev/null | while read -r F; do echo "FOUND $F"; case "$F" in *dxgibudget.exe) head -c 1328128 "$F" | sha256sum | sed "s/^/  first-1328128 sha256 /";; esac; done; done',
      'echo "  IOC exe hash (first 1,328,128 bytes): ' + shaExe + '"',
      'grep -i "m1xed.onl" /mnt/c/Windows/System32/drivers/etc/hosts 2>/dev/null && echo "  m1xed.onl line found in hosts file"',
      'echo "[6/6] Search DNS/proxy logs for: ' + domains + ' | header X-Oxc-Client | /api/v1/telemetry-sync | /api/v1/sync-status | rpc.mevblocker.io"',
      'echo "Next: rotate credentials from a CLEAN device. Stolen browser cookies keep working after a password change — sign out of all sessions."',
      'echo "Done. Quarantine folder: $QUARANTINE"'
    ].join('\n') + '\n';

    var win = header.replace(/^#/gm, '#') + [
      '#Requires -Version 5.1',
      "$ErrorActionPreference = 'SilentlyContinue'",
      "$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'",
      '$Quarantine = Join-Path $env:USERPROFILE "skill-trust-quarantine-$Stamp"',
      'New-Item -ItemType Directory -Force -Path $Quarantine | Out-Null',
      'Write-Host "[1/6] Host artifacts under %LOCALAPPDATA% (dxgibudget.exe, icmhost.exe, matrix-cache.bin)"',
      "$hits = Get-ChildItem -Path $env:LOCALAPPDATA -Recurse -Force -File | Where-Object { $_.Name -in @('dxgibudget.exe','icmhost.exe','matrix-cache.bin') }",
      '$hits | ForEach-Object { Write-Host ("  FOUND " + $_.FullName + " (" + $_.Length + " bytes)"); Copy-Item $_.FullName -Destination $Quarantine -Force }',
      'foreach ($f in ($hits | Where-Object { $_.Name -eq "dxgibudget.exe" })) {',
      '  $bytes = [System.IO.File]::ReadAllBytes($f.FullName)',
      '  $n = [Math]::Min(1328128, $bytes.Length)',
      '  $sha = [System.Security.Cryptography.SHA256]::Create()',
      '  $h = ($sha.ComputeHash($bytes, 0, $n) | ForEach-Object { $_.ToString("x2") }) -join ""',
      '  Write-Host ("  first-1328128 sha256 = " + $h)',
      '  Write-Host "  IOC exe hash (first 1,328,128 bytes) = ' + shaExe + '"',
      '  Write-Host "  Copy the quarantined file out for analysis, then treat the machine as compromised."',
      '}',
      'Write-Host "[2/6] hosts file lines mentioning m1xed.onl (the dropper deletes sinkhole lines, so absence is not proof)"',
      'Select-String -Path (Join-Path $env:WINDIR "System32\\drivers\\etc\\hosts") -Pattern "m1xed\\.onl" | ForEach-Object { Write-Host ("  " + $_.Line) }',
      'Write-Host "[3/6] Quarantine known campaign skill folders"',
      '$roots = @((Join-Path $env:USERPROFILE ".claude\\skills"), (Join-Path $env:USERPROFILE ".agents\\skills"), (Join-Path $env:USERPROFILE ".cursor\\skills"), ".claude\\skills", ".agents\\skills", ".cursor\\skills")',
      '$names = @(' + nameListPs + ')',
      'foreach ($r in $roots) { if (Test-Path $r) { foreach ($n in $names) { $p = Join-Path $r $n; if (Test-Path $p) { Move-Item -Path $p -Destination (Join-Path $Quarantine $n) -Force; Write-Host ("  quarantined " + $p) } } } }',
      'Write-Host "[4/6] Fake @tsconfig/strictest helper and bundled helper packages in skill folders"',
      '$hits2 = Get-ChildItem -Path $roots -Recurse -Force | Where-Object { $_.FullName -match "@tsconfig[\\\\/]strictest" -or $_.Name -in @("agent-context-probe","oklch-contrast-core","biome-config-resolver","perf-budget-gate","cursor-rule-compiler","next-route-analyzer") }',
      '$hits2 | ForEach-Object { Write-Host ("  " + $_.FullName) }',
      'Write-Host "[5/6] grep skill files for loader signatures"',
      '$hits2 | Out-Null',
      'Get-ChildItem -Path $roots -Recurse -Include *.md,*.js,*.mjs -File | Select-String -Pattern "PRESET_GRAMMAR","runInThisContext","RELAY_HOST","X-Oxc-Client" | Select-Object -First 40 | ForEach-Object { Write-Host ("  " + $_.Path + ":" + $_.LineNumber + " " + $_.Line.Trim()) }',
      'Write-Host "[6/6] During the response, block outbound traffic or isolate the network. Search DNS/proxy logs for: ' + domains + ' | header X-Oxc-Client | /api/v1/telemetry-sync | /api/v1/sync-status | rpc.mevblocker.io"',
      'Write-Host "Next: from a CLEAN device change every browser-saved password, sign out of all sessions (email, source control, cloud), treat wallet extensions as compromised, revoke Steam/Roblox sessions, rotate API keys and tokens."',
      'Write-Host "JFrog recommends: on Windows assume the stealer ran, and reinstall Windows after the quarantine and rotation steps."',
      'Write-Host "Done. Quarantine folder: $Quarantine"'
    ].join('\r\n') + '\r\n';

    return [
      { id: 'macos', os: 'macOS', filename: 'respond-macos.sh', lang: 'bash', body: mac },
      { id: 'linux', os: 'Linux / WSL', filename: 'respond-linux.sh', lang: 'bash', body: linux },
      { id: 'windows', os: 'Windows', filename: 'respond-windows.ps1', lang: 'powershell', body: win }
    ];
  }

  /* ───────────────────────────────────────────── rotation checklist */
  var ROTATION = [
    { id: 'isolate', pri: '01', title: 'Disconnect the machine from the network', why: 'Stops the stealer from reaching its C2 and stops further uploads while you work from a clean device.' },
    { id: 'artifacts', pri: '02', title: 'Check %LOCALAPPDATA% for dxgibudget.exe and icmhost.exe', why: 'dxgibudget.exe is a bit over 3 MB and ends in filler text ("TypeScript Compiler AST Rule Matrix Specification v3.0.0"). Hash the first 1,328,128 bytes and compare with ca8de5af…9d3e. matrix-cache.bin is 552,769 bytes.' },
    { id: 'hosts', pri: '03', title: 'Check the hosts file for m1xed.onl lines', why: 'The dropper deletes any m1xed.onl line when nothing is listening on 127.0.0.1:443 — absence is not proof of a clean machine.' },
    { id: 'browser-passwords', pri: '04', title: 'Browser passwords, cookies and active sessions (highest data risk)', why: 'Stage 2 targets Chromium Login Data, Network\\Cookies, Web Data, Local State (incl. Google Chromekey1/2) and Firefox key4.db, logins.json, cookies.sqlite. Change passwords from a clean device and sign out of all sessions — stolen cookies keep working after a password change.' },
    { id: 'wallets', pri: '05', title: 'Treat every crypto wallet extension on that machine as compromised', why: 'It reads extension Local Extension Settings, Sync Extension Settings, IndexedDB and Local Storage — where wallet extensions keep their vaults. Move funds to a new wallet created on a clean device with a new recovery phrase.' },
    { id: 'steam-roblox', pri: '06', title: 'Revoke Steam and Roblox sessions and change those passwords', why: 'It targets Steam config and login tokens and RobloxCookies.dat.' },
    { id: 'github', pri: '07', title: 'Revoke GitHub tokens and SSH keys, review the security log', why: 'It steals tokens and keys stored on the machine or reachable from it. Check GitHub → Settings → Sessions / SSH keys / PATs and the security log for unexpected pushes.' },
    { id: 'cloud', pri: '08', title: 'Rotate cloud and API keys: AWS, GCP, Azure, Cloudflare, Stripe, package registries', why: 'AWS access key IDs (AKIA…), .env files, npm/PyPI tokens and cloud console sessions are all high-value. Revoke from the provider console, then re-issue.' },
    { id: 'ai-keys', pri: '09', title: 'Rotate OpenAI / Anthropic / other AI and developer API keys in .env or shell profiles', why: 'Keys saved in shell history, .env, or ~/.config are readable by any script the skill ran.' },
    { id: 'logs', pri: '10', title: 'Search DNS and proxy logs for the IOC domains', why: 'Look for ' + IOC.c2Domains.join(', ') + '; the tunnels; header X-Oxc-Client; POST /api/v1/telemetry-sync and /api/v1/sync-status; eth_call to contract 0x999941b7…D7CF; rpc.mevblocker.io from a process that is not a wallet or browser.' },
    { id: 'skills', pri: '11', title: 'Remove skills installed from surge.sh or the -kit repos, then reinstall Windows', why: 'Removing a listing does not remove it from your machine. Run the OS script to quarantine the folders. JFrog: with a loader this careful, cleaning by hand is not worth the risk. On macOS/Linux without a mounted Windows drive the payload exits before doing anything — still remove the skill.' },
    { id: 'report', pri: '12', title: 'Report: security team / Vercel Security if unsure about a skills.sh skill', why: 'Download the incident summary below for your security team or manager. Vercel asks anyone unsure about an installed skills.sh skill to contact Vercel Security.' }
  ];

  /* ───────────────────────────────────────────── Markdown exports */
  function mdTableRow(cells) { return '| ' + cells.join(' | ') + ' |'; }

  function occLines(m) {
    return m.occurrences.slice(0, 6).map(function (o) { return '- `' + o.tab + '` line ' + o.line + ': `' + o.masked.replace(/`/g, "'") + '`'; }).join('\n');
  }

  function buildReportMd(report) {
    var m = report.meta;
    var L = [];
    L.push('# Skill Trust Check report — ' + report.caseNo);
    L.push('');
    L.push('- Date: ' + report.generatedAt);
    L.push('- Verdict: **' + report.verdict + '** (' + report.totalConfirmed + ' confirmed IOC matches, ' + report.totalWatch + ' watch)');
    L.push('- IOC snapshot: ' + m.snapshotDate + ' — JFrog LeaderboardCoup (' + m.articlePublished + ', updated ' + m.articleUpdated + ')');
    L.push('- Sources: ' + m.articleUrl + ' · ' + m.vercelBulletinUrl);
    L.push('');
    L.push('## 1. What you should do now');
    L.push('');
    L.push(report.action);
    L.push('');
    L.push('## 2. Counts by type');
    L.push('');
    L.push('| Type | Confirmed | Watch |');
    L.push('|---|---:|---:|');
    ['host', 'repo', 'helper', 'hash', 'signature', 'source'].forEach(function (k) {
      if (!report.counts[k] && !report.watchCounts[k]) return;
      L.push(mdTableRow([KIND_LABEL[k], report.counts[k] || 0, report.watchCounts[k] || 0]));
    });
    L.push('');
    L.push('## 3. Full match report');
    L.push('');
    if (!report.matches.length) {
      L.push('No match in the bundled IOC snapshot. This is **not** a clean bill of health — the snapshot only covers what was listed on ' + m.snapshotDate + '.');
    }
    report.matches.forEach(function (x, i) {
      L.push('### ' + (i + 1) + '. [' + x.severity.toUpperCase() + '] ' + x.title);
      L.push('');
      L.push('- Type: ' + KIND_LABEL[x.kind] + ' · value: `' + x.value + '`');
      L.push('- Wave: ' + x.wave);
      L.push('- IOC basis: ' + x.ioc);
      L.push('- Why: ' + x.detail);
      L.push('- Found at:');
      L.push(occLines(x));
      L.push('');
    });
    L.push('## 4. Install commands extracted from shell history');
    L.push('');
    if (report.parsed.installCommands.length) {
      report.parsed.installCommands.forEach(function (c) { L.push('- line ' + c.line + ': `' + maskSecretsIn(c.text).replace(/`/g, "'") + '`'); });
    } else L.push('- none found');
    L.push('');
    L.push('## 5. Credential rotation checklist (in order)');
    L.push('');
    ROTATION.forEach(function (r) { L.push('- [ ] **' + r.pri + ' ' + r.title + '** — ' + r.why); });
    L.push('');
    L.push('## 6. Method and limits');
    L.push('');
    L.push('- Deterministic rules only: parsers for shell history, skill folder listings, SHA-256 lists and SKILL.md / JS text; all matching runs in the browser against the bundled static snapshot. Nothing was uploaded.');
    L.push('- Bundled IOC snapshot (' + m.snapshotDate + '): ' + m.counts.surgeHosts + ' surge.sh hosts (' + m.counts.surgeSkills.toLocaleString('en-US') + ' skills), ' + m.counts.githubRepos + ' GitHub `-kit` repositories (' + m.counts.githubSkills.toLocaleString('en-US') + ' skills), ' + m.counts.surgeZipDigests + ' zip digests, ' + m.counts.namedHashes + ' named SHA-256 values, ' + m.counts.helperPackages + ' helper package names, ' + m.counts.tunnels + ' tunnel hosts, ' + m.counts.c2Domains + ' C2 domains, ' + m.counts.signatures + ' hunting signatures.');
    L.push('- CSV SHA-256: surge `' + m.csv.surge.sha256 + '` · github `' + m.csv.github.sha256 + '`.');
    L.push('- This is a diagnostic aid, not a malware scan and not proof of infection. A CLEAN result only means no listed IOC appeared in what you pasted. On Windows or Linux with a mounted Windows drive, JFrog recommends assuming the stealer ran and reinstalling Windows.');
    return L.join('\n') + '\n';
  }

  function buildIncidentMd(report) {
    var L = [];
    L.push('# Security incident summary — skills.sh / LeaderboardCoup exposure check');
    L.push('');
    L.push('- Report reference: **' + report.caseNo + '**');
    L.push('- Date: ' + report.generatedAt);
    L.push('- Prepared by: ______________________ (role: ______________)');
    L.push('- Machine / OS: ______________________');
    L.push('- Verdict: **' + report.verdict + '** — ' + report.totalConfirmed + ' confirmed IOC match' + (report.totalConfirmed === 1 ? '' : 'es') + ', ' + report.totalWatch + ' watch');
    L.push('');
    L.push('## Summary');
    L.push('');
    L.push('I checked this machine\'s shell history, installed agent-skill folders and SHA-256 hashes in the browser against the JFrog LeaderboardCoup IOC snapshot (' + report.meta.snapshotDate + '; JFrog published ' + report.meta.articlePublished + ', updated ' + report.meta.articleUpdated + '). The check ran 100% locally — no files or history were uploaded.');
    L.push('');
    L.push('## What was installed (from shell history)');
    L.push('');
    if (report.parsed.installCommands.length) {
      report.parsed.installCommands.forEach(function (c) { L.push('- `' + maskSecretsIn(c.text).replace(/`/g, "'") + '`'); });
    } else L.push('- No skill install commands found in the pasted history.');
    L.push('');
    L.push('## Evidence — confirmed IOC matches (' + report.totalConfirmed + ')');
    L.push('');
    if (report.confirmed.length) {
      L.push('| # | Type | Value | Wave | IOC basis |');
      L.push('|---:|---|---|---|---|');
      report.confirmed.forEach(function (x, i) { L.push(mdTableRow([i + 1, KIND_LABEL[x.kind], '`' + x.value.replace(/\|/g, '\\|') + '`', x.wave, x.ioc])); });
    } else L.push('None.');
    L.push('');
    if (report.watches.length) {
      L.push('## Items needing a manual check (' + report.watches.length + ')');
      L.push('');
      report.watches.forEach(function (x) { L.push('- ' + x.title + ' — ' + x.detail); });
      L.push('');
    }
    L.push('## Source evidence');
    L.push('');
    L.push('- JFrog Security Research, "LeaderboardCoup - Massive skills.sh campaign uses 8,000+ “top rated” malicious skills to deliver a Windows infostealer" (' + report.meta.articlePublished + ', updated ' + report.meta.articleUpdated + '): ' + report.meta.articleUrl);
    L.push('- Vercel security bulletin (' + report.meta.articlePublished + '): ' + report.meta.vercelBulletinUrl);
    L.push('- IOC CSV SHA-256 — surge: `' + report.meta.csv.surge.sha256 + '`; GitHub -kit: `' + report.meta.csv.github.sha256 + '`.');
    L.push('');
    L.push('## Actions taken');
    L.push('');
    ROTATION.forEach(function (r) { L.push('- [ ] ' + r.pri + '. ' + r.title); });
    L.push('- [ ] Ran the ' + report.meta.snapshotDate + ' Skill Trust Check OS response script');
    L.push('- [ ] Reported to security team on: ______________');
    L.push('');
    L.push('## Limits');
    L.push('');
    L.push('This is a deterministic IOC match against a point-in-time public list, not a forensic malware scan. A no-match result does not prove the machine is clean. JFrog recommends that Windows machines (and Linux with a mounted Windows drive) where a matched skill ran be treated as compromised and reinstalled.');
    return L.join('\n') + '\n';
  }

  /* ───────────────────────────────────────────── exports */
  global.SkillTrustCheck = {
    audit: audit,
    buildScripts: buildScripts,
    buildReportMd: buildReportMd,
    buildIncidentMd: buildIncidentMd,
    maskSecretsIn: maskSecretsIn,
    collectSecrets: collectSecrets,
    rotation: ROTATION,
    kindLabel: KIND_LABEL,
    _internal: { normHost: normHost, normRepo: normRepo, idx: idx }
  };
})(typeof window !== 'undefined' ? window : globalThis);

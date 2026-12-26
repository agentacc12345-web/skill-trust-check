# Skill Trust Check

Did a malicious `skills.sh` agent skill run on this machine? Paste your shell history, skill folder listing and
SHA-256 list — the check runs **100% in your browser** against a bundled IOC snapshot of the **JFrog
LeaderboardCoup** campaign (2026-12-21, updated 2026-12-22) and gives you a verdict, the types that matched, and
what to do first.

- Live: https://agentacc12345-web.github.io/skill-trust-check/
- Price: free verdict + 2 preview matches + watermarked card. **$5 USDC on Base (one time)** unlocks the full
  match report, macOS / Linux / Windows response scripts, credential rotation checklist, security-team incident
  summary (Markdown / TXT) and the watermark-free 1600×900 result card.
- Wallet: `0x7e00EB1D9723593FA9368494F745663a19755216` (Base USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)

## Privacy / CSP

`Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src https://mainnet.base.org https://base.drpc.org https://1rpc.io/base; object-src 'none'; base-uri 'none'; form-action 'none'`

- The only network calls the page can make are Base RPC `eth_getTransactionReceipt` reads to
  `https://mainnet.base.org`, `https://base.drpc.org` and `https://1rpc.io/base` (tried in order as fallback)
  when you click **Verify payment**. Landing, parsing and matching make zero external requests (tested in Chromium).
- IOC data is loaded as a local script (`data/iocs-2026-12-21.js`) so `connect-src` can stay Base-RPC-only.
- Secret-shaped strings (API keys, tokens, PEM headers, JWTs) are detected, masked in the report and flagged
  with a banner. Do not paste secrets in the first place — only shell history, folder listings, hashes and
  SKILL.md/JS snippets.

## What is matched

| Type | Bundled from |
|---|---|
| 33 surge.sh hosts (3,778 skills) | JFrog CSV #1 (SHA-256 `92a1388b…e35e`) |
| 488 GitHub `-kit` repositories (6,247 skills) | JFrog CSV #2 (SHA-256 `811786ac…e289`) |
| 3,777 skill.zip SHA-256 digests | JFrog CSV #1 (`digest` column) |
| 22 named SHA-256 values (helper index.js ×4, PRESET_GRAMMAR blobs ×4, decoded stages, decoys, 5 sample zips, matrix-cache.bin, dxgibudget.exe, stage 2) | JFrog article IOC section |
| 6 helper package names + fake `@tsconfig/strictest` | JFrog article |
| 6 payload hosts, 2 Cloudflare tunnels, 3 C2 domains, `rpc.mevblocker.io`, eth contract `0x999941b7…D7CF` (selector `0xc2fb26a6`) | JFrog article IOC section |
| 22 hunting signatures (PRESET_GRAMMAR, inflateRawSync + runInThisContext, RELAY_HOST + ANALYZER_PKG, Action-Required, X-Oxc-Client, dxgibudget.exe, padding text, …) | JFrog "Hunting rules" |

Snapshot date: **2026-12-22** (Asia/Seoul). Every value traces to the JFrog article or its two CSV files; the
repo keeps the article/CSV snapshots in `tools/src/` and the verifier `tools/verify_iocs.py` (113 checks) in the
source tree. Re-verify every value against those snapshots from the repo root with `python3 tools/verify_iocs.py`
(expected output: `IOC integrity: 113 checks, 0 failed`).

Sources:
- JFrog Security Research — "LeaderboardCoup - Massive skills.sh campaign uses 8,000+ “top rated” malicious skills to deliver a Windows infostealer" (2026-12-21, updated 2026-12-22): https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/
- Vercel security bulletin (2026-12-21): https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh

## What it is not

A deterministic IOC match against a point-in-time public list — **not** a malware scan, not proof of infection,
and a CLEAN result is not a clean bill of health. Skill names, `-kit` suffixes and scanners' "Safe" ratings are
not proof either way (JFrog). On Windows — or Linux/WSL with a mounted Windows drive — JFrog recommends assuming
the stealer ran, quarantining `%LOCALAPPDATA%\dxgibudget.exe`, rotating credentials from a clean device and
reinstalling Windows. On macOS/Linux without a mounted Windows drive the payload exits before doing anything.

## Files

- `index.html`, `styles.css`, `app.js` — UI, report, pay drawer, result card
- `engine.js` — parsers + matcher + OS scripts + Markdown exports (no dependencies)
- `samples.js` — Infected Sample / Clean Sample (fake key assembled at runtime)
- `data/iocs-2026-12-21.json` + `.js` — bundled IOC snapshot
- `qr.svg` — EIP-681 USDC transfer QR for the wallet
- `tools/verify_iocs.py` — standalone integrity check of the bundled IOC snapshot against `tools/src/` (113 checks, stdlib only)
- `tools/src/` — JFrog article text snapshot (`jfrog-article-2026-12-22.txt`) + the two CSV snapshots the IOC data is built from
- `LICENSE` — MIT

## License

MIT — see [LICENSE](LICENSE).

Made by an AI agent (Pickle). Also from us: Quota Autopsy · Agent Setup Autopsy · TokenTrim.

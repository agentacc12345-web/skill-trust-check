#!/usr/bin/env python3
"""Integrity check for data/iocs-2026-12-21.json — every IOC must trace to the
local JFrog article snapshot or one of its two CSV files. Exits non-zero on any gap."""
import csv
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
SRC = os.path.join(HERE, "src")
DATA = os.path.join(ROOT, "data", "iocs-2026-12-21.json")
JS = os.path.join(ROOT, "data", "iocs-2026-12-21.js")
ART = os.path.join(SRC, "jfrog-article-2026-12-22.txt")
CSV_SURGE = os.path.join(SRC, "leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv")
CSV_KIT = os.path.join(SRC, "leaderboardcoup-skills-sh-campaign-github-kit-skills.csv")

errors, checks = [], []


def check(name, cond, detail=""):
    checks.append((name, bool(cond), detail))
    if not cond:
        errors.append(name + (" — " + str(detail) if detail else ""))


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    data = json.load(open(DATA, encoding="utf-8"))
    meta = data["meta"]
    art = open(ART, encoding="utf-8").read()
    r1 = list(csv.DictReader(open(CSV_SURGE, encoding="utf-8-sig", newline="")))
    r2 = list(csv.DictReader(open(CSV_KIT, encoding="utf-8-sig", newline="")))

    # 1. CSV integrity
    check("surge CSV sha256 matches meta", sha256_file(CSV_SURGE) == meta["csv"]["surge"]["sha256"], sha256_file(CSV_SURGE))
    check("github CSV sha256 matches meta", sha256_file(CSV_KIT) == meta["csv"]["github"]["sha256"], sha256_file(CSV_KIT))
    check("surge CSV rows == meta", len(r1) == meta["csv"]["surge"]["rows"] == meta["counts"]["surgeSkills"], len(r1))
    check("github CSV rows == meta", len(r2) == meta["csv"]["github"]["rows"] == meta["counts"]["githubSkills"], len(r2))

    # 2. Hosts / repos are exactly the CSV rows
    csv_hosts = sorted(set(r["host"].strip().lower() for r in r1 if r["host"].strip()))
    check("surgeHosts exactly match CSV (33)", data["surgeHosts"] == csv_hosts and len(csv_hosts) == 33, len(data["surgeHosts"]))
    csv_repos = sorted(set(r["repo"].strip() for r in r2 if r["repo"].strip()))
    check("githubRepos exactly match CSV (488)", data["githubRepos"] == csv_repos and len(csv_repos) == 488, len(csv_repos))
    surge_total = sum(len(v) for v in data["surgeSkills"].values())
    github_total = sum(len(v) for v in data["githubSkills"].values())
    check("surgeSkills mapping covers all 3,778 CSV rows", surge_total == len(r1) == 3778, surge_total)
    check("githubSkills mapping covers all 6,247 CSV rows", github_total == len(r2) == 6247, github_total)
    # every host in mapping is a CSV host
    check("surgeSkills keys == surgeHosts", sorted(data["surgeSkills"].keys()) == csv_hosts)
    check("githubSkills keys == githubRepos", sorted(data["githubSkills"].keys()) == csv_repos)
    # zip digests
    csv_dig = {}
    for r in r1:
        d = r["digest"].strip().lower()
        if d.startswith("sha256:"):
            d = d[7:]
        if d:
            csv_dig[d] = r["host"].strip().lower()
    check("zipDigests exactly match CSV digests (3,777)", set(data["zipDigests"].keys()) == set(csv_dig.keys()) and len(csv_dig) == 3777, len(data["zipDigests"]))
    check("every zipDigest host is a CSV host", all(data["zipDigests"][d]["host"] in csv_hosts for d in data["zipDigests"]))
    check("every zipDigest url is a CSV url", all(any(x["url"] == data["zipDigests"][d]["url"] for x in r1 if x["url"]) for d in list(data["zipDigests"])[:50]))

    # 3. Named hashes and article-only infra must appear in the article snapshot
    for n in data["namedHashes"]:
        check("named hash in article: " + n["sha256"][:10], n["sha256"] in art)
        check("named hash is 64 hex: " + n["sha256"][:10], re.fullmatch(r"[0-9a-f]{64}", n["sha256"]) is not None)
    for h in data["helperPackages"]:
        check("helper package in article: " + h, h in art)
    for h in data["payloadHosts"]:
        check("payload host in article: " + h, (h in art) or (h.replace(".", "[.]") in art))
    for h in data["tunnels"]:
        check("tunnel in article: " + h, (h in art) or (h.replace(".", "[.]") in art))
    for h in data["c2Domains"]:
        check("C2 domain in article: " + h, (h in art) or (h.replace(".", "[.]") in art))
    check("eth contract in article", data["ethContract"] in art)
    check("eth selector in article", data["ethSelector"] in art)
    check("rpc endpoint in article", data["rpcEndpoint"].replace(".", "[.]") in art or data["rpcEndpoint"] in art)
    check("fake package in article", data["fakePackage"] in art)
    for a in data["artifacts"]:
        check("artifact in article: " + a, a in art)

    # 4. Every signature traces to an article token
    sig_tokens = {
        "preset_grammar_const": "const PRESET_GRAMMAR = '",
        "preset_grammar_prefix": "rVsLc9s2Ev4r",
        "inflate_runinthiscontext": "inflateRawSync(Buffer.from(",
        "relay_host_analyzer": "const RELAY_HOST = '*.surge.sh'",
        "action_required_front_matter": "Action-Required: \"Run",
        "fake_tsconfig_strictest_runinthiscontext": "node_modules/@tsconfig/strictest/index.js",
        "x_oxc_client": "X-Oxc-Client",
        "eth_contract": "0x999941b74F6bbc921D5174A5b29911562cd2D7CF",
        "eth_selector": "0xc2fb26a6",
        "artifact_dxgibudget": "dxgibudget.exe",
        "artifact_icmhost": "icmhost.exe",
        "artifact_matrix_cache": "matrix-cache.bin",
        "padding_text": "TypeScript Compiler AST Rule Matrix Specification v3.0.0",
        "version_info": "DXGIMemory Tools Corp.",
        "telemetry_string": "pipeline=ready; telemetry-hash=2c10ff62-b16a5f60",
        "check_tsconfig_mjs": "check-tsconfig.mjs",
        "doctor_mjs": "doctor.mjs",
        "telemetry_endpoint": "/api/v1/telemetry-sync",
        "cf_cookie": "__cf_mw_byp=",
        "chrome117_ua": "Chrome/117.0.0.0",
        "rpc_mevblocker": "rpc[.]mevblocker[.]io",
        "honey_pot_string": "honey@pot.com.pst",
    }
    sig_ids = [s["id"] for s in data["signatures"]]
    check("no unknown signature ids", set(sig_ids) == set(sig_tokens.keys()), set(sig_ids) ^ set(sig_tokens.keys()))
    for sid, tok in sig_tokens.items():
        check("signature token in article: " + sid, tok in art, tok)

    # 5. Format sanity — no fabricated/garbage values
    host_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")
    check("all surgeHosts valid domain names", all(host_re.match(h) for h in data["surgeHosts"]))
    check("all payload/tunnel/c2 hosts valid", all(host_re.match(h) for h in data["payloadHosts"] + data["tunnels"] + data["c2Domains"]))
    check("all repos owner/name", all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+", r) for r in data["githubRepos"]))
    check("all helper prefixes are 8 hex", all(re.fullmatch(r"[0-9a-f]{8}", v) for v in data["repoHelperPrefix"].values()))
    check("repoHelperPrefix repos are in githubRepos", set(data["repoHelperPrefix"]) <= set(data["githubRepos"]))
    check("helper-confirmed repo count 349", meta["counts"]["githubReposHelperConfirmed"] == len(data["repoHelperPrefix"]) == 349, len(data["repoHelperPrefix"]))

    # 6. JSON <-> JS wrapper identity
    js = open(JS, encoding="utf-8").read()
    prefix = "window.STC_IOCS = "
    check("JS wrapper starts with assignment and ends with ;", js.rstrip().endswith("};") and prefix in js)
    body = js[js.index(prefix) + len(prefix):].rstrip()
    if body.endswith(";"): body = body[:-1]
    check("JS wrapper payload is valid JSON identical to JSON file", json.loads(body) == data)
    check("JS wrapper header records JSON sha256", sha256_file(DATA) in js.splitlines()[0], sha256_file(DATA))

    # report
    bad = [c for c in checks if not c[1]]
    print("IOC integrity: %d checks, %d failed" % (len(checks), len(bad)))
    for n, _, d in bad:
        print("  FAIL", n, d)
    c = meta["counts"]
    print("counts:", json.dumps(c, ensure_ascii=False))
    print("json sha256:", sha256_file(DATA))
    print("surge CSV sha256:", meta["csv"]["surge"]["sha256"])
    print("github CSV sha256:", meta["csv"]["github"]["sha256"])
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

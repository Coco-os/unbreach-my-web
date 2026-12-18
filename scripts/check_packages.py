#!/usr/bin/env python3
"""Unbreach my web - dependency verification against the official registries.

Usage: python3 check_packages.py <project> [--json output.json] [--workers 16]

For every direct dependency in package.json, requirements*.txt and
composer.json it checks in the official registry:
  - that it exists (a package that does not exist may be an LLM
    hallucination that someone later registers with malware: slopsquatting);
  - its age and the age of its latest version;
  - whether it has install scripts (npm: preinstall, install, postinstall);
  - whether it declares a repository;
  - whether its name is very close to a popular package (typosquatting).

Standard library only. Queries run in parallel.
"""
import argparse
import concurrent.futures as cf
import datetime as dt
import json
import pathlib
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = {"User-Agent": "unbreach-my-web/2 (+dependency audit)"}
NEW_DAYS = 90          # package created less than this ago: VERY NEW
FRESH_RELEASE_DAYS = 7 # latest version published less than this ago: review

POPULAR = {
    "npm": """react react-dom next vue nuxt svelte angular express koa fastify hapi nestjs
lodash underscore axios node-fetch request got superagent moment dayjs date-fns luxon
chalk commander yargs inquirer debug dotenv cors helmet morgan body-parser cookie-parser
jsonwebtoken bcrypt bcryptjs argon2 passport mongoose sequelize prisma typeorm knex pg mysql
mysql2 sqlite3 redis ioredis socket.io ws uuid nanoid zod joi yup ajv validator dompurify
marked webpack vite rollup esbuild babel-core typescript eslint prettier jest mocha vitest
tailwindcss postcss autoprefixer sass styled-components classnames clsx multer sharp
nodemailer stripe firebase supabase openai bootstrap jquery three d3 chart.js""".split(),
    "pypi": """requests urllib3 numpy pandas scipy matplotlib seaborn django flask fastapi
uvicorn gunicorn sqlalchemy psycopg2 psycopg2-binary pymysql redis celery pydantic boto3
botocore pillow cryptography pyjwt bcrypt argon2-cffi jinja2 click rich typer httpx aiohttp
beautifulsoup4 lxml selenium scikit-learn tensorflow torch transformers openai stripe
python-dotenv pyyaml setuptools pytest""".split(),
    "packagist": """laravel/framework symfony/symfony guzzlehttp/guzzle monolog/monolog
phpunit/phpunit doctrine/orm twig/twig vlucas/phpdotenv firebase/php-jwt stripe/stripe-php
phpmailer/phpmailer league/flysystem nesbot/carbon""".split(),
}


def lev(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 99
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def similar_to(name: str, eco: str):
    base = name.split("/")[-1].lower()
    full = name.lower()
    for p in POPULAR[eco]:
        if full == p:
            return None
    for p in POPULAR[eco]:
        pb = p.split("/")[-1]
        limit = 1 if len(pb) <= 5 else 2
        if 0 < lev(base, pb) <= limit or (base != pb and base.replace("-", "").replace("_", "") == pb.replace("-", "").replace("_", "")):
            return p
    return None


def get_json(url: str, timeout: int = 20):
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception as e:  # network down, proxy, timeout
        return None, str(e)


def parse_date(s):
    if not s:
        return None
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def days_since(d):
    if not d:
        return None
    return (dt.datetime.now(dt.timezone.utc) - d).days


# ------------------------------------------------------------- registries ---
def check_npm(name, _spec):
    status, data = get_json("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"))
    r = {"eco": "npm", "name": name}
    if status == 404:
        return {**r, "exists": False}
    if status != 200:
        return {**r, "error": f"HTTP {status}: {data}"}
    times = data.get("time", {})
    latest = (data.get("dist-tags") or {}).get("latest")
    vinfo = (data.get("versions") or {}).get(latest, {})
    scripts = vinfo.get("scripts") or {}
    install = sorted(k for k in scripts if k in ("preinstall", "install", "postinstall"))
    return {
        **r,
        "exists": True,
        "created": times.get("created"),
        "latest": latest,
        "latest_date": times.get(latest),
        "maintainers": len(data.get("maintainers") or []),
        "repository": bool(data.get("repository")),
        "install_scripts": {k: scripts[k] for k in install},
        "deprecated": vinfo.get("deprecated"),
    }


def check_pypi(name, _spec):
    status, data = get_json(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
    r = {"eco": "pypi", "name": name}
    if status == 404:
        return {**r, "exists": False}
    if status != 200:
        return {**r, "error": f"HTTP {status}: {data}"}
    info = data.get("info", {})
    releases = data.get("releases", {})
    dates = [parse_date(f.get("upload_time_iso_8601")) for files in releases.values() for f in files]
    dates = [d for d in dates if d]
    latest = info.get("version")
    ldates = [parse_date(f.get("upload_time_iso_8601")) for f in releases.get(latest, [])]
    ldates = [d for d in ldates if d]
    urls = info.get("project_urls") or {}
    return {
        **r,
        "exists": True,
        "created": min(dates).isoformat() if dates else None,
        "latest": latest,
        "latest_date": max(ldates).isoformat() if ldates else None,
        "maintainers": None,
        "repository": bool(urls) or bool(info.get("home_page")),
        "install_scripts": {},
        "deprecated": None,
    }


def check_packagist(name, _spec):
    if "/" not in name:
        return {"eco": "packagist", "name": name, "skip": "not a Packagist package"}
    status, data = get_json(f"https://repo.packagist.org/p2/{name}.json")
    r = {"eco": "packagist", "name": name}
    if status == 404:
        return {**r, "exists": False}
    if status != 200:
        return {**r, "error": f"HTTP {status}: {data}"}
    versions = (data.get("packages") or {}).get(name) or []
    dates = [parse_date(v.get("time")) for v in versions]
    dates = [d for d in dates if d]
    latest = versions[0] if versions else {}
    scripts = latest.get("scripts") or {}
    return {
        **r,
        "exists": True,
        "created": min(dates).isoformat() if dates else None,
        "latest": latest.get("version"),
        "latest_date": latest.get("time"),
        "maintainers": None,
        "repository": bool(latest.get("source")),
        "install_scripts": {k: v for k, v in scripts.items() if "install" in k.lower()},
        "deprecated": latest.get("abandoned"),
    }


CHECKERS = {"npm": check_npm, "pypi": check_pypi, "packagist": check_packagist}


# ------------------------------------------------------------- manifests ---
def deps_from_project(root: pathlib.Path):
    out = []
    pj = root / "package.json"
    if pj.exists():
        data = json.loads(pj.read_text(encoding="utf-8"))
        for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            for n, spec in (data.get(sec) or {}).items():
                if isinstance(spec, str) and spec.startswith(("file:", "link:", "workspace:", "git", "http")):
                    out.append(("npm", n, spec, "unregistered source: review by hand"))
                else:
                    out.append(("npm", n, spec, None))
    for req in sorted(root.glob("requirements*.txt")):
        for line in req.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "git+", "http")):
                if line.startswith(("git+", "http")):
                    out.append(("pypi", line, "", "unregistered source: review by hand"))
                continue
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", line)
            if m:
                out.append(("pypi", m.group(1), line[m.end():].strip(), None))
    cj = root / "composer.json"
    if cj.exists():
        data = json.loads(cj.read_text(encoding="utf-8"))
        for sec in ("require", "require-dev"):
            for n, spec in (data.get(sec) or {}).items():
                if n == "php" or n.startswith(("ext-", "lib-")):
                    continue
                out.append(("packagist", n, spec, None))
    seen, uniq = set(), []
    for d in out:
        if (d[0], d[1]) not in seen:
            seen.add((d[0], d[1]))
            uniq.append(d)
    return uniq


# -------------------------------------------------------------- analysis ---
def assess(res):
    flags = []
    if res.get("skip"):
        return "N/A", [res["skip"]]
    if res.get("error"):
        return "NOT VERIFIED", [res["error"]]
    if res.get("exists") is False:
        return "FAIL", ["DOES NOT EXIST in the registry (possible hallucination or misspelt name)"]
    age = days_since(parse_date(res.get("created")))
    if age is not None and age < NEW_DAYS:
        flags.append(f"VERY NEW (created {age} days ago)")
    lage = days_since(parse_date(res.get("latest_date")))
    if lage is not None and lage < FRESH_RELEASE_DAYS:
        flags.append(f"latest version published {lage} days ago (check whether it was an account takeover)")
    if res.get("install_scripts"):
        flags.append("install scripts: " + ", ".join(f"{k}={v!r}" for k, v in res["install_scripts"].items()))
    if res.get("repository") is False:
        flags.append("no declared repository")
    if res.get("maintainers") == 1:
        flags.append("single maintainer")
    if res.get("deprecated"):
        flags.append(f"deprecated/abandoned: {res['deprecated']}")
    sim = similar_to(res["name"], res["eco"])
    if sim:
        flags.append(f"SIMILAR TO '{sim}' (possible typosquatting)")
    serious = any(f.startswith(("VERY NEW", "SIMILAR TO")) for f in flags)
    if serious:
        return "FAIL", flags
    if any(f.startswith(("install scripts", "latest version", "deprecated")) for f in flags):
        return "REVIEW", flags
    return "OK", flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("project")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--workers", type=int, default=16)
    a = ap.parse_args()
    root = pathlib.Path(a.project).resolve()
    deps = deps_from_project(root)
    if not deps:
        print("No package.json, requirements*.txt or composer.json found.")
        return 0

    results = []
    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        futs = {}
        for eco, name, spec, note in deps:
            if note:
                results.append({"eco": eco, "name": name, "spec": spec, "status": "REVIEW", "flags": [note]})
                continue
            futs[ex.submit(CHECKERS[eco], name, spec)] = (eco, name, spec)
        for f in cf.as_completed(futs):
            eco, name, spec = futs[f]
            try:
                res = f.result()
            except Exception as e:
                res = {"eco": eco, "name": name, "error": str(e)}
            status, flags = assess(res)
            results.append({**res, "spec": spec, "status": status, "flags": flags})

    order = {"FAIL": 0, "NOT VERIFIED": 1, "REVIEW": 2, "OK": 3, "N/A": 4}
    results.sort(key=lambda r: (order.get(r["status"], 9), r["eco"], r["name"]))
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
        if r["status"] != "OK" or r["flags"]:
            print(f"{r['status']:<14} {r['eco']:<9} {r['name']} {r.get('spec') or ''}".rstrip())
            for fl in r["flags"]:
                print(f"{'':<25}- {fl}")
    print("")
    print(f"{len(results)} dependencies: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items(), key=lambda kv: order.get(kv[0], 9))))
    if counts.get("NOT VERIFIED"):
        print("NOT VERIFIED ones could not be queried (network or registry); repeat or review by hand.")
    if a.json_out:
        pathlib.Path(a.json_out).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    return 1 if counts.get("FAIL") else 0


if __name__ == "__main__":
    sys.exit(main())

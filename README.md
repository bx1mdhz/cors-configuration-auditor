# CORS Configuration Auditor

![Preview](docs/preview.svg)

![KADIM Mohamed signature](static/signature.svg)

BY: KADIM Mohamed

Audit a CORS configuration **you own** from pasted HTTP response headers or a
JSON config. Score 0–100, grade A–F, severity findings with plain-English
fixes. **Offline input analysis only** — it never contacts, scans, or attacks
any website.

## What it checks

| Check | Why it matters |
| --- | --- |
| Wildcard origin `*` | Any website can read API responses in a visitor's browser |
| Wildcard + credentials | Dangerous combination; browsers block it, intent is unsafe |
| Reflected origin | Echoing any Origin lets every site pass the CORS check |
| `null` origin | Sandboxed frames/local files can often obtain `Origin: null` |
| Insecure `http://` origins | Plain http can be intercepted (localhost is only a low note) |
| Overly broad subdomains | `*.example.com` trusts every subdomain; `*.com` is critical |
| Missing `Vary: Origin` | Caches may serve one origin's CORS response to another |
| Allowed methods | `TRACE`/`TRACK`/`CONNECT` and `*` should not be exposed |
| Allowed headers wildcard | `*` lets any origin send custom/auth headers |
| Exposed headers | `*`, `Authorization`, `Cookie`, `Set-Cookie` leak to JavaScript |
| `Access-Control-Max-Age` | Over 1 day delays policy tightening reaching browsers |
| Private Network Access | Lets websites reach the visitor's local network |
| Origin format | Paths/trailing slashes never match; one origin per header |

Score starts at 100 and drops per finding (critical −20, high −12,
medium −6, low −3). Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below 40.

## Input formats

Paste response headers:

```text
Access-Control-Allow-Origin: https://app.example.com
Access-Control-Allow-Credentials: true
Access-Control-Allow-Methods: GET, POST
Access-Control-Allow-Headers: Content-Type, X-CSRF-Token
Access-Control-Expose-Headers: X-Request-Id
Access-Control-Max-Age: 600
Vary: Origin
```

Or a JSON config (`allow_origins`, `allow_credentials`, `allow_methods`,
`allow_headers`, `expose_headers`, `max_age`, `vary`,
`allow_private_network`, `reflect_origin`). A JSON header map also works.

## Demos

- **good** — one exact https origin, credentials, GET/POST, `Vary: Origin`.
- **bad** — `*` + credentials, `null`, http origin, `TRACE`, wildcard
  headers, exposed `Set-Cookie`, 30-day max-age, private network allowed.
- **mixed** — wildcard subdomain, http legacy origin, no `Vary`, long max-age.

## ⚠️ Legal warning

**Only audit CORS configurations for systems you own or have written
permission to test.** This is a defensive, offline tool for your own systems.
It does not scan or attack other sites, and you must not use its findings to
attack systems you do not own.

## Run it

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Web UI (port 3131)
python app.py
# open http://127.0.0.1:3131

# Command line
python cli.py --list-demos
python cli.py --demo good
python cli.py --demo bad --out report.md
python cli.py --headers my-headers.txt --out report.md
python cli.py --json my-cors.json
python cli.py --list

# Tests
pip install -r requirements-dev.txt
python -m pytest -q
```

Audit history is stored in a local SQLite file (`cors_audits.db`, created on
first run). Markdown reports can be exported from the web UI or `--out`.

## License

MIT — see [LICENSE](LICENSE).

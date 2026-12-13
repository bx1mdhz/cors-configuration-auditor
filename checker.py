"""Offline CORS configuration auditor.

Analyses only text you paste: HTTP response headers or a JSON config.
It never contacts, scans, or attacks any website.
"""
import json, re
from urllib.parse import urlparse

DEDUCTIONS={"critical":20,"high":12,"medium":6,"low":3}
SENSITIVE_HEADERS={"authorization","cookie","set-cookie","x-api-key","proxy-authorization"}
DANGEROUS_METHODS={"TRACE":"critical","TRACK":"critical","CONNECT":"high"}

def grade_for(score):
    return "A" if score>=90 else "B" if score>=75 else "C" if score>=60 else "D" if score>=40 else "F"

def _list(v):
    if v is None: return []
    if isinstance(v,(list,tuple,set)): return [str(x).strip() for x in v if str(x).strip()]
    return [x.strip() for x in str(v).split(",") if x.strip()]

def _bool(v):
    if isinstance(v,bool): return v
    return str(v).strip().lower() in ("true","yes","1","on")

def _get(d,*keys,default=None):
    low={str(k).lower().replace("-","_"):v for k,v in d.items()}
    for k in keys:
        if k.lower().replace("-","_") in low: return low[k.lower().replace("-","_")]
    return default

def parse_headers(text):
    """Parse pasted HTTP headers (status line and blank lines ignored)."""
    headers={}
    for line in (text or "").splitlines():
        line=line.strip()
        if not line or ":" not in line or line.upper().startswith("HTTP/"): continue
        k,v=line.split(":",1); k=k.strip().lower(); v=v.strip()
        headers[k]=headers[k]+", "+v if k in headers else v
    cfg={
      "allow_origins":_list(headers.get("access-control-allow-origin")),
      "allow_credentials":_bool(headers.get("access-control-allow-credentials","false")),
      "allow_methods":[m.upper() for m in _list(headers.get("access-control-allow-methods"))],
      "allow_headers":_list(headers.get("access-control-allow-headers")),
      "expose_headers":_list(headers.get("access-control-expose-headers")),
      "max_age":headers.get("access-control-max-age"),
      "vary":_list(headers.get("vary")),
      "allow_private_network":_bool(headers.get("access-control-allow-private-network","false")),
      "reflect_origin":False,"raw_headers":headers}
    # A single ACAO header must contain ONE origin; space-separated = invalid.
    acao=headers.get("access-control-allow-origin","")
    cfg["multiple_origins_in_one_header"]=bool(acao and " " in acao.strip() and "," not in acao)
    if cfg["multiple_origins_in_one_header"]:
        cfg["allow_origins"]=acao.split()
    return cfg

def normalise_config(raw):
    raw=raw or {}
    # JSON may be a header map
    if any(str(k).lower().startswith("access-control-") for k in raw):
        text="\n".join(f"{k}: {v}" for k,v in raw.items() if k.lower()!="name")
        cfg=parse_headers(text); cfg["name"]=str(raw.get("name") or "My CORS config"); return cfg,[]
    warnings=[]
    max_age=_get(raw,"max_age","access_control_max_age","maxAge")
    try: max_age=int(max_age) if max_age not in (None,"") else None
    except (TypeError,ValueError): warnings.append(f"max_age {max_age!r} is not a number"); max_age=None
    cfg={
      "name":str(_get(raw,"name",default="My CORS config") or "My CORS config"),
      "allow_origins":_list(_get(raw,"allow_origins","allowed_origins","origins","allow_origin","access_control_allow_origin")),
      "allow_credentials":_bool(_get(raw,"allow_credentials","allowed_credentials","credentials","access_control_allow_credentials",default=False)),
      "allow_methods":[m.upper() for m in _list(_get(raw,"allow_methods","allowed_methods","methods","access_control_allow_methods"))],
      "allow_headers":_list(_get(raw,"allow_headers","allowed_headers","headers","access_control_allow_headers")),
      "expose_headers":_list(_get(raw,"expose_headers","exposed_headers","access_control_expose_headers")),
      "max_age":max_age,
      "vary":_list(_get(raw,"vary","Vary")),
      "allow_private_network":_bool(_get(raw,"allow_private_network","access_control_allow_private_network",default=False)),
      "reflect_origin":_bool(_get(raw,"reflect_origin","reflects_origin","origin_reflection",default=False)),
      "multiple_origins_in_one_header":bool(_get(raw,"multiple_origins_in_one_header",default=False)),
    }
    return cfg,warnings

def parse_input(text,name="My CORS config"):
    text=(text or "").strip()
    if text.startswith("{"):
        data=json.loads(text)
        if not isinstance(data,dict): raise ValueError("JSON config must be an object")
        cfg,warnings=normalise_config(data)
        if name and name!="My CORS config": cfg["name"]=name
        return cfg,warnings
    cfg=parse_headers(text); cfg["name"]=name
    # normalise max_age
    warnings=[]
    if cfg.get("max_age") not in (None,""):
        try: cfg["max_age"]=int(cfg["max_age"])
        except ValueError: warnings.append("Access-Control-Max-Age is not a number"); cfg["max_age"]=None
    else: cfg["max_age"]=None
    return cfg,warnings

def audit_config(cfg):
    cfg=dict(cfg); cfg.setdefault("name","My CORS config")
    origins=cfg.get("allow_origins") or []; creds=bool(cfg.get("allow_credentials"))
    methods=[m.upper() for m in cfg.get("allow_methods") or []]
    aheaders=cfg.get("allow_headers") or []; eheaders=cfg.get("expose_headers") or []
    vary=[v.lower() for v in cfg.get("vary") or []]
    findings=[]
    def add(fid,sev,title,detail,fix): findings.append({"id":fid,"severity":sev,"title":title,"detail":detail,"fix":fix})
    lower=[o.lower() for o in origins]
    reflected=bool(cfg.get("reflect_origin")) or any(o in ("{origin}","reflect","reflected","request.origin",".*","^.*$") or "{origin}" in o for o in lower)
    if not origins and not reflected:
        add("missing-acao","medium","No allowed origin configured","No Access-Control-Allow-Origin value was found, so browsers will block cross-origin reads (or CORS is not set up yet).","If this API should be called from a browser, allow only your own exact https origin, e.g. https://app.example.com.")
    if "*" in origins:
        add("wildcard-origin","high","Wildcard origin (*) allows any website","Any site on the internet can read responses from this API in a visitor's browser.","Replace * with an exact allow-list of your own origins, e.g. https://app.example.com.")
        if creds:
            add("wildcard-with-credentials","critical","Wildcard origin combined with credentials","Access-Control-Allow-Credentials: true with * is blocked by browsers and shows a dangerous intent: any site with the user's cookies/session.","Never combine credentials with *. List exact trusted origins and only enable credentials if cookies/Authorization are truly needed.")
    if reflected:
        add("reflected-origin","critical" if creds else "high","Origin appears to be reflected back","Reflecting whatever Origin a request sends lets any website pass the CORS check"+(" with credentials, so it can read authenticated responses." if creds else "."),"Compare the Origin against a fixed allow-list and only echo it back when it matches exactly.")
    if "null" in lower:
        add("null-origin","critical" if creds else "high","'null' origin is allowed","Sandboxed frames and local files send Origin: null, so attackers can often obtain it.","Remove null from the allow-list; allow only your exact https origins.")
    for o in origins:
        lo=o.lower()
        if lo.startswith("http://"):
            host=urlparse(o).hostname or ""
            if host in ("localhost","127.0.0.1","::1"):
                add("http-localhost-origin","low",f"Local http origin allowed: {o}","Fine for local development, risky if shipped to production.","Remove localhost origins from production config.")
            else:
                add("insecure-http-origin","high",f"Insecure http origin allowed: {o}","Plain http can be intercepted or modified on the network, so that origin cannot be trusted.","Use the https version of this origin and redirect http to https.")
        if lo.startswith(("file://","data:")):
            add("dangerous-scheme-origin","high",f"Dangerous origin scheme: {o}","Local-file/data origins are not a trusted website identity.","Remove it and allow only exact https origins.")
        if "*." in o:
            domain=o.split("*.",1)[1].strip("/").lower()
            parts=[p for p in domain.split(".") if p]
            if len(parts)<=1:
                add("overly-broad-subdomain","critical",f"Extremely broad subdomain wildcard: {o}","This trusts almost every site under a public suffix.","Allow exact hostnames only, e.g. https://app.example.com.")
            else:
                add("broad-subdomain","medium",f"Wildcard subdomain trusted: {o}","Every subdomain is trusted; one weak or taken-over subdomain can abuse this API.","List the exact subdomains you need instead of a wildcard.")
        parsed=urlparse(o)
        if parsed.scheme in ("http","https") and parsed.path not in ("","/"):
            add("origin-has-path","medium",f"Origin contains a path: {o}","An Origin is only scheme + host + port; a path will never match a real Origin header.","Remove the path, keeping e.g. https://app.example.com.")
        elif o.endswith("/") and o not in ("*","null"):
            add("origin-trailing-slash","low",f"Origin ends with a slash: {o}","Real Origin headers have no trailing slash, so this may never match.","Remove the trailing slash.")
    if len(origins)>20:
        add("many-origins","low",f"Very large origin allow-list ({len(origins)})","Long lists often contain forgotten, stale partners.","Review the list and remove origins you no longer use.")
    if cfg.get("multiple_origins_in_one_header"):
        add("multiple-origins-one-header","medium","Several origins in one Access-Control-Allow-Origin header","Browsers accept only one origin (or *) in this header, so this config will fail or behave unpredictably.","Echo back the single matching origin from your allow-list per request.")
    # Vary
    specific=any(o not in ("*","null") for o in origins) or reflected
    if specific and "origin" not in vary and "*" not in vary:
        add("missing-vary-origin","medium","Missing Vary: Origin","Caches may serve one origin's CORS response to a different origin.","Add 'Vary: Origin' (and Vary: Access-Control-Request-Headers, Access-Control-Request-Method for preflights).")
    # Methods
    if "*" in methods:
        add("wildcard-methods","critical" if creds else "high","Wildcard allowed methods (*)","Any HTTP method is allowed cross-origin, including destructive ones.","List only the methods this API needs, e.g. GET, POST.")
    for m in methods:
        if m in DANGEROUS_METHODS:
            add(f"dangerous-method-{m.lower()}",DANGEROUS_METHODS[m],f"Dangerous method allowed: {m}",f"{m} should almost never be exposed to browsers cross-origin.",f"Remove {m} from Access-Control-Allow-Methods.")
    if origins and not methods:
        add("missing-methods","low","No allowed methods listed","Preflight requests for non-simple methods will fail; this may be intentional for a read-only API.","If browsers must use POST/PUT/DELETE, list exactly those methods.")
    # Headers
    if "*" in aheaders:
        add("wildcard-allow-headers","high","Wildcard allowed headers (*)","Any request header is allowed, including custom auth headers from any origin.","List only headers your frontend sends, e.g. Content-Type, X-CSRF-Token.")
    sens=[h for h in aheaders if h.lower() in SENSITIVE_HEADERS]
    if sens and ("*" in origins or reflected or "null" in lower):
        add("sensitive-allow-headers","high",f"Sensitive headers allowed from untrusted origins: {', '.join(sens)}","Combined with a broad origin rule, other sites can send credential-like headers.","Tighten origins to an exact allow-list first; keep sensitive headers only if needed.")
    if "*" in eheaders:
        add("wildcard-expose-headers","medium","Wildcard exposed headers (*)","Browser JavaScript from allowed origins can read every response header.","Expose only headers the frontend needs, e.g. X-Request-Id.")
    esens=[h for h in eheaders if h.lower() in SENSITIVE_HEADERS]
    if esens:
        add("sensitive-expose-headers","high",f"Sensitive headers exposed to JavaScript: {', '.join(esens)}","Exposing credential-like response headers helps token theft if any allowed origin is compromised.","Never expose Authorization, Cookie or Set-Cookie; expose only safe metadata headers.")
    if len(eheaders)>10:
        add("many-expose-headers","low",f"Many exposed headers ({len(eheaders)})","Each exposed header is extra information for cross-origin JavaScript.","Trim to the few headers your frontend actually reads.")
    # Max-Age
    ma=cfg.get("max_age")
    if ma is None:
        if origins: add("missing-max-age","low","No Access-Control-Max-Age","Browsers will use a short default preflight cache; mostly a performance point.","Set a modest value such as 600 (10 minutes).")
    elif isinstance(ma,int) and ma<0:
        add("negative-max-age","medium","Negative Access-Control-Max-Age","A negative cache time is invalid and may be ignored.","Use a value between 0 and 86400.")
    elif isinstance(ma,int) and ma>86400:
        add("max-age-too-long","medium" if ma<=604800 else "high",f"Preflight cache too long: {ma} seconds","A very long max-age means a tightened CORS policy takes a long time to reach browsers.","Cap Access-Control-Max-Age at 86400 (1 day) or less, e.g. 600.")
    # Private network
    if cfg.get("allow_private_network"):
        broad="*" in origins or reflected or "null" in lower
        add("private-network-access","high" if broad else "medium","Private Network Access is allowed","This lets websites reach devices/services on the visitor's local/private network.","Remove Access-Control-Allow-Private-Network unless you truly serve a local-network use case, and then only for exact trusted origins.")
    if creds and not origins:
        add("credentials-without-origin","low","Credentials enabled but no origin allowed","This combination does nothing useful and may hide a config mistake.","Either list exact trusted origins or turn credentials off.")
    score=max(0,100-sum(DEDUCTIONS[f["severity"]] for f in findings))
    counts={}
    for f in findings: counts[f["severity"]]=counts.get(f["severity"],0)+1
    # JSON-safe config (drop raw headers duplication keep small)
    safe={k:v for k,v in cfg.items() if k!="raw_headers"}
    return {"name":cfg.get("name","My CORS config"),"score":score,"grade":grade_for(score),
            "findings":findings,"counts":counts,"config":safe}

def audit_text(text,name="My CORS config"):
    cfg,warnings=parse_input(text,name); result=audit_config(cfg); result["warnings"]=warnings; return result

"""Demo CORS configs: good / bad / mixed. Fictional example.com only."""
from checker import audit_config, normalise_config
DEMO_CONFIGS={
 "good":{"name":"Demo good config","allow_origins":["https://app.example.com"],
   "allow_credentials":True,"allow_methods":["GET","POST"],
   "allow_headers":["Content-Type","X-CSRF-Token"],"expose_headers":["X-Request-Id"],
   "max_age":600,"vary":["Origin"],"allow_private_network":False},
 "bad":{"name":"Demo bad config","allow_origins":["*","null","http://partner.example.com"],
   "allow_credentials":True,"allow_methods":["*","TRACE","DELETE"],
   "allow_headers":["*","Authorization"],"expose_headers":["*","Set-Cookie"],
   "max_age":2592000,"vary":[],"allow_private_network":True},
 "mixed":{"name":"Demo mixed config","allow_origins":["https://*.example.com","http://legacy.example.com"],
   "allow_credentials":False,"allow_methods":["GET","POST","PUT","DELETE"],
   "allow_headers":["Content-Type","Authorization"],"expose_headers":["X-Request-Id","X-Total-Count"],
   "max_age":172800,"vary":[],"allow_private_network":False},
}
def run_demo(key):
    raw=DEMO_CONFIGS.get(key)
    if raw is None: return None
    cfg,_=normalise_config(raw); result=audit_config(cfg); result["demo_key"]=key; result["warnings"]=[]; return result

import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from checker import audit_config, audit_text, grade_for, normalise_config, parse_headers, parse_input
from demo_data import DEMO_CONFIGS, run_demo
from report import to_markdown
import db as dbmod

def ids(result): return {f["id"] for f in result["findings"]}
def audit(**kw):
    base={"name":"t","allow_origins":["https://app.example.com"],"allow_credentials":False,
          "allow_methods":["GET"],"allow_headers":["Content-Type"],"expose_headers":[],
          "max_age":600,"vary":["Origin"]}
    base.update(kw); cfg,_=normalise_config(base); return audit_config(cfg)

def test_good_demo_perfect():
    r=run_demo("good"); assert r["score"]==100 and r["grade"]=="A" and r["findings"]==[]
def test_bad_demo_low():
    r=run_demo("bad"); assert r["score"]<40 and r["grade"]=="F"
def test_mixed_between():
    assert run_demo("bad")["score"] < run_demo("mixed")["score"] < run_demo("good")["score"]
def test_unknown_demo(): assert run_demo("nope") is None
def test_demo_keys(): assert set(DEMO_CONFIGS)=={"good","bad","mixed"}
@pytest.mark.parametrize("score,grade",[(100,"A"),(90,"A"),(89,"B"),(75,"B"),(60,"C"),(40,"D"),(39,"F"),(0,"F")])
def test_grades(score,grade): assert grade_for(score)==grade
def test_wildcard_origin(): assert "wildcard-origin" in ids(audit(allow_origins=["*"]))
def test_wildcard_credentials_critical():
    r=audit(allow_origins=["*"],allow_credentials=True)
    f=[x for x in r["findings"] if x["id"]=="wildcard-with-credentials"][0]
    assert f["severity"]=="critical"
def test_wildcard_no_credentials_no_combo():
    assert "wildcard-with-credentials" not in ids(audit(allow_origins=["*"]))
def test_reflected_flag(): assert "reflected-origin" in ids(audit(reflect_origin=True))
def test_reflected_placeholder(): assert "reflected-origin" in ids(audit(allow_origins=["{origin}"]))
def test_reflected_credentials_critical():
    r=audit(reflect_origin=True,allow_credentials=True)
    assert [f for f in r["findings"] if f["id"]=="reflected-origin"][0]["severity"]=="critical"
def test_null_origin(): assert "null-origin" in ids(audit(allow_origins=["null"]))
def test_http_origin_high():
    r=audit(allow_origins=["http://app.example.com"])
    assert "insecure-http-origin" in ids(r)
def test_http_localhost_low():
    r=audit(allow_origins=["http://localhost:3000"])
    assert "http-localhost-origin" in ids(r) and "insecure-http-origin" not in ids(r)
def test_broad_subdomain(): assert "broad-subdomain" in ids(audit(allow_origins=["https://*.example.com"]))
def test_extremely_broad_subdomain():
    assert "overly-broad-subdomain" in ids(audit(allow_origins=["https://*.com"]))
def test_missing_vary(): assert "missing-vary-origin" in ids(audit(vary=[]))
def test_vary_star_ok(): assert "missing-vary-origin" not in ids(audit(vary=["*"]))
def test_trace_method(): assert "dangerous-method-trace" in ids(audit(allow_methods=["GET","TRACE"]))
def test_connect_method(): assert "dangerous-method-connect" in ids(audit(allow_methods=["CONNECT"]))
def test_wildcard_methods(): assert "wildcard-methods" in ids(audit(allow_methods=["*"]))
def test_wildcard_allow_headers(): assert "wildcard-allow-headers" in ids(audit(allow_headers=["*"]))
def test_sensitive_headers_broad_origin():
    assert "sensitive-allow-headers" in ids(audit(allow_origins=["*"],allow_headers=["Authorization"]))
def test_sensitive_headers_exact_origin_ok():
    assert "sensitive-allow-headers" not in ids(audit(allow_headers=["Authorization"]))
def test_wildcard_expose(): assert "wildcard-expose-headers" in ids(audit(expose_headers=["*"]))
def test_sensitive_expose(): assert "sensitive-expose-headers" in ids(audit(expose_headers=["Set-Cookie"]))
def test_max_age_too_long(): assert "max-age-too-long" in ids(audit(max_age=172800))
def test_max_age_very_long_high():
    r=audit(max_age=2592000)
    assert [f for f in r["findings"] if f["id"]=="max-age-too-long"][0]["severity"]=="high"
def test_max_age_ok_boundary(): assert "max-age-too-long" not in ids(audit(max_age=86400))
def test_negative_max_age(): assert "negative-max-age" in ids(audit(max_age=-5))
def test_missing_max_age_low(): assert "missing-max-age" in ids(audit(max_age=None))
def test_private_network(): assert "private-network-access" in ids(audit(allow_private_network=True))
def test_private_network_broad_high():
    r=audit(allow_origins=["*"],allow_private_network=True)
    assert [f for f in r["findings"] if f["id"]=="private-network-access"][0]["severity"]=="high"
def test_missing_acao(): assert "missing-acao" in ids(audit(allow_origins=[]))
def test_origin_path(): assert "origin-has-path" in ids(audit(allow_origins=["https://app.example.com/api"]))
def test_origin_trailing_slash(): assert "origin-trailing-slash" in ids(audit(allow_origins=["https://app.example.com/"]))
def test_file_origin(): assert "dangerous-scheme-origin" in ids(audit(allow_origins=["file://"]))
def test_score_floor_zero():
    r=audit(allow_origins=["*","null","http://x.example.com"],allow_credentials=True,
            allow_methods=["*","TRACE"],allow_headers=["*"],expose_headers=["*","Set-Cookie"],
            max_age=9999999,vary=[],allow_private_network=True)
    assert r["score"]==0
def test_findings_have_fixes():
    assert all(f["fix"] and f["detail"] for f in run_demo("bad")["findings"])
def test_parse_headers():
    cfg=parse_headers("HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://app.example.com\nAccess-Control-Allow-Credentials: true\nVary: Origin\n")
    assert cfg["allow_origins"]==["https://app.example.com"] and cfg["allow_credentials"] is True
def test_parse_headers_multiple_origins_one_header():
    r=audit_text("Access-Control-Allow-Origin: https://a.example.com https://b.example.com\nVary: Origin\nAccess-Control-Max-Age: 600\nAccess-Control-Allow-Methods: GET")
    assert "multiple-origins-one-header" in ids(r)
def test_parse_json_config():
    r=audit_text(json.dumps({"allow_origins":["*"],"allow_credentials":True}))
    assert "wildcard-with-credentials" in ids(r)
def test_parse_json_header_map():
    r=audit_text(json.dumps({"Access-Control-Allow-Origin":"*","Access-Control-Allow-Credentials":"true"}))
    assert "wildcard-origin" in ids(r)
def test_parse_invalid_json_raises():
    with pytest.raises(Exception): parse_input("{not json")
def test_alias_fields():
    cfg,_=normalise_config({"origins":"https://app.example.com","methods":"GET, POST","credentials":True})
    assert cfg["allow_methods"]==["GET","POST"] and cfg["allow_credentials"] is True
def test_markdown_report():
    md=to_markdown(run_demo("bad"))
    assert "CORS Configuration Audit" in md and "KADIM Mohamed" in md and "Fix:" in md
def test_db_roundtrip(tmp_path):
    conn=dbmod.init_db(str(tmp_path/"t.db")); aid=dbmod.save_audit(conn,run_demo("mixed"))
    got=dbmod.get_audit(conn,aid); assert got["score"]==run_demo("mixed")["score"]
    assert dbmod.list_audits(conn)[0]["id"]==aid; assert dbmod.get_audit(conn,9999) is None
def test_app_routes(tmp_path):
    from app import create_app
    client=create_app(str(tmp_path/"app.db")).test_client()
    assert client.get("/").status_code==200
    r=client.post("/audit",data={"demo":"good"}); assert r.status_code==302
    page=client.get(r.headers["Location"]); assert b"100/100" in page.data
    md=client.get(r.headers["Location"]+".md"); assert md.status_code==200 and b"KADIM Mohamed" in md.data
    r2=client.post("/audit",data={"name":"x","input":"Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true"})
    assert r2.status_code==302
    assert client.post("/audit",data={"demo":"nope"}).status_code==404
    assert client.get("/audit/9999").status_code==404
def test_cli_demo(capsys):
    import cli; assert cli.main(["--demo","good","--no-save"])==0
    assert "100/100" in capsys.readouterr().out
def test_cli_list_demos(capsys):
    import cli; assert cli.main(["--list-demos"])==0
    assert "mixed" in capsys.readouterr().out

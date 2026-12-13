"""Markdown report export."""
def to_markdown(audit):
    lines=[f"# CORS Configuration Audit — {audit.get('name','')}", "",
      f"**Score:** {audit.get('score')}/100  **Grade:** {audit.get('grade')}","",
      "> Offline analysis of pasted headers/config only. Only audit systems you own or have written permission to test.","",
      "## Configuration audited",""]
    cfg=audit.get("config") or {}
    for k in ("allow_origins","allow_credentials","allow_methods","allow_headers","expose_headers","max_age","vary","allow_private_network","reflect_origin"):
        if k in cfg: lines.append(f"- **{k}:** `{cfg[k]}`")
    lines+=["","## Findings",""]
    if not audit.get("findings"): lines.append("No findings. This configuration looks good.")
    for f in audit.get("findings",[]):
        lines+=[f"### [{f['severity'].upper()}] {f['title']}","",f["detail"],"",f"**Fix:** {f['fix']}",""]
    lines+=["---","","BY: KADIM Mohamed",""]
    return "\n".join(lines)

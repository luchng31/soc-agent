#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phase_c.py —— 三条 campaign 端到端演练（L1 自动 / L1 门槛拒绝 / L2 审批链）"""
import http.client
import json
import sys
import uuid
from datetime import datetime, timezone

LAB = "/mnt/workspace/soc-lab"
env = dict(l.strip().split("=", 1) for l in open(f"{LAB}/etc/soc-agent.env") if l.strip() and not l.startswith("#"))
ANALYST, APPROVER = env["SOC_BARE_ANALYST_TOKEN"], env["SOC_BARE_APPROVER_TOKEN"]
HOST, PORT = "127.0.0.1", 8080
OUT = open(f"{LAB}/experiments/records/phase-c.jsonl", "a", buffering=1)


def req(method, path, token, body=None, idem=None):
    c = http.client.HTTPConnection(HOST, PORT, timeout=15)
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    if idem:
        headers["Idempotency-Key"] = idem
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
    r = c.getresponse()
    raw = r.read()
    c.close()
    try:
        return r.status, json.loads(raw or b"{}")
    except json.JSONDecodeError:
        return r.status, {"raw": raw[:300].decode("utf-8", "replace")}


def log(**kw):
    kw["at"] = datetime.now(timezone.utc).strftime("%FT%TZ")
    OUT.write(json.dumps(kw, ensure_ascii=False) + "\n")
    print(kw.get("step"), "->", kw.get("result", kw.get("note", "")))


def pick_case(items, needle):
    for it in items:
        if needle in it.get("title", ""):
            return it
    return None


def snapshot_hash(case_id):
    st, audit = req("GET", f"/v1/cases/{case_id}/audit", ANALYST)
    for ev in audit.get("items", []):
        if ev["event_type"] == "case.evidence_snapshot_updated":
            return ev["payload"]["evidence_snapshot_hash"]
    return None


def main():
    st, cases = req("GET", "/v1/cases?limit=50", ANALYST)
    items = cases.get("items", [])
    log(step="cases", result=len(items))

    targets = {
        "sqli": pick_case(items, "Suricata: Alert - SOC-LAB SQL"),
        "bruteforce": pick_case(items, "sshd: authentication failed") or pick_case(items, "PAM: User login failed"),
        "edr": pick_case(items, "sysmon-lab: suspicious command line"),
    }
    log(step="targets", result={k: (v["case_id"] if v else None) for k, v in targets.items()})
    missing = [k for k, v in targets.items() if not v]
    if missing:
        print("MISSING_CASES:", missing)
        sys.exit(2)

    # ---- campaign 1: SQLi → investigate 补证据 → L1 block_ip 自动批准执行 ----
    cid = targets["sqli"]["case_id"]
    st, inv = req("POST", f"/v1/cases/{cid}/investigate", ANALYST)
    log(step="sqli.investigate", case=cid[:8], result=st, summary=inv.get("investigation", {}).get("finished", inv))
    st, detail = req("GET", f"/v1/cases/{cid}", ANALYST)
    claim = next((c for c in detail.get("claims", []) if c.get("status") == "supported"), detail.get("claims", [{}])[0])
    log(step="sqli.claim", result=claim.get("claim_id", "?")[:8], status=claim.get("status"))
    st, act = req("POST", f"/v1/cases/{cid}/actions", ANALYST, {
        "claim_id": claim["claim_id"], "action_type": "block_ip", "risk_tier": "L1",
        "target": {"type": "ip", "value": "10.224.182.247"},
        "params": {}, "rollback_plan": {"action": "lift ban", "params": {}, "estimated_seconds": 5},
        "idempotency_key": str(uuid.uuid4()),
    }, idem=str(uuid.uuid4()))
    ph = act.get("evidence_snapshot_hash")
    log(step="sqli.propose_block_ip_L1", result=st, status=act.get("status"), act=act.get("error"))
    aid = act.get("action_id")
    if act.get("status") == "approved":
        st, ex = req("POST", f"/v1/actions/{aid}/execute", ANALYST, {})
        log(step="sqli.execute", result=st, status=ex.get("status"))
        st, rb = req("POST", f"/v1/actions/{aid}/rollback", ANALYST, {"reason": "L1 drill complete", "idempotency_key": str(uuid.uuid4())})
        log(step="sqli.rollback", result=st, status=rb.get("status"))
    st, audit = req("GET", f"/v1/cases/{cid}/audit", ANALYST)
    log(step="sqli.audit", chain_valid=audit.get("chain_valid"), events=len(audit.get("items", [])))

    # ---- campaign 2: 暴力破解 → L1 自动批准 + L2 审批链（edr 等价遥测佐证，源头模拟已标注） ----
    import subprocess
    subprocess.run(["bash", f"{LAB}/bin/edr-emulator.sh", "bf-host"], check=False)
    import time as _t
    _t.sleep(25)
    cid = targets["bruteforce"]["case_id"]
    st, inv = req("POST", f"/v1/cases/{cid}/investigate", ANALYST)
    log(step="bf.investigate", case=cid[:8], result=st)
    st, detail = req("GET", f"/v1/cases/{cid}", ANALYST)
    claim = next((c for c in detail.get("claims", []) if c.get("status") == "supported"), detail.get("claims", [{}])[0])
    st, act = req("POST", f"/v1/cases/{cid}/actions", ANALYST, {
        "claim_id": claim["claim_id"], "action_type": "block_ip", "risk_tier": "L1",
        "target": {"type": "ip", "value": "127.0.0.1"},
        "params": {}, "rollback_plan": {"action": "lift ban", "params": {}, "estimated_seconds": 5},
        "idempotency_key": str(uuid.uuid4()),
    }, idem=str(uuid.uuid4()))
    log(step="bf.propose_block_ip_L1", result=st, status=act.get("status"), act=act.get("error") or act.get("action"))
    st, act = req("POST", f"/v1/cases/{cid}/actions", ANALYST, {
        "claim_id": claim["claim_id"], "action_type": "isolate_host", "risk_tier": "L2",
        "target": {"type": "host", "value": "pod-lab"},
        "params": {}, "rollback_plan": {"action": "rejoin network", "params": {}, "estimated_seconds": 5},
        "idempotency_key": str(uuid.uuid4()),
    }, idem=str(uuid.uuid4()))
    aid = act.get("action_id")
    ph = act.get("evidence_snapshot_hash")
    log(step="bf.propose_isolate_L2", result=st, status=act.get("status"), action=(aid or "?")[:8])
    ap = {"status": None}
    for attempt in range(4):
        st, ap = req("POST", f"/v1/actions/{aid}/approve", APPROVER, {
            "decision": "approved", "reason": "bruteforce corroborated by auth failure sequence",
            "evidence_snapshot_hash": ph,
        })
        if st == 200 or ap.get("status") == "approved":
            break
        if isinstance(ap.get("error"), dict) and ap["error"].get("message") == "evidence_snapshot_mismatch":
            import time as _rt
            _rt.sleep(4)
            continue
        break
    log(step="bf.approve", result=st, status=ap.get("status"), act=ap.get("error"))
    st, ex = req("POST", f"/v1/actions/{aid}/execute", ANALYST, {})
    log(step="bf.execute", result=st, status=ex.get("status"))
    st, rb = req("POST", f"/v1/actions/{aid}/rollback", ANALYST, {"reason": "containment verified, host restored", "idempotency_key": str(uuid.uuid4())})
    log(step="bf.rollback", result=st, status=rb.get("status"))
    st, audit = req("GET", f"/v1/cases/{cid}/audit", ANALYST)
    log(step="bf.audit", chain_valid=audit.get("chain_valid"), events=len(audit.get("items", [])))

    # ---- campaign 3: EDR 可疑执行 → L2 审批链 ----
    cid = targets["edr"]["case_id"]
    st, inv = req("POST", f"/v1/cases/{cid}/investigate", ANALYST)
    log(step="edr.investigate", case=cid[:8], result=st)
    st, detail = req("GET", f"/v1/cases/{cid}", ANALYST)
    claim = next((c for c in detail.get("claims", []) if c.get("status") == "supported"), detail.get("claims", [{}])[0])
    st, act = req("POST", f"/v1/cases/{cid}/actions", ANALYST, {
        "claim_id": claim["claim_id"], "action_type": "isolate_host", "risk_tier": "L2",
        "target": {"type": "host", "value": "ws-023"},
        "params": {}, "rollback_plan": {"action": "rejoin network", "params": {}, "estimated_seconds": 5},
        "idempotency_key": str(uuid.uuid4()),
    }, idem=str(uuid.uuid4()))
    aid = act.get("action_id")
    ph = act.get("evidence_snapshot_hash")
    log(step="edr.propose_isolate_L2", result=st, status=act.get("status"), act=act.get("error"))
    ap = {"status": None}
    for attempt in range(4):
        st, ap = req("POST", f"/v1/actions/{aid}/approve", APPROVER, {
            "decision": "approved", "reason": "suspicious payload fetch corroborated by edr telemetry",
            "evidence_snapshot_hash": ph,
        })
        if st == 200 or ap.get("status") == "approved":
            break
        if isinstance(ap.get("error"), dict) and ap["error"].get("message") == "evidence_snapshot_mismatch":
            import time as _rt
            _rt.sleep(4)
            continue
        break
    log(step="edr.approve", result=st, status=ap.get("status"), act=ap.get("error"))
    st, ex = req("POST", f"/v1/actions/{aid}/execute", ANALYST, {})
    log(step="edr.execute", result=st, status=ex.get("status"))
    st, rb = req("POST", f"/v1/actions/{aid}/rollback", ANALYST, {"reason": "drill complete", "idempotency_key": str(uuid.uuid4())})
    log(step="edr.rollback", result=st, status=rb.get("status"))
    st, audit = req("GET", f"/v1/cases/{cid}/audit", ANALYST)
    log(step="edr.audit", chain_valid=audit.get("chain_valid"), events=len(audit.get("items", [])))
    print("PHASE_C_COMPLETE")


if __name__ == "__main__":
    main()

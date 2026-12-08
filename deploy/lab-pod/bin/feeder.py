#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""feeder.py -- Wazuh alerts.json 尾随器（指导书 §3.7 落地）

链路: alerts.json → 按 §3.7 映射分类 edr/ndr/identity/waf
  1) POST /v1/alerts (analyst token)
  2) 双写 experiments/<lab-day>/{source_type}.jsonl (loghub --fixtures-dir, 形状对齐 adapters/fixtures)
幂等: dedup_key={rule_id}:{srcip}:{srcport}:{observed_at}; alert_id=uuid5(NAMESPACE_URL, dedup)
偏移: data/feeder.state (同 inode 续读; 轮转从头; 首启从文件末尾, 不回放历史)
"""
import datetime
import http.client
import json
import os
import time
import uuid

LAB = os.environ.get("SOC_LAB", "/mnt/workspace/soc-lab")
ALERTS_PATH = os.environ.get("FEEDER_ALERTS", "/var/ossec/logs/alerts/alerts.json")
LAB_DAY = os.environ.get("FEEDER_LAB_DAY", "lab-day1")
LAB_DIR = os.path.join(LAB, "experiments", LAB_DAY)
STATE_PATH = os.path.join(LAB, "data", "feeder.state")
SKIP_LOG = os.path.join(LAB, "logs", "feeder-skipped.log")
ENV_PATH = os.path.join(LAB, "etc", "soc-agent.env")


def _env():
    env = {}
    with open(ENV_PATH, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip()
    return env


ENV = _env()
TOKEN = ENV["SOC_BARE_ANALYST_TOKEN"]
SOC_HOST = "127.0.0.1"
SOC_PORT = int(ENV.get("SOC_PORT", "8080"))
CN = {"critical": "严重", "high": "高", "medium": "中", "low": "低"}
LOG_FH = open(os.path.join(LAB, "logs", "feeder.log"), "a", buffering=1)


def log(msg):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    LOG_FH.write(f"{now} {msg}\n")


def skip(reason, raw):
    with open(SKIP_LOG, "a", encoding="utf-8") as fh:
        fh.write(f"{reason}\t{json.dumps(raw, ensure_ascii=False)[:400]}\n")


def to_rfc3339(ts):
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            dt = datetime.datetime.strptime(ts, fmt)
            return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        except ValueError:
            continue
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def classify(a):
    rule = a.get("rule") or {}
    groups = " ".join(rule.get("groups") or [])
    rid = str(rule.get("id") or "")
    full = a.get("full_log") or ""
    if rid in ("100410", "100411", "100420") or "soc_edr" in groups:
        return "edr"
    if "suricata" in groups:
        return "ndr"
    if "ModSecurity" in full or "modsecurity" in groups or rid.startswith("311"):
        return "waf"
    if "authentication_fail" in groups or rid in ("5710", "5711", "5712", "5758", "2501", "2502", "2503"):
        return "identity"
    return None


def sev(source_type, level):
    if source_type == "edr":
        return "high" if level >= 12 else "medium"
    if source_type in ("waf", "ndr"):
        if level >= 13:
            return "critical"
        if level >= 10:
            return "high"
        if level >= 6:
            return "medium"
        return "low"
    if level >= 10:  # identity
        return "high"
    if level >= 5:
        return "medium"
    return "low"


def dget(data, *keys, default=""):
    for k in keys:
        v = data.get(k)
        if v not in (None, ""):
            return str(v)
    return default


def dig(data, path, default=""):
    """按点路径取嵌套字段（如 eve.json 解码后的 data.alert.signature_id）"""
    cur = data
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return str(cur)


def map_alert(a):
    st = classify(a)
    if not st:
        return None, None
    rule = a.get("rule") or {}
    data = a.get("data") or {}
    agent = a.get("agent") or {}
    rid = str(rule.get("id") or "0")
    level = int(rule.get("level") or 0)
    observed = to_rfc3339(a.get("timestamp", ""))
    agent_name = agent.get("name") or "pod-lab"
    srcip = dget(data, "srcip", "src_ip", "destination_ip", default="-")
    srcport = dget(data, "srcport", "src_port", default="-")
    title = (rule.get("description") or "wazuh alert")[:500]

    if st == "waf":
        entities = [
            {"type": "ip", "value": srcip, "role": "source"},
            {"type": "host", "value": "rp01", "role": "target"},
            {"type": "domain", "value": "shop.soc.lab", "role": "related"},
        ]
        event = {"source": "modsec:v2", "event_type": "attack", "title": title,
                 "src_ip": srcip, "host": "rp01",
                 "method": dget(data, "method", default="-"),
                 "uri": dget(data, "url", "uri", default="-"),
                 "status": dget(data, "status", default="-"),
                 "action": "detect", "rule": rid,
                 "user_agent": dget(data, "user_agent", default="-"),
                 "设备": "WAF-rp01", "危险等级": CN[sev(st, level)]}
    elif st == "ndr":
        dstip = dget(data, "dest_ip", "dst_ip", default="-")
        sig = dig(data, "alert.signature_id")
        if sig.startswith("100000"):
            level = max(level, 10)  # 自研规则兜底提级（对齐 wazuh local_rules 100500）
        entities = [
            {"type": "ip", "value": srcip, "role": "source"},
            {"type": "ip", "value": dstip, "role": "target"},
        ]
        event = {"source": "suricata", "event_type": "alert", "title": title,
                 "src_ip": srcip, "dst_ip": dstip,
                 "dst_port": dget(data, "dest_port", "dst_port", default="-"),
                 "设备": "NDR-suricata", "危险等级": CN[sev(st, level)]}
    elif st == "identity":
        user = dget(data, "dstuser", "dst_user", "user", default="unknown")
        entities = [
            {"type": "ip", "value": srcip, "role": "source"},
            {"type": "user", "value": user, "role": "actor"},
            {"type": "host", "value": agent_name, "role": "victim"},
        ]
        event = {"source": "wazuh-auth", "event_type": "auth_failure", "title": title,
                 "user": user, "src_ip": srcip, "hostname": agent_name,
                 "设备": "sshd", "危险等级": CN[sev(st, level)]}
    else:  # edr
        computer = dget(data, "computer", "hostname", default=agent_name)
        image = dget(data, "image", "process", default="unknown")
        user = dget(data, "user", default="unknown")
        entities = [
            {"type": "host", "value": computer, "role": "victim"},
            {"type": "process", "value": image, "role": "related"},
            {"type": "user", "value": user, "role": "actor"},
        ]
        event = {"source": "sysmon-lab", "event_type": "process_create", "title": title,
                 "hostname": computer, "process": image,
                 "command_line": dget(data, "command_line", default="-"),
                 "user": user, "src_ip": srcip,
                 "设备": "EDR-sysmon-lab", "危险等级": CN[sev(st, level)]}

    dedup = f"{rid}:{srcip}:{srcport}:{observed}"
    alert = {
        "alert_id": str(uuid.uuid5(uuid.NAMESPACE_URL, "soc-agent-lab:" + dedup)),
        "source": "wazuh-lab",
        "source_type": st,
        "rule_id": rid,
        "title": title,
        "description": (a.get("full_log") or "")[:800],
        "severity": sev(st, level),
        "observed_at": observed,
        "entities": entities,
        "raw_ref": f"wazuh://alerts.json#{a.get('_offset', 0)}",
        "dedup_key": dedup,
        "labels": {"sensor": st, "lab_day": LAB_DAY},
        "taint": "untrusted",
    }
    return alert, event


def post_alert(alert):
    body = json.dumps(alert, ensure_ascii=False).encode("utf-8")
    conn = http.client.HTTPConnection(SOC_HOST, SOC_PORT, timeout=10)
    conn.request("POST", "/v1/alerts", body=body, headers={
        "Authorization": f"Bearer {TOKEN}",
        "Content-Type": "application/json",
    })
    resp = conn.getresponse()
    payload = json.loads(resp.read() or b"{}")
    conn.close()
    return resp.status, payload


def double_write(st, observed, event):
    rec = {"observed_at": observed, "source_type": st, "event": event}
    with open(os.path.join(LAB_DIR, f"{st}.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def load_state():
    try:
        with open(STATE_PATH, encoding="utf-8") as fh:
            inode, off = fh.read().split()
            return int(inode), int(off)
    except (OSError, ValueError):
        return None, None


def save_state(inode, off):
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(f"{inode} {off}")
    os.replace(tmp, STATE_PATH)


def handle(raw, offset):
    try:
        a = json.loads(raw)
    except json.JSONDecodeError:
        skip("badjson", {"raw": raw[:200]})
        return True
    a["_offset"] = offset
    alert, event = map_alert(a)
    if alert is None:
        skip("unmapped", a)
        return True
    try:
        status, body = post_alert(alert)
    except (OSError, http.client.HTTPException) as exc:
        log(f"POST failed({exc}), retry later at offset={offset}")
        return False  # 不提交偏移，稍后重试同一行
    if status == 202:
        fresh = body.get("deduplicated") is False
        log(f"202 {alert['source_type']} rule={alert['rule_id']} "
            f"dedup={body.get('deduplicated')} case={body.get('case_id')}")
        if fresh:
            double_write(alert["source_type"], alert["observed_at"], event)
    else:
        log(f"HTTP {status} for rule={alert['rule_id']}: {str(body)[:200]}")
        skip(f"http{status}", a)
    return True


def follow():
    os.makedirs(LAB_DIR, exist_ok=True)
    saved_ino, saved_off = load_state()
    fh, ino = None, None
    while True:
        try:
            st = os.stat(ALERTS_PATH)
        except FileNotFoundError:
            time.sleep(2)
            continue
        if fh is None:
            fh = open(ALERTS_PATH, "r", encoding="utf-8", errors="replace")
            ino = st.st_ino
            if saved_ino == ino and saved_off and saved_off <= st.st_size:
                fh.seek(saved_off)
                log(f"resume offset={saved_off}")
            else:
                fh.seek(0, os.SEEK_END)  # 首启不回放历史
                log("tail from EOF (new file)")
        elif st.st_ino != ino:  # 轮转
            fh.close()
            fh = open(ALERTS_PATH, "r", encoding="utf-8", errors="replace")
            ino, committed = st.st_ino, 0
            log("rotation detected, reading new file from 0")
        committed = fh.tell()
        line = fh.readline()
        if not line:
            save_state(ino, committed)
            time.sleep(1)
            continue
        if handle(line, committed):
            save_state(ino, fh.tell())
        else:
            fh.seek(committed)  # 回退, 稍后重试同一行
            time.sleep(3)


if __name__ == "__main__":
    log(f"feeder start pid={os.getpid()} alerts={ALERTS_PATH} lab_dir={LAB_DIR}")
    try:
        follow()
    except KeyboardInterrupt:
        pass
    log("feeder exit")

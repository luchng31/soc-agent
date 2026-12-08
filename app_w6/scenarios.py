"""Alert -> scenario (事件场景) classification.

A small, dependency-free rule table maps an alert's ``rule_id`` (and, as a
fallback, free-text keywords in the title) to a coarse incident scenario.
The mapped scenario is written to ``cases.scenario_id`` at ingest time so the
dashboard's 场景分布 and the case-list filter are populated without any
manual tagging.

The scenario key stored in ``scenario_id`` is the stable machine key (e.g.
``web-attack``); the display name lives in :data:`SCENARIO_NAMES`.
"""

from __future__ import annotations

from typing import Any

# rule_id (lower-cased, prefix/fuzzy matched) -> scenario key.
_RULE_SCENARIOS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("sqli", "sql_injection", "xss", "cmd_injection", "path_traversal",
      "webshell", "jndi", "ssrf", "lfi", "rfi", "cc_defense", "upload"),
     "web-attack"),
    (("brute_force", "password_spray", "spray", "credential", "mfa"),
     "credential-abuse"),
    (("c2", "beacon", "heartbeat", "tunnel", "dns_tunnel", "exfil",
      "large_outbound", "mailbox_download"), "c2-exfiltration"),
    (("exploit", "ms17_010", "rce", "mining", "miner", "scan", "port_scan"),
     "intrusion-attempt"),
    (("phishing", "attachment", "mail_deliver", "spam"), "phishing"),
    (("anomalous", "geo", "logon", "impossible_travel"), "account-anomaly"),
    (("dangerous", "bastion", "audit", "privilege"), "privilege-abuse"),
)

# Free-text fallback keywords (title/description, lower-cased).
_KEYWORD_SCENARIOS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("注入", "跨站", "webshell", "冰蝎", "菜刀", "哥斯拉", "xss", "ssrf", "jndi"),
     "web-attack"),
    (("暴破", "爆破", "暴力破解", "口令", "喷洒", "密码喷", "mfa疲劳"),
     "credential-abuse"),
    (("远控", "c2", "心跳", "外联", "隧道", "外传", "窃取", "挖矿"), "c2-exfiltration"),
    (("漏洞利用", "永恒之蓝", "rce", "扫描", "端口扫描"), "intrusion-attempt"),
    (("钓鱼", "邮件", "附件", "垃圾邮件"), "phishing"),
    (("异地", "异常登录", "异常地", "异常ip登录"), "account-anomaly"),
    (("提权", "新增管理员", "高危命令", "堡垒机", "越权"), "privilege-abuse"),
)

# Scenario key -> 中文显示名（前端下拉/统计直接展示）。
SCENARIO_NAMES: dict[str, str] = {
    "web-attack": "Web 攻击",
    "credential-abuse": "口令凭据滥用",
    "c2-exfiltration": "远控外联/数据外传",
    "intrusion-attempt": "入侵尝试/漏洞利用",
    "phishing": "钓鱼邮件",
    "account-anomaly": "账号异常行为",
    "privilege-abuse": "越权/特权滥用",
    # legacy demo scenario keeps its original id
    "w4-excytin-incident-38": "ExCyTIn 演示场景",
}

DEFAULT_SCENARIO = "other"


def classify_scenario(
    rule_id: str | None, title: str | None, description: str | None = None,
    **_: Any,
) -> str:
    """Return the scenario key for one alert (never raises)."""

    rule = (rule_id or "").strip().lower()
    if rule:
        for needles, scenario in _RULE_SCENARIOS:
            if any(needle in rule for needle in needles):
                return scenario
    text = f"{title or ''} {description or ''}".lower()
    for needles, scenario in _KEYWORD_SCENARIOS:
        if any(needle in text for needle in needles):
            return scenario
    return DEFAULT_SCENARIO


def scenario_name(scenario_id: str | None) -> str:
    """Human-readable 中文名; unknown ids pass through unchanged."""

    if not scenario_id:
        return ""
    return SCENARIO_NAMES.get(scenario_id, scenario_id)

"use strict";

const app = document.getElementById("app");
const errorBanner = document.getElementById("error-banner");
const errorText = document.getElementById("error-text");
const errorClose = document.getElementById("error-close");
const actorOutput = document.getElementById("actor-value");
const navLinks = Array.from(document.querySelectorAll("[data-nav]"));
const contextTitle = document.getElementById("context-title");
const logoutButton = document.getElementById("logout-button");
let currentIdentity = null;

const caseFilters = {
  status: "",
  severity: "",
  scenario_id: "",
  limit: "100",
};

let viewToken = 0;
let auditFilter = "key";
let auditSearch = "";
let approvalActionMap = new Map();
let toastTimer = null;

const STATUS_LABELS = {
  new: "待处理",
  triaged: "调查中",
  investigating: "调查中",
  verifying: "调查中",
  awaiting_approval: "等待审批",
  executing: "已处置",
  contained: "已处置",
  closed: "已关闭",
  needs_human: "需人工",
  proposed: "已提议",
  pending_approval: "待审批",
  approved: "已批准",
  rejected: "已拒绝",
  blocked_by_policy: "策略阻断",
  executed: "已执行",
  rolled_back: "已回滚",
  failed: "失败",
  supported: "已支持",
  refuted: "已反驳",
  insufficient: "证据不足",
};

const STATUS_OPTIONS = [
  "new",
  "investigating",
  "awaiting_approval",
  "contained",
  "closed",
];

const SEVERITY_OPTIONS = ["critical", "high", "medium", "low"];
const SEVERITY_LABELS = { critical: "严重", high: "高", medium: "中", low: "低" };
const TRUST_LABELS = { high: "高", medium: "中", low: "低" };
const RISK_OPTIONS = ["L0", "L1", "L2", "L3"];
const RISK_LABELS = {
  L0: "只读查询",
  L1: "可逆封禁·满足条件自动",
  L2: "受控隔离·需人工审批",
  L3: "高危阻断·不可执行",
};
const RULE_CATALOG = {
  942100: { source: "OWASP CRS", name: "SQL 注入（libinjection）" },
  949110: { source: "OWASP CRS", name: "入站异常分阻断" },
  980130: { source: "OWASP CRS", name: "异常分关联总结" },
  31106: { source: "Wazuh ModSecurity", name: "Web 攻击拦截" },
  5760: { source: "Wazuh sshd", name: "认证失败" },
  5763: { source: "Wazuh sshd", name: "爆破成功识别" },
  2502: { source: "Wazuh syslog", name: "多次密码错误" },
  5710: { source: "Wazuh sshd", name: "非存在用户登录" },
  5712: { source: "Wazuh sshd", name: "非存在用户爆破" },
  100410: { source: "本地 EDR", name: "进程创建" },
  100411: { source: "本地 EDR", name: "可疑命令行落盘" },
  100420: { source: "本地 EDR", name: "网络连接" },
  1000001: { source: "本地 Suricata", name: "SQLi union 探测" },
  1000002: { source: "本地 Suricata", name: "SQLi 布尔探测" },
  1000003: { source: "本地 Suricata", name: "information_schema 探测" },
  100430: { source: "未知", name: "未定义规则（请补全本地规则集）", undefined: true },
};

function ruleLabel(id) {
  const key = String(id);
  const entry = RULE_CATALOG[key];
  if (!entry) return `${key} · 未收录规则`;
  return `${key} · ${entry.source} · ${entry.name}`;
}

const RESOLUTION_OPTIONS = [
  ["true_positive", "确认事件"],
  ["false_positive", "误报"],
  ["duplicate", "重复事件"],
  ["risk_accepted", "接受风险"],
  ["other", "其他"],
];
const RESOLUTION_LABELS = Object.fromEntries(RESOLUTION_OPTIONS);
const ACTION_TYPES = [
  "isolate_host",
  "disable_user",
  "block_domain",
  "block_ip",
  "kill_process",
  "remove_file",
];
const ACTION_TYPE_LABELS = {
  isolate_host: "隔离主机",
  disable_user: "禁用账号",
  block_domain: "封禁域名",
  block_ip: "封禁 IP",
  kill_process: "终止进程",
  remove_file: "删除文件",
};
const ACTOR_LABELS = {
  "agent:responder": "Agent（处置）",
  "service:worker": "系统服务",
  "user:admin": "当前用户（管理员）",
  "user:analyst": "当前用户（分析员）",
  "user:approver": "当前用户（审批人）",
  "policy:auto": "策略自动",
};
function actorLabel(actor) {
  const id = String(actor || "");
  if (!id) return "未知操作人";
  if (ACTOR_LABELS[id]) return ACTOR_LABELS[id];
  if (id.startsWith("user:")) return `当前用户（${id.slice(5)}）`;
  if (id.startsWith("service:")) return `系统服务（${id.slice(8)}）`;
  if (id.startsWith("policy:")) return "策略自动";
  return "其他操作人";
}
const TARGET_TYPES = ["host", "user", "ip", "domain", "file", "process", "cloud_resource", "other"];
const TARGET_TYPE_LABELS = {
  host: "主机",
  user: "用户",
  ip: "IP",
  domain: "域名",
  file: "文件",
  process: "进程",
  cloud_resource: "云资源",
  other: "其他",
};

const PRIORITY = {
  critical: { key: "p1", badge: "紧急", label: "紧急", rank: 0 },
  high: { key: "p2", badge: "高", label: "高", rank: 1 },
  medium: { key: "p3", badge: "中", label: "中", rank: 2 },
  low: { key: "p4", badge: "低", label: "低", rank: 3 },
};
const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const ACTION_PRESETS = {
  block_ip: {
    risk: "L1",
    target: "ip",
    params: { duration_hours: 24, direction: "both", reason: "SOC 应急处置" },
    rollback: { action: "unblock_ip", note: "封禁到期或误报时解除" },
  },
  block_domain: {
    risk: "L1",
    target: "domain",
    params: { duration_hours: 72, scope: "outbound", reason: "SOC 应急处置" },
    rollback: { action: "unblock_domain", note: "封禁到期或误报时解除" },
  },
  isolate_host: {
    risk: "L2",
    target: "host",
    params: { duration_minutes: 120, notify_user: false, reason: "SOC 应急处置" },
    rollback: { action: "unisolate_host", note: "排查结束后解除隔离" },
  },
  disable_user: {
    risk: "L2",
    target: "user",
    params: { disable_login: true, keep_sessions: false, reason: "SOC 应急处置" },
    rollback: { action: "enable_user", note: "重置口令并恢复账号" },
  },
  kill_process: {
    risk: "L2",
    target: "process",
    params: { force: true, reason: "SOC 应急处置" },
    rollback: { action: "restore_previous_state", note: "进程不可恢复，需留存证据后执行" },
  },
  remove_file: {
    risk: "L2",
    target: "file",
    params: { quarantine_dir: "quarantine", reason: "SOC 应急处置" },
    rollback: { action: "restore_previous_state", note: "文件移入隔离区可恢复" },
  },
};

const ESCAPES = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

function esc(value) {
  return String(value == null ? "" : value).replace(/[&<>"']/g, (ch) => ESCAPES[ch]);
}

function $(selector, root = document) {
  return root.querySelector(selector);
}

function $all(selector, root = document) {
  return Array.from(root.querySelectorAll(selector));
}

function enhanceSelects(root = document) {
  $all("select[data-custom]", root).forEach((select) => {
    if (select.dataset.enhanced === "1") return;
    select.dataset.enhanced = "1";
    buildCustomSelect(select);
  });
}

function buildCustomSelect(select) {
  const field = select.closest(".field") || select.parentElement;
  if (!field) return;
  const trigger = document.createElement("button");
  trigger.type = "button";
  trigger.className = "select-trigger";
  trigger.id = `${select.id}-trigger`;
  trigger.setAttribute("aria-haspopup", "listbox");
  trigger.setAttribute("aria-expanded", "false");
  trigger.setAttribute("aria-controls", `${select.id}-listbox`);
  const listbox = document.createElement("ul");
  listbox.className = "select-listbox";
  listbox.id = `${select.id}-listbox`;
  listbox.setAttribute("role", "listbox");
  listbox.hidden = true;
  const syncFromSelect = () => {
    const selected = select.options[select.selectedIndex];
    trigger.querySelector(".select-value").textContent = selected ? selected.textContent : "";
    trigger.classList.toggle("placeholder", !selected || selected.disabled);
    listbox.innerHTML = Array.from(select.options)
      .map(
        (option, index) => `
      <li role="option" data-index="${index}" aria-selected="${option.selected}"${option.disabled ? ' aria-disabled="true"' : ""} class="${option.selected ? "selected" : ""}${option.disabled ? "disabled" : ""}">${esc(option.textContent)}</li>`,
      )
      .join("");
  };
  trigger.innerHTML = '<span class="select-value"></span><span class="select-arrow" aria-hidden="true"></span>';
  select.after(trigger);
  field.appendChild(listbox);
  select.classList.add("visually-hidden-select");
  select.setAttribute("aria-hidden", "true");
  select.tabIndex = -1;
  syncFromSelect();

  const open = () => {
    listbox.style.top = `${trigger.offsetTop + trigger.offsetHeight + 4}px`;
    listbox.style.left = `${trigger.offsetLeft}px`;
    listbox.style.minWidth = `${trigger.offsetWidth}px`;
    listbox.style.width = "max-content";
    listbox.hidden = false;
    trigger.setAttribute("aria-expanded", "true");
    field.classList.add("select-open");
    const current = listbox.querySelector(".selected") || listbox.firstElementChild;
    if (current) {
      listbox.scrollTop = 0;
      current.scrollIntoView({ block: "nearest" });
    }
  };
  const close = () => {
    listbox.hidden = true;
    trigger.setAttribute("aria-expanded", "false");
    field.classList.remove("select-open");
  };
  const choose = (index) => {
    const option = select.options[index];
    if (!option || option.disabled) return;
    select.value = option.value;
    select.dispatchEvent(new Event("change", { bubbles: true }));
    syncFromSelect();
    close();
    trigger.focus();
  };

  trigger.addEventListener("click", () => (listbox.hidden ? open() : close()));
  listbox.addEventListener("click", (event) => {
    const item = event.target.closest("li[role=option]");
    if (item && !item.classList.contains("disabled")) choose(Number(item.dataset.index));
  });
  trigger.addEventListener("keydown", (event) => {
    const options = Array.from(select.options);
    const currentIndex = select.selectedIndex;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (listbox.hidden) {
        open();
        return;
      }
      const step = event.key === "ArrowDown" ? 1 : -1;
      for (let i = currentIndex + step; i >= 0 && i < options.length; i += step) {
        if (!options[i].disabled) {
          choose(i);
          break;
        }
      }
    } else if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      if (listbox.hidden) open();
      else close();
    } else if (event.key === "Escape") {
      if (!listbox.hidden) {
        event.stopPropagation();
        close();
      }
    } else if (event.key === "Tab") {
      close();
    }
  });
  document.addEventListener("click", (event) => {
    if (!listbox.hidden && !field.contains(event.target)) close();
  });
  select.addEventListener("change", () => {
    if (document.activeElement !== trigger || listbox.hidden) syncFromSelect();
  });
  select.addEventListener("input", () => syncFromSelect());
}

function getActor() {
  return currentIdentity ? currentIdentity.actor_id : "未登录";
}

function sessionToken() {
  return "";
}

function applySessionHeaders(headers) {
  const token = sessionToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
}

function encodePath(value) {
  return encodeURIComponent(String(value));
}

function newIdempotencyKey(prefix = "ui") {
  let suffix;
  if (window.crypto && typeof window.crypto.randomUUID === "function") {
    suffix = window.crypto.randomUUID();
  } else {
    suffix = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  }
  return `${prefix}-${suffix}`;
}

class ApiError extends Error {
  constructor(message, { status = 0, code = "错误", traceId = "", details = null } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.traceId = traceId;
    this.details = details;
  }
}

async function api(path, options = {}) {
  const method = options.method || "GET";
  const headers = new Headers(options.headers || {});
  headers.set("Accept", "application/json");
  applySessionHeaders(headers);
  let payload;
  if (options.body !== undefined) {
    headers.set("Content-Type", "application/json");
    payload = JSON.stringify(options.body);
  }
  const response = await fetch(path, {
    method,
    headers,
    body: payload,
    credentials: "same-origin",
  });
  const raw = await response.text();
  let data = null;
  if (raw) {
    try {
      data = JSON.parse(raw);
    } catch {
      data = raw;
    }
  }
  if (!response.ok) {
    const error = data && typeof data === "object" ? data.error : null;
    throw new ApiError(
      (error && error.message) || `HTTP ${response.status}`,
      {
        status: response.status,
        code: (error && error.code) || "错误",
        traceId: (error && error.trace_id) || "",
        details: (error && error.details) || null,
      },
    );
  }
  return data;
}

async function apiText(path) {
  const headers = new Headers({ Accept: "text/markdown" });
  applySessionHeaders(headers);
  const response = await fetch(path, {
    headers,
    credentials: "same-origin",
  });
  const text = await response.text();
  if (!response.ok) {
    let message = `HTTP ${response.status}`;
    try {
      const data = JSON.parse(text);
      if (data && data.error && data.error.message) message = data.error.message;
    } catch {
      /* keep HTTP status message */
    }
    throw new ApiError(message, { status: response.status });
  }
  return text;
}

function errorMessage(error) {
  if (error instanceof ApiError) {
    const trace = error.traceId ? ` · 追踪 ${error.traceId}` : "";
    const details = error.details ? ` · ${JSON.stringify(error.details)}` : "";
    return `${error.code}: ${error.message}${details}${trace}`;
  }
  return error && error.message ? error.message : String(error);
}

function showError(error) {
  errorText.textContent = errorMessage(error);
  errorBanner.hidden = false;
  if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
    toast(errorMessage(error), "error");
  }
}

function clearError() {
  errorBanner.hidden = true;
  errorText.textContent = "";
}

function toast(message, kind = "success") {
  let node = document.getElementById("toast");
  if (!node) {
    node = document.createElement("div");
    node.id = "toast";
    node.className = "toast";
    node.setAttribute("role", "status");
    document.body.appendChild(node);
  }
  node.dataset.kind = kind;
  node.textContent = message;
  node.hidden = false;
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    node.hidden = true;
  }, 4000);
}

function statusLabel(status) {
  return STATUS_LABELS[status] || status || "未知";
}

const CLAIM_TYPE_LABELS = { observation: "观察", inference: "推断", impact: "影响" };
const GRAPH_TYPE_LABELS = { case: "案件", action: "动作", claim: "判断", evidence: "证据", entity: "实体" };
const EDGE_TYPE_LABELS = {
  contains: "包含",
  mentions: "提及",
  about: "关于",
  supports: "支持",
  refutes: "反驳",
  claim_about: "判断涉及",
  justified_by: "依据",
  targets: "目标",
};

const SCENARIO_NAMES = {
  "web-attack": "Web 攻击",
  "credential-abuse": "口令凭据滥用",
  "c2-exfiltration": "远控外联/数据外传",
  "intrusion-attempt": "入侵尝试/漏洞利用",
  "phishing": "钓鱼邮件",
  "account-anomaly": "账号异常行为",
  "privilege-abuse": "越权/特权滥用",
  "excytin-incident-38": "ExCyTIn 演示场景",
  other: "其他",
};

function scenarioDisplayName(scenarioId) {
  const key = String(scenarioId || "");
  return SCENARIO_NAMES[key] || key;
}

function scenarioLabel(scenarioId) {
  const key = String(scenarioId || "");
  const name = scenarioDisplayName(key);
  return key ? `${name}` : "未标注";
}

function statusBadge(status) {
  return `<span class="badge" data-status="${esc(status)}">${esc(statusLabel(status))}</span>`;
}

function severityBadge(severity) {
  return `<span class="severity" data-severity="${esc(severity)}">${esc(SEVERITY_LABELS[severity] || severity || "—")}</span>`;
}

function priorityInfo(severity) {
  return PRIORITY[severity] || PRIORITY.low;
}

function attentionRank(status) {
  if (status === "needs_human") return 0;
  if (status === "awaiting_approval") return 1;
  if (status === "closed") return 3;
  return 2;
}

function sortCaseItems(items) {
  return [...items].sort((a, b) => {
    const closedA = a.status === "closed" ? 1 : 0;
    const closedB = b.status === "closed" ? 1 : 0;
    if (closedA !== closedB) return closedA - closedB;
    const severityA = SEVERITY_RANK[a.severity] ?? 4;
    const severityB = SEVERITY_RANK[b.severity] ?? 4;
    if (severityA !== severityB) return severityA - severityB;
    const attentionA = attentionRank(a.status);
    const attentionB = attentionRank(b.status);
    if (attentionA !== attentionB) return attentionA - attentionB;
    return String(b.updated_at || "").localeCompare(String(a.updated_at || ""));
  });
}

function attentionCount(items) {
  return items.filter(
    (item) => item.status === "needs_human" || item.status === "awaiting_approval",
  ).length;
}

function caseNextStep(caseData, actions) {
  if (caseData.status === "closed") return "案件已关闭";
  const pending = actions.filter((action) => action.status === "pending_approval").length;
  if (pending) return `${pending} 个动作待审批`;
  const approved = actions.filter((action) => action.status === "approved").length;
  if (approved) return `${approved} 个动作待执行`;
  const claims = Array.isArray(caseData.claims) ? caseData.claims : [];
  const supported = claims.filter((claim) => claim.status === "supported").length;
  const unresolved = claims.filter(
    (claim) => claim.status === "insufficient" || claim.status === "refuted",
  ).length;
  if (supported && !actions.length) return "可提议响应动作";
  if (unresolved) return `${unresolved} 条判断待复核`;
  if (caseData.status === "needs_human") return "需人工结论";
  if (caseData.status === "awaiting_approval") return "等待审批";
  if (caseData.status === "contained") return "已处置，待关闭";
  return statusLabel(caseData.status);
}

function riskBadge(tier) {
  const text = RISK_LABELS[String(tier || "")] || tier || "—";
  return `<span class="badge" data-status="${esc(tier)}" title="${esc(text)}">${esc(text)}</span>`;
}

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return esc(value);
  return new Intl.DateTimeFormat("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(date);
}

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return esc(value);
  return new Intl.DateTimeFormat("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).format(date);
}

function emptyState(message) {
  return `<div class="empty">${esc(message)}</div>`;
}

function options(values, selected, labels = null) {
  return values
    .map((value) => {
      const label = labels ? labels(value) : statusLabel(value);
      return `<option value="${esc(value)}"${value === selected ? " selected" : ""}>${esc(label)}</option>`;
    })
    .join("");
}

function setBusy(button, label = "处理中…") {
  if (!button) return () => {};
  const original = button.textContent;
  button.disabled = true;
  button.textContent = label;
  return () => {
    if (button.isConnected) {
      button.disabled = false;
      button.textContent = original;
    }
  };
}

function parseRoute() {
  const [pathPart, queryPart] = window.location.hash.replace(/^#\/?/, "").split("?");
  const parts = pathPart.split("/").filter(Boolean).map((part) => decodeURIComponent(part));
  const query = new URLSearchParams(queryPart || "");
  if (!parts.length) return { name: "dashboard" };
  if (parts[0] === "dashboard") return { name: "dashboard" };
  if (parts[0] === "cases" && parts[1]) {
    return {
      name: "workspace",
      caseId: parts[1],
      view: parts[2] === "response" ? "response" : "investigation",
    };
  }
  if (parts[0] === "cases") {
    return { name: "cases", statusFilter: query.get("status") || "" };
  }
  if (parts[0] === "approvals") return { name: "approvals" };
  if (parts[0] === "audit") return { name: "audit", caseId: parts[1] || "" };
  if (parts[0] === "llm") return { name: "settings", section: "llm" };
  if (parts[0] === "settings") return { name: "settings", section: parts[1] || "" };
  if (parts[0] === "playbooks") return { name: "playbooks" };
  return { name: "dashboard" };
}

function updateNav(route) {
  const active = route.name === "workspace" ? "cases" : route.name;
  for (const link of navLinks) {
    link.classList.toggle("active", link.dataset.nav === active);
    if (link.dataset.nav === active) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  const titles = {
    dashboard: "看板",
    cases: "案件队列",
    approvals: "审批台",
    audit: "审计与报告",
    settings: "系统设置",
    llm: "系统设置",
    playbooks: "规则编排",
  };
  let title = titles[active] || "工作台";
  if (route.name === "workspace") {
    title = route.view === "response" ? "案件响应" : "案件调查";
  }
  if (contextTitle) contextTitle.textContent = title;
  document.title = `${title} · soc-agent`;
}

function renderRoute() {
  if (!currentIdentity) return;
  const route = parseRoute();
  stopDashboardPolling();
  updateNav(route);
  clearError();
  window.scrollTo(0, 0);
  if (route.name === "dashboard") {
    renderDashboardView();
  } else if (route.name === "workspace") {
    renderWorkspaceView(route.caseId, route.view);
  } else if (route.name === "approvals") {
    renderApprovalsView();
  } else if (route.name === "audit") {
    renderAuditView(route.caseId);
  } else if (route.name === "settings") {
    renderSettingsView(route.section || "");
  } else if (route.name === "playbooks") {
    renderPlaybooksView();
  } else {
    renderCasesView(route.statusFilter || "");
  }
}

/* ------------------------------------------------------------------ */
/* Sidebar system status & host metrics                                */
/* ------------------------------------------------------------------ */

const SYS_STATUS_INTERVAL_MS = 5000;
const ENV_METRICS_INTERVAL_MS = 30000;
let sysStatusTimer = null;
let envMetricsTimer = null;

function setSysStatus(state, label, title) {
  const dot = $("#sys-status-dot");
  const text = $("#sys-status-text");
  if (!dot || !text) return;
  dot.dataset.state = state;
  text.textContent = label;
  text.style.color = state === "up" ? "var(--ok)" : state === "down" ? "var(--danger)" : "";
  const block = $("#sys-status");
  if (block) block.title = title;
}

async function refreshSysStatus() {
  try {
    const payload = await api("/healthz");
    const healthy = payload.status === "ok" && payload.db === "ok";
    setSysStatus(
      healthy ? "up" : "down",
      healthy ? "正常" : "异常",
      healthy
        ? `healthz 正常 · ${formatDate(payload.time)}`
        : "healthz 异常",
    );
  } catch {
    setSysStatus("down", "异常", "healthz 请求失败");
  }
}

function startSysStatusPolling() {
  refreshSysStatus();
  if (sysStatusTimer === null) {
    sysStatusTimer = window.setInterval(refreshSysStatus, SYS_STATUS_INTERVAL_MS);
  }
}

function stopSysStatusPolling() {
  if (sysStatusTimer !== null) {
    window.clearInterval(sysStatusTimer);
    sysStatusTimer = null;
  }
}

function formatUptime(totalSeconds) {
  const seconds = Math.max(0, Math.floor(Number(totalSeconds) || 0));
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  if (days > 0) return `已运行：${days}天${hours}小时`;
  if (hours > 0) return `已运行：${hours}小时`;
  const minutes = Math.floor((seconds % 3600) / 60);
  if (minutes > 0) return `已运行：${minutes}分钟`;
  return "已运行：刚刚启动";
}

function renderEnvMetrics(payload) {
  const uptimeLabel = $("#env-uptime-label");
  if (uptimeLabel) uptimeLabel.textContent = formatUptime(payload.uptime_seconds);
  const rows = [
    ["cpu", payload.cpu],
    ["mem", payload.memory],
    ["disk", payload.disk],
  ];
  for (const [key, raw] of rows) {
    const value = Math.round(Number(raw) || 0);
    const fill = $(`#env-${key}-bar`);
    const label = $(`#env-${key}-value`);
    if (!fill || !label) continue;
    fill.style.width = `${Math.max(0, Math.min(100, value))}%`;
    const tone = value >= 90 ? "danger" : value >= 80 ? "warn" : "";
    if (tone) fill.dataset.tone = tone;
    else delete fill.dataset.tone;
    label.textContent = `${value}%`;
  }
}

async function refreshEnvMetrics() {
  try {
    renderEnvMetrics(await api("/v1/system/metrics"));
  } catch {
    const uptimeLabel = $("#env-uptime-label");
    if (uptimeLabel) uptimeLabel.textContent = "已运行：—";
    for (const key of ["cpu", "mem", "disk"]) {
      const label = $(`#env-${key}-value`);
      if (label) label.textContent = "—";
    }
  }
}

function startEnvMetricsPolling() {
  refreshEnvMetrics();
  if (envMetricsTimer === null) {
    envMetricsTimer = window.setInterval(refreshEnvMetrics, ENV_METRICS_INTERVAL_MS);
  }
}

function stopEnvMetricsPolling() {
  if (envMetricsTimer !== null) {
    window.clearInterval(envMetricsTimer);
    envMetricsTimer = null;
  }
}

/* ------------------------------------------------------------------ */
/* Case queue                                                          */
/* ------------------------------------------------------------------ */

function caseFilterQuery() {
  const query = new URLSearchParams();
  if (caseFilters.status) query.set("status", caseFilters.status);
  if (caseFilters.severity) query.set("severity", caseFilters.severity);
  if (caseFilters.scenario_id) query.set("scenario_id", caseFilters.scenario_id);
  query.set("limit", caseFilters.limit || "100");
  return query;
}

async function applyCaseFilters() {
  const token = viewToken;
  const query = caseFilterQuery();
  try {
    const data = await api(`/v1/cases?${query.toString()}`);
    if (token !== viewToken) return;
    renderCaseResults(Array.isArray(data.items) ? data.items : []);
  } catch (error) {
    if (token !== viewToken) return;
    $("#case-results").innerHTML = emptyState("案件加载失败，请检查服务状态后重试。");
    showError(error);
  }
}

async function renderCasesView(routeStatus = "") {
  const token = ++viewToken;
  if (routeStatus && STATUS_OPTIONS.includes(routeStatus)) {
    caseFilters.status = routeStatus;
  }
  const filters = caseFilters;
  app.innerHTML = `
    <section class="page">
      <div class="page-head">
        <div>
          <h1>案件队列</h1>
        </div>
        <button type="button" id="refresh-cases">刷新</button>
      </div>
      <form class="toolbar" id="case-filters">
        <div class="field select-field">
          <label for="filter-status">状态</label>
          <select id="filter-status" name="status" data-custom>
            <option value="">全部状态</option>
            ${options(STATUS_OPTIONS, filters.status)}
          </select>
        </div>
        <div class="field select-field">
          <label for="filter-severity">严重度</label>
          <select id="filter-severity" name="severity" data-custom>
            <option value="">全部严重度</option>
            ${options(SEVERITY_OPTIONS, filters.severity, (value) => SEVERITY_LABELS[value] || value)}
          </select>
        </div>
        <div class="field select-field filter-scenario">
          <label for="filter-scenario">事件场景</label>
          <select id="filter-scenario" name="scenario_id" data-custom>
            <option value="">全部场景</option>
            <option value="__loading__" disabled>加载中…</option>
          </select>
        </div>
        <div class="field select-field">
          <label for="filter-limit">数量</label>
          <select id="filter-limit" name="limit" data-custom>
            ${["20", "50", "100"].map((value) => `<option value="${value}"${value === filters.limit ? " selected" : ""}>${value}</option>`).join("")}
          </select>
        </div>
        <button type="button" class="ghost" id="clear-filters">清空</button>
      </form>
      <div id="case-summary"></div>
      <div id="case-results"><p class="loading">正在加载案件...</p></div>
    </section>
  `;

  enhanceSelects(app);

  const form = $("#case-filters");
  const readFilters = () => {
    caseFilters.status = String($("#filter-status")?.value || "");
    caseFilters.severity = String($("#filter-severity")?.value || "");
    caseFilters.scenario_id = String($("#filter-scenario")?.value || "").trim();
    caseFilters.limit = String($("#filter-limit")?.value || "100");
  };
  const onFilterChange = (event) => {
    if (event?.target?.dataset?.syncing === "1") return;
    readFilters();
    applyCaseFilters();
  };
  $all("select", form).forEach((select) => select.addEventListener("change", onFilterChange));
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    onFilterChange();
  });
  $("#clear-filters").addEventListener("click", () => {
    caseFilters.status = "";
    caseFilters.severity = "";
    caseFilters.scenario_id = "";
    caseFilters.limit = "100";
    const values = {
      "filter-status": "",
      "filter-severity": "",
      "filter-scenario": "",
      "filter-limit": "100",
    };
    for (const [id, value] of Object.entries(values)) {
      const select = $(`#${id}`);
      if (!select) continue;
      select.dataset.syncing = "1";
      select.value = value;
      select.dispatchEvent(new Event("change", { bubbles: true }));
      delete select.dataset.syncing;
    }
    applyCaseFilters();
  });
  $("#refresh-cases").addEventListener("click", () => renderCasesView());

  const scenarioSelect = $("#filter-scenario");
  const syncScenarioSelect = () => {
    scenarioSelect.dataset.syncing = "1";
    scenarioSelect.dispatchEvent(new Event("change", { bubbles: true }));
    delete scenarioSelect.dataset.syncing;
  };
  if (scenarioSelect) {
    api("/v1/cases?limit=100")
      .then((data) => {
        if (token !== viewToken) return;
        const counts = new Map();
        for (const item of Array.isArray(data.items) ? data.items : []) {
          const key = String(item.scenario_id || "");
          counts.set(key, (counts.get(key) || 0) + 1);
        }
        const current = String(scenarioSelect.value || "");
        const entries = [...counts.entries()].sort(
          (a, b) => b[1] - a[1] || a[0].localeCompare(b[0]),
        );
        scenarioSelect.innerHTML =
          '<option value="">全部场景</option>' +
          entries
            .map(([key, count]) => {
              const label = key
                ? `${scenarioDisplayName(key)}（${count}）`
                : `未标注（${count}）`;
              return `<option value="${esc(key)}"${key === current ? " selected" : ""}>${esc(label)}</option>`;
            })
            .join("");
        scenarioSelect.value = current;
        if (![...scenarioSelect.options].some((o) => o.value === current)) {
          scenarioSelect.value = "";
        }
        syncScenarioSelect();
      })
      .catch(() => {
        if (token !== viewToken) return;
        scenarioSelect.innerHTML = '<option value="">全部场景</option>';
        syncScenarioSelect();
      });
  }

  await applyCaseFilters();
}

function renderCaseResults(items) {
  const summary = $("#case-summary");
  const results = $("#case-results");
  if (!summary || !results) return;
  const sorted = sortCaseItems(items);
  const counts = {
    total: sorted.length,
    priority: sorted.filter(
      (item) => item.severity === "critical" || item.severity === "high",
    ).length,
    needsHuman: sorted.filter((item) => item.status === "needs_human").length,
    approval: sorted.filter((item) => item.status === "awaiting_approval").length,
  };
  const pending = attentionCount(sorted);
  const highest = sorted.length ? priorityInfo(sorted[0].severity) : null;
  const attention = !sorted.length
    ? ""
    : counts.priority
      ? `<p class="attention" data-tone="alert"><span class="dot" aria-hidden="true"></span>${counts.priority} 件严重或高级别案件，优先处置。</p>`
      : `<p class="attention"><span class="dot" aria-hidden="true"></span>当前最高级别 ${esc(highest.label)} · ${pending} 件待处理</p>`;
  summary.innerHTML = `
    <div class="overview">
      <div class="overview-item"><span>筛选结果</span><strong>${counts.total}</strong></div>
      <div class="overview-item"><span>严重/高级别</span><strong class="${counts.priority ? "alert" : ""}">${counts.priority}</strong></div>
      <div class="overview-item"><span>需人工</span><strong class="warn">${counts.needsHuman}</strong></div>
      <div class="overview-item"><span>等待审批</span><strong>${counts.approval}</strong></div>
    </div>
    ${attention}
  `;
  if (!sorted.length) {
    results.innerHTML = `<section class="surface">${emptyState("没有匹配的案件。调整筛选条件，或先运行本地演示数据。")}</section>`;
    return;
  }
  results.innerHTML = `
    <section class="surface">
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>严重度</th>
              <th>案件</th>
              <th>状态</th>
              <th>证据 / 告警</th>
              <th>场景</th>
              <th>更新时间</th>
            </tr>
          </thead>
          <tbody>
            ${sorted.map(caseRow).join("")}
          </tbody>
        </table>
      </div>
    </section>
  `;
}

function caseRow(item) {
  return `
    <tr>
      <td>${severityBadge(item.severity)}</td>
      <td>
        <a class="case-link" href="#/cases/${encodePath(item.case_id)}">${esc(item.title || "未命名案件")}</a>
      </td>
      <td>${statusBadge(item.status)}</td>
      <td class="num">${Number(item.evidence_count || 0)} / ${Number(item.alert_count || 0)}</td>
      <td>${esc(scenarioLabel(item.scenario_id))}</td>
      <td class="num" title="${esc(item.updated_at || "")}">${formatTime(item.updated_at)}</td>
    </tr>
  `;
}

/* ------------------------------------------------------------------ */
/* Case workspace                                                      */
/* ------------------------------------------------------------------ */

async function renderWorkspaceView(caseId, view = "investigation") {
  const token = ++viewToken;
  const mode = view === "response" ? "response" : "investigation";
  app.innerHTML = `<p class="loading">正在加载案件${mode === "response" ? "响应" : "调查"}视图...</p>`;
  try {
    const base = `/v1/cases/${encodePath(caseId)}`;
    const [report, graph, comments] = await Promise.all([
      api(`${base}/report`),
      api(`${base}/graph`),
      caseOpsEnabled()
        ? api(`${base}/comments`).catch(() => ({ items: [] }))
        : Promise.resolve({ items: [] }),
    ]);
    if (token !== viewToken) return;
    const caseData = report.case;
    const actions = Array.isArray(caseData.actions) ? caseData.actions : [];
    const snapshot = buildAiSnapshot(caseData, report, graph);
    const commentItems = Array.isArray(comments.items) ? comments.items : [];
    app.innerHTML = `
      <section class="page">
        ${caseHeaderHtml(caseData, actions, mode, snapshot)}
        ${mode === "response" ? responseHtml(caseData, report, graph) : investigationHtml(caseData, report, graph, snapshot)}
        ${fpRegistryEnabled() ? fpPanelHtml(caseData) : ""}
        ${caseOpsEnabled() ? caseOpsPanelHtml(caseData, commentItems) : ""}
      </section>
    `;
    wireWorkspace(caseData, report, graph, token, mode);
    wireCaseOps(caseData, token, mode);
  } catch (error) {
    if (token !== viewToken) return;
    app.innerHTML = `
      <div class="empty">
        案件工作区加载失败。<br>
        <a href="#/cases">返回案件队列</a>
      </div>
    `;
    showError(error);
  }
}

function caseHeaderHtml(caseData, actions, mode, snapshot) {
  const id = encodePath(caseData.case_id);
  const pending = actions.filter((action) => action.status === "pending_approval").length;
  const nextStep = caseNextStep(caseData, actions);
  return `
    <header class="case-header">
      <div class="case-head-main">
        <div class="crumbs">
          <a href="#/cases">案件队列</a>
          <span class="crumbs-sep" aria-hidden="true">/</span>
          <span>${mode === "response" ? "响应" : "调查"}</span>
        </div>
        <h1>${esc(caseData.title || "未命名案件")}</h1>
        <div class="meta-row">
          ${statusBadge(caseData.status)}
          ${severityBadge(caseData.severity)}
          ${caseData.scenario_id ? `<span class="mono">${esc(scenarioLabel(caseData.scenario_id))}</span>` : ""}
        </div>
        <p class="case-conclusion"><span class="ai-tag">AI</span>${esc(snapshot.headline)}</p>
        <div class="next-step">
          <span class="muted">下一步</span>
          <strong>${esc(nextStep)}</strong>
        </div>
      </div>
      <div class="case-head-actions">
        ${caseData.status === "new" ? `<button type="button" id="btn-triage" data-triage-case>分诊</button>` : ""}
        ${caseData.status === "triaged" ? `<button type="button" id="btn-investigate" data-start-investigation>启动调查</button>` : ""}
        ${caseData.status === "investigating" ? `<button type="button" id="btn-investigate-now" data-investigate-now>立即调查</button> ` : ""}<button type="button" id="refresh-workspace" data-refresh-workspace>刷新</button>
      </div>
    </header>
    <nav class="case-tabs" aria-label="案件视图">
      <a href="#/cases/${id}"${mode === "investigation" ? ' aria-current="page"' : ""}>调查</a>
      <a href="#/cases/${id}/response"${mode === "response" ? ' aria-current="page"' : ""}>响应${pending ? `<span class="tab-count">${pending}</span>` : ""}</a>
      <a href="#/audit/${id}">审计与报告</a>
    </nav>
  `;
}

function entityValues(graph, kind) {
  const raw = [];
  for (const node of graph.nodes || []) {
    const props = node.properties || {};
    if (node.type === "entity" && props.type === kind) {
      const value = String(props.value || node.label || "").trim();
      if (value && !raw.includes(value)) raw.push(value);
    }
  }
  const short = raw.filter((v) => !v.includes("."));
  const extra = raw.filter((v) => v.includes(".") && !short.some((x) => v.toLowerCase().startsWith(x.toLowerCase() + ".")));
  return short.concat(extra);
}

function evidenceLabel(summary) {
  const text = String(summary || "");
  const rules = [
    [/process injection/i, "进程注入"],
    [/scheduled task|task scheduler/i, "计划任务"],
    [/run key|asep/i, "自启动项"],
    [/ldap/i, "LDAP 侦察"],
    [/application window discovery/i, "窗口发现"],
    [/powershell.*(download|encoded)|download.*powershell/i, "PowerShell 下载/编码执行"],
    [/powershell/i, "PowerShell 执行"],
    [/docm|microsoft word|invoice/i, "恶意文档"],
    [/drop.*file|file.*drop/i, "可疑文件落地"],
  ];
  for (const [re, label] of rules) if (re.test(text)) return label;
  return "EDR 行为";
}

function buildAttackStages(evidence, claims, hosts) {
  const exfil = claims.find((c) => /exfiltrat|sensitive data|data theft|外传|数据.*(泄露|窃取)/i.test(String(c.text || ""))) || claims.find((c) => c.claim_type === "impact");
  const defs = [
    { key: "delivery", number: "01", label: "投递", re: /docm|xlsm|invoice|attachment|macro|winword/i, title: "恶意文档投递", empty: "未发现直接投递证据" },
    { key: "execution", number: "02", label: "执行", re: /powershell|command line|script|wscript|cscript/i, title: "PowerShell 执行", empty: "未发现执行证据" },
    { key: "persistence", number: "03", label: "持久化", re: /scheduled task|task scheduler|run key|asep|autorun/i, title: "计划任务与自启动", empty: "未发现持久化证据" },
    { key: "impact", number: "04", label: "影响", re: /injection|ldap|application window|remote|credential/i, title: "进程注入与横向关联", empty: "未发现影响证据" },
    { key: "exfil", number: "05", label: "外传", re: /exfiltrat|sensitive data|data theft|upload|外传/i, title: "数据外传待确认", empty: "未发现外传证据" },
  ];
  return defs.map((d) => {
    const rows = evidence.filter((e) => d.re.test(String(e.summary || "")));
    const labels = [...new Set(rows.map((e) => evidenceLabel(e.summary)))];
    let state = rows.length ? "evidence" : "empty";
    let title = d.title;
    let summary = labels.length ? labels.slice(0, 2).join(" · ") : d.empty;
    if (d.key === "impact" && hosts.length > 1) title = `跨 ${hosts.length} 台主机关联`;
    if (d.key === "exfil" && exfil && exfil.status === "insufficient") {
      state = "attention"; title = "数据外传待确认"; summary = "影响边界未被证据闭合";
    }
    return { ...d, rows, state, title, summary };
  });
}

function buildAiSnapshot(caseData, report, graph) {
  const claims = Array.isArray(caseData.claims) ? caseData.claims : [];
  const evidence = Array.isArray(report.evidence) ? report.evidence : [];
  const hosts = entityValues(graph, "host");
  const users = entityValues(graph, "user");
  const ips = entityValues(graph, "ip");
  const domains = entityValues(graph, "domain");
  const files = entityValues(graph, "file");
  const processes = entityValues(graph, "process");
  const supported = claims.filter((c) => c.status === "supported");
  const refuted = claims.filter((c) => c.status === "refuted");
  const insufficient = claims.filter((c) => c.status === "insufficient");
  const stages = buildAttackStages(evidence, claims, hosts);
  const covered = stages.filter((s) => s.rows.length).length;
  const model = caseData.llm_analysis || null;
  const modelUsed = Boolean(model && model.used);
  const triage = caseData.triage || null;
  const triageUsed = Boolean(triage && triage.used);
  const triageHeadline = triageUsed && triage.rationale
    ? String(triage.rationale).split(/[。.!?]\s*/)[0].slice(0, 120)
    : "";
  const modelHeadline = modelUsed && model.summary
    ? String(model.summary).split(/[。.!?]\s*/)[0].slice(0, 120)
    : "";
  const headline = triageHeadline || modelHeadline || (covered >= 3 ? "已还原多阶段攻击链，建议立即人工复核" : "发现可疑活动，建议补充证据后处置");
  return { claims, evidence, hosts, users, ips, domains, files, processes, stages, covered, supported, refuted, insufficient, headline };
}

function attackStageIcon(key) {
  const paths = {
    delivery: '<rect x="2.2" y="2.6" width="11.6" height="8.2" rx="1.4"></rect><path d="M2.8 3.5 8 7.2l5.2-3.7"></path><path d="M8 11v2.4"></path><path d="m6.7 12.1 1.3 1.4 1.3-1.4"></path>',
    execution: '<rect x="2" y="2.8" width="12" height="10.4" rx="1.6"></rect><path d="m4.9 6.1 2.1 1.9-2.1 1.9"></path><path d="M8.4 10h2.9"></path>',
    persistence: '<circle cx="8" cy="8" r="5.6"></circle><path d="M8 4.9V8l2.2 1.3"></path><path d="M2.2 4.2 3.5 2.9"></path>',
    impact: '<circle cx="8" cy="8" r="5.6"></circle><circle cx="8" cy="8" r="2.5"></circle><path d="M8 1.2v1.7M8 13.1v1.7M1.2 8h1.7M13.1 8h1.7"></path>',
    exfil: '<path d="M4.2 12.4H3.1a2.2 2.2 0 0 1-.4-4.4A3.6 3.6 0 0 1 9.4 6a2.9 2.9 0 0 1 3.5 2.7 2 2 0 0 1-.5 3.7h-.9"></path><path d="M8 13V7.4"></path><path d="m5.9 9.5 2.1-2.1 2.1 2.1"></path>',
  };
  return `<svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${paths[key] || paths.impact}</svg>`;
}

function attackStateLabel(state) {
  if (state === "evidence") return "有证据";
  if (state === "attention") return "待确认";
  return "无证据";
}

function attackDetailHtml(stage) {
  const id = `attack-detail-${stage.key}`;
  const heading = `<div class="attack-detail-head"><div class="attack-detail-meta"><span class="attack-detail-num">${esc(stage.number)}</span><span>${esc(stage.label)}</span><span class="attack-detail-count">${stage.rows.length} 条证据</span></div><h3>${esc(stage.title)}</h3></div>`;
  if (!stage.rows.length) {
    const text = stage.state === "attention"
      ? "该阶段尚未形成可采信的证据：影响边界未被证据闭合，需人工确认后更新链路结论。"
      : `链路在此中断：${stage.empty || "该阶段没有直接证据"}；可补充该阶段遥测后重新分析。`;
    return `<div class="attack-detail" id="${esc(id)}" data-attack-detail="${esc(stage.key)}" role="region" aria-labelledby="attack-card-${esc(stage.key)}" hidden>${heading}<p class="attack-detail-gap" data-tone="${esc(stage.state)}">${esc(text)}</p></div>`;
  }
  const rows = stage.rows.map((evidence) => `
    <li class="attack-evidence-row">
      <p class="attack-evidence-summary">${esc(evidence.summary || "")}</p>
      <div class="attack-evidence-meta"><span class="mono">${esc(playbookSourceLabel(evidence.source_type) || "未知来源")} · ${esc(TRUST_LABELS[evidence.trust] || "未知等级")} · ${esc(formatDate(evidence.observed_at))}</span></div>
    </li>`).join("");
  const hint = stage.rows.length > 5 ? `<p class="attack-scroll-hint">共 ${stage.rows.length} 条证据，列表内可滚动查看</p>` : "";
  return `<div class="attack-detail" id="${esc(id)}" data-attack-detail="${esc(stage.key)}" role="region" aria-labelledby="attack-card-${esc(stage.key)}" hidden>${heading}<ul class="attack-evidence-list">${rows}</ul>${hint}</div>`;
}

function attackPathHtml(s) {
  const chevron = '<svg viewBox="0 0 8 8" width="8" height="8" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M1.5 1.5 5 4 1.5 6.5"></path></svg>';
  const meter = s.stages.map((stage) => `<span data-state="${esc(stage.state)}"></span>`).join("");
  const cards = s.stages.map((stage, index) => {
    const next = s.stages[index + 1];
    let tone = "gap";
    if (next) {
      if (stage.rows.length && next.rows.length) tone = "solid";
      else if (next.state === "attention") tone = "attention";
    }
    const connector = next ? `<span class="attack-connector" data-tone="${tone}" aria-hidden="true">${chevron}</span>` : "";
    const flag = stage.state === "attention" ? '<span class="attack-flag">待人工确认</span>' : "";
    return `<li class="attack-step" data-state="${esc(stage.state)}" data-stage="${esc(stage.key)}">
      ${flag}
      <button type="button" class="attack-card" id="attack-card-${esc(stage.key)}" data-attack-stage="${esc(stage.key)}" aria-expanded="false" aria-controls="attack-detail-${esc(stage.key)}" aria-label="${esc(stage.number)} ${esc(stage.label)} ${esc(stage.title)}，${stage.rows.length} 条证据，${attackStateLabel(stage.state)}">
        <span class="attack-card-top"><span class="attack-icon">${attackStageIcon(stage.key)}</span><span class="attack-state">${attackStateLabel(stage.state)}</span></span>
        <span class="attack-card-meta"><span class="attack-num">${esc(stage.number)}</span><span class="attack-label">${esc(stage.label)}</span></span>
        <strong class="attack-title">${esc(stage.title)}</strong>
        <span class="attack-summary">${esc(stage.summary)}</span>
        <span class="attack-card-foot"><span>${stage.rows.length} 条证据</span><span class="attack-open"><span class="attack-open-show">${stage.rows.length ? "查看证据" : "查看说明"}</span><span class="attack-open-hide">收起</span></span></span>
      </button>
      ${connector}
    </li>`;
  }).join("");
  return `<section class="attack-panel">
    <div class="panel-head attack-head">
      <div><h2>攻击链路重建</h2><p class="attack-subtitle">按攻击阶段还原证据链，虚线标出仍缺证据的环节。</p></div>
      <div class="attack-status"><span class="analysis-status">${s.covered} / 5 阶段有证据</span><span class="attack-meter" aria-hidden="true">${meter}</span></div>
    </div>
    <div class="attack-canvas">
      <ol class="attack-path">${cards}</ol>
      <div class="attack-details">${s.stages.map(attackDetailHtml).join("")}</div>
      <div class="attack-legend">
        <span class="attack-legend-item" data-state="evidence"><i aria-hidden="true"></i>证据支撑</span>
        <span class="attack-legend-item" data-state="attention"><i aria-hidden="true"></i>待确认</span>
        <span class="attack-legend-item" data-state="empty"><i aria-hidden="true"></i>无证据</span>
        <span class="attack-legend-hint">点击阶段卡片查看证据</span>
      </div>
      <p class="attack-note">实线表示相邻阶段均有证据支撑，虚线表示证据缺口。${s.insufficient.length ? "数据外传仍待确认，需人工复核后再更新链路结论。" : "证据链已闭合。"}</p>
    </div>
  </section>`;
}

function entityMapHtml(s) {
  const groups = [
    { label: "受影响资产", items: s.hosts.concat(s.users), kind: "asset" },
    { label: "执行与持久化", items: [...new Set(s.files.concat(s.processes))], kind: "behavior" },
    { label: "外部与影响", items: s.ips.concat(s.domains), kind: "external" },
  ];
  entityGroupsCache = groups;
  return `<section class="entity-map"><div class="surface-head"><div><h2>关键实体</h2></div><span class="meta">已折叠为 3 组</span></div><div class="entity-grid">${groups.map(({ label, items, kind }, index) => `<div class="entity-group"><h3>${label}<span>${items.length} 项</span></h3><div class="entity-chips">${items.slice(0, 6).map((v) => `<span class="entity-chip" data-kind="${kind}" title="${esc(v)}">${esc(v)}</span>`).join("")}${items.length > 6 ? `<button type="button" class="entity-more" data-entity-group="${index}" title="点击查看该组全部 ${items.length} 项" aria-label="查看${label}全部 ${items.length} 项">+${items.length - 6}</button>` : ""}</div></div>`).join("")}</div></section>`;
}

function triagePanelHtml(caseData) {
  const triage = caseData && caseData.triage;
  if (!triage) return "";
  if (!triage.used) {
    return `<section class="surface triage-panel" aria-label="分诊研判">
      <div class="surface-head"><div><h2>分诊研判</h2><p class="small muted">分析模式 ${esc(triage.analysis_mode || "auto")}</p></div><span class="badge" data-status="new">模型未启用</span></div>
      <p class="small">模型分诊未执行，案件按确定性流程进入已分诊状态。${triage.error ? `原因：<span class="mono">${esc(triage.error)}</span>` : ""}</p>
    </section>`;
  }
  const priority = triage.priority || "—";
  const hypotheses = Array.isArray(triage.hypotheses) ? triage.hypotheses : [];
  const tools = Array.isArray(triage.recommended_tools) ? triage.recommended_tools : [];
  const usage = [];
  if (triage.model) usage.push(triage.model);
  if (triage.latency_ms != null) usage.push(`${triage.latency_ms} ms`);
  return `<section class="surface triage-panel" aria-label="分诊研判">
    <div class="surface-head">
      <div><h2>分诊研判</h2><p class="small muted">${esc(usage.join(" · ") || "模型分诊")}</p></div>
      <div class="analysis-badges"><span class="badge" data-status="supported">${esc(priority)}</span>${severityBadge(triage.severity)}</div>
    </div>
    ${triage.rationale ? `<p class="model-analysis-summary">${esc(triage.rationale)}</p>` : ""}
    ${hypotheses.length ? `<div class="triage-hypotheses">${hypotheses.map((hypothesis) => `<div class="triage-hypothesis"><span class="mono">${esc(CLAIM_TYPE_LABELS[hypothesis.claim_type] || hypothesis.claim_type || "假设")}</span><p>${esc(hypothesis.text || "")}</p></div>`).join("")}</div>` : ""}
    ${tools.length ? `<p class="small muted">建议只读工具：${tools.map((tool) => `<span class="mono">${esc(tool)}</span>`).join(" · ")}</p>` : ""}
  </section>`;
}

function modelAnalysisHtml(caseData) {
  const analysis = caseData && caseData.llm_analysis;
  if (!analysis) return "";
  const recommendation = analysis.recommendation || {};
  const rawTarget = recommendation.target;
  let targetText = "";
  if (rawTarget && typeof rawTarget === "object") {
    const type = TARGET_TYPE_LABELS[rawTarget.type] || rawTarget.type || "实体";
    targetText = rawTarget.value ? `${type} ${rawTarget.value}` : "";
  } else if (rawTarget) {
    targetText = String(rawTarget);
  }
  const usage = [];
  if (analysis.model) usage.push(analysis.model);
  if (analysis.latency_ms != null) usage.push(`${analysis.latency_ms} ms`);
  if (analysis.input_tokens != null) usage.push(`入 ${analysis.input_tokens} tok`);
  if (analysis.output_tokens != null) usage.push(`出 ${analysis.output_tokens} tok`);
  const policy = analysis.playbook_policy;
  const policyBadge = policy
    ? `<span class="badge" data-status="${policy === "on_policy" ? "supported" : "insufficient"}">${policy === "on_policy" ? "符合技能包策略" : "偏离技能包策略"}</span>`
    : "";
  if (!analysis.used) {
    return `<section class="surface model-analysis" aria-label="模型分析">
      <div class="surface-head"><div><h2>模型分析</h2><p class="small muted">分析模式 ${esc(analysis.analysis_mode || "auto")}</p></div><span class="badge" data-status="insufficient">已降级</span></div>
      <p class="small">模型分析未完成，已回退到确定性证据流程。${analysis.error ? `原因：<span class="mono">${esc(analysis.error)}</span>` : ""}</p>
    </section>`;
  }
  const summary = analysis.summary
    || (Array.isArray(caseData.claims) ? caseData.claims.filter((claim) => claim.claim_type === "hypothesis").map((claim) => claim.text).pop() : "")
    || "";
  const recommendationLine = recommendation.action
    ? `<div class="model-analysis-rec"><span class="mono">${esc(ACTION_TYPE_LABELS[recommendation.action] || recommendation.action)}</span>${targetText ? ` → <span class="mono">${esc(targetText)}</span>` : ""}${recommendation.reason ? `<p class="small muted">${esc(recommendation.reason)}</p>` : ""}</div>`
    : "";
  return `<section class="surface model-analysis" aria-label="模型分析">
    <div class="surface-head">
      <div><h2>模型分析</h2><p class="small muted">${esc(usage.join(" · ") || "模型结论")}</p></div>
      <div class="model-analysis-badges">${severityBadge(analysis.severity)}${policyBadge}</div>
    </div>
    ${summary ? `<p class="model-analysis-summary">${esc(summary)}</p>` : ""}
    ${recommendationLine}
  </section>`;
}

function investigationHtml(caseData, report, graph, s) {
  const claims = s.claims;
  const evidence = s.evidence;
  const nodes = Array.isArray(graph.nodes) ? graph.nodes : [];
  const edges = Array.isArray(graph.edges) ? graph.edges : [];
  return `<div class="view-body">
    ${attackPathHtml(s)}
    ${triagePanelHtml(caseData)}
    ${modelAnalysisHtml(caseData)}

    ${entityMapHtml(s)}
    ${agentCapabilityEnabled() ? agentPanelHtml(caseData) : ""}
    <section class="surface">
      <div class="split-grid"><div class="split-col"><div class="surface-head"><h2>判断</h2><span class="meta">${claims.length} 条</span></div>${claims.length ? claims.map(claimCard).join("") : emptyState("该案件还没有判断结论。")}</div><div class="split-col"><div class="surface-head"><h2>证据</h2><span class="meta">${evidence.length} 条</span></div>${evidence.length ? evidence.map(evidenceCard).join("") : emptyState("该案件还没有证据。")}</div></div>
    </section>
    <details class="advanced-graph"><summary>高级：查看完整证据关系图 <span>${nodes.length} 节点 / ${edges.length} 边</span></summary><div class="advanced-graph-body">${renderGraph(graph)}<div class="graph-detail" id="graph-detail">点击节点查看属性。</div></div></details>
  </div>`;
}

function fpPanelHtml(caseData) {
  return `<section class="surface fp-panel">
    <div class="surface-head">
      <h2>误报指纹</h2>
      <span class="meta">裁决留痕式误报记忆</span>
    </div>
    <div class="button-row">
      <button type="button" id="fp-check-btn">检查误报指纹</button>
    </div>
    <div id="fp-check-result" class="small muted">仅查询已有审批裁决，不会自动标记误报。</div>
  </section>`;
}

function caseOpsPanelHtml(caseData, comments) {
  const tags = Array.isArray(caseData.tags) ? caseData.tags.join(", ") : "";
  const commentRows = comments.length
    ? comments.map((item) => `<li class="small"><strong>${esc(actorLabel(item.author || ""))}</strong> · ${esc(item.created_at || "")}<br>${esc(item.body || "")}</li>`).join("")
    : `<li class="small muted">还没有评论。</li>`;
  return `<section class="surface case-ops-panel">
    <div class="surface-head">
      <h2>案件协作</h2>
      <span class="meta">负责人 / SLA / 标签 / 评论</span>
    </div>
    <form id="case-ops-form" class="form-grid">
      <div class="field">
        <label for="case-assignee">负责人</label>
        <input id="case-assignee" name="assignee" maxlength="128" value="${esc(caseData.assignee || "")}" placeholder="例如 user:analyst">
      </div>
      <div class="field">
        <label for="case-sla">SLA 截止时间（RFC3339）</label>
        <input id="case-sla" name="sla_due_at" maxlength="40" value="${esc(caseData.sla_due_at || "")}" placeholder="2026-12-31T00:00:00Z">
      </div>
      <div class="field wide">
        <label for="case-tags">标签（逗号分隔）</label>
        <input id="case-tags" name="tags" maxlength="512" value="${esc(tags)}">
      </div>
      <div class="form-actions wide">
        <button type="submit" class="primary">保存协作信息</button>
      </div>
    </form>
    <ul id="case-comments-list" class="comment-list">${commentRows}</ul>
    <form id="case-comment-form" class="inline-form">
      <div class="field wide">
        <label for="case-comment-body">新增评论</label>
        <textarea id="case-comment-body" name="body" required maxlength="4000"></textarea>
      </div>
      <button type="submit">添加评论</button>
    </form>
  </section>`;
}

function wireCaseOps(caseData, token, mode) {
  const id = encodePath(caseData.case_id);
  const infoForm = $("#case-ops-form");
  if (infoForm) {
    infoForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const data = new FormData(infoForm);
      const assignee = String(data.get("assignee") || "").trim();
      const sla = String(data.get("sla_due_at") || "").trim();
      const tags = String(data.get("tags") || "")
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
      const button = infoForm.querySelector("button[type=submit]");
      const done = setBusy(button, "保存中…");
      try {
        await api(`/v1/cases/${id}`, {
          method: "PATCH",
          body: {
            assignee: assignee || null,
            sla_due_at: sla || null,
            tags,
          },
        });
        toast("案件协作信息已保存");
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }
  const commentForm = $("#case-comment-form");
  if (commentForm) {
    commentForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const data = new FormData(commentForm);
      const body = String(data.get("body") || "").trim();
      if (!body) return;
      const button = commentForm.querySelector("button[type=submit]");
      const done = setBusy(button, "提交中…");
      try {
        await api(`/v1/cases/${id}/comments`, {
          method: "POST",
          body: { body },
        });
        toast("评论已添加");
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }
}

const AGENT_NODE_LABELS = {
  triage: "分诊",
  planner: "规划",
  investigator: "调查",
  verifier: "复核",
  responder: "处置",
};

function capabilityEnabled(name) {
  return !authConfigCache || authConfigCache[name] !== false;
}

function agentCapabilityEnabled() {
  return capabilityEnabled("agent");
}

function caseOpsEnabled() {
  return capabilityEnabled("case_ops");
}

function fpRegistryEnabled() {
  return capabilityEnabled("fp_registry");
}

function agentPanelHtml(caseData) {
  const status = caseData.status || "";
  const canTriage = status === "new";
  const canRun = ["new", "triaged", "investigating", "verifying"].includes(status);
  return `<section class="surface agent-panel">
    <div class="surface-head">
      <h2>多智能体运行</h2>
      <span class="meta">LangGraph · 分诊→规划→调查→复核→处置</span>
    </div>
    <div class="agent-actions">
      <button type="button" data-agent-triage ${canTriage ? "" : "disabled"}>运行分诊图</button>
      <button type="button" class="primary" data-agent-run ${canRun ? "" : "disabled"}>运行全流程图</button>
      <button type="button" data-agent-refresh>刷新运行记录</button>
      <span class="small muted" id="agent-status-hint">运行在后台执行，完成后自动刷新（节点状态/令牌消耗见下方）。</span>
    </div>
    <div id="agent-runs">${emptyState("加载中…")}</div>
  </section>`;
}

function agentRunsHtml(items) {
  if (!items.length) return emptyState("该案件尚无多智能体运行记录。点击上方按钮启动。");
  const rows = items
    .map((item) => {
      const label = AGENT_NODE_LABELS[item.agent] || item.agent || item.node || "节点";
      const stateLabel = item.status === "completed" ? "已完成" : item.status === "failed" ? "失败" : item.status;
      const output = item.output && typeof item.output === "object" ? item.output : null;
      const brief = output
        ? [
            output.rationale ? `理由：${String(output.rationale).slice(0, 80)}` : "",
            output.objective ? `目标：${String(output.objective).slice(0, 80)}` : "",
            output.action ? `动作：${output.action}` : "",
            output.summary ? String(output.summary).slice(0, 80) : "",
          ]
            .filter(Boolean)
            .join(" · ")
        : "";
      const detail = output
        ? `<details><summary class="small">查看节点输出</summary><pre class="event-payload">${esc(JSON.stringify(output, null, 2))}</pre></details>`
        : "";
      return `<tr>
        <td><strong>${esc(label)}</strong> <span class="small muted">${esc(item.agent || "")}</span></td>
        <td>${esc(stateLabel)}${item.error ? `<div class="small error-text">${esc(String(item.error).slice(0, 160))}</div>` : ""}</td>
        <td class="mono">${esc(item.model || "—")}</td>
        <td class="num">${item.input_tokens ?? 0} / ${item.output_tokens ?? 0}</td>
        <td class="num">${item.latency_ms ? `${item.latency_ms}ms` : "—"}</td>
        <td>${brief ? `<span class="small muted">${esc(brief)}</span>` : ""}${detail}</td>
        <td class="num" title="${esc(item.started_at || "")}">${formatTime(item.started_at)}</td>
      </tr>`;
    })
    .join("");
  return `<div class="table-wrap"><table class="data-table agent-runs-table">
    <thead><tr><th>节点</th><th>状态</th><th>模型</th><th>Tokens 入/出</th><th>耗时</th><th>输出摘要</th><th>开始时间</th></tr></thead>
    <tbody>${rows}</tbody>
  </table></div>`;
}

async function loadAgentRuns(caseId) {
  const box = $("#agent-runs");
  if (!box) return;
  try {
    const data = await api(`/v1/cases/${encodePath(caseId)}/agent/runs`);
    box.innerHTML = agentRunsHtml(Array.isArray(data.items) ? data.items : []);
  } catch (error) {
    box.innerHTML = emptyState(`运行记录加载失败：${error.message || "未知错误"}`);
  }
}

let agentPollTimer = null;
function pollAgentRuns(caseId, token) {
  if (agentPollTimer) clearInterval(agentPollTimer);
  let ticks = 0;
  agentPollTimer = setInterval(async () => {
    ticks += 1;
    if (token !== viewToken || ticks > 40) {
      clearInterval(agentPollTimer);
      agentPollTimer = null;
      return;
    }
    await loadAgentRuns(caseId);
    if (token !== viewToken) {
      clearInterval(agentPollTimer);
      agentPollTimer = null;
    }
  }, 4000);
}

function responseHtml(caseData, report, graph) {
  const claims = Array.isArray(caseData.claims) ? caseData.claims : [];
  const actions = Array.isArray(caseData.actions) ? caseData.actions : [];
  const pending = actions.filter((action) => action.status === "pending_approval").length;
  const closed = caseData.status === "closed";
  return `
    <div class="view-body response-view">
      <div class="response-row response-context">
        ${decisionPanel(claims, pending)}
      </div>
      <div class="response-row response-main${closed ? " is-closed" : ""}">
        ${actionsPanel(actions, caseData)}
        ${closed ? "" : proposePanel(caseData, claims, graph, actions)}
      </div>
      <div class="response-row response-terminal">
        ${closed ? closedPanel(caseData) : closePanel(caseData)}
      </div>
    </div>
  `;
}

function actionsPanel(actions, caseData) {
  const pending = actions.filter((action) => action.status === "pending_approval").length;
  const order = ["pending_approval", "approved", "executed", "failed", "rolled_back", "rejected", "blocked_by_policy", "proposed"];
  const rank = (status) => {
    const found = order.indexOf(status);
    return found === -1 ? order.length : found;
  };
  const sorted = actions
    .map((action, index) => ({ action, index }))
    .sort((a, b) => rank(a.action.status) - rank(b.action.status) || a.index - b.index)
    .map(({ action }) => action);
  return `
    <section class="surface actions-panel">
      <div class="surface-head">
        <h2>动作队列</h2>
        <span class="meta">${actions.length} 个${pending ? ` · ${pending} 待审批` : ""}</span>
      </div>
      <div class="action-list">${sorted.length ? sorted.map((action) => actionCard(action, caseData)).join("") : emptyState("该案件还没有动作。")}</div>
    </section>
  `;
}

function decisionPanel(claims, pending) {
  const counts = { supported: 0, refuted: 0, insufficient: 0 };
  for (const claim of claims) {
    if (Object.prototype.hasOwnProperty.call(counts, claim.status)) counts[claim.status] += 1;
  }
  return `
    <section class="surface decision-strip" aria-label="决策上下文">
      <div class="decision-metrics">
        <div class="metric"><span>已支持</span><strong class="ok">${counts.supported}</strong></div>
        <div class="metric"><span>已反驳</span><strong class="alert">${counts.refuted}</strong></div>
        <div class="metric"><span>证据不足</span><strong class="warn">${counts.insufficient}</strong></div>
      </div>
      <div class="decision-notes">
        <p class="small muted">当前 ${claims.length} 条判断；仅状态为已支持的判断可作为动作依据。</p>
        ${pending ? `<p class="small decision-pending" role="status"><strong>${pending} 个动作等待审批</strong> · 批准后方可执行，申请人可自批自执行 · <a href="#/approvals">前往审批台</a></p>` : ""}
      </div>
    </section>
  `;
}

function claimCard(claim) {
  const confidence = Math.round(Number(claim.confidence || 0) * 100);
  const verified = claim.verified_at
    ? `<span class="small muted">已核实 ${formatTime(claim.verified_at)}</span>`
    : `<span class="small muted">未验证</span>`;
  return `
    <article class="claim-card">
      <div class="card-top">
        <div>
          <div class="card-title">${esc(claim.text)}</div>
        </div>
        ${statusBadge(claim.status)}
      </div>
      <p class="small muted">
        ${esc(CLAIM_TYPE_LABELS[claim.claim_type] || claim.claim_type || "判断")} · 置信度 ${confidence}% · 支持 ${claim.evidence_ids.length}
        · 反证 ${claim.counter_evidence_ids.length}
      </p>
      ${claim.verifier_notes ? (/^\s*[\[{]/.test(claim.verifier_notes) ? `<details class="claim-checks"><summary class="small muted">校验明细</summary><pre class="event-payload small">${esc(claim.verifier_notes)}</pre></details>` : `<p class="small">${esc(claim.verifier_notes)}</p>`) : ""}
      <div class="button-row">
        <button type="button" data-verify-claim="${esc(claim.claim_id)}">${claim.verified_at ? "重新验证" : "验证判断"}</button>
        ${verified}
      </div>
    </article>
  `;
}

function evidenceCard(evidence) {
  const entities = Array.isArray(evidence.entity_refs) ? evidence.entity_refs : [];
  return `
    <details class="evidence-card">
      <summary>
        <span>${esc(evidence.summary || "未命名证据")}</span>
        <span class="badge">${esc(playbookSourceLabel(evidence.source_type) || "未知来源")} / ${esc(TRUST_LABELS[evidence.trust] || "未知等级")}</span>
      </summary>
      <p class="small muted">${esc(playbookSourceLabel(evidence.source_group) || "未知来源")} · 观察时间 ${formatDate(evidence.observed_at)}</p>
      ${entities.length ? `<div class="small muted">实体：${entities.map((entity) => `<span class="mono">${esc(entity)}</span>`).join(", ")}</div>` : ""}
    </details>
  `;
}

function actionCard(action, caseData) {
  const target = action.target || {};
  const approved = action.status === "approved";
  const pending = action.status === "pending_approval";
  const rollbackable = ["executed", "failed"].includes(action.status) && action.rollback_plan;
  const approval = action.approval
    ? `
      <p class="small muted">
        审批：${esc(statusLabel(action.approval.decision))} · 审批人 <span title="${esc(action.approval.approver || "")}">${esc(String(action.approval.approver || "").startsWith("policy:") ? "策略自动批准（高置信度）" : actorLabel(action.approval.approver))}</span>
        ${action.approval.expires_at ? ` · 过期时间 ${formatTime(action.approval.expires_at)}` : ""}
      </p>
    `
    : "";
  return `
    <article class="action-card">
      <div class="card-top">
        <div>
          <div class="card-title">${esc(ACTION_TYPE_LABELS[action.action_type] || action.action_type || "动作")}</div>
        </div>
        <div>${riskBadge(action.risk_tier)} ${statusBadge(action.status)}</div>
      </div>
      <p class="small muted">
        目标 <span class="mono">${esc(TARGET_TYPE_LABELS[target.type] || target.type || "?")}:${esc(target.value || "?")}</span>
        · 申请人 <span title="${esc(action.requested_by)}">${esc(actorLabel(action.requested_by))}</span>
      </p>
      ${approval}
      ${action.error ? `<p class="small error-text">${esc(action.error)}</p>` : ""}
      ${action.rollback_plan ? `<details class="small"><summary>回滚计划</summary><pre class="event-payload">${esc(JSON.stringify(action.rollback_plan, null, 2))}</pre></details>` : ""}
      <div class="button-row">
        ${approved ? `<button type="button" class="primary" data-execute-action="${esc(action.action_id)}">执行（模拟）</button>` : ""}
        ${approved ? `<button type="button" data-dry-run-action="${esc(action.action_id)}">试运行</button>` : ""}
        ${pending ? `<a class="button-link" href="#/approvals">前往审批台</a>` : ""}
      </div>
      ${rollbackable ? `
        <details>
          <summary class="small">回滚动作</summary>
          <form class="inline-form" data-rollback-form="${esc(action.action_id)}">
            <div class="field wide">
              <label>回滚原因</label>
              <input name="reason" required maxlength="2000" placeholder="为什么需要回滚">
            </div>
            <button type="submit" class="danger">回滚</button>
          </form>
        </details>
      ` : ""}
    </article>
  `;
}

function proposePanel(caseData, claims, graph, actions) {
  const supported = claims.filter((claim) => claim.status === "supported");
  const analysis = caseData.llm_analysis || null;
  const recommendation = (analysis && analysis.recommendation) || {};
  const recommendedAction = String(recommendation.action || "").trim();
  const initialAction = recommendedAction || "isolate_host";
  const initial = ACTION_PRESETS[initialAction] || ACTION_PRESETS.isolate_host;
  const rawTarget = recommendation.target;
  const initialTargetValue = rawTarget && typeof rawTarget === "object"
    ? String(rawTarget.value || "")
    : String(rawTarget || "");
  const initialTargetType = rawTarget && typeof rawTarget === "object" && TARGET_TYPES.includes(rawTarget.type)
    ? rawTarget.type
    : initial.target;
  const recPreset = ACTION_PRESETS[recommendedAction];
  const agentAction = (actions || []).find(
    (action) =>
      String(action.requested_by || "").startsWith("agent:") &&
      ["pending_approval", "approved", "executed"].includes(action.status),
  );
  let agentCard;
  if (agentAction) {
    const target = agentAction.target || {};
    agentCard = `
      <div class="agent-propose-card">
        <p class="small">
          <strong>Agent 已提议处置</strong>：${esc(ACTION_TYPE_LABELS[agentAction.action_type] || agentAction.action_type)}
          <span class="mono">${esc(TARGET_TYPE_LABELS[target.type] || target.type || "?")}:${esc(target.value || "?")}</span>
          ${riskBadge(agentAction.risk_tier)} ${statusBadge(agentAction.status)}
        </p>
        <p class="small muted">
          申请人 Agent（处置） · 依据已支持判断生成，等待审批或已执行，不再重复提议。
          ${agentAction.status === "pending_approval" ? `<a href="#/approvals">前往审批台批准并执行</a>` : ""}
        </p>
      </div>`;
  } else if (
    analysis && analysis.used && recommendedAction && recommendedAction !== "none" &&
    recPreset && initialTargetValue && supported.length
  ) {
    agentCard = `
      <div class="agent-propose-card">
        <p class="small">
          <strong>Agent 建议处置</strong>：${esc(ACTION_TYPE_LABELS[recommendedAction] || recommendedAction)}
          <span class="mono">${esc(TARGET_TYPE_LABELS[initialTargetType] || initialTargetType)}:${esc(initialTargetValue)}</span>
          ${riskBadge(recPreset.risk)}
        </p>
        ${recommendation.reason ? `<p class="small">${esc(recommendation.reason)}</p>` : ""}
        <p class="small muted">依据已支持判断：${esc(String(supported[0].text || "").slice(0, 120))}</p>
        <div class="button-row">
          <button type="button" class="primary" id="agent-propose-btn">采用 agent 提议</button>
          <span class="small muted">提议后按风险分流：可逆动作自动执行，受控动作进入审批台</span>
        </div>
      </div>`;
  } else {
    let reason;
    if (!analysis) reason = "尚未完成模型调查，agent 暂无提议。请先在调查视图完成调查。";
    else if (!analysis.used) reason = "模型研判未成功，agent 暂无提议。";
    else if (recommendedAction === "none") {
      reason = `agent 建议不采取处置动作${recommendation.reason ? `：${esc(recommendation.reason)}` : ""}`;
    } else if (!supported.length) reason = "没有状态为已支持的判断，agent 无法提议动作。";
    else reason = "agent 建议不完整（缺少动作类型或目标），暂无法提议。";
    agentCard = `<p class="notice">${reason}</p>`;
  }
  return `
    <section class="surface">
      <div class="surface-head">
        <h2>处置提议</h2>
        <span class="meta">agent 提议 · 人工审批</span>
      </div>
      ${agentCard}
      <details class="manual-propose">
        <summary class="small muted">人工指令（自然语言）</summary>
      ${supported.length ? "" : `
        <p class="notice">
          当前没有状态为已支持的判断，无法提议动作。请先在
          <a href="#/cases/${encodePath(caseData.case_id)}">调查视图</a>完成判断验证。
        </p>
      `}
      <form id="nl-propose-form">
        <fieldset class="form-grid"${supported.length ? "" : " disabled"}>
          <div class="field wide">
            <label for="nl-instruction">指令</label>
            <textarea id="nl-instruction" name="text" required maxlength="2000" placeholder="例如：把 workstation-77 隔离，阻止横向移动"></textarea>
            <span class="field-hint">agent 解析指令并生成提议，依据已支持的判断；可逆动作自动执行，受控动作进入审批台。</span>
          </div>
          <div class="form-actions wide">
            <button type="submit" class="primary">交给 agent 执行</button>
          </div>
        </fieldset>
      </form>
      </details>
    </section>
  `;
}

function closePanel(caseData) {
  return `
    <section class="surface close-bar" aria-label="关闭案件">
      <form id="close-case-form">
        <div class="field">
          <label for="close-resolution">结论</label>
          <select id="close-resolution" data-custom name="resolution" required>
            ${RESOLUTION_OPTIONS.map(([value, label]) => `<option value="${value}">${label}</option>`).join("")}
          </select>
        </div>
        <div class="field">
          <label for="close-reason">关闭原因</label>
          <textarea id="close-reason" name="reason" required maxlength="4000"></textarea>
        </div>
        <div class="form-actions">
          <button type="submit" class="danger">关闭案件</button>
        </div>
      </form>
    </section>
  `;
}

function closedPanel(caseData) {
  return `
    <section class="surface close-bar is-closed" aria-label="案件已关闭">
      ${statusBadge(caseData.status)}
      <span class="small">结论：<span class="mono">${esc(RESOLUTION_LABELS[caseData.resolution] || caseData.resolution || "—")}</span></span>
      <span class="small">关闭时间：${formatDate(caseData.closed_at)}</span>
    </section>
  `;
}

function renderGraph(graph) {
  const nodes = Array.isArray(graph.nodes) ? graph.nodes : [];
  const edges = Array.isArray(graph.edges) ? graph.edges : [];
  const lanes = {
    case: { x: 20, width: 160 },
    action: { x: 230, width: 155 },
    claim: { x: 440, width: 180 },
    evidence: { x: 680, width: 175 },
    entity: { x: 915, width: 150 },
  };
  const order = ["case", "action", "claim", "evidence", "entity"];
  const grouped = new Map(order.map((type) => [type, []]));
  for (const node of nodes) {
    const type = grouped.has(node.type) ? node.type : "entity";
    grouped.get(type).push(node);
  }
  for (const list of grouped.values()) {
    list.sort((a, b) => String(a.label || a.id).localeCompare(String(b.label || b.id), "zh-CN"));
  }
  const maxRows = Math.max(1, ...Array.from(grouped.values(), (list) => list.length));
  const top = 42;
  const rowHeight = 64;
  const height = Math.max(220, top + maxRows * rowHeight + 16);
  const width = 1080;
  const positions = new Map();

  for (const type of order) {
    const list = grouped.get(type);
    const lane = lanes[type];
    const offset = (maxRows - list.length) * (rowHeight / 2);
    list.forEach((node, index) => {
      positions.set(node.id, {
        x: lane.x,
        y: top + offset + index * rowHeight,
        width: lane.width,
        height: 42,
        type,
      });
    });
  }

  const edgeMarkup = edges
    .map((edge) => {
      const source = positions.get(edge.source);
      const target = positions.get(edge.target);
      if (!source || !target) return "";
      const sx = source.x + source.width;
      const sy = source.y + source.height / 2;
      const tx = target.x;
      const ty = target.y + target.height / 2;
      const direction = tx >= sx ? 1 : -1;
      const control = Math.max(45, Math.abs(tx - sx) * 0.42);
      const d = `M ${sx} ${sy} C ${sx + direction * control} ${sy}, ${tx - direction * control} ${ty}, ${tx} ${ty}`;
      const edgeType = String(edge.type || "related").replace(/[^a-zA-Z0-9_-]/g, "") || "related";
      return `<path class="graph-edge ${edgeType}" d="${d}" marker-end="url(#graph-arrow)"><title>${esc(EDGE_TYPE_LABELS[edge.type] || edge.type || "关联")}</title></path>`;
    })
    .join("");

  const nodeMarkup = nodes
    .map((node) => {
      const position = positions.get(node.id);
      if (!position) return "";
      const type = position.type;
      const label = String(node.label || node.id);
      const shown = label.length > 24 ? `${label.slice(0, 23)}…` : label;
      return `
        <g class="graph-node type-${type}" data-node-id="${esc(node.id)}" tabindex="0" role="button" aria-label="${esc(GRAPH_TYPE_LABELS[type] || type)}: ${esc(label)}">
          <title>${esc(GRAPH_TYPE_LABELS[type] || type)}: ${esc(label)}</title>
          <rect x="${position.x}" y="${position.y}" width="${position.width}" height="${position.height}" rx="3"></rect>
          <text x="${position.x + 9}" y="${position.y + 16}">
            <tspan class="graph-type">${esc(GRAPH_TYPE_LABELS[type] || type)}</tspan>
            <tspan x="${position.x + 9}" y="${position.y + 31}">${esc(shown)}</tspan>
          </text>
        </g>
      `;
    })
    .join("");

  return `
    <div class="graph-wrap">
      <svg viewBox="0 0 ${width} ${height}" role="img" aria-label="案件证据图">
        <defs>
          <marker id="graph-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
            <path class="graph-arrow-head" d="M0,0 L7,3.5 L0,7 z"></path>
          </marker>
        </defs>
        <g class="graph-edges">${edgeMarkup}</g>
        <g class="graph-nodes">${nodeMarkup}</g>
      </svg>
    </div>
    <div class="legend">
      <span><i class="swatch-case" aria-hidden="true"></i>案件</span>
      <span><i class="swatch-evidence" aria-hidden="true"></i>证据</span>
      <span><i class="swatch-claim" aria-hidden="true"></i>判断</span>
      <span><i class="swatch-action" aria-hidden="true"></i>动作</span>
      <span><i class="swatch-entity" aria-hidden="true"></i>实体</span>
    </div>
  `;
}

function wireWorkspace(caseData, report, graph, token, mode) {
  const refresh = $("[data-refresh-workspace]");
  if (refresh) refresh.addEventListener("click", () => renderWorkspaceView(caseData.case_id, mode));

  const agentTriageBtn = $("[data-agent-triage]");
  if (agentTriageBtn) {
    agentTriageBtn.addEventListener("click", async () => {
      const done = setBusy(agentTriageBtn, "启动分诊图…");
      try {
        await api(`/v1/cases/${encodePath(caseData.case_id)}/agent/triage`, { method: "POST", body: {} });
        toast("多智能体分诊已启动，后台运行中");
        pollAgentRuns(caseData.case_id, token);
        setTimeout(() => { if (token === viewToken) renderWorkspaceView(caseData.case_id, mode); }, 5000);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }
  const agentRunBtn = $("[data-agent-run]");
  if (agentRunBtn) {
    agentRunBtn.addEventListener("click", async () => {
      const done = setBusy(agentRunBtn, "启动全流程图…");
      try {
        await api(`/v1/cases/${encodePath(caseData.case_id)}/agent/run`, { method: "POST", body: {} });
        toast("多智能体全流程已启动，后台运行中");
        pollAgentRuns(caseData.case_id, token);
        setTimeout(() => { if (token === viewToken) renderWorkspaceView(caseData.case_id, mode); }, 8000);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }
  const agentRefreshBtn = $("[data-agent-refresh]");
  if (agentRefreshBtn) {
    agentRefreshBtn.addEventListener("click", () => loadAgentRuns(caseData.case_id));
  }
  if ($("#agent-runs")) loadAgentRuns(caseData.case_id);

  const triageButton = $("[data-triage-case]");
  if (triageButton) {
    triageButton.addEventListener("click", async () => {
      const done = setBusy(triageButton, "分诊中…");
      try {
        await api(`/v1/cases/${encodePath(caseData.case_id)}/triage`, {
          method: "POST",
          body: {},
        });
        toast("案件已分诊");
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  const investigateButton = $("[data-start-investigation]");
  if (investigateButton) {
    investigateButton.addEventListener("click", async () => {
      const done = setBusy(investigateButton, "启动调查…");
      try {
        await api(`/v1/cases/${encodePath(caseData.case_id)}/investigations`, {
          method: "POST",
          body: {},
        });
        toast("调查已启动");
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  const investigateNowButton = $("[data-investigate-now]");
  if (investigateNowButton) {
    investigateNowButton.addEventListener("click", async () => {
      const done = setBusy(investigateNowButton, "调查中…");
      try {
        const result = await api(`/v1/cases/${encodePath(caseData.case_id)}/investigate`, {
          method: "POST",
        });
        const summary = result && result.investigation ? result.investigation : null;
        const steps = summary && summary.steps != null ? summary.steps : "?";
        toast(`调查完成：${steps} 步`);
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  for (const button of $all("[data-verify-claim]")) {
    button.addEventListener("click", async () => {
      const claimId = button.dataset.verifyClaim;
      const done = setBusy(button, "验证中…");
      try {
        const claim = await api(
          `/v1/cases/${encodePath(caseData.case_id)}/claims/${encodePath(claimId)}/verify`,
          { method: "POST" },
        );
        toast(`判断已更新：${statusLabel(claim.status)}`);
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  for (const button of $all("[data-execute-action]")) {
    button.addEventListener("click", async () => {
      const actionId = button.dataset.executeAction;
      const done = setBusy(button, "执行中…");
      try {
        const result = await api(`/v1/actions/${encodePath(actionId)}/execute`, {
          method: "POST",
          body: { dry_run: false },
        });
        toast(`动作 ${statusLabel(result.status)}（模拟执行）`);
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  for (const button of $all("[data-dry-run-action]")) {
    button.addEventListener("click", async () => {
      const actionId = button.dataset.dryRunAction;
      const done = setBusy(button, "检查中…");
      try {
        const result = await api(`/v1/actions/${encodePath(actionId)}/execute`, {
          method: "POST",
          body: { dry_run: true },
        });
        toast(`试运行通过：${ACTION_TYPE_LABELS[result.action_type] || result.action_type || "动作"} ${RISK_LABELS[String(result.risk_tier || "")] || result.risk_tier || ""}`);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  for (const form of $all("[data-rollback-form]")) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const actionId = form.dataset.rollbackForm;
      const data = new FormData(form);
      const reason = String(data.get("reason") || "").trim();
      if (!reason) {
        showError(new Error("回滚原因不能为空"));
        return;
      }
      const button = form.querySelector("button[type=submit]");
      const done = setBusy(button, "回滚中…");
      try {
        const result = await api(`/v1/actions/${encodePath(actionId)}/rollback`, {
          method: "POST",
          headers: { "Idempotency-Key": newIdempotencyKey("rollback") },
          body: { reason },
        });
        toast(`动作已 ${statusLabel(result.status)}`);
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  const nlForm = $("#nl-propose-form");
  if (nlForm) {
    nlForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const data = new FormData(nlForm);
      const text = String(data.get("text") || "").trim();
      if (!text) return;
      const button = nlForm.querySelector("button[type=submit]");
      const done = setBusy(button, "agent 解析中…");
      try {
        const result = await api(`/v1/cases/${encodePath(caseData.case_id)}/actions/natural-language`, {
          method: "POST",
          headers: { "Idempotency-Key": newIdempotencyKey("nl-propose") },
          body: { text },
        });
        const action = result.action || {};
        const label = ACTION_TYPE_LABELS[action.action_type] || action.action_type || "动作";
        if (action.status === "blocked_by_policy") {
          toast("动作被策略阻断", "error");
        } else if (action.status === "executed") {
          toast(`${label} 已由 agent 执行`);
        } else {
          toast(`agent 已提议${label}（${statusLabel(action.status) || "已提议"}）`);
        }
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  const fpCheckBtn = $("#fp-check-btn");
  if (fpCheckBtn) {
    fpCheckBtn.addEventListener("click", async () => {
      const done = setBusy(fpCheckBtn, "检查中…");
      const box = $("#fp-check-result");
      try {
        const result = await api(`/v1/cases/${encodePath(caseData.case_id)}/fp-check`, {
          method: "POST",
          body: {},
        });
        if (!box) return;
        if (result.hit && result.verdict_id) {
          box.innerHTML = `命中误报裁决 <span class="mono">${esc(result.verdict_id)}</span>`
            + (result.claim ? ` · 已关联判断 <span class="mono">${esc(result.claim.claim_id)}</span>（${esc(statusLabel(result.claim.status))}）` : "")
            + ` <button type="button" class="danger" id="fp-revoke-btn">撤销裁决</button>`;
          const revokeBtn = $("#fp-revoke-btn");
          if (revokeBtn) {
            revokeBtn.addEventListener("click", async () => {
              const reason = window.prompt("撤销误报裁决的原因：");
              if (!reason || !reason.trim()) return;
              const revokeDone = setBusy(revokeBtn, "撤销中…");
              try {
                await api(`/v1/fp/${encodePath(result.verdict_id)}/revoke`, {
                  method: "POST",
                  body: { reason: reason.trim() },
                });
                toast("误报裁决已撤销");
                if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
              } catch (error) {
                showError(error);
              } finally {
                revokeDone();
              }
            });
          }
        } else {
          box.textContent = "未命中有效误报裁决。";
        }
      } catch (error) {
        if (box) box.textContent = `检查失败：${error.message || "未知错误"}`;
        showError(error);
      } finally {
        done();
      }
    });
  }

  const agentProposeBtn = $("#agent-propose-btn");
  if (agentProposeBtn) {
    agentProposeBtn.addEventListener("click", async () => {
      const done = setBusy(agentProposeBtn, "提交 agent 提议…");
      try {
        const result = await api(`/v1/cases/${encodePath(caseData.case_id)}/agent-propose`, {
          method: "POST",
          headers: { "Idempotency-Key": newIdempotencyKey("agent-propose") },
          body: {},
        });
        if (result.proposed) {
          toast(`agent 动作已提议（${statusLabel(result.action && result.action.status) || "已提议"}）`);
        } else {
          toast("agent 未生成提议，详见案件时间线", "error");
        }
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  const closeForm = $("#close-case-form");
  if (closeForm) {
    closeForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const data = new FormData(closeForm);
      const button = closeForm.querySelector("button[type=submit]");
      const done = setBusy(button, "关闭中…");
      try {
        await api(`/v1/cases/${encodePath(caseData.case_id)}/close`, {
          method: "POST",
          body: {
            resolution: String(data.get("resolution") || ""),
            reason: String(data.get("reason") || "").trim(),
            expected_state_version: Number(caseData.state_version),
          },
        });
        toast("案件已关闭");
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  mountEntityDialog();
  if (!entityDialogDelegated) {
    entityDialogDelegated = true;
    document.addEventListener("click", (event) => {
      const button = event.target.closest("[data-entity-group]");
      if (!button) return;
      event.preventDefault();
      openEntityDetail(Number(button.dataset.entityGroup), button);
    });
  }

  wireGraph(graph);
  wireAttackPath();
  enhanceSelects(app);
}

function wireAttackPath() {
  const panel = $(".attack-panel");
  if (!panel) return;
  const cards = $all(".attack-card", panel);
  if (!cards.length) return;

  const setOpen = (card, open) => {
    const detail = document.getElementById(card.getAttribute("aria-controls") || "");
    if (!detail) return;
    card.setAttribute("aria-expanded", open ? "true" : "false");
    const step = card.closest(".attack-step");
    if (step) step.classList.toggle("is-open", open);
    detail.hidden = !open;
  };

  for (const card of cards) {
    card.addEventListener("click", () => {
      const willOpen = card.getAttribute("aria-expanded") !== "true";
      for (const other of cards) {
        if (other !== card) setOpen(other, false);
      }
      setOpen(card, willOpen);
    });
  }

  panel.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    const openCard = cards.find((card) => card.getAttribute("aria-expanded") === "true");
    if (!openCard) return;
    event.preventDefault();
    setOpen(openCard, false);
    openCard.focus();
  });
}

function wireGraph(graph) {
  const svg = $(".graph-wrap svg");
  const detail = $("#graph-detail");
  if (!svg || !detail) return;
  const nodes = new Map((graph.nodes || []).map((node) => [node.id, node]));
  const show = (nodeId) => {
    const node = nodes.get(nodeId);
    if (!node) return;
    for (const group of svg.querySelectorAll(".graph-node")) {
      group.classList.toggle("selected", group.dataset.nodeId === nodeId);
    }
    detail.innerHTML = `
      <strong>${esc(node.label || "未命名节点")}</strong>
      <div>${esc(GRAPH_TYPE_LABELS[node.type] || node.type || "实体")}</div>
      <pre>${esc(JSON.stringify(node.properties || {}, null, 2))}</pre>
    `;
  };
  svg.addEventListener("click", (event) => {
    const group = event.target.closest(".graph-node");
    if (group) show(group.dataset.nodeId);
  });
  svg.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    const group = event.target.closest(".graph-node");
    if (group) {
      event.preventDefault();
      show(group.dataset.nodeId);
    }
  });
  const caseNode = (graph.nodes || []).find((node) => node.type === "case");
  if (caseNode) show(caseNode.id);
}

/* ------------------------------------------------------------------ */
/* Approval console                                                    */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Playbook library (rule orchestration)                               */
/* ------------------------------------------------------------------ */

const PLAYBOOK_ACTION_LABELS = {
  none: "不处置",
  monitor: "持续监控",
  block_ip: "封禁 IP",
  isolate_host: "隔离主机",
  quarantine_file: "隔离文件",
};

const PLAYBOOK_SOURCE_LABELS = {
  waf: "WAF",
  ndr: "NDR",
  identity: "身份认证",
  edr: "EDR",
  endpoint: "终端",
};

function playbookActionLabel(action) {
  const key = String(action || "");
  return PLAYBOOK_ACTION_LABELS[key] || key || "—";
}

function playbookSourceLabel(source) {
  const key = String(source || "");
  return PLAYBOOK_SOURCE_LABELS[key] || key;
}

let currentPlaybook = null;
let playbookListCache = [];
let playbookDialogTrigger = null;
let playbookLibraryDelegated = false;

let entityGroupsCache = [];
let entityDialogTrigger = null;
let entityDialogDelegated = false;

function mountEntityDialog() {
  const existing = document.getElementById("entity-detail-dialog");
  if (existing) existing.remove();
  const dialog = document.createElement("dialog");
  dialog.id = "entity-detail-dialog";
  dialog.className = "pb-dialog entity-dialog";
  dialog.setAttribute("aria-labelledby", "entity-dialog-title");
  dialog.innerHTML = `
    <div class="pb-dialog-head">
      <h2 id="entity-dialog-title"></h2>
    </div>
    <div class="pb-dialog-body">
      <input type="search" class="entity-search" placeholder="筛选实体" aria-label="筛选实体">
      <div class="entity-dialog-list"></div>
    </div>
    <div class="pb-dialog-foot">
      <button type="button" data-entity-dialog-close>关闭</button>
    </div>
  `;
  document.body.appendChild(dialog);
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog || event.target.closest("[data-entity-dialog-close]")) dialog.close();
  });
  dialog.addEventListener("close", () => {
    if (entityDialogTrigger && document.contains(entityDialogTrigger)) {
      entityDialogTrigger.focus();
    }
    entityDialogTrigger = null;
  });
  const search = dialog.querySelector(".entity-search");
  if (search) {
    search.addEventListener("input", () => {
      const query = search.value.trim().toLowerCase();
      const chips = dialog.querySelectorAll(".entity-dialog-list .entity-chip");
      chips.forEach((chip) => {
        chip.hidden = query ? !chip.textContent.toLowerCase().includes(query) : false;
      });
    });
  }
}

function openEntityDetail(index, trigger) {
  const dialog = document.getElementById("entity-detail-dialog");
  if (!dialog) return;
  const group = entityGroupsCache[Number(index)];
  if (!group) return;
  const { label, items, kind } = group;
  const title = dialog.querySelector("#entity-dialog-title");
  const list = dialog.querySelector(".entity-dialog-list");
  const search = dialog.querySelector(".entity-search");
  if (title) title.textContent = `${label} · 全部 ${items.length} 项`;
  if (list) {
    list.innerHTML = items.map((v) => `<span class="entity-chip" data-kind="${esc(kind)}" title="${esc(v)}">${esc(v)}</span>`).join("");
  }
  if (search) search.value = "";
  entityDialogTrigger = trigger || null;
  dialog.showModal();
}

async function renderPlaybooksView() {
  const token = ++viewToken;
  app.innerHTML = `<p class="loading">正在加载规则编排库...</p>`;
  try {
    const data = await api("/v1/playbooks");
    if (token !== viewToken) return;
    app.innerHTML = playbooksHtml(data);
    playbookListCache = Array.isArray(data.playbooks) ? data.playbooks : [];
    mountPlaybookDialog();
    wirePlaybookLibrary();
  } catch (error) {
    if (token !== viewToken) return;
    app.innerHTML = emptyState("规则编排库加载失败。");
    showError(error);
  }
}

function mountPlaybookDialog() {
  const existing = document.getElementById("playbook-detail-dialog");
  if (existing) existing.remove();
  const dialog = document.createElement("dialog");
  dialog.id = "playbook-detail-dialog";
  dialog.className = "pb-dialog";
  dialog.setAttribute("aria-labelledby", "pb-dialog-title");
  dialog.innerHTML = `
    <div class="pb-dialog-head">
      <h2 id="pb-dialog-title"></h2>
    </div>
    <div class="pb-dialog-body"></div>
    <div class="pb-dialog-foot">
      <button type="button" data-pb-dialog-close>关闭</button>
    </div>
  `;
  document.body.appendChild(dialog);
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog || event.target.closest("[data-pb-dialog-close]")) dialog.close();
  });
  dialog.addEventListener("close", () => {
    if (playbookDialogTrigger && document.contains(playbookDialogTrigger)) {
      playbookDialogTrigger.focus();
    }
    playbookDialogTrigger = null;
    currentPlaybook = null;
  });
}

function openPlaybookDetail(id, trigger) {
  const dialog = document.getElementById("playbook-detail-dialog");
  if (!dialog) return;
  const pb = playbookListCache.find((item) => String(item.id) === String(id));
  if (!pb) return;
  currentPlaybook = pb;
  const title = dialog.querySelector("#pb-dialog-title");
  const body = dialog.querySelector(".pb-dialog-body");
  if (title) title.textContent = pb.name || "未命名技能包";
  if (body) body.innerHTML = playbookDetailHtml(pb);
  playbookDialogTrigger = trigger || null;
  dialog.showModal();
}

function playbooksHtml(data) {
  const items = Array.isArray(data.playbooks) ? data.playbooks : [];
  const errors = Array.isArray(data.errors) ? data.errors : [];
  const sourceTypes = new Set();
  let ruleCount = 0;
  for (const item of items) {
    const match = item.match || {};
    for (const source of match.source_types || []) sourceTypes.add(String(source));
    ruleCount += (match.rule_ids || []).length;
  }
  const sourceHint = Array.from(sourceTypes).map(playbookSourceLabel).join(" · ") || "未声明";
  return `
    <section class="page">
      <div class="page-head">
        <div>
          <h1>规则编排库</h1>
          <p>技能包把「匹配规则 → 领域上下文 → 处置策略」打包为独立 JSON。调查时按告警匹配技能包，把领域上下文注入模型 system prompt，并用响应策略对模型建议评级。</p>
        </div>
      </div>
      <div class="stat-row">
        ${statCardHtml("技能包", items.length, `${esc(data.directory || "playbooks")}/ 目录`)}
        ${statCardHtml("规则 ID", ruleCount, "规则 ID 精确命中优先")}
        ${statCardHtml("数据源", sourceTypes.size, sourceHint)}
        ${statCardHtml("校验失败", errors.length, errors.length ? "坏包已跳过" : "全部通过", errors.length ? "danger" : "success")}
      </div>
      <section class="surface">
        <div class="surface-head">
          <h2>技能包</h2>
          <span class="meta">${items.length} 个 · 新增 JSON 自动排版</span>
        </div>
        ${items.length ? `<div class="pb-grid">${items.map(playbookCardHtml).join("")}</div>` : emptyState("playbooks/ 目录下还没有可用的技能包。")}
      </section>
      ${playbookErrorsHtml(errors)}
      <section class="surface">
        <div class="surface-head">
          <h2>试匹配</h2>
          <span class="meta">只读演练 · 不写案件</span>
        </div>
        <p class="small muted">输入一条告警的规则 ID、标题或描述，查看会命中哪些技能包，以及聚合出的处置动作与风险等级。</p>
        <form id="playbook-match-form" class="pb-match-form">
          <div class="pb-match-grid">
            <label class="field">
              <span>规则 ID</span>
              <input type="text" name="rule_id" placeholder="如 942100（OWASP CRS · SQL 注入）" spellcheck="false" autocomplete="off">
            </label>
            <label class="field">
              <span>来源类型</span>
              <input type="text" name="source_type" placeholder="如 waf / ndr / identity / edr" spellcheck="false" autocomplete="off">
            </label>
          </div>
          <label class="field">
            <span>告警标题</span>
            <input type="text" name="title" placeholder="如 检测到 SQL 注入探测" spellcheck="false" autocomplete="off">
          </label>
          <label class="field">
            <span>告警描述</span>
            <input type="text" name="description" placeholder="如 GET /index.php?id=1' UNION SELECT ..." spellcheck="false" autocomplete="off">
          </label>
          <div class="form-actions">
            <button type="submit" class="primary">试匹配</button>
            <button type="reset">清空</button>
          </div>
        </form>
        <div id="playbook-match-result" class="pb-match-result" hidden></div>
      </section>
      <section class="surface">
        <div class="surface-head">
          <h2>编排说明</h2>
        </div>
        <ul class="llm-notes">
          <li>匹配顺序：先按 <code>rule_ids</code> 精确命中，再用 <code>patterns</code> 正则匹配告警标题与描述；同一技能包的多条告警聚合成一个命中项。</li>
          <li><code>investigation.llm_context</code> 会拼进分析员的 system prompt，只影响模型的领域判断，不改变确定性验证流程。</li>
          <li><code>response.recommended_action</code> 与 <code>risk_tier</code> 组成处置策略；模型建议落在策略动作内记为符合策略，否则不符合策略，并写入审计事件。</li>
          <li>新增技能包：在仓库 <code>playbooks/</code> 放一个 JSON 并重启服务；格式错误的包会被跳过，并在上方「未通过校验」中列出。</li>
        </ul>
      </section>
    </section>
  `;
}

function playbookCardHtml(pb) {
  const match = pb.match || {};
  const response = pb.response || {};
  const ruleIds = Array.isArray(match.rule_ids) ? match.rule_ids : [];
  const patterns = Array.isArray(match.patterns) ? match.patterns : [];
  const sourceTypes = Array.isArray(match.source_types) ? match.source_types : [];
  const tier = String(response.risk_tier || "");
  const name = pb.name || "未命名技能包";
  return `
    <article class="pb-card" data-pb-card="${esc(pb.id)}" tabindex="0" aria-label="查看技能包详情：${esc(name)}">
      <div class="pb-card-head">
        <h3>${esc(name)}</h3>
        <span class="badge" data-status="${esc(tier)}">${esc(RISK_LABELS[tier] || tier || "—")}</span>
        <button type="button" class="pb-detail-btn" data-pb-detail="${esc(pb.id)}">查看详情</button>
      </div>
      <div class="pb-card-summary">
        <span><em>建议动作</em>${esc(playbookActionLabel(response.recommended_action))}</span>
        <span><em>目标实体</em><span class="mono">${esc(TARGET_TYPE_LABELS[response.target_entity_type] || response.target_entity_type || "—")}</span></span>
        <span><em>适用数据源</em>${
          sourceTypes.length
            ? sourceTypes.map((source) => `<span class="pb-tag">${esc(playbookSourceLabel(source))}</span>`).join("")
            : "—"
        }</span>
      </div>
      <div class="pb-card-meta">规则 ${ruleIds.length} 条 · 正则兜底 ${patterns.length} 条</div>
    </article>
  `;
}

function playbookDetailHtml(pb) {
  const match = pb.match || {};
  const investigation = pb.investigation || {};
  const response = pb.response || {};
  const ruleIds = Array.isArray(match.rule_ids) ? match.rule_ids : [];
  const patterns = Array.isArray(match.patterns) ? match.patterns : [];
  const focus = Array.isArray(investigation.focus_entities) ? investigation.focus_entities : [];
  return `
    <div class="pb-block">
      <h4>匹配规则 <span class="pb-note">规则 ID 精确优先 · 正则兜底</span></h4>
      <div class="pb-chips">
        ${
          ruleIds.length
            ? ruleIds
                .map(
                  (ruleId) =>
                    `<button type="button" class="pb-chip pb-chip-rule" data-pb-rule="${esc(ruleId)}" title="${esc(ruleLabel(ruleId))}">${esc(ruleLabel(ruleId))}</button>`,
                )
                .join("")
            : `<span class="small muted">未声明规则 ID</span>`
        }
      </div>
      ${
        patterns.length
          ? `<details class="pb-patterns"><summary>正则兜底 ${patterns.length} 条（维护用）</summary>${patterns.map((pattern) => `<code>${esc(pattern)}</code>`).join("")}</details>`
          : ""
      }
    </div>
    <details class="pb-context">
      <summary>领域上下文（注入 system prompt）</summary>
      <p>${esc(investigation.llm_context || "该技能包未提供领域上下文。")}</p>
      ${
        focus.length
          ? `<div class="pb-focus"><span class="small muted">关注实体</span><div class="pb-chips">${focus.map((entity) => `<span class="pb-chip">${esc(entity)}</span>`).join("")}</div></div>`
          : ""
      }
    </details>
    ${response.escalation_hint ? `<p class="pb-hint"><strong>升级提示</strong>${esc(response.escalation_hint)}</p>` : ""}
  `;
}

function playbookErrorsHtml(errors) {
  if (!errors.length) return "";
  return `
    <section class="surface">
      <div class="surface-head">
        <h2>未通过校验的文件</h2>
        <span class="meta">${errors.length} 个 · 已跳过</span>
      </div>
      <ul class="pb-errors">
        ${errors.map((item) => `<li><span class="mono">${esc(item.file || "?")}</span><span class="small">${esc(item.error || "")}</span></li>`).join("")}
      </ul>
    </section>
  `;
}

function playbookMatchHtml(result) {
  const matched = result && Array.isArray(result.matched) ? result.matched : [];
  const policy = result ? result.policy : null;
  if (!matched.length) {
    return `<p class="small muted">未命中任何技能包。检查规则 ID 是否属于某个技能包，或标题/描述是否匹配其正则特征。</p>`;
  }
  const actions = policy && Array.isArray(policy.actions) ? policy.actions : [];
  const riskTiers = policy && Array.isArray(policy.risk_tiers) ? policy.risk_tiers : [];
  const hints = policy && Array.isArray(policy.escalation_hints) ? policy.escalation_hints : [];
  return `
    <div class="pb-match-summary">
      <strong>命中 ${matched.length} 个技能包</strong>
      <span class="small">聚合动作：${actions.length ? actions.map((action) => esc(playbookActionLabel(action))).join(" / ") : "—"}</span>
      <span class="small">风险等级：${riskTiers.length ? riskTiers.map((tier) => `<span class="badge" data-status="${esc(tier)}">${esc(RISK_LABELS[tier] || tier)}</span>`).join(" ") : "—"}</span>
    </div>
    <div class="pb-match-list">
      ${matched
        .map((entry) => {
          const hits = Array.isArray(entry.matched_by) ? entry.matched_by : [];
          return `
            <div class="pb-match-item">
              <div class="pb-match-name">
                <strong>${esc(entry.name || "未命名技能包")}</strong>
              </div>
              <div class="pb-chips">
                ${hits
                  .map((hit) =>
                    hit.rule_id
                      ? `<span class="pb-chip">${esc(ruleLabel(hit.rule_id))}</span>`
                      : `<span class="pb-chip">${esc(hit.pattern || "正则")}</span>`,
                  )
                  .join("")}
              </div>
            </div>
          `;
        })
        .join("")}
    </div>
    ${hints.length ? `<ul class="pb-hints">${hints.map((hint) => `<li>${esc(hint)}</li>`).join("")}</ul>` : ""}
    <p class="small muted">评级规则：模型建议动作落在聚合动作集合内记为符合策略，否则不符合策略。</p>
  `;
}

function wirePlaybookLibrary() {
  const form = document.getElementById("playbook-match-form");
  const box = document.getElementById("playbook-match-result");
  if (form) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const data = new FormData(form);
      const params = new URLSearchParams();
      for (const key of ["rule_id", "source_type", "title", "description"]) {
        const value = String(data.get(key) || "").trim();
        if (value) params.set(key, value);
      }
      if (!Array.from(params.keys()).length) {
        if (box) {
          box.hidden = false;
          box.innerHTML = `<p class="small muted">请至少填写规则 ID、告警标题或描述。</p>`;
        }
        return;
      }
      const button = form.querySelector("button[type=submit]");
      const done = setBusy(button, "匹配中…");
      try {
        const result = await api(`/v1/playbooks/match?${params.toString()}`);
        if (box) {
          box.hidden = false;
          box.innerHTML = playbookMatchHtml(result);
        }
      } catch (error) {
        if (box) {
          box.hidden = false;
          box.innerHTML = `<p class="form-error">${esc(String(error.message || error))}</p>`;
        }
      } finally {
        done();
      }
    });
    form.addEventListener("reset", () => {
      if (box) {
        box.hidden = true;
        box.innerHTML = "";
      }
    });
  }
  if (!playbookLibraryDelegated) {
    playbookLibraryDelegated = true;
    document.addEventListener("click", (event) => {
      const chip = event.target.closest("[data-pb-rule]");
      if (chip) {
        const matchForm = document.getElementById("playbook-match-form");
        const input = matchForm ? matchForm.querySelector('input[name="rule_id"]') : null;
        if (!input) return;
        input.value = chip.dataset.pbRule || "";
        const dialog = document.getElementById("playbook-detail-dialog");
        if (dialog && dialog.open) {
          playbookDialogTrigger = null;
          dialog.close();
        }
        input.focus();
        matchForm.scrollIntoView({ behavior: "smooth", block: "center" });
        return;
      }
      const detailButton = event.target.closest("[data-pb-detail]");
      const card = event.target.closest("[data-pb-card]");
      if (!detailButton && !card) return;
      const trigger = detailButton || card;
      openPlaybookDetail(trigger.dataset.pbDetail || trigger.dataset.pbCard, trigger);
    });
    document.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      if (event.target.closest("[data-pb-detail]")) return;
      const card = event.target.closest("[data-pb-card]");
      if (!card) return;
      event.preventDefault();
      openPlaybookDetail(card.dataset.pbCard, card);
    });
  }
}

/* ------------------------------------------------------------------ */
/* LLM model configuration                                             */
/* ------------------------------------------------------------------ */

let llmConfigCache = null;

async function renderSettingsView(section = "") {
  const token = ++viewToken;
  app.innerHTML = `<p class="loading">正在加载系统设置...</p>`;
  const role = (currentIdentity && currentIdentity.role) || "";
  const isAdmin = role === "admin";
  const canLlm = role === "analyst" || role === "admin";
  let active = section || "";
  if (active !== "runtime" && active !== "llm") {
    active = isAdmin ? "runtime" : canLlm ? "llm" : "";
  }
  if (!active) {
    app.innerHTML = emptyState("当前角色无系统设置权限。");
    return;
  }
  if (active === "runtime" && !isAdmin) active = "llm";
  if (active === "llm" && !canLlm) active = isAdmin ? "runtime" : "";
  if (!active) {
    app.innerHTML = emptyState("当前角色无系统设置权限。");
    return;
  }
  try {
    const loads = [];
    let config = null;
    let runtime = null;
    if (active === "llm") {
      loads.push(api("/v1/llm/config").then((value) => { config = value; }));
    } else {
      loads.push(api("/v1/admin/settings").then((value) => { runtime = value; }));
    }
    await Promise.all(loads);
    if (token !== viewToken) return;
    if (config) llmConfigCache = config;
    app.innerHTML = settingsHtml(config, runtime, active, { isAdmin, canLlm });
    if (active === "runtime") wireSettings();
    if (active === "llm") wireLlmConfig();
  } catch (error) {
    if (token !== viewToken) return;
    app.innerHTML = emptyState("系统设置加载失败。");
    showError(error);
  }
}

function settingsRuntimeHtml(runtime) {
  const running = (value) => (value ? "checked" : "");
  return `<section class="surface">
    <div class="surface-head">
      <h2>运行开关</h2>
      <span class="meta">即时生效</span>
    </div>
    <form id="runtime-settings-form" class="auth-form">
      <label class="field field-inline">
        <input type="checkbox" name="auto_investigation" ${running(runtime.auto_investigation)}>
        <span>告警自动调查（需已配置日志查询地址）</span>
      </label>
      <label class="field field-inline">
        <input type="checkbox" name="agent_auto_run" ${running(runtime.agent_auto_run)}>
        <span>告警自动运行多智能体全流程图</span>
      </label>
      <div class="llm-grid-2">
        <label class="field">
          <span>自动运行每日上限（0=不限）</span>
          <input type="number" name="auto_daily_limit" min="0" max="3650" step="1" value="${esc(String(runtime.auto_daily_limit ?? 0))}">
        </label>
        <label class="field">
          <span>防火墙执行模式</span>
          <select name="firewall_mode">
            <option value="dry-run" ${runtime.firewall_mode === "dry-run" ? "selected" : ""}>dry-run（生成命令不执行）</option>
            <option value="iptables" ${runtime.firewall_mode === "iptables" ? "selected" : ""}>iptables（真实封禁，需主机权限）</option>
          </select>
        </label>
        <label class="field">
          <span>已关闭案件保留天数</span>
          <input type="number" name="retention_closed_case_days" min="0" max="3650" step="1" value="${esc(String(runtime.retention_closed_case_days ?? 90))}">
        </label>
        <label class="field">
          <span>工具错误日志保留天数</span>
          <input type="number" name="retention_tool_error_days" min="0" max="3650" step="1" value="${esc(String(runtime.retention_tool_error_days ?? 30))}">
        </label>
      </div>
      <label class="field field-inline">
        <input type="checkbox" name="retention_enabled" ${running(runtime.retention_enabled)}>
        <span>启用数据保留清理</span>
      </label>
      <div class="form-actions">
        <button type="submit" class="primary">保存运行开关</button>
      </div>
    </form>
    <div id="runtime-settings-result" class="llm-test-result" hidden></div>
    <p class="small muted">防火墙选 iptables 时本进程需 root/NET_ADMIN；当前部署位要在流量路径上才有效。</p>
  </section>`;
}

function settingsHtml(config, runtime, section, perms) {
  const { isAdmin, canLlm } = perms;
  const tabs = [];
  if (isAdmin) tabs.push(`<a href="#/settings/runtime"${section === "runtime" ? ' class="active"' : ""}>运行开关</a>`);
  if (canLlm) tabs.push(`<a href="#/settings/llm"${section === "llm" ? ' class="active"' : ""}>模型配置</a>`);
  const body = section === "llm" ? llmConfigSectionHtml(config) : settingsRuntimeHtml(runtime);
  return `
    <section class="page">
      <div class="page-head">
        <div>
          <h1>系统设置</h1>
          <p>运行开关与模型接入参数分开管理，保存后即时生效。</p>
        </div>
      </div>
      <nav class="case-tabs settings-tabs" aria-label="系统设置分类">
        ${tabs.join("")}
      </nav>
      <div class="approvals-stack">
        ${body}
      </div>
    </section>
  `;
}

function wireSettings() {
  const form = document.getElementById("runtime-settings-form");
  if (!form) return;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const data = new FormData(form);
    const payload = {
      auto_investigation: data.get("auto_investigation") === "on",
      agent_auto_run: data.get("agent_auto_run") === "on",
      auto_daily_limit: Number(data.get("auto_daily_limit") || 0),
      firewall_mode: String(data.get("firewall_mode") || "iptables"),
      retention_enabled: data.get("retention_enabled") === "on",
      retention_closed_case_days: Number(data.get("retention_closed_case_days") || 90),
      retention_tool_error_days: Number(data.get("retention_tool_error_days") || 30),
    };
    const button = form.querySelector("button[type=submit]");
    const done = setBusy(button, "保存中…");
    try {
      await api("/v1/admin/settings", { method: "POST", body: payload });
      showSettingsResult("运行开关已保存，即时生效。", true);
    } catch (error) {
      showSettingsResult(`保存失败：${error.message || "未知错误"}`, false);
    } finally {
      done();
    }
  });
}

function showSettingsResult(message, ok) {
  const box = document.getElementById("runtime-settings-result");
  if (!box) return;
  box.hidden = false;
  box.textContent = message;
  box.classList.toggle("ok", ok === true);
  box.classList.toggle("bad", ok === false);
}

function llmConfigSectionHtml(config) {
  const keyHint = config.api_key_set
    ? `环境变量已配置 ${esc(config.api_key || "***")}`
    : "环境变量未配置";
  const mode = config.analysis_mode || "auto";
  return `
          <section class="surface">
            <div class="surface-head">
              <h2>模型配置</h2>
              <span class="meta">API Key ${keyHint}</span>
            </div>
            <form id="llm-config-form" class="auth-form">
              <label class="field">
                <span>Base URL</span>
                <input type="text" name="base_url" value="${esc(config.base_url)}" placeholder="https://opencode.ai/zen/v1" spellcheck="false">
              </label>
              <label class="field">
                <span>API Key（由环境变量 SOC_LLM_API_KEY 提供，此处不可修改）</span>
                <input type="text" value="${esc(config.api_key || "")}" placeholder="未配置" disabled>
              </label>
              <label class="field">
                <span>模型名称</span>
                <input type="text" name="model" value="${esc(config.model)}" placeholder="grok-code-fast-1 / gpt-4o-mini / deepseek-chat" spellcheck="false">
              </label>
              <label class="field">
                <span>User-Agent</span>
                <input type="text" name="user_agent" value="${esc(config.user_agent || "soc-agent-bare/0.2")}" spellcheck="false">
              </label>
              <div class="llm-grid-2">
                <label class="field">
                  <span>Temperature (0–2)</span>
                  <input type="number" name="temperature" min="0" max="2" step="0.1" value="${esc(String(config.temperature ?? 0.2))}">
                </label>
                <label class="field">
                  <span>Max Tokens</span>
                  <input type="number" name="max_tokens" min="1" max="65536" step="1" value="${esc(String(config.max_tokens ?? 2048))}">
                </label>
                <label class="field">
                  <span>超时（秒，1–300）</span>
                  <input type="number" name="timeout_seconds" min="1" max="300" step="1" value="${esc(String(config.timeout_seconds ?? 60))}">
                </label>
                <label class="field">
                  <span>分析模式</span>
                  <select name="analysis_mode">
                    <option value="auto" ${mode === "auto" ? "selected" : ""}>auto（启用且配置完整时调用）</option>
                    <option value="llm" ${mode === "llm" ? "selected" : ""}>llm（强制调用）</option>
                    <option value="simulated" ${mode === "simulated" ? "selected" : ""}>simulated（仅确定性流程）</option>
                  </select>
                </label>
              </div>
              <label class="field field-inline">
                <input type="checkbox" name="enabled" ${config.enabled ? "checked" : ""}>
                <span>启用模型分析</span>
              </label>
              <label class="field field-inline">
                <input type="checkbox" name="json_mode" ${config.json_mode ? "checked" : ""}>
                <span>请求 JSON 输出模式（response_format）</span>
              </label>
              <div class="form-actions">
                <button type="submit" class="primary">保存配置</button>
                <button type="button" id="llm-test">测试连接</button>
              </div>
            </form>
            <div id="llm-test-result" class="llm-test-result" hidden></div>
          </section>
          <section class="surface">
            <div class="surface-head">
              <h2>说明</h2>
            </div>
            <ul class="llm-notes">
              <li>Base URL 填到版本段为止（如 <code>https://opencode.ai/zen/v1</code>），服务端自动拼接 <code>/chat/completions</code>。</li>
              <li>分析模式为 auto/llm 时，告警自动调查会把告警与平台命中发给模型；模型结论作为假设主张写入案件并计入审计链。</li>
              <li>模型调用失败不会中断调查：自动降级为确定性流程，并在审计中记录失败原因。</li>
              <li>API Key 只从服务端环境变量 <code>SOC_LLM_API_KEY</code> 读取，不写入数据库；界面只显示尾 4 位掩码，修改后需重启服务生效。</li>
            </ul>
          </section>`;
}

function wireLlmConfig() {
  const form = document.getElementById("llm-config-form");
  if (form) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const data = new FormData(form);
      const payload = {
        base_url: String(data.get("base_url") || "").trim(),
        model: String(data.get("model") || "").trim(),
        user_agent: String(data.get("user_agent") || "").trim(),
        temperature: Number(data.get("temperature")),
        max_tokens: Number(data.get("max_tokens")),
        timeout_seconds: Number(data.get("timeout_seconds")),
        json_mode: data.get("json_mode") === "on",
        enabled: data.get("enabled") === "on",
        analysis_mode: String(data.get("analysis_mode") || "auto"),
      };
      const button = form.querySelector("button[type=submit]");
      const done = setBusy(button, "保存中…");
      try {
        const saved = await api("/v1/llm/config", { method: "POST", body: payload });
        llmConfigCache = saved;
        showLlmTestResult(
          `已保存。API Key（环境变量）：${saved.api_key_set ? esc(saved.api_key || "***") : "未配置"}`,
          true,
        );
      } catch (error) {
        showLlmTestResult(`保存失败：${esc(String(error.message || error))}`, false);
      } finally {
        done();
      }
    });
  }
  const testButton = document.getElementById("llm-test");
  if (testButton) {
    testButton.addEventListener("click", async () => {
      const done = setBusy(testButton, "测试中…");
      try {
        const result = await api("/v1/llm/test", { method: "POST", body: {} });
        if (result.ok) {
          showLlmTestResult(
            `连接成功：模型 ${esc(result.model)} · ${result.latency_ms} ms · 输入 ${result.input_tokens} / 输出 ${result.output_tokens} tokens`,
            true,
          );
        } else {
          showLlmTestResult(`连接失败：${esc(String(result.error || "未知错误"))}`, false);
        }
      } catch (error) {
        showLlmTestResult(`测试失败：${esc(String(error.message || error))}`, false);
      } finally {
        done();
      }
    });
  }
}

function showLlmTestResult(message, ok) {
  const box = document.getElementById("llm-test-result");
  if (!box) return;
  box.hidden = false;
  box.textContent = message;
  box.classList.toggle("ok", ok === true);
  box.classList.toggle("bad", ok === false);
}

async function renderApprovalsView() {
  const token = ++viewToken;
  app.innerHTML = `<p class="loading">正在加载审批队列...</p>`;
  try {
    const data = await api("/v1/cases?limit=100");
    if (token !== viewToken) return;
    const items = Array.isArray(data.items) ? data.items : [];
    const details = await Promise.all(
      items.map((item) => api(`/v1/cases/${encodePath(item.case_id)}`)),
    );
    if (token !== viewToken) return;
    const rows = [];
    for (const detail of details) {
      for (const action of detail.actions || []) {
        rows.push({ caseData: detail, action });
      }
    }
    approvalActionMap = new Map(rows.map((row) => [row.action.action_id, row]));
    const pending = rows.filter((row) => row.action.status === "pending_approval");
    const ready = rows.filter((row) => row.action.status === "approved");
    const auto = rows.filter((row) => row.action.status === "executed");
    app.innerHTML = approvalsHtml(items.length, pending, ready, auto);
    wireApprovals();
  } catch (error) {
    if (token !== viewToken) return;
    app.innerHTML = emptyState("审批队列加载失败。");
    showError(error);
  }
}

function approvalsHtml(caseCount, pending, ready, auto = []) {
  return `
    <section class="page">
      <div class="page-head">
        <div>
          <h1>审批台</h1>
        </div>
        <button type="button" id="refresh-approvals">刷新</button>
      </div>
      <div class="identity-row">
        <span class="actor-chip">当前身份 <strong title="${esc(getActor())}">${esc(actorLabel(getActor()))}</strong></span>
      </div>
      <div class="overview">
        <div class="overview-item"><span>覆盖案件</span><strong>${caseCount}</strong></div>
        <div class="overview-item"><span>待审批</span><strong class="warn">${pending.length}</strong></div>
        <div class="overview-item"><span>已批准待执行</span><strong class="ok">${ready.length}</strong></div>
        <div class="overview-item"><span>已自动处置</span><strong class="ok">${auto.length}</strong></div>
      </div>
      <div class="approvals-stack">
          <section class="surface">
            <div class="surface-head">
              <h2>待审批动作</h2>
              <span class="meta">${pending.length} 个 · 优先处理</span>
            </div>
            ${pending.length ? `<div class="approval-cards">${pending.map((row) => approvalCard(row)).join("")}</div>` : emptyState("当前没有待审批动作。")}
          </section>
          <section class="surface">
            <div class="surface-head">
              <h2>已批准待执行</h2>
              <span class="meta">${ready.length} 个</span>
            </div>
            ${ready.length ? readyTable(ready) : emptyState("当前没有已批准待执行动作。")}
          </section>
          <section class="surface">
            <div class="surface-head">
              <h2>已自动处置（可逆动作）</h2>
              <span class="meta">${auto.length} 个</span>
            </div>
            ${auto.length ? readyTable(auto) : emptyState("当前没有自动处置动作。")}
          </section>
      </div>
      <div class="modal-backdrop" id="approval-modal" hidden>
        <div class="modal-card" role="dialog" aria-modal="true" aria-labelledby="approval-modal-title">
          <h2 id="approval-modal-title">批准并执行</h2>
          <p class="small muted" id="approval-modal-summary"></p>
          <form id="approval-modal-form">
            <div class="field">
              <label for="approval-modal-reason">审批理由</label>
              <textarea id="approval-modal-reason" name="reason" required maxlength="2000" rows="3" placeholder="批准依据或拒绝原因"></textarea>
            </div>
            <label class="field field-inline" id="fp-register-wrap" hidden>
              <input type="checkbox" name="false_positive_registration" id="fp-register-check">
              <span>同时登记为误报裁决（拒绝时生效，禁止 AI 自动标注）</span>
            </label>
            <div class="field" id="fp-ttl-wrap" hidden>
              <label for="fp-register-ttl">误报有效期（秒，60..604800）</label>
              <input type="number" id="fp-register-ttl" name="fp_ttl_seconds" min="60" max="604800" step="1" value="3600">
            </div>
            <div class="button-row modal-actions">
              <button type="button" id="approval-modal-cancel">取消</button>
              <button type="submit" class="primary" id="approval-modal-confirm">确认</button>
            </div>
          </form>
        </div>
      </div>
    </section>
  `;
}

function approvalCard({ caseData, action }) {
  const analysis = (caseData && caseData.llm_analysis) || {};
  const recommendation = analysis.recommendation || {};
  const claim = (Array.isArray(caseData.claims) ? caseData.claims : []).find(
    (item) => item.claim_id === action.claim_id,
  );
  return `
    <article class="approval-card" data-approval-card="${esc(action.action_id)}">
      <div class="approval-row-main">
        <div class="card-top">
          <div>
            <div class="card-title">${esc(ACTION_TYPE_LABELS[action.action_type] || action.action_type || "动作")} ${riskBadge(action.risk_tier)} ${statusBadge(action.status)}</div>
            <a class="small mono" href="#/cases/${encodePath(caseData.case_id)}">${esc(caseData.title)}</a>
          </div>
        </div>
        <dl class="approval-meta">
          <div>
            <dt>目标</dt>
            <dd class="mono">${esc(TARGET_TYPE_LABELS[action.target?.type] || action.target?.type || "?")}:${esc(action.target?.value || "?")}</dd>
          </div>
          <div>
            <dt>申请人</dt>
            <dd title="${esc(action.requested_by)}">${esc(actorLabel(action.requested_by))}</dd>
          </div>
          <div>
            <dt>时间</dt>
            <dd>${formatTime(action.created_at)}</dd>
          </div>
        </dl>
        ${claim ? `<p class="approval-note"><span>依据判断</span>${esc(claim.text)}</p>` : ""}
        ${recommendation.reason ? `<p class="approval-note"><span>模型理由</span>${esc(recommendation.reason)}</p>` : ""}
      </div>
      <div class="approval-side">
        <div class="approval-actions">
          <button type="button" class="primary" data-approve-action="${esc(action.action_id)}">批准并执行</button>
          <button type="button" class="danger" data-reject-action="${esc(action.action_id)}">拒绝</button>
        </div>
      </div>
    </article>
  `;
}

function readyTable(rows) {
  return `
    <div class="table-wrap">
      <table class="data-table">
        <thead><tr><th>动作</th><th>风险</th><th>案件</th><th>目标</th><th></th></tr></thead>
        <tbody>
          ${rows.map(({ caseData, action }) => `
            <tr>
              <td>${esc(ACTION_TYPE_LABELS[action.action_type] || action.action_type || "动作")}</td>
              <td>${riskBadge(action.risk_tier)}</td>
              <td><a href="#/cases/${encodePath(caseData.case_id)}">${esc(caseData.title)}</a></td>
              <td class="mono">${esc(action.target?.type || "?")}:${esc(action.target?.value || "?")}</td>
              <td>${action.status === "approved" ? `<button type="button" data-ready-execute="${esc(action.action_id)}">执行</button>` : statusBadge(action.status)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function wireApprovals() {
  const refresh = $("#refresh-approvals");
  if (refresh) refresh.addEventListener("click", () => renderApprovalsView());

  const modal = $("#approval-modal");
  const modalForm = $("#approval-modal-form");
  const modalTitle = $("#approval-modal-title");
  const modalSummary = $("#approval-modal-summary");
  const modalReason = $("#approval-modal-reason");
  const modalConfirm = $("#approval-modal-confirm");
  const fpWrap = $("#fp-register-wrap");
  const fpTtlWrap = $("#fp-ttl-wrap");
  const fpCheck = $("#fp-register-check");
  let modalState = { actionId: null, decision: "approved" };

  function closeApprovalModal() {
    if (modal) modal.hidden = true;
    modalState = { actionId: null, decision: "approved" };
  }

  function openApprovalModal(actionId, decision) {
    const row = approvalActionMap.get(actionId);
    if (!row || !modal) return;
    modalState = { actionId, decision };
    const action = row.action;
    const target = action.target || {};
    modalTitle.textContent = decision === "approved" ? "批准并执行" : "拒绝动作";
    modalConfirm.textContent = decision === "approved" ? "确认批准并执行" : "确认拒绝";
    modalConfirm.className = decision === "approved" ? "primary" : "danger";
    modalSummary.textContent = `${ACTION_TYPE_LABELS[action.action_type] || action.action_type || "动作"} · ${TARGET_TYPE_LABELS[target.type] || target.type || "?"}:${target.value || "?"} · ${row.caseData.title || ""}`;
    modalReason.value = "";
    const fpReject = decision === "rejected" && fpRegistryEnabled();
    if (fpWrap) fpWrap.hidden = !fpReject;
    if (fpTtlWrap) fpTtlWrap.hidden = !fpReject;
    if (fpCheck) fpCheck.checked = false;
    modal.hidden = false;
    modalReason.focus();
  }

  for (const button of $all("[data-approve-action]")) {
    button.addEventListener("click", () => openApprovalModal(button.dataset.approveAction, "approved"));
  }
  for (const button of $all("[data-reject-action]")) {
    button.addEventListener("click", () => openApprovalModal(button.dataset.rejectAction, "rejected"));
  }
  $("#approval-modal-cancel")?.addEventListener("click", closeApprovalModal);
  modal?.addEventListener("click", (event) => {
    if (event.target === modal) closeApprovalModal();
  });
  modal?.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeApprovalModal();
  });
  modalForm?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const { actionId, decision } = modalState;
    if (!actionId) return;
    const reason = String(new FormData(modalForm).get("reason") || "").trim();
    if (!reason) {
      showError(new Error("审批理由不能为空"));
      return;
    }
    const done = setBusy(modalConfirm, decision === "approved" ? "批准并执行中…" : "拒绝中…");
    try {
      const registerFp = decision === "rejected" && Boolean(fpCheck && fpCheck.checked);
      const ttlSeconds = Number(modalForm.querySelector("#fp-register-ttl")?.value || 3600);
      await decideAction(
        actionId,
        decision,
        reason,
        registerFp ? { ttl_seconds: ttlSeconds } : null,
      );
      if (decision === "approved") {
        try {
          const result = await api(`/v1/actions/${encodePath(actionId)}/execute`, {
            method: "POST",
            body: { dry_run: false },
          });
          toast(`已批准并执行：${statusLabel(result.status)}`);
        } catch (executeError) {
          showError(executeError);
        }
      } else {
        toast("已拒绝动作");
      }
      closeApprovalModal();
      await renderApprovalsView();
    } catch (error) {
      showError(error);
    } finally {
      done();
    }
  });

  for (const button of $all("[data-ready-execute]")) {
    button.addEventListener("click", async () => {
      const actionId = button.dataset.readyExecute;
      const done = setBusy(button, "执行中…");
      try {
        const result = await api(`/v1/actions/${encodePath(actionId)}/execute`, {
          method: "POST",
          body: { dry_run: false },
        });
        toast(`动作 ${statusLabel(result.status)}（模拟执行）`);
        await renderApprovalsView();
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }
}

async function decideAction(actionId, decision, reason, fpRegistration = null) {
  const row = approvalActionMap.get(actionId);
  if (!row) throw new Error("审批动作已变化，请刷新后重试");
  const snapshot = row.action.evidence_snapshot_hash;
  if (!snapshot) throw new Error("动作缺少证据快照");
  const payload = { decision, reason, evidence_snapshot_hash: snapshot };
  if (fpRegistration) payload.false_positive_registration = fpRegistration;
  return api(`/v1/actions/${encodePath(actionId)}/approve`, {
    method: "POST",
    body: payload,
  });
}

/* ------------------------------------------------------------------ */
/* Audit and report                                                    */
/* ------------------------------------------------------------------ */

async function renderAuditView(caseId) {
  const token = ++viewToken;
  auditFilter = "key";
  auditSearch = "";
  app.innerHTML = `<p class="loading">正在加载审计与报告...</p>`;
  try {
    const data = await api("/v1/cases?limit=100");
    if (token !== viewToken) return;
    const items = Array.isArray(data.items) ? data.items : [];
    if (!items.length) {
      app.innerHTML = emptyState("没有可审计的案件。");
      return;
    }
    const selected = items.find((item) => item.case_id === caseId) || items[0];
    if (!caseId) {
      window.history.replaceState(null, "", `#/audit/${encodePath(selected.case_id)}`);
    }
    const base = `/v1/cases/${encodePath(selected.case_id)}`;
    const [audit, verify, report] = await Promise.all([
      api(`${base}/audit`),
      api(`${base}/audit/verify`),
      api(`${base}/report`),
    ]);
    if (token !== viewToken) return;
    const events = Array.isArray(audit.items) ? audit.items : [];
    app.innerHTML = auditHtml(items, selected, audit, verify, report);
    wireAudit(selected, events);
  } catch (error) {
    if (token !== viewToken) return;
    app.innerHTML = emptyState("审计与报告加载失败。");
    showError(error);
  }
}

function auditHtml(cases, selected, audit, verify, report) {
  const events = Array.isArray(audit.items) ? audit.items : [];
  const caseData = report.case;
  const valid = Boolean(verify.valid);
  return `
    <section class="page">
      <div class="page-head">
        <div>
          <h1>审计与报告</h1>
          <p>哈希链只追加；报告由服务端实时生成。</p>
        </div>
        <button type="button" id="refresh-audit">刷新</button>
      </div>
      <nav class="case-tabs" aria-label="案件视图">
        <a href="#/cases/${encodePath(selected.case_id)}">调查</a>
        <a href="#/cases/${encodePath(selected.case_id)}/response">响应</a>
        <a href="#/audit/${encodePath(selected.case_id)}" aria-current="page">审计与报告</a>
      </nav>
      <div class="toolbar">
        <div class="field wide">
          <label for="audit-case">案件</label>
          <select id="audit-case" data-custom>
            ${cases.map((item) => `<option value="${esc(item.case_id)}"${item.case_id === selected.case_id ? " selected" : ""}>${esc(item.title)} · ${esc(statusLabel(item.status))}</option>`).join("")}
          </select>
        </div>
        <button type="button" id="download-json">下载 JSON</button>
        <button type="button" id="download-markdown">下载 Markdown</button>
        <button type="button" id="copy-head">复制链头哈希</button>
      </div>
      <div class="overview">
        <div class="overview-item"><span>审计事件</span><strong>${events.length}</strong></div>
        <div class="overview-item"><span>链校验</span><strong class="${valid ? "ok" : "alert"}">${valid ? "有效" : "异常"}</strong></div>
        <div class="overview-item"><span>判断</span><strong>${(report.claims || []).length}</strong></div>
        <div class="overview-item"><span>动作</span><strong>${(report.actions || []).length}</strong></div>
        <div class="overview-item"><span>证据</span><strong>${(report.evidence || []).length}</strong></div>
      </div>
      <section class="surface">
        <div class="surface-head">
          <h2>${esc(caseData.title)}</h2>
          <span class="meta">${statusBadge(caseData.status)} ${severityBadge(caseData.severity)}</span>
        </div>
        <div class="meta-row">
          <a href="#/cases/${encodePath(caseData.case_id)}">返回案件</a>
          <span>校验时间：${formatDate(verify.checked_at)}</span>
        </div>
      </section>
      <section class="surface audit-events-surface">
        <div class="surface-head">
          <h2>审计事件</h2>
        </div>
        ${events.length ? `<div class="audit-event-controls" role="group" aria-label="审计事件筛选">
          <div class="audit-filter-group">
            <button type="button" class="audit-filter" data-audit-filter="key">关键路径 <span>${auditEventCounts(events).focus}</span></button>
            <button type="button" class="audit-filter" data-audit-filter="normal">模型与复核 <span>${auditEventCounts(events).model}</span></button>
            <button type="button" class="audit-filter" data-audit-filter="risk">风险/失败 <span>${auditEventCounts(events).risk}</span></button>
            <button type="button" class="audit-filter" data-audit-filter="bulk">批量接入 <span>${auditEventCounts(events).bulk}</span></button>
            <button type="button" class="audit-filter" data-audit-filter="all">全部 <span>${events.length}</span></button>
          </div>
          <label class="audit-search"><span class="sr-only">搜索审计事件</span><input id="audit-search" type="search" placeholder="搜索事件、操作人、原始数据" value="${esc(auditSearch)}"></label>
        </div>
        <p class="audit-filter-note" id="audit-filter-note"></p>
        <div id="audit-event-list">${auditEventsTable(events)}</div>` : emptyState("该案件还没有审计事件。")}
      </section>
      <div class="audit-report-stack">
        <section class="surface">
          <div class="surface-head">
            <h2>报告预览</h2>
            <span class="meta">JSON</span>
          </div>
          <details>
            <summary class="small">展开完整 JSON 报告</summary>
            <pre class="report-preview">${esc(JSON.stringify(report, null, 2))}</pre>
          </details>
        </section>
        <section class="surface">
          <div class="surface-head">
            <h2>Markdown</h2>
            <button type="button" id="load-markdown" class="ghost">加载</button>
          </div>
          <pre class="report-preview" id="markdown-preview">点击“加载”生成 Markdown 预览。</pre>
        </section>
      </div>
    </section>
  `;
}

const AUDIT_EVENT_LABELS = {
  "case.created": "案件创建",
  "alert.ingested": "告警接入",
  "evidence.added": "证据入库",
  "claim.created": "判断创建",
  "claim.verified": "判断验证",
  "case.evidence_snapshot_updated": "证据快照更新",
  "case.status_changed": "状态变更",
  "case.closed": "案件关闭",
  "action.proposed": "处置提议",
  "approval.recorded": "审批记录",
  "action.executed": "动作执行",
  "action.rolled_back": "动作回滚",
  "policy.denied": "策略拒绝",
  "investigate.plan": "调查规划",
  "investigate.started": "调查开始",
  "investigate.finished": "调查完成",
  "investigate.playbook_matched": "技能包匹配",
  "investigate.llm_analysis": "模型研判",
  "triage.llm_analysis": "分诊研判",
  "triage.finished": "分诊完成",
  "responder.proposal": "Agent 提议",
  "responder.instruction": "人工指令提议",
  "responder.proposal_failed": "Agent 提议失败",
  "responder.instruction_failed": "指令执行失败",
  "agent.step": "Agent 节点",
  "agent.tool_call": "Agent 工具调用",
};

const AUDIT_KEY_TYPES = new Set([
  "case.created",
  "case.closed",
  "case.status_changed",
  "investigate.finished",
  "triage.finished",
  "responder.proposal",
  "responder.instruction",
]);

function auditEventImportance(event) {
  const type = String(event.event_type || "");
  const payload = event.payload && typeof event.payload === "object" ? event.payload : {};
  const status = String(payload.status || payload.decision || "").toLowerCase();
  if (type === "alert.ingested" || type === "evidence.added") return "bulk";
  if (
    type === "policy.denied" ||
    type === "action.rolled_back" ||
    /fail|denied|blocked|error/.test(type) ||
    /fail|denied|blocked|error/.test(status) ||
    payload.ok === false
  ) return "risk";
  if (AUDIT_KEY_TYPES.has(type) || /^(action\.|approval\.)/.test(type)) return "key";
  return "normal";
}

function auditEventCounts(events) {
  const counts = { key: 0, risk: 0, bulk: 0, normal: 0 };
  for (const event of events) counts[auditEventImportance(event)] += 1;
  return {
    ...counts,
    focus: counts.key + counts.risk,
    model: counts.normal + counts.risk,
  };
}

function auditEventSummary(event) {
  const p = event.payload && typeof event.payload === "object" ? event.payload : {};
  const type = event.event_type;
  if (type === "alert.ingested") return `${p.source || "数据源"} · ${SEVERITY_LABELS[p.severity] || p.severity || "未知级别"} · ${playbookSourceLabel(p.source_type) || "告警"}`;
  if (type === "evidence.added") return `${playbookSourceLabel(p.source_group) || "证据"} 证据 · 已入库`;
  if (type === "case.created") return `场景：${scenarioDisplayName(p.scenario_id || "—")}`;
  if (type === "claim.created") return `判断 · ${CLAIM_TYPE_LABELS[p.claim_type] || "观察"} · ${Number(p.links || 0)} 个证据链接`;
  if (type === "claim.verified") {
    const checks = p.checks && typeof p.checks === "object" ? Object.values(p.checks) : [];
    return `${statusLabel(p.status) || p.status || "已验证"} · ${checks.filter(Boolean).length}/${checks.length || 0} 项检查通过`;
  }
  if (type === "case.evidence_snapshot_updated") return `${Number(p.evidence_count || 0)} 条证据`;
  if (type === "case.status_changed") return `${statusLabel(p.from) || p.from || "—"} → ${statusLabel(p.to) || p.to || "—"}${p.reason ? ` · ${p.reason}` : ""}`;
  if (type === "case.closed") return `${RESOLUTION_LABELS[p.resolution] || p.resolution || "已关闭"}${p.reason ? ` · ${p.reason}` : ""}`;
  if (type === "action.proposed") {
    const policyText =
      typeof p.policy === "object" && p.policy
        ? p.policy.reason || (p.policy.allow ? "策略通过" : "策略拒绝")
        : p.policy || "策略";
    return `${ACTION_TYPE_LABELS[p.action_type] || p.action_type || "动作"} · ${RISK_LABELS[String(p.risk_tier || "")] || p.risk_tier || "风险级别未知"} · ${policyText} · ${statusLabel(p.status) || p.status || "已提议"}`;
  }
  if (type === "approval.recorded") return `${statusLabel(p.decision) || p.decision || "审批"} · ${event.actor ? actorLabel(event.actor) : "—"}`;
  if (type === "action.executed") return `${ACTION_TYPE_LABELS[p.action_type] || p.action_type || "动作"} · ${RISK_LABELS[String(p.risk_tier || "")] || p.risk_tier || "风险级别未知"} · ${p.simulated ? "模拟执行（历史）" : "已执行"}`;
  if (type === "action.rolled_back") return `已回滚${p.reason ? ` · ${p.reason}` : ""}`;
  if (type === "policy.denied") return `${p.operation || "动作"} · ${p.reason || "拒绝执行"}`;
  const clip = (value, max = 90) => {
    const text = String(value || "").replace(/\s+/g, " ").trim();
    return text.length > max ? `${text.slice(0, max)}…` : text;
  };
  const recText = (rec) => {
    if (!rec || typeof rec !== "object" || !rec.action || rec.action === "none") return "";
    const t = rec.target;
    const targetText = t && typeof t === "object" ? `${t.type || ""}:${t.value || ""}` : String(t || "");
    return ` · 建议${ACTION_TYPE_LABELS[rec.action] || rec.action}${targetText ? ` ${targetText}` : ""}`;
  };
  if (type === "investigate.plan") {
    const sources = Array.isArray(p.sources) ? p.sources.join("/") : "";
    return `${sources || "默认来源"} · ±${p.window_minutes ?? "?"} 分钟 · ${p.used ? "模型规划" : "默认采集"}${p.error ? " · 规划失败已回退" : ""}`;
  }
  if (type === "investigate.started") {
    const win = p.window && typeof p.window === "object" ? `${p.window.from || ""} ~ ${p.window.to || ""}` : "";
    return `${Array.isArray(p.sources) ? p.sources.join("/") : ""} · 实体 ${p.entity_count ?? 0}${win ? ` · ${win}` : ""}`;
  }
  if (type === "investigate.playbook_matched") {
    const names = (Array.isArray(p.playbooks) ? p.playbooks : []).map((entry) => entry.name || entry.id);
    return names.length ? `匹配 ${names.length} 个技能包：${clip(names.join("、"), 120)}` : "无匹配技能包";
  }
  if (type === "investigate.llm_analysis") {
    if (!p.ok) return `模型研判未成功${p.error ? `：${clip(p.error, 80)}` : "（已降级为确定性流程）"}`;
    const policy = p.playbook_policy === "on_policy" ? " · 符合技能包策略" : p.playbook_policy ? " · 偏离技能包策略" : "";
    return `${p.model || "模型"} · ${clip(p.summary, 110)}${recText(p.recommendation)}${policy}`;
  }
  if (type === "investigate.finished") {
    if (p.ok === false) return `调查失败：${clip(p.failure_reason || p.error, 110)}`;
    const claims = p.claims_status && typeof p.claims_status === "object" ? Object.values(p.claims_status) : [];
    const supported = claims.filter((s) => s === "supported").length;
    return `新增证据 ${p.evidence_added ?? 0} · 新增链接 ${p.links_added ?? 0}${claims.length ? ` · 已支持 ${supported}/${claims.length}` : ""}`;
  }
  if (type === "triage.llm_analysis") {
    if (!p.ok && p.used === false) return `分诊模型未成功${p.error ? `：${clip(p.error, 80)}` : ""}`;
    return `优先级 ${p.priority || "—"} · ${clip(p.rationale || p.summary, 110)}`;
  }
  if (type === "triage.finished") return `优先级 ${p.priority || "—"}${p.severity ? ` · 级别 ${p.severity}` : ""}`;
  if (type === "responder.proposal" || type === "responder.instruction") {
    const t = p.target && typeof p.target === "object" ? `${p.target.type || ""}:${p.target.value || ""}` : "";
    const head = type === "responder.instruction"
      ? `人工指令“${clip(p.instruction, 60)}”`
      : `${ACTION_TYPE_LABELS[p.action_type] || p.action_type || "动作"} ${t}`.trim();
    return `${head} · ${statusLabel(p.status) || p.status || "已提议"}${p.reason ? ` · ${clip(p.reason, 70)}` : ""}`;
  }
  if (type === "responder.proposal_failed" || type === "responder.instruction_failed") {
    return `${p.action || "动作"} 未能提议：${clip(p.error, 100)}`;
  }
  if (type === "agent.step") {
    return `${p.agent || p.node || "agent"} · ${statusLabel(p.status) || p.status || ""}${p.duration_ms ? ` · ${p.duration_ms}ms` : ""}${p.error ? ` · ${clip(p.error, 80)}` : ""}`;
  }
  if (type === "agent.tool_call") {
    return `${p.tool || "工具"} · ${statusLabel(p.status) || p.status || ""}${p.latency_ms ? ` · ${p.latency_ms}ms` : ""}${p.error ? ` · ${clip(p.error, 80)}` : ""}`;
  }
  const entries = Object.entries(p).slice(0, 3).map(([k, v]) => `${k}：${clip(v, 60)}`);
  return entries.length ? entries.join(" · ") : "无附加摘要";
}

function auditEventSearchText(event) {
  return `${event.event_seq} ${event.event_type} ${AUDIT_EVENT_LABELS[event.event_type] || ""} ${event.actor || ""} ${actorLabel(event.actor)} ${auditEventSummary(event)} ${JSON.stringify(event.payload || {})}`.toLowerCase();
}

function auditEventMatches(event) {
  const importance = auditEventImportance(event);
  if (auditFilter === "key" && importance !== "key" && importance !== "risk") return false;
  if (auditFilter === "normal" && importance !== "normal" && importance !== "risk") return false;
  if (auditFilter === "risk" && importance !== "risk") return false;
  if (auditFilter === "bulk" && importance !== "bulk") return false;
  const query = auditSearch.trim().toLowerCase();
  return !query || auditEventSearchText(event).includes(query);
}

const AUDIT_GROUPABLE_TYPES = new Set([
  "evidence.added",
  "alert.ingested",
  "claim.verified",
  "claim.created",
  "case.evidence_snapshot_updated",
  "agent.tool_call",
]);

function auditImportanceBadge(importance) {
  const text = importance === "risk" ? "风险" : importance === "key" ? "关键" : importance === "bulk" ? "批量" : "常规";
  return `<span class="event-importance" data-importance="${importance}">${text}</span>`;
}

function auditGroupSummary(type, group) {
  if (type === "evidence.added") {
    const counts = {};
    for (const entry of group) {
      const g = (entry.payload && entry.payload.source_group) || "unknown";
      counts[g] = (counts[g] || 0) + 1;
    }
    return Object.entries(counts)
      .map(([g, n]) => `${playbookSourceLabel(g) || g} ${n} 条`)
      .join(" · ");
  }
  if (type === "claim.verified") {
    const counts = {};
    for (const entry of group) {
      const s = (entry.payload && entry.payload.status) || "?";
      counts[s] = (counts[s] || 0) + 1;
    }
    return Object.entries(counts)
      .map(([s, n]) => `${statusLabel(s) || s} ${n}`)
      .join(" · ");
  }
  return auditEventSummary(group[0]);
}

function auditEventRow(event) {
  const importance = auditEventImportance(event);
  const label = AUDIT_EVENT_LABELS[event.event_type] || event.event_type;
  return `<tr data-importance="${importance}">
    <td class="mono">${esc(event.event_seq)}</td>
    <td><strong class="event-name" title="${esc(event.event_type)}">${esc(label)}</strong></td>
    <td>${auditImportanceBadge(importance)}<span class="event-summary">${esc(auditEventSummary(event))}</span><details><summary class="small">查看原始数据</summary><pre class="event-payload">${esc(JSON.stringify(event.payload, null, 2))}</pre></details></td>
    <td class="mono event-actor" title="${esc(event.actor)}">${esc(actorLabel(event.actor))}</td>
    <td class="num" title="${esc(event.occurred_at)}">${formatTime(event.occurred_at)}</td>
  </tr>`;
}

function auditGroupRow(group) {
  const first = group[0];
  const last = group[group.length - 1];
  const importance = auditEventImportance(first);
  const label = AUDIT_EVENT_LABELS[first.event_type] || first.event_type;
  const items = group
    .map(
      (entry) =>
        `<div class="audit-group-item"><span class="mono">#${esc(entry.event_seq)}</span> <span class="event-summary">${esc(auditEventSummary(entry))}</span><pre class="event-payload">${esc(JSON.stringify(entry.payload, null, 2))}</pre></div>`,
    )
    .join("");
  return `<tr data-importance="${importance}" class="audit-group-row">
    <td class="mono">${esc(first.event_seq)}–${esc(last.event_seq)}</td>
    <td><strong class="event-name" title="${esc(first.event_type)}">${esc(label)}</strong> <span class="audit-group-count">×${group.length}</span></td>
    <td>${auditImportanceBadge(importance)}<span class="event-summary">${esc(auditGroupSummary(first.event_type, group))}</span><details><summary class="small">展开 ${group.length} 条明细</summary>${items}</details></td>
    <td class="mono event-actor" title="${esc(first.actor)}">${esc(actorLabel(first.actor))}</td>
    <td class="num" title="${esc(first.occurred_at)} ~ ${esc(last.occurred_at)}">${formatTime(first.occurred_at)}–${formatTime(last.occurred_at)}</td>
  </tr>`;
}

function auditEventsTable(events) {
  const visible = events.filter(auditEventMatches);
  if (!visible.length) return emptyState("当前筛选没有匹配的审计事件。");
  const rows = [];
  let index = 0;
  while (index < visible.length) {
    const event = visible[index];
    let end = index + 1;
    if (AUDIT_GROUPABLE_TYPES.has(event.event_type)) {
      while (end < visible.length && visible[end].event_type === event.event_type) end += 1;
    }
    const group = visible.slice(index, end);
    rows.push(group.length >= 3 ? auditGroupRow(group) : group.map(auditEventRow).join(""));
    index = end;
  }
  return `<div class="table-wrap audit-events-wrap">
    <table class="data-table audit-events-table">
      <thead><tr><th>序号</th><th>事件</th><th>判断 / 原始数据</th><th>操作人</th><th>时间</th></tr></thead>
      <tbody>${rows.join("")}</tbody>
    </table>
  </div>`;
}

function auditFilterNote(events) {
  const counts = auditEventCounts(events);
  const query = auditSearch.trim();
  if (query) return `搜索“${query}” · ${events.filter(auditEventMatches).length} 条匹配`;
  if (auditFilter === "all") return `显示全部 ${events.length} 条审计事件；连续同类事件会折叠为汇总行。`;
  if (auditFilter === "normal") return `模型研判、调查规划与逐条复核细节（${counts.model} 条）；关键路径见默认视图。`;
  if (auditFilter === "risk") return `${counts.risk} 条风险或失败事件，优先检查拒绝、回滚和异常状态。`;
  if (auditFilter === "bulk") return `${counts.bulk} 条批量接入事件，用于核对数据完整性，通常不是人工处置重点。`;
  return `默认只显示 ${counts.focus} 条关键路径事件；${counts.normal + counts.bulk} 条模型复核与批量接入事件已折叠，可用上方筛选查看。`;
}

function renderAuditEventList(events) {
  const list = $("#audit-event-list");
  if (list) list.innerHTML = auditEventsTable(events);
  const note = $("#audit-filter-note");
  if (note) note.textContent = auditFilterNote(events);
  document.querySelectorAll("[data-audit-filter]").forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.auditFilter === auditFilter));
  });
}

function wireAudit(selected, events = []) {
  const refresh = $("#refresh-audit");
  if (refresh) refresh.addEventListener("click", () => renderAuditView(selected.case_id));
  enhanceSelects(app);

  document.querySelectorAll("[data-audit-filter]").forEach((button) => {
    button.addEventListener("click", () => {
      auditFilter = button.dataset.auditFilter || "key";
      renderAuditEventList(events);
    });
  });
  const search = $("#audit-search");
  if (search) {
    search.addEventListener("input", () => {
      auditSearch = search.value;
      renderAuditEventList(events);
    });
  }
  if (events.length) renderAuditEventList(events);

  const select = $("#audit-case");
  if (select) {
    select.addEventListener("change", () => {
      window.location.hash = `#/audit/${encodePath(select.value)}`;
    });
  }

  const downloadJson = $("#download-json");
  if (downloadJson) {
    downloadJson.addEventListener("click", () => downloadReport(selected.case_id, "json"));
  }
  const downloadMarkdown = $("#download-markdown");
  if (downloadMarkdown) {
    downloadMarkdown.addEventListener("click", () => downloadReport(selected.case_id, "markdown"));
  }

  const copyHead = $("#copy-head");
  if (copyHead) {
    copyHead.addEventListener("click", async () => {
      try {
        const verify = await api(`/v1/cases/${encodePath(selected.case_id)}/audit/verify`);
        await copyText(verify.head_hash);
        toast("链头哈希已复制");
      } catch (error) {
        showError(error);
      }
    });
  }

  const loadMarkdown = $("#load-markdown");
  if (loadMarkdown) {
    loadMarkdown.addEventListener("click", async () => {
      const done = setBusy(loadMarkdown, "生成中…");
      try {
        const markdown = await apiText(`/v1/cases/${encodePath(selected.case_id)}/report?format=markdown`);
        const preview = $("#markdown-preview");
        if (preview) preview.textContent = markdown;
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }
}

async function downloadReport(caseId, format) {
  try {
    const headers = new Headers();
    applySessionHeaders(headers);
    const response = await fetch(
      `/v1/cases/${encodePath(caseId)}/report?format=${format}`,
      { headers, credentials: "same-origin" },
    );
    if (!response.ok) {
      const text = await response.text();
      throw new ApiError(`报告下载失败：HTTP ${response.status}`, {
        status: response.status,
        details: text ? { body: text.slice(0, 200) } : null,
      });
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `案件报告.${format === "markdown" ? "md" : "json"}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast("报告已开始下载");
  } catch (error) {
    showError(error);
  }
}

async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const area = document.createElement("textarea");
  area.value = text;
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  document.execCommand("copy");
  area.remove();
}

/* ------------------------------------------------------------------ */
/* Dashboard                                                           */
/* ------------------------------------------------------------------ */

const DASHBOARD_INTERVAL_MS = 5000;
const DASHBOARD_MAX_CASES = 200;
const DASHBOARD_PAGE_SIZE = 100;
const DASHBOARD_FEED_LIMIT = 8;

let dashboardTimer = null;
let dashboardSignature = "";
let dashboardHasError = false;
let dashboardBusy = false;

function stopDashboardPolling() {
  if (dashboardTimer !== null) {
    window.clearInterval(dashboardTimer);
    dashboardTimer = null;
  }
  dashboardSignature = "";
  dashboardHasError = false;
  dashboardBusy = false;
}

function dashboardShellHtml() {
  return `
    <section class="page dashboard">
      <div id="dash-body"><p class="loading">正在加载运营数据...</p></div>
    </section>
  `;
}

async function fetchDashboardCases() {
  const items = [];
  let cursor = "";
  while (items.length < DASHBOARD_MAX_CASES) {
    const limit = Math.min(DASHBOARD_PAGE_SIZE, DASHBOARD_MAX_CASES - items.length);
    const query = new URLSearchParams({ limit: String(limit) });
    if (cursor) query.set("cursor", cursor);
    const data = await api(`/v1/cases?${query.toString()}`);
    const page = Array.isArray(data.items) ? data.items : [];
    if (!page.length) break;
    items.push(...page);
    cursor = String(data.next_cursor || "");
    if (!cursor) break;
  }
  return items;
}

function dashboardCounts(items) {
  const counts = { total: items.length, pending: 0, high: 0, critical: 0, human: 0, closed: 0 };
  for (const item of items) {
    if (item.severity === "critical" || item.severity === "high") counts.high += 1;
    if (item.severity === "critical") counts.critical += 1;
    if (item.status === "awaiting_approval") counts.pending += 1;
    if (item.status === "needs_human") counts.human += 1;
    if (item.status === "closed") counts.closed += 1;
  }
  return counts;
}

function dashboardGroups(items, keyFor, order = []) {
  const counts = new Map();
  for (const item of items) {
    const key = keyFor(item) || "";
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  const keys = order.filter((key) => counts.has(key));
  for (const key of counts.keys()) {
    if (!keys.includes(key)) keys.push(key);
  }
  const total = items.length || 1;
  return keys.map((key) => {
    const count = counts.get(key) || 0;
    return { key, count, percent: Math.round((count / total) * 100) };
  });
}

function statusBarTone(status) {
  if (status === "needs_human") return "danger";
  if (status === "awaiting_approval") return "warn";
  if (status === "closed") return "success";
  return "accent";
}

function severityBarTone(severity) {
  if (severity === "critical") return "danger";
  if (severity === "high") return "warn";
  if (severity === "medium") return "accent";
  return "muted";
}

function statCardInner(label, value, hint) {
  return `
    <span class="stat-label">${esc(label)}</span>
    <strong class="stat-value">${esc(String(value))}</strong>
    <span class="stat-hint">${esc(hint)}</span>
  `;
}

function statCardHtml(label, value, hint, tone = "") {
  return `<div class="stat-card${tone ? ` stat-${tone}` : ""}">${statCardInner(label, value, hint)}</div>`;
}

function heroStatHtml(label, value, hint) {
  return `<div class="stat-card stat-hero">
    <span class="stat-label">${esc(label)}</span>
    <strong class="stat-value">${esc(String(value))}</strong>
    <span class="stat-hint">${esc(hint)}</span>
  </div>`;
}

function barListHtml(rows, labelFor, toneFor) {
  if (!rows.length) return emptyState("暂无数据");
  return `<div class="bar-list">${rows
    .map((row, index) => {
      const scale = Math.max(0, Math.min(100, Number(row.percent) || 0)) / 100;
      return `
    <div class="bar-row" data-tone="${esc(toneFor(row, index))}">
      <span class="bar-label" title="${esc(labelFor(row))}">${esc(labelFor(row))}</span>
      <span class="bar-track"><span class="bar-fill" style="--bar-scale:${scale.toFixed(3)}"></span></span>
      <span class="bar-value">${row.count}<span class="bar-pct">（${row.percent}%）</span></span>
    </div>`;
    })
    .join("")}</div>`;
}

function severityPieHtml(rows) {
  const total = rows.reduce((sum, row) => sum + Number(row.count || 0), 0);
  const byKey = new Map(rows.map((row) => [row.key, row]));
  const legend = SEVERITY_OPTIONS.map((key) => {
    const row = byKey.get(key) || { key, count: 0, percent: 0 };
    return `
    <div class="severity-legend-row" data-tone="${esc(severityBarTone(key))}">
      <span class="severity-swatch" aria-hidden="true"></span>
      <span class="severity-legend-label">${esc(SEVERITY_LABELS[key] || key)}</span>
      <span class="severity-legend-count">${row.count}</span>
      <span class="severity-legend-pct">${row.percent}%</span>
    </div>`;
  }).join("");
  if (!total) {
    return `<div class="severity-pie-wrap">
      <svg class="severity-pie" viewBox="0 0 100 100" role="img" aria-label="严重度分布圆环图，暂无数据">
        <circle class="severity-pie-track" cx="50" cy="50" r="40"></circle>
        <text class="severity-pie-total" x="50" y="50" dominant-baseline="central">0</text>
      </svg>
      <div class="severity-legend">${legend}</div>
    </div>`;
  }
  const radius = 40;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;
  const arcs = [];
  for (const row of rows) {
    const count = Number(row.count || 0);
    if (!count) continue;
    const fraction = count / total;
    const dash = fraction * circumference;
    arcs.push(
      `<circle class="severity-arc" data-tone="${esc(severityBarTone(row.key))}" cx="50" cy="50" r="${radius}" style="stroke-dasharray:${dash.toFixed(2)} ${(circumference - dash).toFixed(2)};stroke-dashoffset:${(-offset).toFixed(2)}" data-severity-arc="${esc(row.key)}"></circle>`,
    );
    offset += dash;
  }
  return `<div class="severity-pie-wrap">
    <svg class="severity-pie" viewBox="0 0 100 100" role="img" aria-label="严重度分布圆环图，中心为案件总数">
      <circle class="severity-pie-track" cx="50" cy="50" r="${radius}"></circle>
      <g transform="rotate(-90 50 50)">${arcs.join("")}</g>
      <text class="severity-pie-total" x="50" y="50" dominant-baseline="central">${total}</text>
    </svg>
    <div class="severity-legend">${legend}</div>
  </div>`;
}

function dashboardTrendHtml(items) {
  const buckets = [];
  const now = new Date();
  for (let i = 5; i >= 0; i -= 1) {
    const end = new Date(now.getFullYear(), now.getMonth(), now.getDate() - i + 1);
    const start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - i);
    buckets.push({
      label: `${start.getMonth() + 1}/${start.getDate()}`,
      start: start.getTime(),
      end: end.getTime(),
      created: 0,
      updated: 0,
      human: 0,
      criticalHigh: 0,
    });
  }
  const severityRank = (value) => (value === "critical" || value === "high" ? 1 : 0);
  for (const item of items) {
    const created = new Date(item.created_at || "").getTime();
    const updated = new Date(item.updated_at || "").getTime();
    const isHighRisk = severityRank(item.severity) === 1;
    const isHuman = item.status === "needs_human" || item.status === "awaiting_approval";
    for (const bucket of buckets) {
      if (Number.isFinite(created) && created >= bucket.start && created < bucket.end) {
        bucket.created += 1;
        if (isHighRisk) bucket.criticalHigh += 1;
      }
      if (Number.isFinite(updated) && updated >= bucket.start && updated < bucket.end) {
        bucket.updated += 1;
        if (isHuman) bucket.human += 1;
      }
    }
  }
  const width = 640;
  const height = 210;
  const padLeft = 40;
  const padRight = 16;
  const padTop = 18;
  const padBottom = 30;
  const series = [
    { key: "created", label: "新增案件", cls: "trend-created", filled: true },
    { key: "updated", label: "有更新案件", cls: "trend-updated", filled: false },
    { key: "human", label: "需人工处理", cls: "trend-human", filled: false },
    { key: "criticalHigh", label: "高危事件", cls: "trend-critical", filled: false },
  ];
  const maxValue = Math.max(1, ...buckets.flatMap((b) => series.map((s) => b[s.key])));
  const ticks = 4;
  const tickValues = Array.from({ length: ticks + 1 }, (_, i) => Math.round((maxValue * i) / ticks));
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;
  const xAt = (i) => padLeft + (buckets.length === 1 ? plotW / 2 : (i * plotW) / (buckets.length - 1));
  const yAt = (value) => padTop + plotH - (value / maxValue) * plotH;
  const smoothPath = (key) => {
    const pts = buckets.map((b, i) => [xAt(i), yAt(b[key])]);
    if (pts.length < 3) return `M ${pts.map(([x, y]) => `${x.toFixed(1)} ${y.toFixed(1)}`).join(" L ")}`;
    let path = `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
    for (let i = 0; i < pts.length - 1; i += 1) {
      const [x0, y0] = pts[i];
      const [x1, y1] = pts[i + 1];
      const midX = (x0 + x1) / 2;
      path += ` C ${midX.toFixed(1)} ${y0.toFixed(1)}, ${midX.toFixed(1)} ${y1.toFixed(1)}, ${x1.toFixed(1)} ${y1.toFixed(1)}`;
    }
    return path;
  };
  const areaPath = (key) => {
    const line = smoothPath(key);
    const base = (padTop + plotH).toFixed(1);
    return `${line} L ${xAt(buckets.length - 1).toFixed(1)} ${base} L ${xAt(0).toFixed(1)} ${base} Z`;
  };
  const gridAndAxis = tickValues
    .map((value, i) => {
      const y = yAt(value).toFixed(1);
      return `<line class="trend-grid" x1="${padLeft}" x2="${width - padRight}" y1="${y}" y2="${y}"></line><text class="trend-axis" x="${padLeft - 8}" y="${Number(y) + 4}" text-anchor="end">${value}</text>`;
    })
    .join("");
  const axisTitles = `<text class="trend-axis-title" x="${padLeft - 8}" y="${padTop - 6}" text-anchor="end">件数</text>`;
  const labels = buckets
    .map((b, i) => `<text class="trend-label" x="${xAt(i).toFixed(1)}" y="${height - 8}">${esc(b.label)}</text>`)
    .join("");
  const seriesLines = series
    .map(
      (s) =>
        `<path class="trend-line ${s.cls}" d="${smoothPath(s.key)}"></path>${s.filled ? `<path class="trend-area ${s.cls}" d="${areaPath(s.key)}"></path>` : ""}${buckets
          .map(
            (b, i) =>
              `<circle class="trend-dot ${s.cls}" cx="${xAt(i).toFixed(1)}" cy="${yAt(b[s.key]).toFixed(1)}" r="3"><title>${esc(b.label)} ${esc(s.label)}：${b[s.key]}</title></circle>`,
          )
          .join("")}`,
    )
    .join("");
  const legend = series
    .map((s) => `<span class="trend-legend-item ${s.cls}"><i aria-hidden="true"></i>${esc(s.label)}</span>`)
    .join("");
  const today = buckets[buckets.length - 1];
  return `<section class="surface trend-block">
    <div class="surface-head"><h2>趋势分析</h2><span class="meta">近 6 天 · 竖轴为案件数量（件）</span></div>
    <svg class="trend-chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="近 6 天案件趋势：新增、有更新、需人工处理、高危事件">
      ${areaPath ? `<defs><linearGradient id="trend-created-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--accent)" stop-opacity="0.16"/><stop offset="1" stop-color="var(--accent)" stop-opacity="0"/></linearGradient></defs>` : ""}
      ${gridAndAxis}
      ${axisTitles}
      ${seriesLines}
      ${labels}
    </svg>
    <div class="trend-legend">
      ${legend}
      <span class="trend-max">今日：新增 ${today.created} · 更新 ${today.updated} · 需人工 ${today.human} · 高危 ${today.criticalHigh}</span>
    </div>
  </section>`;
}

function dashboardFeedHtml(items) {
  const recent = [...items]
    .sort((a, b) => String(b.updated_at || "").localeCompare(String(a.updated_at || "")))
    .slice(0, DASHBOARD_FEED_LIMIT);
  if (!recent.length) return emptyState("暂无数据");
  return `<div class="feed-list">${recent
    .map(
      (item) => `
    <a class="feed-row" data-feed-case="${esc(item.case_id)}" href="#/cases/${encodePath(item.case_id)}">
      <span class="feed-main">
        <span class="feed-title">${esc(item.title || "未命名案件")}</span>
      </span>
      ${statusBadge(item.status)}
      <span class="feed-time" title="${esc(formatDate(item.updated_at))}">${esc(relativeTime(item.updated_at))}</span>
    </a>`,
    )
    .join("")}</div>`;
}

function dashboardBodyHtml(items) {
  if (!items.length) {
    return `<section class="surface dash-empty">
      <h2>暂无数据</h2>
      <p>暂无数据——接入告警（<code>POST /v1/alerts</code>）或运行 <code>bash scripts/start.sh</code> 启动服务后自动生成。</p>
    </section>`;
  }
  const counts = dashboardCounts(items);
  const share = (value) => (counts.total ? `${Math.round((value / counts.total) * 100)}%` : "0%");
  const statusRows = dashboardGroups(items, (item) => item.status, STATUS_OPTIONS);
  const severityRows = dashboardGroups(items, (item) => item.severity, SEVERITY_OPTIONS);
  const scenarioRows = dashboardGroups(items, (item) => String(item.scenario_id || "")).sort(
    (a, b) => b.count - a.count || a.key.localeCompare(b.key),
  );
  const statCard = (label, value, hint, tone, href) =>
    href
      ? `<a class="stat-card stat-link${tone ? ` stat-${tone}` : ""}" href="${href}">${statCardInner(label, value, hint)}</a>`
      : statCardHtml(label, value, hint, tone);
  return `
    <div class="dash-summary">
      ${heroStatHtml("案件总数", counts.total, `${counts.total - counts.closed} 未关闭`)}
      <div class="stat-row">
        ${statCard("等待审批", counts.pending, `占 ${share(counts.pending)} · 点击前往审批台`, counts.pending ? "warn" : "", "#/approvals")}
        ${statCard("高危案件", counts.high, `严重+高级别占 ${share(counts.high)}`, counts.high ? "danger" : "", "#/cases")}
        ${statCard("需人工处理", counts.human, `占 ${share(counts.human)} · 点击前往处理`, counts.human ? "warn" : "", "#/cases?status=needs_human")}
        ${statCardHtml("已闭环", counts.closed, `占 ${share(counts.closed)}`, counts.closed ? "success" : "")}
      </div>
    </div>
    <div class="dash-mid-grid">
      ${dashboardTrendHtml(items)}
      <section class="surface dist-block">
        <div class="surface-head"><h2>案件状态分布</h2><span class="meta">${statusRows.length} 种状态</span></div>
        ${barListHtml(statusRows, (row) => statusLabel(row.key), (row) => statusBarTone(row.key))}
      </section>
      <section class="surface dist-block">
        <div class="surface-head"><h2>严重度分布</h2><span class="meta">${severityRows.length} 个级别</span></div>
        ${severityPieHtml(severityRows)}
      </section>
    </div>
    <div class="dash-bottom-grid">
      <section class="surface dist-block dash-scenario">
        <div class="surface-head"><h2>场景分布</h2><span class="meta">${scenarioRows.length} 个场景</span></div>
        ${barListHtml(scenarioRows.slice(0, 8), (row) => row.key ? scenarioDisplayName(row.key) : "未标注", (_row, index) => index === 0 ? "accent" : "neutral")}
      </section>
      <section class="surface dash-feed">
        <div class="surface-head"><h2>最近动态</h2><span class="meta">按更新时间倒序 · 前 ${DASHBOARD_FEED_LIMIT} 条</span></div>
        ${dashboardFeedHtml(items)}
      </section>
    </div>
  `;
}

function refreshDashboardTimes(items) {
  const stamps = new Map(items.map((item) => [item.case_id, item.updated_at]));
  for (const row of $all("[data-feed-case]")) {
    const value = stamps.get(row.dataset.feedCase);
    const cell = row.querySelector(".feed-time");
    if (value && cell) cell.textContent = relativeTime(value);
  }
}

function renderDashboardData(items) {
  const body = $("#dash-body");
  if (!body) return;
  const signature = items.length
    ? items.map((item) => `${item.case_id}:${item.status}:${item.severity}:${item.updated_at}`).join("|")
    : "empty";
  if (signature !== dashboardSignature) {
    dashboardSignature = signature;
    body.innerHTML = dashboardBodyHtml(items);
  }
  refreshDashboardTimes(items);
}

function relativeTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  const diff = Date.now() - date.getTime();
  if (diff < 60000) return "刚刚";
  const minutes = Math.floor(diff / 60000);
  if (minutes < 60) return `${minutes} 分钟前`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} 小时前`;
  const days = Math.floor(hours / 24);
  if (days < 7) return `${days} 天前`;
  return formatTime(value);
}

async function refreshDashboard(token) {
  if (token !== viewToken || dashboardBusy) return;
  dashboardBusy = true;
  try {
    const casesResult = await fetchDashboardCases();
    if (token !== viewToken) return;
    if (dashboardHasError) {
      dashboardHasError = false;
      clearError();
    }
    renderDashboardData(casesResult);
  } finally {
    dashboardBusy = false;
  }
}

async function renderDashboardView() {
  const token = ++viewToken;
  app.innerHTML = dashboardShellHtml();
  await refreshDashboard(token);
  if (token !== viewToken) return;
  if (dashboardTimer !== null) window.clearInterval(dashboardTimer);
  dashboardTimer = window.setInterval(() => {
    if (document.hidden) return;
    if (token !== viewToken) {
      stopDashboardPolling();
      return;
    }
    refreshDashboard(token);
  }, DASHBOARD_INTERVAL_MS);
}

/* ------------------------------------------------------------------ */
/* Bootstrap                                                           */
/* ------------------------------------------------------------------ */

const ROLE_LABELS = { analyst: "分析员", approver: "审批人" };
const IDENTITY_SOURCE_LABELS = { static: "静态配置", password: "密码登录", token: "访问令牌" };

const actorBox = document.querySelector(".actor-box");
const authOverlay = document.getElementById("auth-overlay");
const authDialog = document.querySelector(".auth-dialog");
const authError = document.getElementById("auth-error");
const authForm = document.getElementById("auth-form");
const authModeHint = document.getElementById("auth-mode-hint");
let authConfigCache = null;

async function authConfig() {
  if (authConfigCache) return authConfigCache;
  authConfigCache = await api("/v1/auth/config");
  return authConfigCache;
}

function setAuthError(message) {
  if (!authError) return;
  if (message) {
    authError.textContent = message;
    authError.hidden = false;
  } else {
    authError.textContent = "";
    authError.hidden = true;
  }
}

function showAuthOverlay() {
  if (!authOverlay) {
    renderLoginFallback();
    return;
  }
  stopDashboardPolling();
  stopSysStatusPolling();
  stopEnvMetricsPolling();
  document.body.classList.add("auth-pending");
  app.innerHTML = "<p class=\"loading\">正在加载 AI 调查台...</p>";
  if (logoutButton) logoutButton.hidden = true;
  actorOutput.textContent = "未登录";
  actorOutput.title = "登录后由服务端会话决定";
  setAuthError("");
  authOverlay.hidden = false;
  const usernameInput = authForm && authForm.elements.username;
  if (usernameInput) usernameInput.focus();
}

async function enterApp() {
  authConfigCache = null;
  if (authOverlay) authOverlay.hidden = true;
  document.body.classList.remove("auth-pending");
  await authConfig().catch(() => null);
  startSysStatusPolling();
  startEnvMetricsPolling();
  renderRoute();
}

function renderLoginFallback() {
  app.innerHTML = `
    <section class="surface login-panel">
      <h1>登录 soc-agent</h1>
      <form id="login-form" class="login-form">
        <label class="field"><span>访问令牌</span><input type="password" name="token" autocomplete="off" required></label>
        <div class="form-actions"><button type="submit" class="primary">登录</button></div>
      </form>
    </section>
  `;
  const form = $("#login-form");
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const token = String(new FormData(form).get("token") || "").trim();
    if (!token) return;
    const button = form.querySelector("button[type=submit]");
    const done = setBusy(button, "登录中…");
    try {
      const sessionResponse = await fetch("/v1/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ token }),
      });
      if (sessionResponse.ok && (await loadIdentity())) {
        await enterApp();
        return;
      }
      throw new ApiError("登录失败：token 无效");
    } catch (error) {
      showError(error);
    } finally {
      done();
    }
  });
}

function renderLogin(message = "") {
  if (!authOverlay || !authForm) {
    renderLoginFallback();
    if (message) showError(new ApiError(message));
    return;
  }
  showAuthOverlay();
  if (message) setAuthError(message);
  authConfig()
    .then((config) => {
      if (!authModeHint) return;
      if (config.mode === "password" && config.password_login) {
        authModeHint.textContent = "";
      } else {
        authModeHint.textContent = "当前部署为令牌模式：请在账号栏粘贴访问令牌，密码留空。";
      }
    })
    .catch(() => {
      if (authModeHint) authModeHint.textContent = "无法读取登录模式，请检查服务状态后重试。";
    });
}

async function submitAuth(formData) {
  const username = String(formData.get("username") || "").trim();
  const password = String(formData.get("password") || "");
  if (!username) throw new ApiError("请输入账号");
  const config = await authConfig();
  const passwordLogin = Boolean(config.mode === "password" && config.password_login);
  if (passwordLogin && !password) throw new ApiError("请输入密码");
  const body = passwordLogin
    ? { username, password }
    : { token: password || username };
  const response = await fetch("/v1/auth/session", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    credentials: "same-origin",
    body: JSON.stringify(body),
  });
  if (response.ok) {
    if (await loadIdentity()) {
      await enterApp();
      return;
    }
    throw new ApiError("登录成功但会话校验失败，请重试");
  }
  const data = await response.json().catch(() => null);
  throw new ApiError(
    (data && data.error && data.error.message) || `登录失败（HTTP ${response.status}）`,
    { status: response.status },
  );
}

async function loadIdentity() {
  const headers = new Headers({ Accept: "application/json" });
  applySessionHeaders(headers);
  const response = await fetch("/v1/me", {
    headers,
    credentials: "same-origin",
  });
  if (!response.ok) return false;
  currentIdentity = await response.json();
  actorOutput.textContent = actorLabel(currentIdentity.actor_id);
  actorOutput.title = `${currentIdentity.actor_id} · ${ROLE_LABELS[currentIdentity.role] || currentIdentity.role || "未知角色"} · ${IDENTITY_SOURCE_LABELS[currentIdentity.source] || currentIdentity.source || "未知来源"}`;
  if (logoutButton) logoutButton.hidden = false;
  return true;
}

async function bootstrapAuth() {
  if (await loadIdentity()) {
    await enterApp();
    return;
  }
  renderLogin();
}

if (authForm) {
  authForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = authForm.querySelector("button[type=submit]");
    const done = setBusy(button, "登录中…");
    setAuthError("");
    try {
      await submitAuth(new FormData(authForm));
    } catch (error) {
      setAuthError(errorMessage(error));
    } finally {
      done();
    }
  });
}

if (logoutButton) {
  logoutButton.addEventListener("click", async () => {
    await fetch("/v1/auth/session", {
      method: "DELETE",
      credentials: "same-origin",
    });
    window.sessionStorage.removeItem("soc-agent.token");
    currentIdentity = null;
    actorOutput.textContent = "未登录";
    actorOutput.title = "未登录";
    renderLogin();
  });
}

errorClose.addEventListener("click", clearError);
window.addEventListener("hashchange", renderRoute);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && dashboardTimer !== null) refreshDashboard(viewToken);
});

if (!window.location.hash) {
  window.history.replaceState(null, "", "#/dashboard");
}
bootstrapAuth();

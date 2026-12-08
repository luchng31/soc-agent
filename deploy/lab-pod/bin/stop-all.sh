#!/usr/bin/env bash
# stop-all.sh —— 全栈停止（反向顺序）
set -uo pipefail
LAB=/mnt/workspace/soc-lab
log(){ echo "[$(date -u +%FT%TZ)] $*"; }

killfile(){ [ -f "$1" ] && kill "$(cat "$1")" 2>/dev/null && rm -f "$1" && log "stopped $1"; }

killfile "$LAB/data/feeder.pid"
pkill -f "bin/feeder.py" 2>/dev/null
killfile "$LAB/data/loghub-sim.pid"
killfile "$LAB/data/soc-agent.pid"
[ -f "$LAB/data/sshd-lab.pid" ] && kill "$(cat "$LAB/data/sshd-lab.pid")" 2>/dev/null && rm -f "$LAB/data/sshd-lab.pid"
pkill -x suricata 2>/dev/null && log "suricata stopped"
apachectl -k stop >/dev/null 2>&1 && log "apache stopped"
[ -x /var/ossec/bin/wazuh-control ] && /var/ossec/bin/wazuh-control stop >"$LAB/logs/wazuh-stop.log" 2>&1 && log "wazuh stopped"
mariadb-admin shutdown >/dev/null 2>&1 && log "mariadb stopped"
pkill -x rsyslogd 2>/dev/null && log "rsyslog stopped"
log "stop-all 完成"

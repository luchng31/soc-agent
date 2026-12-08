#!/usr/bin/env bash
# provision.sh —— 实验容器临时盘一键重建（实例重启后第一步；只重建系统侧，持久盘不动）
# 前置: deploy/lab-pod 已同步到 /mnt/workspace/soc-lab（bin/、etc-pod/、downloads/）
#       需要上传的文件放 /mnt/workspace/soc-lab/downloads/（见 README）
set -euo pipefail
LAB=/mnt/workspace/soc-lab
ETC="$LAB/etc-pod"
[ -d "$ETC" ] || { echo "FATAL: $ETC 不存在（先同步 deploy/lab-pod 内容）"; exit 1; }
log(){ echo "[$(date -u +%FT%TZ)] $*"; }
export DEBIAN_FRONTEND=noninteractive
POD_IP=$(hostname -I | awk '{print $1}')
log "provision 开始 POD_IP=$POD_IP"

# ---------- 1. apt 源(清华) + 标准栈 ----------
log "1/7 apt 标准栈"
cat > /etc/apt/sources.list <<'EOF'
deb https://mirrors.tuna.tsinghua.edu.cn/ubuntu/ jammy main restricted universe multiverse
deb https://mirrors.tuna.tsinghua.edu.cn/ubuntu/ jammy-updates main restricted universe multiverse
deb https://mirrors.tuna.tsinghua.edu.cn/ubuntu/ jammy-security main restricted universe multiverse
EOF
rm -f /etc/apt/sources.list.d/wazuh.list
PKGS="apache2 libapache2-mod-security2 modsecurity-crs mariadb-server suricata hydra sqlmap unzip rsyslog php8.1 libapache2-mod-php8.1 php8.1-mysql php8.1-curl php8.1-gd php8.1-mbstring php8.1-xml php8.1-zip php8.1-intl"
apt-get update -qq || true
apt-get install -y --fix-missing $PKGS || apt-get install -y --fix-missing $PKGS

# ---------- 2. TLS 证书（持久，首次生成） ----------
log "2/7 TLS"
mkdir -p "$LAB/etc/tls"
if [ ! -f "$LAB/etc/tls/shop.soc.lab.crt" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -keyout "$LAB/etc/tls/shop.soc.lab.key" -out "$LAB/etc/tls/shop.soc.lab.crt" \
    -subj "/CN=shop.soc.lab" \
    -addext "subjectAltName=DNS:shop.soc.lab,IP:$POD_IP" >/dev/null 2>&1
  chmod 600 "$LAB/etc/tls/shop.soc.lab.key"
fi

# ---------- 3. Wazuh manager ----------
log "3/7 Wazuh"
DEB=$(ls "$LAB/downloads"/wazuh-manager_*.deb 2>/dev/null | head -1 || true)
if [ -n "${DEB:-}" ]; then
  dpkg -i "$DEB" || apt-get install -y --fix-missing -f
else
  curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --batch --yes --dearmor -o /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq || true
  apt-get install -y --fix-missing wazuh-manager || log "WARN: wazuh 在线安装失败（可跑 bin/fetch-wazuh.sh 续传官方 deb）"
fi
if [ -d /var/ossec/etc/rules ]; then
  cp "$ETC/wazuh-ossec.conf" /var/ossec/etc/ossec.conf
  cp "$ETC/wazuh-local-rules.xml" /var/ossec/etc/rules/local_rules.xml
else
  log "WARN: /var/ossec 缺失（deb 无效或未装），跳过 wazuh 配置；deb 就位后重跑 provision"
fi
touch "$LAB/data/edr-spool/edr-feed.jsonl"

# ---------- 4. Apache(WAF 8081/8443 + backend 8088) ----------
log "4/7 Apache"
a2enmod -q ssl proxy proxy_http headers rewrite security2 php8.1 >/dev/null 2>&1 || true
a2dismod -q mpm_event >/dev/null 2>&1 || true; a2enmod -q mpm_prefork >/dev/null 2>&1 || true
a2dissite -q 000-default >/dev/null 2>&1 || true
sed "s/__POD_IP__/$POD_IP/g" "$ETC/apache-shop-waf.conf" > /etc/apache2/sites-available/shop-waf.conf
sed "s/__POD_IP__/$POD_IP/g" "$ETC/apache-opencart-backend.conf" > /etc/apache2/sites-available/opencart-backend.conf
cp "$ETC/modsecurity.conf" /etc/modsecurity/modsecurity.conf
mkdir -p /var/cache/modsecurity /var/log/apache2 /run/apache2
chown -R www-data:www-data /var/cache/modsecurity
a2ensite -q shop-waf opencart-backend >/dev/null 2>&1 || true
grep -q "shop.soc.lab" /etc/hosts || echo "127.0.0.1 shop.soc.lab" >> /etc/hosts

# ---------- 5. Suricata(NDR) ----------
log "5/7 Suricata"
mkdir -p /etc/suricata/rules /var/log/suricata
sed "s/__POD_IP__/$POD_IP/g" "$ETC/suricata-lab.yaml" > /etc/suricata/suricata.yaml
cp "$ETC/suricata-lab.rules" /etc/suricata/rules/soc-lab.rules
chown suricata:suricata /var/log/suricata 2>/dev/null || true
suricata -T -c /etc/suricata/suricata.yaml >/dev/null 2>&1 && log "suricata -T OK" || log "WARN: suricata -T 非零（查 logs）"

# ---------- 6. MariaDB + OpenCart ----------
log "6/7 MariaDB + OpenCart"
mkdir -p /var/lib/mysql /run/mysqld && chown -R mysql:mysql /var/lib/mysql /run/mysqld
[ -d /var/lib/mysql/mysql ] || mariadb-install-db --user=mysql --datadir=/var/lib/mysql >/dev/null 2>&1 || true
if ! mariadb-admin ping >/dev/null 2>&1; then
  nohup mariadbd --user=mysql >"$LAB/logs/mariadb-provision.log" 2>&1 &
  for _ in $(seq 1 30); do mariadb-admin ping >/dev/null 2>&1 && break; sleep 1; done
fi
DBPASS=$(python3 -c "import secrets;print(secrets.token_hex(8))")
mariadb -e "DROP DATABASE IF EXISTS opencart; CREATE DATABASE opencart CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; DROP USER IF EXISTS 'opencart'@'localhost'; CREATE USER 'opencart'@'localhost' IDENTIFIED BY '$DBPASS'; GRANT ALL PRIVILEGES ON opencart.* TO 'opencart'@'localhost'; FLUSH PRIVILEGES;"
echo "SOC_OC_DBPASS=$DBPASS" > "$LAB/etc/opencart-db.env"; chmod 600 "$LAB/etc/opencart-db.env"
if [ ! -f "$LAB/data/opencart/index.php" ]; then
  ZIP=$(ls "$LAB/downloads"/opencart-4.0.2.3.zip 2>/dev/null | head -1 || true)
  if [ -n "${ZIP:-}" ]; then
    rm -rf /tmp/oc && mkdir -p /tmp/oc && unzip -q "$ZIP" -d /tmp/oc
    UDIR=$(find /tmp/oc -maxdepth 3 -type d -name upload | head -1)
    rm -rf "$LAB/data/opencart" && mkdir -p "$LAB/data/opencart"
    cp -a "$UDIR/." "$LAB/data/opencart/"
    (cd "$LAB/data/opencart" && mv config-dist.php config.php && mv admin/config-dist.php admin/config.php)
    chown -R www-data:www-data "$LAB/data/opencart"
    find "$LAB/data/opencart" -type d -exec chmod 755 {} +
    find "$LAB/data/opencart" -type f -exec chmod 644 {} +
    chmod 666 "$LAB/data/opencart/config.php" "$LAB/data/opencart/admin/config.php"
  else
    log "WARN: 无 opencart zip，跳过业务面部署"
  fi
fi
if [ -f "$LAB/data/opencart/install/cli_install.php" ]; then
  # shellcheck disable=SC1091
  source "$LAB/etc/opencart-db.env"
  (cd "$LAB/data/opencart" && runuser -u www-data -- php8.1 install/cli_install.php install \
    --username admin --password 'LabAdmin#2026' --email admin@shop.soc.lab \
    --http_server http://shop.soc.lab:8081/ \
    --db_driver mysqli --db_hostname localhost --db_username opencart \
    --db_password "$SOC_OC_DBPASS" --db_database opencart --db_port 3306 --db_prefix oc_) \
    && log "OpenCart CLI 安装完成"
  chmod 644 "$LAB/data/opencart/config.php" "$LAB/data/opencart/admin/config.php"
  rm -rf "$LAB/data/opencart/install"
fi

# ---------- 7. lab sshd(2223) + 用户 ----------
log "7/7 lab sshd"
id labadmin >/dev/null 2>&1 || useradd -m -s /bin/bash labadmin
echo 'labadmin:LabPass#2026' | chpasswd   # 真实口令，不在 hydra 字典内
mkdir -p "$LAB/etc/ssh-hostkeys" /run/sshd
[ -f "$LAB/etc/ssh-hostkeys/ssh_host_ed25519_key" ] || ssh-keygen -q -t ed25519 -N '' -f "$LAB/etc/ssh-hostkeys/ssh_host_ed25519_key"

log "provision 完成 —— 下一步运行 start-all.sh"

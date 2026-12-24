#!/bin/bash
# Instala ou atualiza o Embondeiro. Pode ser repetido sem perder dados.
#   sudo ./instalar.sh --nome srv.exemplo.com [--ip 1.2.3.4]
# Use um servidor NOVO: este script configura nginx, BIND, Postfix, Dovecot e SFTP.
set -euo pipefail
umask 022
cd "$(dirname "$(readlink -f "$0")")"
erro() { echo "erro: $*" >&2; exit 1; }
NOME= IP=
while [ $# -gt 0 ]; do case $1 in
  --nome) NOME=${2:-}; shift 2;; --ip) IP=${2:-}; shift 2;; *) erro "opção desconhecida: $1";; esac; done
# O Go das distribuições é antigo demais. Usa-se o oficial numa pasta temporária, conferido pela soma SHA-256.
compilar() (
  export CGO_ENABLED=0
  if [ "$(go env GOVERSION 2>/dev/null | sed 's/go1\.\([0-9]*\).*/\1/')" -ge 26 ] 2>/dev/null; then GO=go; else
    case $(dpkg --print-architecture) in
      amd64) A=amd64 SOMA=4759eb3a2fe575e774414e1d470f4ba6306dabcd41721064d788ef09836a1476;;
      arm64) A=arm64 SOMA=925e6c32e83fc4081e5728484cfb43feefb530e39d38ee355a9753dba7d0993e;;
      *) erro "compile o programa noutro computador e copie-o para ./embondeiro";;
    esac
    V=v0.0.1-go1.27.5.linux-$A; mkdir -p build
    T=$(mktemp -d "$PWD/build/go.XXXXXX") # /tmp pode ser noexec
    trap 'chmod -R u+w "$T"; rm -rf "$T"' EXIT
    curl -fsSL -o "$T/go.zip" "https://proxy.golang.org/golang.org/toolchain/@v/$V.zip"
    echo "$SOMA  $T/go.zip" | sha256sum -c --quiet || erro "o Go descarregado não confere"
    unzip -q "$T/go.zip" -d "$T"; GO=$T/golang.org/toolchain@$V/bin/go
    chmod -R +x "$T/golang.org/toolchain@$V/bin" "$T/golang.org/toolchain@$V/pkg/tool"
    export GOPATH=$T/p GOCACHE=$T/c GOTOOLCHAIN=local
  fi
  $GO build -trimpath -ldflags "-s -w" -o build/embondeiro ./cmd/embondeiro
)
[ "$(id -u)" = 0 ] || erro "execute com sudo"
. /etc/os-release
case "$ID:$VERSION_ID" in ubuntu:22.04|ubuntu:24.04|debian:12) ;; *) erro "sistema não suportado: $PRETTY_NAME (use Ubuntu 22.04/24.04 ou Debian 12)";; esac
NOVO=1; [ -f /etc/embondeiro/config.json ] && NOVO=
if [ -n "$NOVO" ]; then
  [[ $NOME =~ ^[a-z0-9-]+(\.[a-z0-9-]+){1,}$ ]] || erro "indique o nome do servidor: --nome srv.exemplo.com"
  [ -n "$IP" ] || IP=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
  [[ $IP =~ ^[0-9]+(\.[0-9]+){3}$ ]] || erro "não descobri o IP público; indique --ip"
fi

echo "== 1/5 Pacotes"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null
apt-get install -yq --no-install-recommends nginx mariadb-server php-fpm php-mysql php-curl php-gd php-mbstring php-xml php-zip php-intl \
  bind9 bind9-utils postfix dovecot-imapd dovecot-lmtpd certbot cron openssh-server curl ca-certificates unzip tar openssl >/dev/null

echo "== 2/5 Programa"
if [ -x ./embondeiro ]; then BIN=./embondeiro; else
  compilar; BIN=build/embondeiro
fi
install -m 0755 "$BIN" /usr/local/bin/embondeiro.novo && mv /usr/local/bin/embondeiro.novo /usr/local/bin/embondeiro

echo "== 3/5 Utilizadores e pastas"
getent group embclientes >/dev/null || groupadd --system embclientes
id embondeiro >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /var/lib/embondeiro/web --shell /usr/sbin/nologin embondeiro
install -d -m 0755 /etc/embondeiro /etc/embondeiro/mail /etc/embondeiro/skel /var/lib/embondeiro /var/lib/embondeiro/acme /etc/bind/embondeiro
install -d -m 0700 /etc/embondeiro/accounts /etc/embondeiro/certs
install -d -m 0700 -o embondeiro -g embondeiro /var/lib/embondeiro/web
install -d -m 0750 -g adm /var/log/embondeiro
[ -z "$NOVO" ] || printf '{"hostname":"%s","ip":"%s","listen":":2087"}\n' "$NOME" "$IP" > /etc/embondeiro/config.json
NOME=$(sed -n 's/.*"hostname":"\([^"]*\)".*/\1/p' /etc/embondeiro/config.json)

echo "== 4/5 Serviços"
CERT=/etc/embondeiro/mail/tls
if [ ! -e $CERT.key ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$NOME" -keyout $CERT.key -out $CERT.crt 2>/dev/null; chmod 600 $CERT.key
fi
cat > /etc/nginx/conf.d/00-embondeiro.conf <<X
# pedidos HTTPS para nomes desconhecidos não caem no site do primeiro cliente
server { listen 443 ssl default_server; ssl_certificate $CERT.crt; ssl_certificate_key $CERT.key; return 444; }
server_names_hash_bucket_size 128;
server_tokens off;
X
if [ ! -s /proc/net/if_inet6 ]; then # servidor sem IPv6
  sed -i 's/^\(\s*\)listen \[::\]/\1# sem IPv6: listen [::]/' /etc/nginx/sites-available/default
  printf 'listen = *\n' > /etc/dovecot/conf.d/98-embondeiro-ipv4.conf
  postconf -e inet_protocols=ipv4
fi
nginx -t 2>/dev/null || { nginx -t; exit 1; }

touch /etc/bind/embondeiro/zones.conf
grep -q embondeiro/zones.conf /etc/bind/named.conf.local || echo 'include "/etc/bind/embondeiro/zones.conf";' >> /etc/bind/named.conf.local
# só responde pelos seus domínios: nunca um resolvedor aberto
grep -q embondeiro /etc/bind/named.conf.options || sed -i 's|^options {|options {\n\t// embondeiro\n\tallow-recursion { localhost; };\n\tallow-transfer { none; };|' /etc/bind/named.conf.options
named-checkconf

for f in domains mailboxes aliases; do [ -e /etc/embondeiro/mail/$f ] || install -m 0644 /dev/null /etc/embondeiro/mail/$f; done
[ -e /etc/embondeiro/mail/passwd ] || install -m 0640 -g dovecot /dev/null /etc/embondeiro/mail/passwd
M=/etc/embondeiro/mail
postconf -e "myhostname=$NOME" "mydestination=localhost" "inet_interfaces=all" "mynetworks=127.0.0.0/8 [::1]/128" \
  "virtual_mailbox_domains=texthash:$M/domains" "virtual_mailbox_maps=texthash:$M/mailboxes" "virtual_alias_maps=texthash:$M/aliases" \
  "virtual_transport=lmtp:unix:private/dovecot-lmtp" "smtpd_sasl_type=dovecot" "smtpd_sasl_path=private/auth" \
  "smtpd_sender_login_maps=texthash:$M/mailboxes" "smtpd_tls_cert_file=$CERT.crt" "smtpd_tls_key_file=$CERT.key" \
  "smtpd_tls_security_level=may" "smtpd_tls_auth_only=yes" "smtpd_relay_restrictions=permit_mynetworks,permit_sasl_authenticated,reject_unauth_destination" \
  "message_size_limit=52428800" "mailbox_size_limit=0" "disable_vrfy_command=yes"
postconf -M submission/inet="submission inet n - y - - smtpd"
postconf -P submission/inet/smtpd_tls_security_level=encrypt submission/inet/smtpd_sasl_auth_enable=yes \
  submission/inet/smtpd_client_restrictions=permit_sasl_authenticated,reject submission/inet/smtpd_sender_restrictions=reject_sender_login_mismatch
# as contas Linux dos clientes não são caixas de correio
sed -i 's/^!include auth-system.conf.ext/#&/' /etc/dovecot/conf.d/10-auth.conf
cat > /etc/dovecot/conf.d/99-embondeiro.conf <<X
protocols = imap lmtp
mail_location = maildir:~/Maildir
auth_username_format = %Lu
ssl = required
ssl_cert = <$CERT.crt
ssl_key = <$CERT.key
passdb {
  driver = passwd-file
  args = scheme=BLF-CRYPT username_format=%Lu $M/passwd
}
userdb {
  driver = passwd-file
  args = username_format=%Lu $M/passwd
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0600
    user = postfix
    group = postfix
  }
}
X
doveconf >/dev/null

cat > /etc/ssh/sshd_config.d/50-embondeiro.conf <<'X'
# clientes: apenas SFTP, sem linha de comandos nem túneis
Match Group embclientes
  ForceCommand internal-sftp -d %d
  PasswordAuthentication yes
  AllowTcpForwarding no
  AllowStreamLocalForwarding no
  PermitTunnel no
  X11Forwarding no
Match all
X
mkdir -p /run/sshd; sshd -t
cat > /etc/logrotate.d/embondeiro <<'X'
/var/log/embondeiro/*.log {
  weekly
  rotate 8
  compress
  delaycompress
  missingok
  notifempty
  create 0640 www-data adm
  sharedscripts
  postrotate
    [ ! -s /run/nginx.pid ] || kill -USR1 "$(cat /run/nginx.pid)"
  endscript
}
X

echo "== 5/5 Arranque"
install -m 0644 packaging/embondeiro-agente.service packaging/embondeiro-web.service /etc/systemd/system/
if [ ! -s /var/lib/embondeiro/web/painel.db ]; then
  echo; echo "Guarde estes dados:"
  runuser -u embondeiro -- /usr/local/bin/embondeiro iniciar
else echo "Atualizado."; fi
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable -q nginx mariadb named postfix dovecot cron embondeiro-agente embondeiro-web
  systemctl restart nginx mariadb named postfix dovecot embondeiro-agente embondeiro-web
  systemctl reload-or-restart ssh
else
  echo "sem systemd: arranque os serviços manualmente"
fi
echo "Painel: https://$NOME:2087  (o navegador avisa sobre o certificado na primeira visita)"

#!/bin/bash
# =======================================================
# Instalador bare-metal LEGACY del Portal Central MiVPN / JOIF en Ubuntu ARM
# NOTA: En producción se recomienda usar Docker Compose (docker-compose.yml)
# detrás de Nginx local o Cloudflare Tunnel (cloudflared) con 0 puertos públicos.
# =======================================================
set -euo pipefail

APP_USER="joifportal"
APP_DIR="/opt/mivpn-portal"
DATA_DIR="/var/lib/joif-portal"
ZIP_PATH="${ZIP_PATH:-/root/central-portal.zip}"
ZIP_SHA256="${ZIP_SHA256:-}"

if [ "$(id -u)" -ne 0 ]; then
    echo "✖ Ejecuta este instalador como root." >&2
    exit 1
fi

echo "[1/5] Instalando paquetes del sistema en ARM..."
apt-get update -y
apt-get install -y curl wget unzip nodejs npm

echo "[2/5] Creando usuario sin privilegios y directorios aislados..."
id -u "$APP_USER" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$APP_USER"
mkdir -p "$APP_DIR" "$DATA_DIR"
chown -R "$APP_USER:$APP_USER" "$DATA_DIR"
chmod 750 "$DATA_DIR"

echo "[3/5] Verificando y extrayendo paquete en ${APP_DIR}..."
if [ -f "$ZIP_PATH" ]; then
    if [ -n "$ZIP_SHA256" ]; then
        echo "${ZIP_SHA256}  ${ZIP_PATH}" | sha256sum -c -
    else
        echo "⚠ Advertencia: ZIP_SHA256 no definido; se recomienda verificar integridad antes de desplegar."
    fi
    # Excluir bases SQLite locales, .env y tests al extraer
    unzip -o "$ZIP_PATH" -d "$APP_DIR" -x "*.sqlite*" ".env*" "data/*" "*.test.js"
fi

cd "$APP_DIR"
echo "[4/5] Instalando dependencias de Node.js..."
if [ -f package-lock.json ]; then
    npm ci --omit=dev --no-audit
else
    npm install --omit=dev --no-audit
fi
chown -R root:"$APP_USER" "$APP_DIR"
chmod -R g+rX,o-rwx "$APP_DIR"

ENV_FILE="/etc/joif-portal.env"
if [ ! -f "$ENV_FILE" ]; then
    cat << 'EOF' > "$ENV_FILE"
NODE_ENV=production
PORT=3000
BIND_HOST=127.0.0.1
DATA_PATH=/var/lib/joif-portal/portal.sqlite
TRUST_PROXY=true
TRUSTED_PROXY_CIDRS=127.0.0.1,::1
# Configurar obligatoriamente antes de exponer:
# ADMIN_PASSWORD=
# JWT_SECRET=
# CF_ACCESS_TEAM_DOMAIN=
# CF_ACCESS_AUD=
# REQUIRE_CF_ACCESS=true
EOF
    chown root:"$APP_USER" "$ENV_FILE"
    chmod 640 "$ENV_FILE"
fi

echo "[5/5] Configurando servicio Systemd sin privilegios (loopback únicamente)..."
cat << EOF > /etc/systemd/system/mivpn-portal.service
[Unit]
Description=MiVPN Central Multi-Server Portal
After=network.target

[Service]
Type=simple
User=${APP_USER}
Group=${APP_USER}
WorkingDirectory=${APP_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=/usr/bin/node server.js
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable mivpn-portal
systemctl restart mivpn-portal

echo "=========================================================="
echo "✅ Portal Central configurado en http://127.0.0.1:3000 (solo loopback)."
echo "⚠ Edita ${ENV_FILE} para definir ADMIN_PASSWORD, JWT_SECRET y CF_ACCESS_*,"
echo "  y expón el servicio únicamente mediante Nginx TLS o Cloudflare Tunnel."
echo "=========================================================="

#!/usr/bin/env bash
set -euo pipefail

echo "=== EggScan installer ==="

# ------------------------------------------------------------------------------
# 1. Basic checks
# ------------------------------------------------------------------------------

if [ "${EUID}" -ne 0 ]; then
  echo "ERROR: This script must be run as root (use: sudo ./install_eggscan.sh)"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INSTALL_DIR="/opt/eggscan"
VENV_DIR="$INSTALL_DIR/venv"
APP_USER="eggscan"
APP_GROUP="eggscan"

SYSTEMD_UNIT_DIR="/etc/systemd/system"
WEB_SERVICE_FILE="$SYSTEMD_UNIT_DIR/eggscan-web.service"
SCAN_SERVICE_FILE="$SYSTEMD_UNIT_DIR/eggscan-scan.service"
UPDATE_SERVICE_FILE="$SYSTEMD_UNIT_DIR/eggscan-update.service"
UPDATER_SCRIPT_FILE="/usr/local/sbin/eggscan-update"
UPDATE_SUDOERS_FILE="/etc/sudoers.d/eggscan-update"
UPDATE_SERVICE_NAME="eggscan-update.service"
OLD_SERVICE_FILE="$SYSTEMD_UNIT_DIR/eggscan.service"
LEGACY_SYSTEMD_UNIT_DIRS=(
  /lib/systemd/system
  /usr/lib/systemd/system
)

DB_PATH="$INSTALL_DIR/eggscan.db"
SECRET_PATH="$INSTALL_DIR/secret_key.txt"
APP_MAIN="$INSTALL_DIR/eggscan.py"
UPDATER_SOURCE="$SCRIPT_DIR/scripts/eggscan-update"
UPDATER_SERVICE_SOURCE="$SCRIPT_DIR/systemd/eggscan-update.service"

APP_FILES=(eggscan.py eggscan_backup.py requirements.txt version.json install_eggscan.sh)
DOC_FILES=(CHANGELOG.md README.md LICENSE)
APP_TREES=(templates static scripts systemd)

unsafe_path() {
  echo "ERROR: Unexpected type, link or owner at $1. Check the installation before continuing." >&2
  exit 1
}

check_file() {
  local path="$1"
  [ ! -L "$path" ] || unsafe_path "$path"
  if [ -e "$path" ]; then
    [ -f "$path" ] && [ "$(stat -c %h -- "$path")" = 1 ] || unsafe_path "$path"
  fi
}

check_tree() {
  local path="$1" unexpected
  [ ! -L "$path" ] || unsafe_path "$path"
  if [ -e "$path" ]; then
    [ -d "$path" ] || unsafe_path "$path"
    unexpected="$(find "$path" ! -type d \( ! -type f -o -links +1 \) -print -quit)"
    [ -z "$unexpected" ] || unsafe_path "$unexpected"
  fi
}

check_paths() {
  local item path owner
  if [ "$SCRIPT_DIR" -ef "$INSTALL_DIR" ]; then
    echo "ERROR: Run the installer from a separate source directory." >&2
    exit 1
  fi
  for path in "$INSTALL_DIR" "$VENV_DIR"; do
    [ ! -L "$path" ] || unsafe_path "$path"
    if [ -e "$path" ]; then
      [ -d "$path" ] && [ "$(stat -c %u "$path")" = 0 ] || unsafe_path "$path"
    fi
  done
  for item in "${APP_FILES[@]}" templates static; do
    [ -e "$SCRIPT_DIR/$item" ] || { echo "ERROR: Missing $item in the release." >&2; exit 1; }
  done
  for item in "${APP_FILES[@]}" "${DOC_FILES[@]}"; do
    check_file "$SCRIPT_DIR/$item"
    check_file "$INSTALL_DIR/$item"
    if [ -e "$INSTALL_DIR/$item" ]; then
      [ "$(stat -c %u "$INSTALL_DIR/$item")" = 0 ] || unsafe_path "$INSTALL_DIR/$item"
    fi
  done
  for item in "${APP_TREES[@]}"; do
    check_tree "$SCRIPT_DIR/$item"
    check_tree "$INSTALL_DIR/$item"
    if [ -d "$INSTALL_DIR/$item" ]; then
      [ "$(stat -c %u "$INSTALL_DIR/$item")" = 0 ] || unsafe_path "$INSTALL_DIR/$item"
    fi
  done
  check_file "$SCRIPT_DIR/secret_key.txt"
  for path in "$SECRET_PATH" "$DB_PATH" "$DB_PATH-wal" "$DB_PATH-shm" "$DB_PATH-journal"; do
    check_file "$path"
    if [ -e "$path" ]; then
      owner="$(stat -c %U "$path")"
      [ "$owner" = root ] || [ "$owner" = "$APP_USER" ] || unsafe_path "$path"
    fi
  done
}

PACKAGE_MANAGER=""
OS_ID="unknown"
OS_ID_LIKE=""
OS_PRETTY_NAME="Unknown Linux"

APT_PACKAGES=(
  python3
  python3-pip
  python3-venv
  nmap
  iproute2
  sqlite3
  rsync
  psmisc
  sudo
  iputils-ping
  ca-certificates
)

DNF_PACKAGES=(
  python3
  python3-pip
  nmap
  iproute
  sqlite
  rsync
  psmisc
  sudo
  iputils
  ca-certificates
  shadow-utils
  util-linux
  coreutils
  findutils
  glibc-common
)

IS_UPGRADE=0
if [ -f "$DB_PATH" ] || [ -f "$SECRET_PATH" ] || [ -f "$APP_MAIN" ]; then
  IS_UPGRADE=1
fi

echo "Installing from directory: $SCRIPT_DIR"
echo "Install directory: $INSTALL_DIR"
echo "Virtualenv: $VENV_DIR"
echo "Web service user: $APP_USER"
echo "Web service file: $WEB_SERVICE_FILE"
echo "Scan service file: $SCAN_SERVICE_FILE"
echo "Update service file: $UPDATE_SERVICE_FILE"
echo "Updater script: $UPDATER_SCRIPT_FILE"
echo "Updater sudoers file: $UPDATE_SUDOERS_FILE"
echo

check_dpkg_lock() {
  echo "Checking if apt/dpkg is busy (locks on dpkg + apt lists)..."
  while \
    fuser /var/lib/dpkg/lock >/dev/null 2>&1 || \
    fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 || \
    fuser /var/lib/apt/lists/lock >/dev/null 2>&1; do
    echo "  dpkg/apt is locked by another process. Waiting 5 seconds..."
    sleep 5
  done
  echo "dpkg/apt is free, continuing."
}

need_cmd() {
  local c="$1"
  if ! command -v "$c" >/dev/null 2>&1; then
    echo "ERROR: Required command not found: $c"
    exit 1
  fi
}

remove_legacy_unit_copies() {
  local unit_name="$1"
  local legacy_dir
  local legacy_path

  for legacy_dir in "${LEGACY_SYSTEMD_UNIT_DIRS[@]}"; do
    legacy_path="$legacy_dir/$unit_name"
    if [ -e "$legacy_path" ] || [ -L "$legacy_path" ]; then
      echo "Removing superseded unit file: $legacy_path"
      rm -f "$legacy_path"
    fi
  done
}

detect_platform() {
  if [ -r /etc/os-release ]; then
    local os_release_values
    os_release_values="$(
      set +u
      . /etc/os-release
      printf '%s|%s|%s' \
        "${ID:-unknown}" \
        "${ID_LIKE:-}" \
        "${PRETTY_NAME:-${ID:-Unknown Linux}}"
    )"
    IFS='|' read -r OS_ID OS_ID_LIKE OS_PRETTY_NAME <<< "$os_release_values"
  fi

  local os_family=" $OS_ID $OS_ID_LIKE "
  case "$os_family" in
    *" debian "*|*" ubuntu "*)
      PACKAGE_MANAGER="apt"
      ;;
    *" fedora "*|*" rhel "*|*" centos "*)
      PACKAGE_MANAGER="dnf"
      ;;
    *)
      if command -v apt-get >/dev/null 2>&1; then
        PACKAGE_MANAGER="apt"
      elif command -v dnf >/dev/null 2>&1; then
        PACKAGE_MANAGER="dnf"
      else
        echo "ERROR: Unsupported Linux distribution: $OS_PRETTY_NAME"
        echo "       EggScan requires apt-get or dnf."
        exit 1
      fi
      ;;
  esac

  if [ "$PACKAGE_MANAGER" = "apt" ]; then
    need_cmd apt-get
  else
    need_cmd dnf
  fi

  need_cmd systemctl
  if [ ! -d /run/systemd/system ]; then
    echo "ERROR: EggScan requires systemd to be running."
    exit 1
  fi

  echo "Detected operating system: $OS_PRETTY_NAME"
  echo "Package manager: $PACKAGE_MANAGER"
}

install_system_packages() {
  case "$PACKAGE_MANAGER" in
    apt)
      echo "Updating package index with apt-get..."
      check_dpkg_lock
      apt-get update -y

      echo "Installing system packages with apt-get (${APT_PACKAGES[*]})..."
      check_dpkg_lock
      apt-get install -y "${APT_PACKAGES[@]}"
      ;;
    dnf)
      echo "Refreshing package metadata with dnf..."
      dnf -y makecache --refresh

      echo "Installing system packages with dnf (${DNF_PACKAGES[*]})..."
      dnf -y install "${DNF_PACKAGES[@]}"
      ;;
    *)
      echo "ERROR: Internal installer error: no package manager selected."
      exit 1
      ;;
  esac
}

check_python_version() {
  "${1:-python3}" - <<'PY'
import sys

minimum = (3, 10)
current = sys.version_info[:3]
version = ".".join(str(part) for part in current)

if current < minimum:
    print(f"ERROR: EggScan requires Python 3.10 or newer; found Python {version}.", file=sys.stderr)
    raise SystemExit(1)

print(f"Python version OK: {version}")
PY
}

ensure_app_user() {
  echo "Ensuring dedicated system user/group exists: $APP_USER"
  local nologin_shell="/usr/sbin/nologin"
  if [ ! -x "$nologin_shell" ]; then
    nologin_shell="/bin/false"
  fi

  if ! getent group "$APP_GROUP" >/dev/null 2>&1; then
    groupadd --system "$APP_GROUP"
  fi

  if ! id -u "$APP_USER" >/dev/null 2>&1; then
    useradd \
      --system \
      --no-create-home \
      --home-dir "$INSTALL_DIR" \
      --shell "$nologin_shell" \
      --gid "$APP_GROUP" \
      "$APP_USER"
  fi
}

set_app_permissions() {
  echo "Setting EggScan file permissions..."

  chown root:"$APP_GROUP" "$INSTALL_DIR"
  chmod 1775 "$INSTALL_DIR"

  if [ -f "$APP_MAIN" ]; then
    chown root:root "$APP_MAIN"
    chmod 755 "$APP_MAIN"
  fi

  for p in "$INSTALL_DIR/version.json" "$INSTALL_DIR/CHANGELOG.md" "$INSTALL_DIR/README.md" "$INSTALL_DIR/LICENSE" "$INSTALL_DIR/requirements.txt" "$INSTALL_DIR/install_eggscan.sh"; do
    if [ -e "$p" ]; then
      chown root:root "$p"
      if [ "$(basename "$p")" = "install_eggscan.sh" ]; then
        chmod 755 "$p" || true
      else
        chmod 644 "$p" || true
      fi
    fi
  done

  for d in "$INSTALL_DIR/templates" "$INSTALL_DIR/static" "$INSTALL_DIR/scripts" "$INSTALL_DIR/systemd"; do
    if [ -d "$d" ]; then
      chown -R root:root "$d"
      find "$d" -type d -exec chmod 755 {} \;
      find "$d" -type f -exec chmod 644 {} \;
    fi
  done

  if [ -f "$INSTALL_DIR/scripts/eggscan-update" ]; then
    chmod 755 "$INSTALL_DIR/scripts/eggscan-update" || true
  fi

  if [ -d "$VENV_DIR" ]; then
    chown -R root:root "$VENV_DIR"
    chmod -R a+rX "$VENV_DIR"
  fi

  check_file "$SECRET_PATH"
  if [ -f "$SECRET_PATH" ]; then
    chown "$APP_USER:$APP_GROUP" "$SECRET_PATH"
    chmod 600 "$SECRET_PATH"
  fi

  for f in "$DB_PATH" "$DB_PATH-wal" "$DB_PATH-shm"; do
    check_file "$f"
    if [ -e "$f" ]; then
      chown "$APP_USER:$APP_GROUP" "$f"
      chmod 660 "$f" || true
    fi
  done
}

backup_installation() {
  local backup_dir item
  backup_dir="$(mktemp -d "$INSTALL_DIR/_backup_$(date +%Y%m%d_%H%M%S)_XXXXXX")"
  echo "Creating pre-upgrade backup in $backup_dir"
  if [ -f "$DB_PATH" ]; then
    # Use the system interpreter before touching the application virtualenv.
    if ! python3 -I "$SCRIPT_DIR/eggscan_backup.py" "$DB_PATH" "$backup_dir/eggscan.db"; then
      echo "ERROR: Could not create a verified database backup. Upgrade stopped before package changes." >&2
      echo "Check free disk space and database integrity. Do not restore from $backup_dir." >&2
      exit 1
    fi
  fi
  for item in secret_key.txt eggscan.py eggscan_backup.py version.json requirements.txt templates static; do
    if [ -e "$INSTALL_DIR/$item" ]; then
      if [ -d "$INSTALL_DIR/$item" ]; then
        cp -R --no-preserve=all -- "$INSTALL_DIR/$item" "$backup_dir/"
      else
        install -T -o root -g root -m 600 "$INSTALL_DIR/$item" "$backup_dir/$item"
      fi
    fi
  done
  chown -R root:root "$backup_dir"
  find "$backup_dir" -type d -exec chmod 700 {} \;
  find "$backup_dir" -type f -exec chmod 600 {} \;
  BACKUP_DIR="$backup_dir"
  echo "Pre-upgrade backup complete."
}

install_update_sudoers() {
  if ! command -v sudo >/dev/null 2>&1; then
    echo "NOTE: sudo not found - web-triggered updates will not be available."
    return
  fi

  if ! command -v systemctl >/dev/null 2>&1; then
    echo "NOTE: systemctl not found - web-triggered updates will not be available."
    return
  fi

  local systemctl_bin
  local sudoers_tmp
  systemctl_bin="$(command -v systemctl)"
  sudoers_tmp="$(mktemp)"

  {
    echo "# Allow EggScan web UI to queue only its updater service."
    echo "$APP_USER ALL=(root) NOPASSWD: $systemctl_bin --no-block start $UPDATE_SERVICE_NAME"
    if [ "$systemctl_bin" != "/usr/bin/systemctl" ] && [ -x "/usr/bin/systemctl" ]; then
      echo "$APP_USER ALL=(root) NOPASSWD: /usr/bin/systemctl --no-block start $UPDATE_SERVICE_NAME"
    fi
    if [ "$systemctl_bin" != "/bin/systemctl" ] && [ -x "/bin/systemctl" ]; then
      echo "$APP_USER ALL=(root) NOPASSWD: /bin/systemctl --no-block start $UPDATE_SERVICE_NAME"
    fi
  } > "$sudoers_tmp"

  chown root:root "$sudoers_tmp"
  chmod 440 "$sudoers_tmp"

  if command -v visudo >/dev/null 2>&1; then
    visudo -cf "$sudoers_tmp" >/dev/null
  fi

  install -D -o root -g root -m 440 "$sudoers_tmp" "$UPDATE_SUDOERS_FILE"
  rm -f "$sudoers_tmp"
}

# ------------------------------------------------------------------------------
# 2. Install system packages
# ------------------------------------------------------------------------------

detect_platform
check_paths
BACKUP_DIR=""
if [ "$IS_UPGRADE" -eq 1 ]; then
  need_cmd python3
  check_python_version
  backup_installation
fi
install_system_packages

need_cmd python3
need_cmd nmap
need_cmd ip
need_cmd ping
need_cmd rsync
need_cmd sqlite3
need_cmd fuser
need_cmd install
need_cmd sudo
need_cmd getent
need_cmd groupadd
need_cmd useradd
need_cmd find

check_python_version

echo
echo "System packages done."
echo

ensure_app_user
echo

# ------------------------------------------------------------------------------
# 3. Create install dir + virtualenv (upgrade-safe)
# ------------------------------------------------------------------------------

echo "Creating install directory and virtualenv..."
mkdir -p "$INSTALL_DIR"

if [ -d "$VENV_DIR" ]; then
  echo "Virtualenv already exists at $VENV_DIR"
else
  python3 -m venv "$VENV_DIR"
  echo "Created virtualenv at $VENV_DIR"
fi

PYTHON_BIN="$VENV_DIR/bin/python"
PIP_BIN="$VENV_DIR/bin/pip"

if [ ! -x "$PYTHON_BIN" ]; then
  echo "ERROR: $PYTHON_BIN not found or not executable."
  exit 1
fi

check_python_version "$PYTHON_BIN"

echo
echo "Upgrading Python installation tools inside the virtualenv..."
"$PYTHON_BIN" -m pip install --upgrade 'pip>=26.2' 'setuptools>=84.1.0'

# ------------------------------------------------------------------------------
# 4. Install Python dependencies
# ------------------------------------------------------------------------------

echo
echo "Installing Python packages from requirements.txt inside venv..."
"$PIP_BIN" install --only-binary=sqlean.py --upgrade --upgrade-strategy eager -r "$SCRIPT_DIR/requirements.txt"
"$PYTHON_BIN" -m pip check

echo
echo "Verifying that Python dependencies can be imported from the venv..."
"$PYTHON_BIN" - << 'EOF'
import flask
import flask_sqlalchemy
import flask_login
import flask_bcrypt
import nmap
import apprise
import platform
if platform.machine() in ("x86_64", "aarch64", "arm64"):
    import sqlean
    if sqlean.sqlite_version_info < (3, 51, 3):
        raise SystemExit("ERROR: bundled SQLite lacks the WAL-reset fix")
    print(" Bundled SQLite:", sqlean.sqlite_version)
print(" Python dependencies inside venv look OK.")
EOF

# ------------------------------------------------------------------------------
# 5. Copy application files (upgrade-safe)
#    - keeps eggscan.db + secret_key.txt + venv
# ------------------------------------------------------------------------------

echo
echo "Copying application files to $INSTALL_DIR (upgrade-safe)..."

check_paths
for item in "${APP_FILES[@]}" "${DOC_FILES[@]}"; do
  if [ -f "$SCRIPT_DIR/$item" ]; then
    mode=644
    if [ "$item" = install_eggscan.sh ] || [ "$item" = eggscan.py ]; then
      mode=755
    fi
    install -T -o root -g root -m "$mode" "$SCRIPT_DIR/$item" "$INSTALL_DIR/$item"
  fi
done

for item in "${APP_TREES[@]}"; do
  if [ -d "$SCRIPT_DIR/$item" ]; then
    install -d -o root -g root -m 755 "$INSTALL_DIR/$item"
    rsync -r --delete --chown=root:root --chmod=D755,F644 "$SCRIPT_DIR/$item/" "$INSTALL_DIR/$item/"
  fi
done

if [ -f "$SCRIPT_DIR/secret_key.txt" ] && [ ! -e "$SECRET_PATH" ]; then
  install -T -o "$APP_USER" -g "$APP_GROUP" -m 600 "$SCRIPT_DIR/secret_key.txt" "$SECRET_PATH"
fi

echo "Application files copied."
echo

# ------------------------------------------------------------------------------
# 6. Database schema bootstrap
# ------------------------------------------------------------------------------

set_app_permissions

echo "Bootstrapping database schema as $APP_USER..."
(
  cd "$INSTALL_DIR"
  sudo -u "$APP_USER" -- env PYTHONUNBUFFERED=1 "$PYTHON_BIN" - <<'EOF'
import eggscan
print(" Database schema looks OK.")
EOF
)

set_app_permissions
echo

# ------------------------------------------------------------------------------
# 7. Create/Update systemd units (web + scan worker)
#    - Migrates from old eggscan.service if it exists
# ------------------------------------------------------------------------------

echo "Creating systemd units:"
echo "  Web:  $WEB_SERVICE_FILE"
echo "  Scan: $SCAN_SERVICE_FILE"
echo "  Update: $UPDATE_SERVICE_FILE (manual oneshot, not enabled)"
echo

install -d -o root -g root -m 755 "$SYSTEMD_UNIT_DIR"

old_unit_exists=0
if systemctl list-unit-files eggscan.service >/dev/null 2>&1; then
  old_unit_exists=1
fi

if [ "$old_unit_exists" -eq 1 ]; then
  echo "Old eggscan.service detected -> stopping/disabling to avoid duplicate instances..."
  systemctl stop eggscan.service 2>/dev/null || true
  systemctl disable eggscan.service 2>/dev/null || true
  systemctl mask eggscan.service 2>/dev/null || true
fi

if [ -e "$OLD_SERVICE_FILE" ] || [ -L "$OLD_SERVICE_FILE" ]; then
  echo "Removing old unit file: $OLD_SERVICE_FILE"
  rm -f "$OLD_SERVICE_FILE"
fi
remove_legacy_unit_copies "eggscan.service"

cat > "$WEB_SERVICE_FILE" <<EOF
[Unit]
Description=EggScan - Web UI (Gunicorn)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$APP_USER
Group=$APP_GROUP
WorkingDirectory=$INSTALL_DIR
Environment="PYTHONUNBUFFERED=1"
ExecStart=$VENV_DIR/bin/gunicorn -w 2 --threads 2 -b 0.0.0.0:5000 --access-logfile - --error-logfile - eggscan:app
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

chmod 644 "$WEB_SERVICE_FILE"

cat > "$SCAN_SERVICE_FILE" <<EOF
[Unit]
Description=EggScan - Scan Worker (single instance)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$APP_USER
Group=$APP_GROUP
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
NoNewPrivileges=false
WorkingDirectory=$INSTALL_DIR
Environment="PYTHONUNBUFFERED=1"
ExecStart=$PYTHON_BIN $INSTALL_DIR/eggscan.py scan-worker
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

chmod 644 "$SCAN_SERVICE_FILE"

if [ -f "$UPDATER_SOURCE" ]; then
  echo "Installing updater script: $UPDATER_SCRIPT_FILE"
  install -D -o root -g root -m 755 "$UPDATER_SOURCE" "$UPDATER_SCRIPT_FILE"

  echo "Creating updater systemd unit: $UPDATE_SERVICE_FILE"
  if [ -f "$UPDATER_SERVICE_SOURCE" ]; then
    install -D -o root -g root -m 644 "$UPDATER_SERVICE_SOURCE" "$UPDATE_SERVICE_FILE"
  else
    cat > "$UPDATE_SERVICE_FILE" <<EOF
[Unit]
Description=EggScan - Update from latest GitHub release
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=root
Group=root
Environment="PYTHONUNBUFFERED=1"
ExecStart=$UPDATER_SCRIPT_FILE
TimeoutStartSec=30min
EOF
    chmod 644 "$UPDATE_SERVICE_FILE"
  fi
  echo "Creating restricted updater sudoers rule: $UPDATE_SUDOERS_FILE"
  install_update_sudoers
  echo "Updater service is installed but not enabled at boot."
else
  echo "NOTE: updater script not found at $UPDATER_SOURCE - updater service not installed."
fi

systemctl daemon-reload

echo "Resetting service enablement to the managed unit files..."
systemctl reenable eggscan-web.service eggscan-scan.service

remove_legacy_unit_copies "eggscan-web.service"
remove_legacy_unit_copies "eggscan-scan.service"
if [ -f "$UPDATE_SERVICE_FILE" ]; then
  remove_legacy_unit_copies "eggscan-update.service"
fi
systemctl daemon-reload

echo "Restarting services..."
systemctl restart eggscan-scan.service || systemctl start eggscan-scan.service
systemctl restart eggscan-web.service || systemctl start eggscan-web.service

echo
echo "=== Status for eggscan-web.service ==="
systemctl status eggscan-web.service --no-pager || true

echo
echo "=== Status for eggscan-scan.service ==="
systemctl status eggscan-scan.service --no-pager || true

echo
echo "Checking that EggScan is ready..."
"$PYTHON_BIN" -I - <<'PY'
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
import subprocess
import time

version = json.loads(Path("/opt/eggscan/version.json").read_text())["version"]
services = ("eggscan-web.service", "eggscan-scan.service")
for attempt in range(30):
    connection = HTTPConnection("127.0.0.1", 5000, timeout=2)
    try:
        # A fresh installation redirects from login to the setup page.
        connection.request("GET", "/login")
        response = connection.getresponse()
        if response.status == 302 and response.getheader("Location") == "/setup":
            response.read()
            connection.request("GET", "/setup")
            response = connection.getresponse()
        if response.status == 200 and f"v{version}".encode() in response.read():
            if all(subprocess.run(["systemctl", "is-active", "--quiet", name]).returncode == 0
                   for name in services):
                break
    except (OSError, HTTPException):
        pass
    finally:
        connection.close()
    time.sleep(1)
else:
    raise SystemExit("ERROR: EggScan did not become ready. Check the web and scan service logs.")
PY
echo " EggScan installation finished."
echo " Open the web UI on port 5000 of this machine."
echo " Virtualenv: $VENV_DIR"

if [ "$IS_UPGRADE" -eq 1 ]; then
  echo " Upgrade detected."
  echo " DB kept at: $DB_PATH (never overwritten)"
  echo " Secret key kept at: $SECRET_PATH (never overwritten)"
  if [ -n "$BACKUP_DIR" ]; then
    echo " Backups stored in: $BACKUP_DIR"
  fi
else
  echo " Fresh install detected."
  echo " DB path: $DB_PATH"
  echo " Secret key path: $SECRET_PATH"
fi

#!/usr/bin/env bash
# Установка на VPS одной командой (после push в main):
#
#   curl -fsSL https://raw.githubusercontent.com/Top3rCORE/TorrentBlocker/main/install.sh | sudo bash -s -- https://github.com/Top3rCORE/TorrentBlocker.git
#
# Если ветка не main — замените main в URL.
#
# Альтернатива (Go уже установлен):
#   go install github.com/Top3rCORE/TorrentBlocker@latest

set -euo pipefail

REPO_URL="${1:-}"
if [[ -z "${REPO_URL}" ]]; then
	echo "Укажите URL git-репозитория:" >&2
	echo "  sudo bash install.sh https://github.com/USER/REPO.git" >&2
	echo "  curl .../install.sh | sudo bash -s -- https://github.com/USER/REPO.git" >&2
	exit 1
fi

INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
NAME="${BINARY_NAME:-torrent-blocker}"

need_cmd() { command -v "$1" >/dev/null 2>&1; }

if ! need_cmd go; then
	if need_cmd apt-get; then
		export DEBIAN_FRONTEND=noninteractive
		apt-get update -y
		apt-get install -y golang-go git
	elif need_cmd dnf; then
		dnf install -y golang git
	elif need_cmd yum; then
		yum install -y golang git
	elif need_cmd apk; then
		apk add go git
	else
		echo "Установите Go 1.21+ и git, затем повторите." >&2
		exit 1
	fi
fi

if ! need_cmd git; then
	echo "Нужен git." >&2
	exit 1
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
git clone --depth 1 "$REPO_URL" "$TMP/src"
cd "$TMP/src"
go build -trimpath -ldflags="-s -w" -o "$NAME" .
install -m 0755 "$NAME" "$INSTALL_DIR/$NAME"
echo "Бинарник: $INSTALL_DIR/$NAME"

BIN_PATH="$INSTALL_DIR/$NAME"
if command -v systemctl >/dev/null 2>&1; then
	if [[ -f torrent-blocker.service ]]; then
		sed "s|__BINARY__|$BIN_PATH|g" torrent-blocker.service >/etc/systemd/system/torrent-blocker.service
		if [[ ! -f /etc/default/torrent-blocker ]]; then
			install -m 0644 torrent-blocker.default /etc/default/torrent-blocker
			echo "Создан /etc/default/torrent-blocker (при необходимости поправьте LOG_FILE и TAG)"
		else
			echo "Оставлен существующий /etc/default/torrent-blocker"
		fi
		systemctl daemon-reload
		systemctl enable torrent-blocker.service
		systemctl restart torrent-blocker.service
		echo "Сервис torrent-blocker включён (автозапуск при загрузке) и запущен."
		systemctl --no-pager -l status torrent-blocker.service || true
	else
		echo "В репозитории нет torrent-blocker.service — systemd не настроен." >&2
	fi
else
	echo "systemctl не найден — сервис не установлен. Запускайте вручную: $BIN_PATH ..." >&2
fi

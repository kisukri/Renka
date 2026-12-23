#!/bin/sh
# Renka を Docker で起動するための初期設定と更新を行う。
# リポジトリのルートで実行: sudo sh deploy/docker-setup.sh
set -eu

cd "$(dirname "$0")/.."

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
fail() { printf '\n\033[31mエラー: %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "root 権限で実行してください: sudo sh deploy/docker-setup.sh"
command -v docker >/dev/null 2>&1 || fail "docker が見つかりません。Docker をインストールしてください。"
docker compose version >/dev/null 2>&1 || fail "docker compose が使えません。Docker Compose v2 を確認してください。"

# --- ドメインの設定 ---
if [ -f data/renka.conf ]; then
	say "data/renka.conf が見つかりました。既存の設定を使います。新しく作成するには、ファイルを削除して再実行してください。"
	DOMAIN=$(sed -n 's/^server_name *= *//p' data/renka.conf)
else
	say "Renka に使うドメインを入力してください（例: matrix.example.com）。"
	printf 'ドメイン: '
	read -r DOMAIN
	# 入力に https:// や末尾の / が含まれていても受け付ける。
	DOMAIN=$(printf '%s' "$DOMAIN" | sed -e 's|^[a-zA-Z]*://||' -e 's|/.*$||' -e 's/[[:space:]]//g')
	case "$DOMAIN" in
		"" | *[!A-Za-z0-9.:-]*) fail "ドメインの形式が正しくありません: '$DOMAIN'" ;;
	esac
	mkdir -p data
	sed -e "s|^server_name.*|server_name = $DOMAIN|" \
		-e "s|^public_base_url.*|public_base_url = https://$DOMAIN|" \
		-e "s|^listen.*|listen = 0.0.0.0:8008|" \
		-e "s|^database.*|database = /data/renka.db|" \
		-e "s|^media_dir.*|media_dir = /data/media|" \
		deploy/renka.conf.example > data/renka.conf
	say "data/renka.conf を作成しました（ドメイン: $DOMAIN）"
fi

# data の所有者をコンテナの実行ユーザー（UID 10001）に合わせる。
chown -R 10001:10001 data
chmod 750 data
chmod 640 data/renka.conf

# --- ビルドと起動 ---
port_busy() {
	if command -v ss >/dev/null 2>&1; then
		ss -ltnH 2>/dev/null | awk '{print $4}' | grep -q '[:.]8008$'
	elif command -v netstat >/dev/null 2>&1; then
		netstat -ltn 2>/dev/null | awk '{print $4}' | grep -q '[:.]8008$'
	elif command -v curl >/dev/null 2>&1; then
		curl -s -o /dev/null --max-time 2 http://127.0.0.1:8008/
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O /dev/null -T 2 http://127.0.0.1:8008/ 2>/dev/null || [ $? -eq 8 ]
	else
		return 1
	fi
}
docker compose stop >/dev/null 2>&1 || true
port_busy && fail "8008 番ポートは使用中です。systemd 版の Renka が起動していないか確認してください。systemd 版を停止して自動起動も無効にする場合は、次を実行します: sudo systemctl disable --now renka"
say "Docker イメージをビルドしてコンテナを起動します。初回は数分かかります。"
docker compose up -d --build

say "Renka の起動を確認しています…"
up() {
	if command -v curl >/dev/null 2>&1; then
		curl -sf http://127.0.0.1:8008/_matrix/client/versions >/dev/null 2>&1
	elif command -v wget >/dev/null 2>&1; then
		wget -qO- http://127.0.0.1:8008/_matrix/client/versions >/dev/null 2>&1
	else
		docker compose logs --since 1m renka 2>/dev/null | grep -q "listening on"
	fi
}
i=0
until up; do
	i=$((i + 1))
	if [ "$i" -ge 30 ]; then
		docker compose logs --tail 20 renka
		fail "Renka が起動しませんでした。上のログを確認してください。"
	fi
	sleep 1
done
say "Renka が起動しました（127.0.0.1:8008）。"

# --- 管理者アカウントの作成 ---
say "管理者のユーザー名を入力してください（半角の英小文字・数字、例: alice）。"
say "すでに管理者がいる場合は、何も入力せずに Enter キーを押してください。"
printf 'ユーザー名: '
read -r NAME
if [ -n "$NAME" ]; then
	until docker compose exec renka /renka adduser -config /data/renka.conf -u "$NAME" -admin; do
		say "もう一度入力してください（中止するには Ctrl-C）。"
	done
fi

cat <<EOF

$(printf '\033[1m')Renka のセットアップが完了しました。$(printf '\033[0m')

次に HTTPS を設定します。Caddy を使う場合は、以下の注意事項を確認してから次の 2 行を実行してください。
注意：この 2 行は /etc/caddy/Caddyfile を上書きします。Caddy でほかのサイトも運用している場合は実行せず、
既存の設定ファイルに deploy/Caddyfile の内容を追記してください。

  sed "s/matrix.example.com/$DOMAIN/g" deploy/Caddyfile | sudo tee /etc/caddy/Caddyfile >/dev/null
  sudo systemctl reload caddy

Caddy をまだ導入していない場合は、先にインストールしてください: https://caddyserver.com/docs/install
HTTPS の設定が済んだら、Element などのアプリでホームサーバーに https://$DOMAIN を指定してログインできます。
EOF

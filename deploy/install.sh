#!/bin/sh
# Linux に Renka をインストールし、systemd のサービスとして起動する。
# リポジトリのルートで実行: sudo sh deploy/install.sh
# 更新時は設定とデータを残し、実行ファイルだけを差し替える。
set -eu

cd "$(dirname "$0")/.."

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
fail() { printf '\n\033[31mエラー: %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "root 権限で実行してください: sudo sh deploy/install.sh"
command -v systemctl >/dev/null 2>&1 || fail "systemd が見つかりません。Docker 版（sudo sh deploy/docker-setup.sh）をご利用ください。"

# --- 実行ファイルの準備 ---
# sudo の実行時に PATH から外れることがあるため、/usr/local/go/bin も検索する。
GO=$(command -v go 2>/dev/null || true)
[ -n "$GO" ] || { [ -x /usr/local/go/bin/go ] && GO=/usr/local/go/bin/go; } || true
if [ -n "$GO" ]; then
	say "Renka をビルドしています（$("$GO" version)）"
	CGO_ENABLED=0 "$GO" build -trimpath -ldflags="-s -w" -o renka ./cmd/renka ||
		fail "Renka のビルドに失敗しました。Go 1.27 以上が必要です（https://go.dev/dl/）。"
elif [ -x ./renka ]; then
	say "Go が見つかりません。ビルド済みの ./renka を使用します。"
else
	fail "Go 1.27 以上が必要です（https://go.dev/dl/）。Go をインストールしない場合は、Docker 版（sudo sh deploy/docker-setup.sh）をご利用ください。"
fi
install -m 755 renka /usr/local/bin/renka

# --- 実行ユーザーとディレクトリの作成 ---
if ! id renka >/dev/null 2>&1; then
	NOLOGIN=$(command -v nologin 2>/dev/null || echo /usr/sbin/nologin)
	useradd -r -s "$NOLOGIN" renka
fi
mkdir -p /etc/renka /var/lib/renka
chown renka:renka /var/lib/renka
chmod 750 /var/lib/renka

# --- 設定ファイルの準備 ---
if [ -f /etc/renka/renka.conf ]; then
	say "/etc/renka/renka.conf が見つかりました。既存の設定を使います。"
	DOMAIN=$(sed -n 's/^server_name *= *//p' /etc/renka/renka.conf)
	NEW=no
else
	say "Renka に使うドメインを入力してください（例: matrix.example.com）。"
	printf 'ドメイン: '
	read -r DOMAIN
	DOMAIN=$(printf '%s' "$DOMAIN" | sed -e 's|^[a-zA-Z]*://||' -e 's|/.*$||' -e 's/[[:space:]]//g')
	case "$DOMAIN" in
		"" | *[!A-Za-z0-9.:-]*) fail "ドメインの形式が正しくありません: '$DOMAIN'" ;;
	esac
	sed -e "s|^server_name.*|server_name = $DOMAIN|" \
		-e "s|^public_base_url.*|public_base_url = https://$DOMAIN|" \
		deploy/renka.conf.example > /etc/renka/renka.conf
	chown root:renka /etc/renka/renka.conf
	chmod 640 /etc/renka/renka.conf
	say "/etc/renka/renka.conf を作成しました（ドメイン: $DOMAIN）"
	NEW=yes
fi

# --- サービスの起動 ---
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
systemctl stop renka 2>/dev/null || true
sleep 1
port_busy && fail "8008 番ポートは使用中です。Docker 版の Renka が起動していないか確認してください。ポートを使用中のプログラムを停止してから、もう一度実行してください。"
cp deploy/renka.service /etc/systemd/system/renka.service
systemctl daemon-reload
systemctl enable renka >/dev/null 2>&1
systemctl restart renka

say "Renka の起動を確認しています…"
up() {
	if command -v curl >/dev/null 2>&1; then
		curl -sf http://127.0.0.1:8008/_matrix/client/versions >/dev/null 2>&1
	elif command -v wget >/dev/null 2>&1; then
		wget -qO- http://127.0.0.1:8008/_matrix/client/versions >/dev/null 2>&1
	else
		systemctl is-active --quiet renka
	fi
}
i=0
until up; do
	i=$((i + 1))
	if [ "$i" -ge 30 ]; then
		journalctl -u renka -n 20 --no-pager || true
		fail "Renka が起動しませんでした。上のログを確認してください。"
	fi
	sleep 1
done
say "Renka が起動しました（127.0.0.1:8008）。"

# --- 管理者アカウントの作成 ---
if [ "$NEW" = yes ]; then
	say "管理者のユーザー名を入力してください（半角の英小文字・数字、例: alice）。"
	say "管理者をあとで作成する場合は、何も入力せずに Enter キーを押してください。"
	printf 'ユーザー名: '
	read -r NAME
	if [ -n "$NAME" ]; then
		until runuser -u renka -- /usr/local/bin/renka adduser -config /etc/renka/renka.conf -u "$NAME" -admin; do
			say "もう一度入力してください（中止するには Ctrl-C）。"
		done
	fi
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

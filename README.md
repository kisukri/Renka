# Renka

> Renka は Go で書かれた軽量な [Matrix](https://matrix.org) ホームサーバーです。
> 静的リンク済みの実行ファイル 1 つで動作し、データベースには SQLite を使います。

**日本語** · [English](README.en.md)

---

一人が詠んだ句に、次の人が句を付ける。そんなふうに言葉をつないでいく「連歌（れんが）」にちなんで、Renka と名付けました。

Element X、Element Classic、FluffyChat、Cinny などの Matrix クライアントが使えます。アプリを閉じていても、プッシュ通知を受け取れます。

フェデレーションを有効にすると、Synapse を含むほかの Matrix サーバーのユーザーとルームを共有できます。既定では無効です。

## インストール

まず、使用するドメインの DNS で、A レコードにこのサーバーの IP アドレスを設定してください。

**ドメインは運用開始後に変更しないでください。** ここで指定するドメインはユーザー ID の一部になります（例：`@alice:example.com`）。接続先に別のドメインを使う場合は、先に「ユーザー ID と接続先のドメインを分ける場合」を確認してください。

Docker と systemd のどちらかを選びます。初回は案内に従ってドメイン、管理者のユーザー名、パスワードを入力してください。

### A. Docker を使う（推奨）

Docker と Docker Compose v2（`docker compose`）が必要です。

```bash
git clone https://github.com/kisukri/Renka.git
cd Renka
sudo sh deploy/docker-setup.sh
```

更新・ログの確認・バックアップは `Renka` ディレクトリで行います。

- **更新** — `git pull && sudo sh deploy/docker-setup.sh`。管理者を追加しない場合は、ユーザー名を入力せずに Enter キーを押します。
- **ログ** — `sudo docker compose logs -f renka`
- **バックアップ** — `sudo docker compose stop` で停止し、`data/` をコピーしてから `sudo docker compose start` で再開します。

### B. Linux に直接インストールする（systemd）

systemd が必要です。スクリプトが Go を検出すると、ソースからビルドします（[Go 1.27.3 以上](https://go.dev/dl/)）。ビルドに失敗した場合は、その時点で処理を中止します。

まず、リポジトリを取得して `Renka` ディレクトリに移動します。

```bash
git clone https://github.com/kisukri/Renka.git
cd Renka
```

Go をインストールしていない場合は、ビルド済みの実行ファイルを使用できます。[Releases](https://github.com/kisukri/Renka/releases) から `renka-linux-amd64`（x86-64）または `renka-linux-arm64`（ARM64）をダウンロードし、現在のディレクトリに `renka` という名前で保存します。次に、`chmod +x renka` で実行権限を付けてください。

最後に、インストールスクリプトを実行します。

```bash
sudo sh deploy/install.sh
```

- **更新** — `Renka` ディレクトリで `git pull` を実行します。Go を使わない場合は `./renka` を新しい実行ファイルに差し替え、`chmod +x renka` を実行します。最後に `sudo sh deploy/install.sh` を再実行してください。
- **ログの確認**　`journalctl -u renka -f`
- **バックアップ** — `sudo systemctl stop renka` で停止し、`/etc/renka/` と `/var/lib/renka/` をコピーしてから `sudo systemctl start renka` で再開します。

<details>
<summary>パスワードを忘れたとき</summary>

サーバー管理者が次のコマンドを実行します。`ユーザー名` は対象のアカウントのユーザー名に置き換えてください。

```bash
# Docker（Renka ディレクトリで実行）
sudo docker compose exec renka /renka passwd -config /data/renka.conf -u ユーザー名
# systemd
sudo runuser -u renka -- renka passwd -config /etc/renka/renka.conf -u ユーザー名
```

画面の案内に従って新しいパスワードを 2 回入力してください。入力した文字は表示されません。再設定すると、そのユーザーはすべての端末からログアウトされます。

</details>

<details>
<summary>トラブルシューティング</summary>

| 症状・ログ | 原因と対処方法 |
|---|---|
| `public_base_url` のエラー | `public_base_url` は `https://` または `http://` で始めます。`server_name` に URL のスキームは付けません。 |
| `mkdir /var: read-only file system` | Docker では `database` と `media_dir` に `/data/...` 配下のパスを指定してください。 |
| `permission denied` | データの所有者を確認してください。Docker では UID/GID が `10001:10001`、systemd では `renka:renka` です。 |
| `8008 番ポートは使用中です` | Docker 版と systemd 版を同時に起動していないか確認してください。 |

設定ファイルの編集後に問題が起きた場合は、現在のファイル（Docker では `data/renka.conf`、systemd では `/etc/renka/renka.conf`）を別の場所に退避してから、インストールスクリプトを再実行してください。設定ファイルが新しく作成されます。`server_name` は元の値を使ってください。

</details>

## 設定

設定ファイルは Docker では `data/renka.conf`、systemd では `/etc/renka/renka.conf` です。`key = value` の形式で 1 行に 1 項目ずつ記述します。コメントは `#` で始まる独立した行に書いてください。設定と同じ行の末尾には書けません。

変更後は `sudo docker compose restart renka` または `sudo systemctl restart renka` で Renka を再起動してください。

<details>
<summary>設定項目</summary>

既定値は項目を省略したときの値です。インストール時に別の値が設定される場合は説明欄に記載しています。容量の単位は MiB です。

| 設定項目 | 既定値 | 説明 |
|---|---|---|
| `server_name` | 必須 | `https://` を付けずにドメインだけを指定します。ユーザー ID が `@name:domain` の形式になるため、**運用開始後は絶対に変更しないでください**。 |
| `public_base_url` | `https://` + `server_name` | アプリの接続先 URL。外部に公開する場合は HTTPS を使ってください。 |
| `listen` | `127.0.0.1:8008` | 待ち受けアドレス。Docker では `0.0.0.0:8008` ですが、`docker-compose.yml` ではホストの 127.0.0.1 にのみ公開します。 |
| `database` | `data/renka.db` | データベースファイルのパス。Docker では `/data/renka.db`、systemd では `/var/lib/renka/renka.db`。 |
| `media_dir` | `data/media` | アップロードしたファイルの保存先。Docker では `/data/media`、systemd では `/var/lib/renka/media`。 |
| `registration` | `false` | アプリからの新規登録を許可します。通常は無効のままにし、`renka adduser` でアカウントを作成することをおすすめします。 |
| `registration_token` | なし | 登録用トークン（8 バイト以上）。`registration = true` の場合のみ、設定したトークンの入力を求めます。 |
| `max_upload_mb` | `50` | ファイル 1 件の上限。プロキシ側の上限（Caddy の `max_size`、Nginx の `client_max_body_size`）も確認してください。 |
| `media_quota_mb` | `1024` | ユーザー 1 人あたりのアップロード総容量の上限。管理者は対象外です。`0` で無制限になります。 |
| `remote_media_cache_mb` | `1024` | ほかのサーバーから取得したファイルのキャッシュ容量。上限を超えると、最終使用日時が古い順に削除します。`0` で無制限。 |
| `default_room_version` | `12` | 新しく作るルームのバージョン（`10`、`11`、`12`）。バージョン 12 に未対応のサーバーとルームを共有する場合は `10` に設定してください。既存のルームのバージョンは変わりません。 |
| `push` | `true` | プッシュ通知を有効にします。`false` にすると、通知のための外部リクエストを一切送信しません。詳しくは「プッシュ通知」を参照してください。 |
| `federation` | `false` | ほかのサーバーとルームを共有します。 |
| `trusted_key_servers` | `matrix.org` | 相手のサーバーが応答しない場合に、署名鍵の確認に使うサーバー。複数ある場合はカンマで区切ります。空欄にすると、相手から直接取得した鍵だけを信頼します。 |
| `federation_address` | `public_base_url` のホストとポート | ほかのサーバーに案内する接続先。URL にポート指定がなければ `443`。 |
| `search_all_users` | `false` | 無効の場合、検索対象は自分、共通のルームがある人（招待中を含む）、公開ルームの参加者です。 |
| `memory_limit_mb` | `0` | Go のメモリ使用量の目安で、厳密な上限ではありません。`0` で指定を解除します。インストールスクリプトでは `64` に設定されます。 |
| `trust_proxy` | `false` | ローカルまたはプライベート IP からの接続では、`X-Forwarded-For` の末尾の IP をログイン回数の制限に使います。信頼できるプロキシの背後でのみ有効にしてください。インストールスクリプトでは `true` に設定されます。 |

</details>

## リバースプロキシと HTTPS

既定では、Renka は `127.0.0.1:8008` で HTTP リクエストを受け付けます。外部からの接続を HTTPS で受け付けるには、Caddy または Nginx で TLS を終端し、`/_matrix/*` と `/.well-known/matrix/*` へのリクエストを Renka に転送します。稼働状況ページを公開する場合は `/` も転送してください。

**Caddy** — [Caddy をインストール](https://caddyserver.com/docs/install)し、Renka 専用のサーバーであれば、スクリプトの最後に表示されるコマンドを実行します。**このコマンドは `/etc/caddy/Caddyfile` を上書きします。** ほかのサイトも運用している場合は、代わりに `deploy/Caddyfile` のドメインを置き換え、既存の設定に追記して Caddy を再読み込みします。

<details>
<summary>Nginx</summary>

設定例 `deploy/renka.nginx.conf.example` を使います。

1. `matrix.example.com` を使用するドメインに置き換えます。
2. `sudo certbot certonly --nginx -d your-domain` で証明書を取得します。
3. 設定ファイルを `/etc/nginx/sites-available/` に置き、`sites-enabled/` にシンボリックリンクを作成します。
4. `sudo nginx -t && sudo systemctl reload nginx` で設定を確認し、再読み込みします。

設定例には、アップロード用の `client_max_body_size`、`trust_proxy` で使う `X-Forwarded-For`、`/sync` のロングポーリングに合わせて長めに設定した `proxy_read_timeout`、`/` の稼働状況ページが含まれます。Nginx 1.25.1 未満では `http2 on;` を削除し、`listen 443 ssl http2;` を使ってください。

</details>

<details>
<summary>ユーザー ID と接続先のドメインを分ける場合</summary>

ユーザー ID を `@alice:example.com` にし、Renka を `matrix.example.com` で運用する場合は、インストール時に `example.com` を入力します。`server_name = example.com` はそのままにし、`public_base_url = https://matrix.example.com` に変更して Renka を再起動します。

この場合、スクリプトが表示する Caddy の設定コマンドは使わず、`matrix.example.com` から Renka に転送します。`example.com` 側で次の応答を返します。

- クライアント向けに `/.well-known/matrix/client` で `{"m.homeserver":{"base_url":"https://matrix.example.com"}}` を返します。
- フェデレーションを利用する場合は、サーバー向けに `/.well-known/matrix/server` で `{"m.server":"matrix.example.com:443"}` を返します。

Caddy では次のように設定します。

```
example.com {
	header /.well-known/matrix/* Access-Control-Allow-Origin *
	respond /.well-known/matrix/client `{"m.homeserver":{"base_url":"https://matrix.example.com"}}`
	respond /.well-known/matrix/server `{"m.server":"matrix.example.com:443"}`
}
```

</details>

ブラウザーでアクセスすると、サーバーが稼働中であることを示す短いテキストが表示されます。Renka には**チャット用の Web 画面はありません**。チャットには Element などの Matrix クライアントを使い、ホームサーバーに `https://your-domain` を指定してください。

## プッシュ通知

Renka は、アプリが指定したプッシュゲートウェイに、イベント ID、ルーム ID、未読件数、優先度、配信に必要な端末情報や通知設定を送ります。メッセージ本文と送信者 ID は通知に含めません。本文はアプリが Renka から直接取得します。未読件数のみを更新する場合、イベント ID とルーム ID は送信しません。

接続先のゲートウェイはアプリが指定します。安全のため、Renka はプライベートアドレスや内部ネットワークへの接続を拒否します。プッシュ通知を無効にするには、`push = false` を設定してください。

## 管理コマンド

Renka の稼働中は、コマンドラインと管理ルームのどちらからでも管理コマンドを実行できます。管理者アカウントを作成するには `renka adduser -admin`、既存のユーザーに管理者権限を付与するには `users make-admin` を使います。

- **コマンドライン**　ユーザー一覧を表示するには、systemd では `sudo runuser -u renka -- renka admin -config /etc/renka/renka.conf users list`、Docker では `sudo docker compose exec renka /renka admin -config /data/renka.conf users list` を実行します。
- **管理ルーム**　ボットの `@renka` から「Renka admin」に招待されます。参加後に `users list` や `!admin rooms list` を入力してください。ボットは現在の管理者の指示だけを受け付けます。

`renka adduser -admin` は、管理ソケットを通じて稼働中の Renka に招待を依頼します。停止中やソケットに接続できない場合もアカウントは作成され、次回の起動時に招待されます。

**管理ルームで発行したパスワードは、ルームの参加者全員に表示されます。** ボットは送信から 10 分後に該当する返信の内容を削除します。再起動しても期限は変わりません。停止中に期限を過ぎた返信は起動時に削除されます。

`help` で、次の操作に使えるコマンドを確認できます。

- アカウントの一覧表示、詳細の確認、作成、パスワードの再設定、ログアウト、無効化、管理者権限の付与・取り消し
- ルームの一覧表示、詳細の確認、閉鎖
- メディアの使用量の確認と削除
- サーバー統計の表示

## フェデレーション（実験的機能・既定では無効）

`federation = true` にすると、ほかの Matrix サーバーのユーザーとルームを共有できます。

`"m.federate": false` を指定して作成したルームと、フェデレーションを有効にする前に作成したルームは、このサーバー内でのみ利用できます。

接続先は `/.well-known/matrix/server` で案内します。通常は HTTPS の 443 番ポートをそのまま使えます。 接続先を変更するには `federation_address` を設定します。

ほかのサーバーのルームに参加する際、`send_join` の応答が 32 MiB を超えるか、`state` と `auth_chain` のイベントが合計 20,000 件を超えると参加できません。

フェデレーションを有効にすると、自分の管理下にないサーバーからもリクエストを受け付けます。必要がなければ無効のままにしてください。

## できること

- アカウントとプロフィール — ユーザー登録（登録用トークンは任意で設定可能）、ログイン、複数端末の利用、パスワード変更、アバターと表示名の設定、ユーザー検索
- ルーム — 1 対 1・グループ・公開ルームの作成、招待、参加、退出、キック、BAN、エイリアス、公開ルーム一覧、ほかのルームのメンバーに参加を限定する機能、ルームのアップグレード
- メッセージ — 送信、編集、リアクション、削除、スレッド、履歴のページ単位での取得、指定したイベントへの移動、既読通知、未読件数、入力中の表示
- 同期と互換性 — Element X 向けの **Sliding Sync**（ルーム一覧、購読、to-device・E2EE・既読通知・入力中通知・アカウントデータの各拡張機能）、従来の `r0` API パス
- エンドツーエンド暗号化 — 鍵のアップロードと照会、ワンタイム鍵の取得、クロス署名、to-device メッセージ、鍵のバックアップ
- メディアと通知 — ファイルや画像のアップロード、サムネイル生成、プッシュルール、**プッシュ通知**
- サーバー管理 — **管理コマンド**（CLI と管理ルーム）、ユーザーごとのアップロード総容量の制限
- **フェデレーション** — ほかのサーバーとのルーム共有（参加、招待、メッセージ、ルームの状態、履歴、入力中通知、既読通知、ステート解決、エンドツーエンド暗号化、画像・音声・動画）、プロフィールとエイリアスの照会

## 未対応の機能と制限

- オンライン状態（プレゼンス）の表示、ほかのサーバーの公開ルーム一覧の閲覧
- メッセージ検索（`/search`）、スペースの階層 API の利用、ノック（参加リクエスト）
- Web 管理画面向けの HTTP 管理 API（Synapse 互換）の利用
- 音声通話・ビデオ通話用の TURN サーバーの設定
- 履歴の閲覧範囲を `joined` と `invited` で区別すること。現在は、参加中なら過去のメッセージをすべて閲覧できます。退出後に届いたメッセージは閲覧できません。

---

## ライセンス

[MIT](LICENSE) — Copyright (c) 2026 Renka contributors.

本ソフトウェアは自由に使用、改変、再配布できます。現状のまま提供され、いかなる保証もありません。ライセンスの全文は [LICENSE](LICENSE) をご覧ください。

# Renka

> Go で書いた軽量な [Matrix](https://matrix.org) ホームサーバーです。
> 実行ファイル 1 つと SQLite ファイル 1 つだけ。待機中のメモリは 10〜25MB ほどで、小さな x86 / ARM の Linux マシンでも動きます。

**日本語** · [English](README.en.md)

---

連歌（れんが）では、誰かが詠んだ句に次の人が句を付け、それがまた次の人へと渡っていきます。
一人では書けない作品が、みんなの言葉のつながりから生まれます。Renka は、この連歌にちなんで名付けました。

Renka は Go で書いた Matrix ホームサーバーで、コード規模は約 14,500 行です。実行ファイル 1 つと SQLite の
データベースファイル 1 つで動き、待機中のメモリは 10〜25MB ほど。スペックの低い Linux サーバー（x86 / ARM）でも
無理なく動かせます。

Element（新しい Element X も、旧版の Element Classic も）・FluffyChat・Cinny など、一般的な Matrix
クライアントがそのまま使えます。アプリを閉じていてもプッシュ通知が届きます。Synapse などほかのサーバーとの
フェデレーションにも対応しており、既定ではオフになっています（後述）。

## Matrix のしくみ（ざっくり）

**1. 何もかも「部屋のイベント」**
個別チャットもグループも、Matrix ではどれも「部屋」です。部屋で起きることはすべて JSON のイベントとして
記録されます。メッセージなら `m.room.message`、部屋名の変更なら `m.room.name`、誰かが入ってきたら
`m.room.member`。どのイベントにも固有の `event_id`、送信者、時刻、内容があります。

**2. イベントは 2 種類**
- **メッセージイベント**：チャットやリアクションなど。タイムラインに積み重なっていくだけです。
- **ステートイベント**：`state_key` を持ち、部屋の「今の状態」を表します（部屋名、メンバー、誰がどの権限を
  持っているか）。同じ `(type, state_key)` なら新しいものが古いものを上書きします。各ステートの最新値を
  集めたものが、その部屋の現在の状態です。

**3. 権限はパワーレベルで決まる**
`m.room.power_levels` というステートイベントに、各メンバーのレベル（オーナーは 100、一般は 0）と、操作ごとに
必要なレベル（部屋名の変更は 50、キックは 50、権限の変更は 100 など）が書かれています。サーバーはイベントを
受け取るたびに、送信者が部屋にいるか、レベルが足りているかを確認します。自分より高い権限を人に与えることは
できません。

**4. クライアントは /sync で待ち受ける**
クライアントは `GET /sync?since=<前回のトークン>&timeout=30000` を呼び続けます。新しい変化があればすぐに
レスポンスが返り、何もなければ最大 30 秒待機します。レスポンスには新着メッセージ、メンバーの出入り、既読、
入力中、鍵の変化などと、次に使うトークン `next_batch` が含まれます。Renka はあらゆる変化に**全体で 1 本の
通し番号**を振っているため、トークン `s123` は「123 番まで受け取った」という意味になります。

**5. 端末間暗号化：サーバーはただの配達係**
暗号化はクライアント側（Olm / Megolm）で行います。サーバーがするのは、各端末の公開鍵を預かること
（`/keys/upload`、`/keys/query`）、ワンタイム鍵を渡すこと（`/keys/claim`）、端末どうしの暗号化された
「to-device」メッセージを中継すること（`/sendToDevice`）、そしてクライアントが暗号化した鍵のバックアップを
保管することだけ。サーバーが平文を見ることはありません。

**6. フェデレーション（既定ではオフ）**
Matrix が本当の意味で分散型なのは、フェデレーションがあるからです。各サーバーは自分のイベントに署名し、
部屋の状態を複数のサーバーで共有します。イベントは `prev_events` で有向非巡回グラフとしてつながり、
グラフが分岐したら「状態解決 v2」でまとめ直します。Matrix でいちばん複雑な部分であり、Synapse や tuwunel の
コードが大きくなる最大の理由でもあります。Renka はこれをひととおり実装しており、Synapse を含むほかの
サーバーと部屋を共有できます。状態解決の結果は Synapse 本体の実装と突き合わせて検証済みで、ほかのサーバーの
ユーザーとの端末間暗号化も使えます。

## コードの構成

```
cmd/renka/        起動するだけの main
internal/server/  サーバー本体（下の表）とそのテスト
deploy/           設定例、Docker・systemd・Caddy・Nginx 用のファイル、インストール用スクリプト
test/             API テスト（Python）、テスト用サーバーの設定、Synapse を使ったテストデータの作成
```

Go では 1 つのディレクトリが 1 つのパッケージになるため、サーバー本体は `internal/server/` にまとめてあります。

| `internal/server/` | 内容 |
|---|---|
| `main.go` | 設定ファイル、コマンドライン（起動・ユーザー作成・パスワード変更） |
| `server.go` | DB スキーマ、書き込みトランザクション、通し番号、ルーティング、ステータスページ |
| `auth.go` | 登録、ログイン、端末、パスワードハッシュ（PBKDF2）、ログイン失敗の回数制限 |
| `events.go` | イベントの保存、Renka 独自の送信ルール、取り消し |
| `pdu.go` | 部屋の認可ルール（ルームバージョン 10 / 11）、署名付きイベント、イベントグラフ |
| `rooms.go` | 部屋の作成・参加・招待・キック・BAN、送信、ステート、履歴、スレッド、エイリアス、部屋一覧 |
| `sync.go` | `/sync` のロングポーリング、フィルター、端末リストの変化 |
| `slidingsync.go` | Sliding Sync（Element X が使う新しい同期方式）：部屋一覧、差分のみの送信、拡張機能 |
| `account.go` | プロフィール、アカウントデータ、プッシュルール、入力中、既読 |
| `e2ee.go` | 端末鍵、ワンタイム鍵、クロス署名、to-device メッセージ、鍵のバックアップ |
| `media.go` | ファイルのアップロード・ダウンロード、サムネイル |
| `push.go` | プッシャー、プッシュルールの判定、プッシュゲートウェイへの送信 |
| `admin.go` | 管理コマンド、`renka admin` 用のソケット、管理ルームのボット |
| `federation.go` | 正規化 JSON、署名、サーバー鍵、サーバー探索、署名付きリクエスト |
| `fedkeys.go` | ほかのサーバーの鍵（現行のものと退役済みのもの）、公証サーバーへの問い合わせ |
| `stateres.go` | 状態解決 v2 |
| `fedstate.go` | 各イベント直後の部屋の状態（state group）と現在の状態 |
| `fedin.go` | イベントの受信：検証、不足しているイベントや状態の取得、保存 |
| `fedserver.go` | フェデレーション API：トランザクション、イベント、状態、参加、退出、招待 |
| `fedout.go` | ほかのサーバーへの送信、サーバーをまたいだ参加と招待 |
| `fede2ee.go` | サーバーをまたいだ端末間暗号化：端末リスト、鍵、to-device メッセージ |
| `fedmedia.go` | サーバーをまたいだファイル：配信、取得、キャッシュ |

## インストール

方法は 2 通りあります。どちらも、下のコマンドを**そのままコピーして貼り付ける**だけです。途中でドメインと
管理者のユーザー名・パスワードを聞かれるので、入力してください。それ以外に書き換えるところはありません。

始める前に、ドメインの DNS（A レコード）をこのサーバーの IP アドレスに向けておいてください。

### A. Docker で動かす（おすすめ）

必要なもの：Docker と Docker Compose v2（`docker compose` が使えること）。

```bash
git clone https://github.com/kisukri/Renka.git
cd Renka
sudo sh deploy/docker-setup.sh
```

スクリプトが行うこと：`data/renka.conf` の生成（ドメインのほか、コンテナ用のパス `/data/...` と待ち受けアドレス
`0.0.0.0:8008` も設定）、`data` の所有者をコンテナ内のユーザー（uid 10001）に変更、イメージのビルドと起動、
起動確認、管理者ユーザーの作成。最後に HTTPS の設定コマンドが表示されます。

- **アップデート**：`cd Renka && git pull && sudo sh deploy/docker-setup.sh`（設定とデータはそのまま）
- **ログを見る**：`docker compose logs -f renka`
- **バックアップ**：`docker compose stop` してから `data` ディレクトリをコピーします。

イメージは空の `scratch` からビルドしており、中身はバイナリと CA 証明書だけです（約 19MB。libc もシェルも
ありません）。コンテナは非 root ユーザー（uid 10001）で動作し、ルートファイルシステムは読み取り専用、capability も
すべて外しています（`docker-compose.yml` を参照）。

### B. Linux に直接インストールする（systemd）

必要なもの：systemd と Go 1.27 以降（[go.dev/dl](https://go.dev/dl/)）。

```bash
git clone https://github.com/kisukri/Renka.git
cd Renka
sudo sh deploy/install.sh
```

スクリプトが行うこと：ビルド、`/usr/local/bin/renka` への配置、専用ユーザー `renka` と
`/etc/renka`・`/var/lib/renka` の作成、`/etc/renka/renka.conf` の生成、systemd への登録と起動、
起動確認、管理者ユーザーの作成。最後に HTTPS の設定コマンドが表示されます。

- **アップデート**：`cd Renka && git pull && sudo sh deploy/install.sh`（設定とデータはそのまま）
- **ログを見る**：`journalctl -u renka -f`
- **バックアップ**：`sudo systemctl stop renka` してから `/var/lib/renka` をコピーします。

### パスワードを忘れたとき

```bash
# Docker の場合（Renka ディレクトリで実行）
docker compose exec renka /renka passwd -config /data/renka.conf -u ユーザー名
# systemd の場合
sudo runuser -u renka -- renka passwd -config /etc/renka/renka.conf -u ユーザー名
```

パスワードは 2 回聞かれます（入力しても画面には表示されません）。そのユーザーのログイン状態はすべて解除されます。

### うまくいかないとき

| 症状・ログ | 原因と対処法 |
|---|---|
| `public_base_url ... must start with https://` | 設定の `public_base_url` は `https://` から書いてください（`server_name` はドメインのみ） |
| `mkdir /var: read-only file system` | Docker なのに `database` / `media_dir` が `/data/...` になっていません |
| `permission denied` | Docker なら `sudo chown -R 10001:10001 data`、systemd なら `sudo chown -R renka:renka /var/lib/renka` |
| 8008 番ポートが使われている | Docker 版と systemd 版を両方動かしていないか確認してください |

設定ファイルを手動で編集しておかしくなってしまったら、`data/renka.conf`（systemd なら `/etc/renka/renka.conf`）を
削除してスクリプトをもう一度実行すれば、作り直してくれます。

## 設定

設定ファイルは `key = value` の形式で、`#` で始まる行はコメントです（行の途中には書けません）。場所は
Docker なら `data/renka.conf`、systemd なら `/etc/renka/renka.conf`。変更したら Renka を再起動してください
（`docker compose restart` または `sudo systemctl restart renka`）。

| 項目 | 既定値 | 説明 |
|---|---|---|
| `server_name` | （必須） | ドメインだけを書きます（`https://` は付けない）。ユーザー ID が `@名前:ドメイン` になるので、**あとから変更しないでください** |
| `public_base_url` | `https://` + `server_name` | アプリが接続時に使う URL。`https://` から書きます |
| `listen` | `127.0.0.1:8008` | 待ち受けるアドレス。Docker では `0.0.0.0:8008`（外部には `docker-compose.yml` で 127.0.0.1 のみに公開しています） |
| `database` | `data/renka.db` | データベースファイル。Docker では `/data/renka.db` |
| `media_dir` | `data/media` | アップロードされたファイルの保存先。Docker では `/data/media` |
| `registration` | `false` | アプリからの新規登録を許可するか。オフにして `renka adduser` で作成するのがおすすめです |
| `registration_token` | なし | 登録をオンにするときに使う招待コード（8 文字以上）。知っている人だけが登録できます |
| `max_upload_mb` | `50` | 1 ファイルあたりの上限。リバースプロキシの上限（Caddy の `max_size`、Nginx の `client_max_body_size`）もこれ以上にしてください |
| `media_quota_mb` | `1024` | 1 ユーザーがアップロードできる合計容量。管理者は対象外。`0` で無制限 |
| `remote_media_cache_mb` | `1024` | ほかのサーバーのファイル（画像・音声・動画）をローカルに保持する容量。超えたら古いものから削除します。`0` で無制限 |
| `push` | `true` | スマホへのプッシュ通知（下の「プッシュ通知」を参照）。`false` にすると外部への通信をしなくなります |
| `federation` | `false` | ほかのサーバーと部屋を共有するか（下の「フェデレーション」を参照） |
| `trusted_key_servers` | `matrix.org` | ほかのサーバーが応答しないときに、そのサーバーの署名鍵を問い合わせる先。カンマ区切り。空にすると、相手サーバーが提示する鍵だけを信頼します |
| `federation_address` | `public_base_url` のホスト名:443 | ほかのサーバーに接続してもらうアドレス |
| `search_all_users` | `false` | ユーザー検索で全員を表示するか。オフにすると、同じ部屋か公開部屋にいる人だけが見つかります（完全な ID を入力すれば誰とでもチャットできます） |
| `memory_limit_mb` | `0` | メモリの目標上限。小さいマシンで設定すると Go がこまめにメモリを解放します。`0` で制限なし |
| `trust_proxy` | `false` | リバースプロキシの後ろで動かすなら `true`。ログイン失敗の回数制限を、実際のクライアント IP でカウントします |

## リバースプロキシと HTTPS

Renka は `127.0.0.1:8008` で平文の HTTP を提供します。TLS は前に置いた Caddy か Nginx に任せ、`/_matrix/*`
と `/.well-known/matrix/*`（それとステータスページの `/`）を転送してください。

**Caddy**（`deploy/Caddyfile`）：証明書の取得も更新も自動です。インストール用スクリプトが最後に、ドメインを
設定した内容を `/etc/caddy/Caddyfile` に書き込むコマンドを表示します。Caddy 自体のインストール方法は
[こちら](https://caddyserver.com/docs/install)。

**Nginx**（`deploy/renka.nginx.conf.example`）：`matrix.example.com` を自分のドメインに置き換えて
`/etc/nginx/sites-available/` に置き、`sites-enabled/` にリンクします。証明書は先に
`sudo certbot --nginx -d あなたのドメイン` で取得し、`sudo nginx -t && sudo systemctl reload nginx` で反映します。
設定のポイント：アップロード用の `client_max_body_size`、`trust_proxy` で使う `X-Forwarded-For`、`/sync` の
ロングポーリングに合わせた長めの `proxy_read_timeout`、そして `/` のステータスページ。nginx が 1.25.1 より古い場合は
`http2 on;` を消して `listen 443 ssl http2;` にしてください。

**ドメインを分けるとき**：`server_name` を `example.com`、サーバーを `matrix.example.com` で動かすなら、
`example.com` 側の `/.well-known/matrix/client` で `{"m.homeserver":{"base_url":"https://matrix.example.com"}}`
を返してください（フェデレーションするなら `/.well-known/matrix/server` で
`{"m.server":"matrix.example.com:443"}` も返します）。Caddy の場合は次のとおりです：

```
example.com {
	header /.well-known/matrix/* Access-Control-Allow-Origin *
	respond /.well-known/matrix/client `{"m.homeserver":{"base_url":"https://matrix.example.com"}}`
	respond /.well-known/matrix/server `{"m.server":"matrix.example.com:443"}`
}
```

Renka には **Web 版のチャット画面はありません**。ブラウザでドメインを開いても、サーバーが動作中であることを
知らせる短いテキストが表示されるだけです。チャットするには、Element などの Matrix クライアントで
`https://あなたのドメイン` を入力してください。

## プッシュ通知

アプリを閉じていても、スマホに通知が届きます。通知設定に一致するメッセージが来ると、Renka はそのユーザーの
プッシュゲートウェイ（Element なら matrix.org のゲートウェイ）に知らせ、ゲートウェイが Apple や Google を通して
バックグラウンドでアプリを起こします。

サーバーの外に出るのはイベント ID、ルーム ID、未読数だけ。ゲートウェイにも Apple や Google にも、
メッセージの内容や送信者は見えません。アプリは起きたあと、自分でサーバーにメッセージを取りに来ます。
ゲートウェイの宛先はアプリが決めるものなので、内部アドレスやプライベートアドレスへの接続は Renka が拒否します。
`push = false` にすれば完全にオフにできます。

## 管理コマンド

サーバー管理者（`renka adduser -admin` か `users make-admin` で設定）は、2 つの方法で管理できます。

- **サーバー上から**：`renka admin -config /etc/renka/renka.conf users list` のように実行します（renka
  ユーザーか root で）。Docker なら `docker compose exec renka /renka admin -config /data/renka.conf users list`。
  そのユーザーしか開けないソケットを通して、稼働中のサーバーと通信します。
- **管理ルームから**：管理者は全員、ボットの @renka から「Renka admin」という部屋に招待されます。
  そこで `users list` や `!admin rooms list` のように入力するだけです。コマンドを受け付けるのは、その時点で
  管理者のユーザーだけです。パスワードを含む返信は 10 分後に自動で削除されます。

`help` でコマンド一覧が表示されます。使えるのは、アカウント（一覧、詳細、作成、パスワードの再設定、ログアウト、無効化、管理者の
付与と解除）、部屋（一覧、詳細、閉鎖）、メディア（使用量、削除）、サーバー統計です。

## フェデレーション（実験的・既定ではオフ）

`federation = true` にすると、ほかの Matrix サーバーのユーザーとも部屋を共有できるようになります。

- **ほかのサーバーの部屋に入る**：ID かエイリアス（`#room:matrix.org` など）で参加できます。ほかのサーバー
  からの招待も受けられます。
- **ほかのサーバーの人を招待する**：招待された人は参加も退出もでき、キックや BAN も通常どおりできます。
- **メッセージ、ステートの変更、入力中、既読**は双方向に届きます。参加した部屋で上にスクロール
  すれば、参加前の履歴もほかのサーバーから取得します。
- **端末間暗号化**：端末鍵、ワンタイム鍵、クロス署名鍵、to-device メッセージ（部屋の鍵はこれで
  受け渡されます）がサーバーをまたいで届き、相手の端末が変わったときもクライアントに通知します。端末名は
  ほかのサーバーに伝えません。
- **分岐は状態解決 v2 でまとめる**：複数のサーバーが同時に変更しても、Synapse と Renka は同じ状態に
  収束します（実際の Synapse で検証済みです）。
- **抜けたイベントは取りに行く**：障害のあとでも正しく追いつけます。届かないサーバーには間隔をあけながら
  （最大 6 時間）再送し、再起動しても取りこぼしません。
- **イベントはすべて検証する**：署名（鍵は相手サーバーから取得し、応答がなければ `trusted_key_servers` の
  公証サーバーに問い合わせます。既定は Synapse と同じく `matrix.org`）、内容のハッシュ（改ざんされたものは
  取り消した形でしか残しません）、部屋の認可ルール。現在の状態でのみルールに違反するイベントは
  「ソフトフェイル」となり、イベントグラフには残しつつ画面には表示しません。
- **画像・音声・動画**：ほかのサーバーのファイルは、最初に開いたときに取得してローカルに保存します
  （`remote_media_cache_mb` まで）。こちらのファイルも、ほかのサーバーに配信できます（Matrix 1.11 の認証付き
  メディア。古いサーバーには従来の方式で対応）。
- **プライバシー**：ほかのサーバーから見えるのは、そのサーバーのユーザーがいる部屋だけです。履歴がメンバー限定に
  なっている部屋では、参加前のメッセージは取り消した形で提供します。サーバー ACL（`m.room.server_acl`）にも
  従います。
- **上限**：ステートが 2 万イベント（または 32MB）を超える大きな部屋には参加できません。

`"m.federate": false` で作成した部屋と、フェデレーションをオンにする前からある部屋は、ローカルのままです。
フェデレーションする部屋では、イベントの中に入れられる数値は整数だけです（署名付きイベントの決まりで、
Synapse も同じです）。

**まだ対応していないこと**：オンライン状態（presence）、部屋のアップグレード、ほかのサーバーの公開部屋一覧。

ほかのサーバーは `https://あなたのドメイン/.well-known/matrix/server`（Renka が返します）を参照して 443 番ポートに
接続してくるため、追加でポートを開ける必要はありません。`/_matrix/*` と `/.well-known/matrix/*` はすでに
リバースプロキシで転送しているはずです。別の場所に接続させたいときは `federation_address` を設定してください。

使わないのであればオフのままにしておきましょう。フェデレーションをオンにするということは、自分の管理下にない
サーバーからのリクエストを受け入れるということです。

## 自分でビルドする

Go 1.27 以降が必要です。どの OS からでも Linux 向けにクロスコンパイルできます。

```bash
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o renka-linux-arm64 ./cmd/renka
```

## テスト

```bash
go test -race ./...                   # ユニットテスト（ファズのシードも実行されます）
go test -run='^$' -fuzz=FuzzEndpoints ./internal/server # 約 40 個のエンドポイントにランダムな入力を投げるファズテスト（Ctrl-C で停止）

./renka -config test/test.conf     # テスト用サーバーを起動
python test/api_test.py               # 別ターミナルで実行：約 70 項目の API テスト
python test/edge_test.py              # 境界値・悪用・回帰チェック 約 100 項目
```

`internal/server/testdata/synapse_vectors.json.gz` は Synapse 自身のコードで作ったテストケースです（`test/synapse_vectors.py`）。
`go test` で、Renka の認可ルール、取り消し、ハッシュ、署名、イベント ID が Synapse と同じ結果になるかを
確認します。`test/check_pdus.py` では、Renka が署名したイベントを Synapse に検証させます。
`internal/server/testdata/stateres_vectors.json.gz`（`test/stateres_vectors.py`）は、分岐した部屋を Synapse が状態解決した
結果です。`TestSynapseInterop` は実際の Synapse と双方向に部屋を共有するテストで、実行方法は
`test/synapse_interop.md` に書いてあります。

`edge_test.py` は最後にその IP のログイン回数制限に引っかかるため、続けてもう一度実行する場合はテスト用サーバーを
再起動してください。

## リリース

`v` で始まるタグを push すると、GitHub Actions が x86 と ARM のバイナリをビルドして Releases に公開します。

```bash
git tag v1.1.0 && git push origin v1.1.0
```

## できること

登録（招待コードも設定可）、ログイン、複数端末、パスワード変更 · 部屋の作成（個別・グループ・公開）、招待、
参加、退出、キック、BAN · 送信、編集、リアクション、取り消し · スレッド · 履歴のさかのぼり、特定のイベントへの
ジャンプ · **Sliding Sync**（Element X 用。部屋の一覧、購読、to-device・暗号化・既読・入力中・アカウント
データの拡張機能）· 古い API パス（`r0`）· 既読、未読数、入力中 · 部屋のエイリアス、公開部屋一覧、ユーザー検索 · アイコンと表示名 ·
端末間暗号化（鍵のアップロード・照会・取得、クロス署名、to-device メッセージ、鍵のバックアップ）·
ファイルや画像のアップロード、サムネイル · プッシュルールと**プッシュ通知** · **管理コマンド**（CLI と
管理ルーム）· ユーザーごとのメディア容量上限 · 制限付きの部屋（ほかの部屋のメンバーなら参加できる）·
**フェデレーション**：ほかのサーバーとの部屋の共有（参加、招待、メッセージ、ステート、履歴、入力中、既読、
状態解決、端末間暗号化、画像・音声・動画のやり取り）、プロフィールとエイリアスの照会

## まだできないこと

- オンライン状態（presence）、ほかのサーバーの公開部屋一覧を見ること
- メッセージ検索（`/search`）、Spaces の階層 API、ノックでの参加（knock）、部屋のアップグレード
- Web 管理画面向けの HTTP 管理 API（Synapse 互換）
- 音声・ビデオ通話用の TURN サーバー設定
- 履歴の公開範囲は「メンバーならすべて見られる／退出後の新着は見えない」の 2 段階のみで、`joined` と
  `invited` は区別していません

---

## ライセンス

[MIT](LICENSE) — Copyright (c) 2026 Renka contributors.

自由に使用・改変・再配布できます。「現状のまま」の提供で、保証は一切ありません。
全文は [LICENSE](LICENSE) をご覧ください。

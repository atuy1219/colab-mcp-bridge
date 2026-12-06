# colab-mcp-bridge

Gemini Web（カスタム MCP 連携）などのリモート MCP クライアントから Google Colab の公式 MCP エンドポイント（`https://colaboratory.googleapis.com/mcp`）へ接続するための、ステートレス OAuth 2.1 + Streamable HTTP プロキシ（Cloudflare Workers 向け）です。

## 特徴

- **データベース / KV 不要の完全ステートレス構成**: OAuth 認可状態・トークン・DCR クライアント情報をすべて AES-256-GCM で暗号化して保持するため、D1 や KV の作成・マイグレーションなしに `wrangler deploy` だけで稼働します。
- **DCR と静的クライアントの両対応**: RFC 9728（`/.well-known/oauth-protected-resource` および `/mcp` 付きパス双方）・RFC 8414・RFC 7591（Dynamic Client Registration）・PKCE S256・RFC 9207（`iss` パラメータ）を実装。Gemini Web の自動 DCR に加え、手動の `クライアント ID` / `クライアント シークレット` 入力にも対応します。
- **透過プロキシ & 自動リフレッシュ**: `tools/list` / `tools/call` などの JSON-RPC および SSE ストリームを `https://colaboratory.googleapis.com/mcp` へそのまま中継し、Google アクセストークンの期限切れ時は自動でリフレッシュします。
- **ゼロランタイム依存**: Web Crypto API と Fetch API のみで実装しています（MIT License）。

## アーキテクチャ

```text
Gemini Web / MCP Client
  ├─ GET  /.well-known/oauth-protected-resource(/mcp)
  ├─ GET  /.well-known/oauth-authorization-server
  ├─ POST /register                (DCR, 省略可)
  ├─ GET  /authorize               ─▶ Google OAuth 2.0 (scope: colaboratory)
  ├─ GET  /oauth/callback          ◀─ Google 認可コード交換・アカウント検証
  ├─ POST /token                   (PKCE S256 検証 / refresh_token)
  └─ POST /mcp                     ─▶ https://colaboratory.googleapis.com/mcp
```

## セットアップ手順

### 1. Google Cloud 側の準備

1. Google Cloud Console でプロジェクトを作成（または選択）し、**Colab API**（`colaboratory.googleapis.com`）と MCP を有効化します。
2. **Google Auth Platform（OAuth 同意画面）** を設定し、テストユーザーに自分の Google アカウントを追加します。
3. **クライアントを作成** から **ウェブ アプリケーション** の OAuth 2.0 クライアントを作成します。
   - 承認済みのリダイレクト URI に以下を登録します:
     ```text
     https://<your-worker-name>.<your-subdomain>.workers.dev/oauth/callback
     ```
   - 発行された **クライアント ID** と **クライアント シークレット** を控えます。

### 2. Cloudflare Workers へデプロイ

```bash
git clone https://github.com/atuy1219/colab-mcp-bridge.git
cd colab-mcp-bridge
npm install

# 暗号化キー（64桁の16進数）を生成
node scripts/generate-secret.mjs

# シークレットを登録
npx wrangler secret put GOOGLE_CLIENT_ID
npx wrangler secret put GOOGLE_CLIENT_SECRET
npx wrangler secret put TOKEN_ENCRYPTION_KEY

# （推奨）自分の Google アカウントのみ許可する場合
npx wrangler secret put ALLOWED_EMAILS

# （任意）x-goog-user-project ヘッダーを付与する場合
npx wrangler secret put GOOGLE_CLOUD_PROJECT

# デプロイ
npm run deploy
```

### 3. Gemini Web への登録

1. Web 版 Gemini の **カスタマイズ → 連携サービス → ＋ カスタム** を開きます。
2. **MCP サーバーの URL** に以下を入力します:
   ```text
   https://<your-worker-name>.<your-subdomain>.workers.dev/mcp
   ```
3. DCR により自動で OAuth 認証フローへ進むため、**その他の設定（クライアント ID / シークレット）は空のままで接続できます**。
   - 手動で固定クライアントを指定したい場合は、Worker 側に `MCP_CLIENT_ID` と `MCP_CLIENT_SECRET` を設定し、同じ値を Gemini Web 側の **その他の設定** に入力してください。

## 環境変数一覧

| 変数名 | 必須 | 説明 |
| --- | --- | --- |
| `GOOGLE_CLIENT_ID` | 必須 | GCP OAuth 2.0 Web クライアント ID |
| `GOOGLE_CLIENT_SECRET` | 必須 | GCP OAuth 2.0 Web クライアント シークレット |
| `TOKEN_ENCRYPTION_KEY` | 必須 | AES-256-GCM 用の 64 桁 16 進鍵 |
| `ALLOWED_EMAILS` | 任意 | 許可する Google メールアドレス（カンマ区切り） |
| `GOOGLE_CLOUD_PROJECT` | 任意 | 上流へ `x-goog-user-project` として送信する GCP プロジェクト ID |
| `MCP_CLIENT_ID` | 任意 | 静的 OAuth クライアント ID（手動設定用） |
| `MCP_CLIENT_SECRET` | 任意 | 静的 OAuth クライアント シークレット（手動設定用） |
| `ALLOWED_REDIRECT_HOSTS` | 任意 | 追加で許可するリダイレクト先ホスト（カンマ区切り、`*.example.com` 可） |
| `UPSTREAM_MCP_URL` | 任意 | 上流 MCP URL（既定: `https://colaboratory.googleapis.com/mcp`） |

## テスト

```bash
npm test
```

## ライセンス

[MIT](./LICENSE)

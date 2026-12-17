# Deploy BloxWeb on Wasmer

The site asks for two passcodes. The server checks them. They are not printed by the PC and they are not stored in this repository as plain text.

This folder is one Node.js application. It serves the website and the HTTPS signaling API. It does not use WebSockets. Wasmer Edge does not keep process memory between requests, so production uses Wasmer managed Postgres.

## Before the first deploy

1. Install the Wasmer CLI and log in.
2. Edit `app.yaml` and replace `owner: CHANGE_ME` with your Wasmer username.
3. Leave `locality.regions` as `fr-roub1`. That is the database region this app is set up for.
4. Do not put TURN passwords in `app.yaml`.

## Deploy

From this directory:

```powershell
npm install
wasmer deploy
```

Wasmer creates the Postgres database from `capabilities.database` and injects `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USERNAME`, and `DB_PASSWORD`. `REQUIRE_SHARED_STORE=1` makes the app refuse to start on the in-memory store, because that store is not shared across Edge instances.

Signaling HTTPS checks public certificates. The database connection stays encrypted. Wasmer's database certificate is signed by a private CA, so Node is configured with `rejectUnauthorized: false` for that database socket only. Health reports `databaseTls` as `encrypted-private-ca` unless you set `DB_CA_CERT` or `DB_SSL_CA` to the CA file. Do not turn database TLS off.

## Optional TURN relay

If doctor or the browser stays on `failed` ICE, rent or run a TURN server and set these Wasmer secrets:

```text
TURN_URLS=turn:your-turn-host:3478
TURN_USERNAME=your-user
TURN_PASSWORD=your-password
```

Put the same values in the Windows `%LOCALAPPDATA%\RobloxWindowStreamer\config.json` file:

```json
"turn": {
  "urls": ["turn:your-turn-host:3478"],
  "username": "your-user",
  "credential": "your-password"
}
```

The health check says whether TURN is configured. It does not print the password. Configuring TURN does not prove that a relay path works until a peer connection actually uses it.

## Check the deploy

```text
GET /healthz
```

The response must include:

- `Cross-Origin-Opener-Policy: same-origin`
- `Cross-Origin-Embedder-Policy: require-corp`
- `Cross-Origin-Resource-Policy: same-origin`

Open `/diagnostics` in Chrome. That page is the browser half of the checks, including `crossOriginIsolated` and `SharedArrayBuffer`. The Windows agent cannot see those browser flags.

## Local run

```powershell
$env:HOST = "127.0.0.1"
$env:PORT = "8080"
$env:REQUIRE_SHARED_STORE = "0"
npm start
```

Leave `REQUIRE_SHARED_STORE` unset or `0` only on your own machine. A Wasmer deploy must keep it at `1`.

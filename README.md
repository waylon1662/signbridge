# SignBridge

## 中文

SignBridge 是三件套的服务器端，基于上游 JAS，自建在自己 VPS 上。
Apple ID 登录态与签名私钥只在服务器；手机端不用登 Apple ID。

| 组件 | 仓库 | 作用 |
| --- | --- | --- |
| 手机端 SideBridge | [waylon1662/sidebridge](https://github.com/waylon1662/sidebridge)（develop 分支） | 刷新/安装走本服务器签名 |
| 服务器端 SignBridge | 本仓库（master 分支） | 签名、向导、配对与设备令牌 |
| BridgeHelper-桥助手（电脑端） | [sidebridge 仓库 `tools/sidebridge-helper/`](https://github.com/waylon1662/sidebridge/tree/develop/tools/sidebridge-helper) | 首次接入连线生成双配对并上传本服务器 |

新流程五步：① 部署本仓库 ② 打开 BridgeHelper-桥助手输服务器地址和管理员密码
连接（记住登录态 30 天，过期重输管理员密码）③ 主页点「首次接入」插线生成双配对
④ 向导里登录 Apple ID、注册 team、签名 ⑤ USB 安装并写双配对进 App。
网页向导 `/onboard` 保留备用。每人自建服务器，不要共用。
免费账号限制：最多同时装 3 个侧载应用、10 个 App ID/7 天、最多 3 台设备、2 张证书，
证书满再签会撤销旧证书。双路传输：直连 lockdownd 62078 优先、失败回退回环 49152。
备份导出：`POST /admin/backup/export` 只认管理员（不认小助手令牌），
导出密码派生密钥加密数据目录，换 VPS 迁移用。

### 我们的改动

- REST 接口：`GET /status`（登录态/team）、`POST /refresh-profiles`（注册 App ID、
  App Groups、下载 profile）、`POST /sign`（multipart 上传 IPA 异步签名，
  轮询状态、下载已签包，任务保留 24 小时）；错误统一 `{error:{code,message}}`。
- 首次接入向导 `/onboard` 中文六步：配对上传 → 登录 Apple ID → 注册 team →
  设备令牌 → 签名确认 → 安装链接。配对码大字显示、状态轮询
  （配对中 → 完成请上传 → 上传完成 → 下一步），一次性、只存哈希。
- 配对识别与存储：上传即按 UDID 锁定设备（同会话换 UDID 拒绝）；
  lockdown 与 RPPairing 双类型分开存、AES-GCM 加密落盘、格式校验；
  独立注册 team 接口、证书数量与吊销风险确认（签名前必须勾选）。
- itms-services 安装：manifest + 已签 IPA 链接，向导页生成，可点可复制（二维码未做）。
- 直连服务端配套：`POST /device/pairing` 双配对上传；设备令牌绑 UDID、可轮换、
  只存哈希，公网 HTTPS 强制令牌、Tailscale 管理通道可选；
  `POST /device/resign-sb` 存包重签 SideBridge 自己（含到期提示）。
- 安全与隔离：日志标识脱敏只留后四位；容器限内存/CPU/进程数、只读根文件系统、
  只写自己数据目录，不碰同机其他服务；不在 VPS 编译，Actions 构建镜像部署。
- 向导建会话、查状态、注册 team、发设备令牌、查证书、签名都需先过反代门户
  登录（管理通道除外）；签名默认不吊销证书，请求带 `confirmCertRisk=true`
  才允许，p12 导出已禁用。门户操作串行执行。profile 缓存只防重复请求
  （3 分钟），刷新必须向 Apple 取新 profile 续期；签名结果按包哈希缓存，
  自续签不走缓存，吊销证书后清缓存。免费 team 最多 2 张证书。
- 门户单密码（照 SideRelay 做法补短板）：容器首次启动自动生成长随机管理员
  密码，只存加盐哈希到数据卷 `admin-password.hash`，日志只打印一次请立刻保存，
  保存后请清理容器日志、别让明文长期留存（日志轮转不算清理保证），无默认弱口令；
  `/login` 登录、`/admin/password` 改密（只存哈希，改完旧登录失效，日志里的初始
  密码也随之失效）；忘记密码删数据卷里 `admin-password.hash` 后重启重新生成，
  数据不动。
  反代登录（Authelia）与管理通道（本机/Tailscale）仍可直接进门户查看；
  但破坏性操作（吊销证书、删账号/设备/应用、Apple 登录、重导入配对、
  安装 IPA、改 Anisette 地址等）必须再用管理员密码登录，仅管理通道/
  反代身份不够。Authelia/Caddy 部署须把门户域名写入
  `SIGNBRIDGE_ALLOWED_HOSTS`，否则反代身份头会被剥离（防 DNS
  rebinding 伪造 Remote-User）；Caddy 须转发 X-Forwarded-For。
- BridgeHelper-桥助手凭证：输配对码核对后服务端发一个只查签名状态、下载已签包的
  凭证（`X-Helper-Token`，只存哈希、随会话过期），不能注册、发令牌或触发
  签名；安装链接用只能下载的 token，不是向导会话令牌。反代免登录路径
  必须剥离客户端自带的 `Remote-*`、`X-Forwarded-User`、`X-Auth-Request-*` 头。
- 部署：默认只绑 `127.0.0.1:3000`（不要直接绑公网，公网入口只走反代）；
  `compose.yaml` 拉 GHCR 镜像，在 `.env` 里把 `JAS_IMAGE_TAG` 设为要部署的
  commit sha 标签，并强制设备令牌。`idevice` 精确锁定 `=0.1.69`。
- 单实例（强制）：同一数据目录只允许一个 SignBridge 进程。启动最早期
  （管理员密码生成、备份导入、数据库迁移/恢复之前）先对数据目录的
  `signbridge.lock` 取操作系统文件锁并持有到进程退出；第二个进程指向
  同一数据目录会直接拒绝启动且不做任何启动副作用。锁由操作系统在进程
  退出/崩溃时自动释放，残留的锁文件本身无害，不要在运行中删除它。
  升级用 recreate（先停旧容器再起新容器），不要新旧并行、不要
  `docker compose --scale`、不要手工再跑一份二进制共用 `./data`。
  数据目录须放本地磁盘（NFS 等网络文件系统的文件锁不可靠）；
  `storage.ipa_dir` 应与数据库同属一个数据目录。
- 反代与通道：通道按对端 IP 分类，不信 Host 头。所有反代（包括
  loopback 上的 Caddy/Nginx/Tailscale Serve）必须在
  `SIGNBRIDGE_TRUSTED_PROXIES` 中显式声明其来源 CIDR；默认不信任任何
  反代。可信反代必须传入可解析的 `X-Forwarded-For` 客户端 IP，
  缺失或无效时请求降级为公网通道，不能获得管理通道免登录。
  管理网段用 `SIGNBRIDGE_MANAGEMENT_CIDRS` 覆盖（默认 loopback + tailnet）。
  两个 env 里有非法 CIDR 时服务器拒绝启动（fail-fast），不会静默丢弃。
  管理通道的免登录 Host 形态仅默认接受 IP、localhost 和
  `.localhost`；任意 `.local` / `.ts.net` 名称不再自动信任。
  本地 mDNS 或 Tailscale MagicDNS 自定义主机名必须显式加入
  `SIGNBRIDGE_ALLOWED_HOSTS`（逗号分隔，支持 `*.` 通配，不带端口），
  非法条目同样拒绝启动。
  反代免登录路径必须剥离客户端自带的 `Remote-*`、`X-Forwarded-User`、
  `X-Auth-Request-*`、`Tailscale-User-*` 头；`X-Forwarded-For` 只信
  trusted proxy 转发链的最后一跳，proto/host 只信反代明确写入的值。
- Anisette 地址：hostname 必须解析且全部 A/AAAA 为公网地址（内网/
  loopback/link-local/metadata 解析结果会被拒绝，防 DNS rebinding）；
  字面量私网 IP 允许（运维手填内网 anisette 的场景）；`localhost`
  必须全部解析为回环地址。服务端经本机带随机令牌路径的代理转发
  Anisette 请求且不跟随重定向，连接时复验 DNS 答案。
- 备份导入：暂存顺序为 IPA → 数据库 → `import-pending.json` marker
  （最后写，作为提交点）；重启应用前先把现数据备份到 `pre-import-<ts>/`，
  应用失败自动回滚并把坏包改名为 `import-failed-<ts>.db`，结果记
  `import-result.json`。无有效 marker 的暂存不应用；交换后崩溃会凭
  marker 阶段与哈希核对实际结果。
- 对齐接口：小助手 Apple 登录状态/2FA 用 `X-Login-Key` 请求头传
  loginKey（query `loginKey` 与 body 字段仍兼容）；`GET /status` 与
  小助手 status 带 `loginKey` + `loginProgress`
  （`{attempt, maxAttempts/max_attempts, retrying, message,
  identities:[{attempt, clientInfo/client_info/clientInfoMasked/
  client_info_masked, userAgent/user_agent/userAgentMasked/
  user_agent_masked}]}`，camel/snake 双发、身份串为脱敏值）。
  签名取消：`POST /sign/{job_id}/cancel` 或 `DELETE /sign/{job_id}`，
  设备令牌只能取消自己 UDID 的任务（排队中立即取消，运行中置
  `cancelRequested` 在检查点停下）。

### 未实测

- 真实注册 team/签名/装机未实测，等机主在场试运行。
- 公网令牌鉴权与直连全链未联调实测；识别正例（正确设备+正确配对）待试运行验证。
- 向导登录保护靠门户单密码/反代鉴权与会话令牌，链接即凭证，不要泄露。

下方为上游 JAS 原 README，保留不改。

## English

SignBridge is the server part of a three-part set, based on upstream JAS and
self-hosted on your own VPS. Apple ID login state and the signing private key
stay on the server; the phone never logs in with an Apple ID.

| Part | Repository | Role |
| --- | --- | --- |
| SideBridge client | [waylon1662/sidebridge](https://github.com/waylon1662/sidebridge) (`develop` branch) | Refresh/install via this server's signing |
| SignBridge server | This repo (`master` branch) | Signing, wizard, pairings and device tokens |
| Desktop helper | [`tools/sidebridge-helper/`](https://github.com/waylon1662/sidebridge/tree/develop/tools/sidebridge-helper) in the sidebridge repo | First setup over cable: generates both pairing files and uploads them here |

New five-step flow: 1) deploy this repo; 2) open BridgeHelper and connect with
the server address + admin password (sign-in remembered for 30 days, then
re-enter the admin password); 3) tap First-time setup and plug in the phone to
generate both pairings; 4) sign in with Apple ID, register the team and sign in
the wizard; 5) install over USB with both pairings injected. The web wizard at
`/onboard` remains as a backup. Everyone self-hosts; do not share someone else's
server. Free-account limits: at most 3 sideloaded apps at once, 10 App IDs per
7 days, 3 devices, 2 certificates; signing with full certificates revokes an old
one. Dual transport: direct lockdownd 62078 first, loopback 49152 fallback.
Backup export/import: `POST /admin/backup/export` / `POST /admin/backup/import`
(or the portal page `/admin/backup`), admin only (helper tokens rejected),
whitelisted contents encrypted with a PBKDF2-derived key; import applies on restart.

### Our changes

- REST API: `GET /status` (login state/team), `POST /refresh-profiles` (registers
  App IDs and App Groups, downloads profiles), `POST /sign` (multipart IPA upload,
  async signing, status polling and signed-package download, jobs kept 24 hours);
  errors unified as `{error:{code,message}}`.
- First-setup wizard at `/onboard`, six steps in Chinese: pairing upload → Apple ID
  login → team registration → device token → signing confirmation → install link.
  The pairing code is shown large with live status polling
  (pairing → ready to upload → uploaded → next step); single-use, hash-only storage.
- Pairing identification and storage: the device is locked by UDID on upload
  (switching UDID in one session is rejected); lockdown and RPPairing pairings are
  stored separately, AES-GCM encrypted at rest and format-validated; standalone
  team-registration endpoint; certificate count shown with a revocation-risk
  confirmation required before signing.
- itms-services install: manifest + signed IPA link generated in the wizard,
  clickable/copyable (QR code not done yet).
- Direct-mode server support: `POST /device/pairing` for dual pairing uploads;
  device tokens bound to UDID, rotatable, hash-only storage — required on public
  HTTPS, optional on the Tailscale management channel;
  `POST /device/resign-sb` re-signs the stored SideBridge package itself,
  with expiry hints.
- Security and isolation: identifiers in logs masked to the last four characters;
  container memory/CPU/process limits, read-only root filesystem, writes only to
  its own data directory, no interference with other services on the same host;
  built by GitHub Actions, never compiled on the VPS.
- Wizard session creation, state, team registration, device-token issue,
  certificate status and signing require the reverse-proxy portal login first
  (management channel excepted); signing never revokes a certificate unless
  the request carries `confirmCertRisk=true`, and p12 export is disabled.
  Portal operations run serially. The profile cache only de-duplicates
  requests (3 minutes) — a refresh must fetch a fresh profile from Apple to
  renew; signing results are cached by package hash, self-resign bypasses
  that cache, and any certificate revocation clears the caches. Free teams
  hold at most 2 certificates.
- Built-in single-password portal login (SideRelay-style, hardened): on
  first start the container generates a long random admin password, stores
  only its salted hash in the data volume (`admin-password.hash`), and
  prints it to the log exactly once — save it immediately, then clear
  the container log so the plaintext does not linger (log rotation is
  not a cleanup guarantee); there is no default weak password. Log in
  at `/login`: a session using the initial password is restricted to
  `/admin/password` until it is changed (hash only; old logins and
  the logged initial password are invalidated). The desktop helper
  may still log in with the initial password for first install —
  its login/status responses carry `mustChangePassword: true`, and
  changing the password revokes that helper token, so log the
  helper in again with the new password. Forgot it:
  delete `admin-password.hash` from the data volume and restart to
  regenerate; other data is untouched. Reverse-proxy login (Authelia)
  and the management channel (localhost/Tailscale) still pass directly
  for viewing; destructive portal actions (revoke certs, delete
  account/device/app, Apple login, pairing re-import, IPA install,
  anisette URL change) additionally require the built-in admin login.
  Authelia/Caddy deployments must list the portal host in
  `SIGNBRIDGE_ALLOWED_HOSTS` or proxy identity headers are stripped
  (DNS-rebinding Remote-User forgery fence); Caddy must forward
  X-Forwarded-For.
- Helper credential: after pairing-code verification the server issues a
  token (`X-Helper-Token`, hash-only, expires with the session) that may
  only poll sign state and download the signed package — it cannot register,
  issue device tokens, or trigger signing. The install link carries a
  download-only token, not the wizard session token. Reverse-proxy paths
  that bypass the login layer must strip client-supplied `Remote-*`,
  `X-Forwarded-User` and `X-Auth-Request-*` headers.
- Channel classification is by peer IP (the forgeable Host header
  is never trusted): loopback/tailnet direct is the management
  channel; a public reverse proxy forwarding a public client IP is
  the public channel and requires portal login. Explicitly declare
  every reverse proxy, including loopback Caddy/Nginx/Tailscale Serve,
  with `SIGNBRIDGE_TRUSTED_PROXIES` (comma-separated CIDRs). A trusted
  proxy must provide a parseable `X-Forwarded-For` client IP; missing
  or invalid values fail closed to the public channel. Override
  management ranges with `SIGNBRIDGE_MANAGEMENT_CIDRS` (default
  loopback + tailnet). Ambient management trust additionally requires
  an IP / localhost / `.localhost` Host. Arbitrary `.local` and
  `.ts.net` names are not trusted by suffix; explicitly allowlist
  management names with `SIGNBRIDGE_ALLOWED_HOSTS` (comma-separated,
  `*.` wildcards, no ports). Missing/invalid/all-zero
  `JAS_SECRET_KEY` refuses to start.
- Backup: export/import from Settings or `/admin/backup` (admin
  password + export password, PBKDF2-encrypted, whitelisted
  contents, tokens excluded); import is staged and applied on
  restart after backing up current data to `pre-import-<ts>/`.
- Deployment: binds `127.0.0.1:3000` by default (never bind it directly
  to the public internet; public entry is the reverse proxy only);
  `compose.yaml` pulls the GHCR image — set `JAS_IMAGE_TAG` in `.env`
  to the commit-sha tag to deploy — and requires device tokens.
  `idevice` is pinned to `=0.1.69`.
- Proxy/channel rules: channels are classified by peer IP, never the
  Host header. Invalid CIDR entries in `SIGNBRIDGE_TRUSTED_PROXIES` /
  `SIGNBRIDGE_MANAGEMENT_CIDRS` refuse startup (fail-fast). Login-bypass
  proxy paths must strip client-supplied `Remote-*`, `X-Forwarded-User`,
  `X-Auth-Request-*` and `Tailscale-User-*`; only the last
  trusted-proxy hop of `X-Forwarded-For` and explicitly forwarded
  proto/host are believed.
- Anisette URL: hostnames must resolve entirely to public A/AAAA
  (private/loopback/link-local/metadata results are rejected, anti
  DNS-rebinding); literal private IPs are allowed for operator-run
  LAN anisette servers; `localhost` must resolve loopback-only.
  Requests go through a loopback proxy with a random token path,
  redirects are never followed, and DNS answers are re-validated
  at connect time.
- Backup import staging order is IPA, then database, then the
  `import-pending.json` marker last as the commit point; applying on
  restart first backs up current data to `pre-import-<ts>/`, rolls
  back on failure, renames the bad package `import-failed-<ts>.db`,
  and records the outcome in `import-result.json`.
- Alignment API: helper Apple-login status/2FA take the loginKey in
  the `X-Login-Key` header (query/body still accepted); `GET /status`
  and helper status carry `loginKey` + `loginProgress` with both
  camelCase and snake_case keys and masked identity strings.
  Sign cancellation: `POST /sign/{job_id}/cancel` or
  `DELETE /sign/{job_id}`; a device token can only cancel its own
  UDID's jobs (queued cancel immediately, running stop at the next
  checkpoint with `cancelRequested`).

### Not yet tested on a real device

- Real team registration/signing/install not yet tested; waiting for an attended trial.
- Public token auth and the full direct-transport chain not yet integration-tested;
  the positive pairing-identification case awaits the trial.
- Wizard access relies on the portal password / reverse-proxy auth and
  the session token; the link itself is a credential — do not leak it.

The original upstream JAS README follows below, unchanged.

---

# JAS

**Jackson's App Sensei**: a self-hosted alternative to AltServer that runs on a
server and exposes a web portal for installing and refreshing iOS apps over a
local network or VPN.

---

## Overview

JAS is a single Leptos fullstack binary that:

- Manages iOS devices reachable by IP (VPN tunnel peers or
mDNS-discovered LAN devices)
- Signs and installs IPA files onto those devices using an Apple ID, via the
`isideload` crate
- Refreshes installed apps before their 7-day developer certificate expires
- Exposes a Leptos web portal for all of the above, using server functions for
all backend communication

---

## Features

- Leptos fullstack SSR portal - no separate frontend build step, no REST API layer,
NO JAVASCRIPT >:(
- SQLite-backed device registry, app tracking, certificate management, and job history
- Static IP registration for VPN peers, with mDNS as a fast LAN-IP for those
same devices
- RSD transport for iOS 17+ devices over VPN
- Automatic refresh scheduler - re-signs stored IPAs within 3 days of
certificate expiry, with a misagent-only fast path before falling back to a full
sign + install
- Ephemeral install mode for IPAs you don't want stored on the server
- Live job progress via reactive server function polling
- LiveContainer support: export the current iOS development certificate as a
  PKCS#12 file directly from the Accounts page
- Works in sleep mode

---

## Non-Goals

- JAS does not manage WireGuard: it only reads the IPs you assign to devices.
- JAS does not talk to `usbmuxd`. Every device is reached over TCP via its
RPPairing file; lockdown-only devices are out of scope.
- JAS does not auto-register devices from mDNS. Discovery is a LAN-IP hint
for already-registered devices, never a registration path.
- JAS does not implement AltStore-style "sources" or a plugin ecosystem.

---

## FAQ

- Why? Servers are always on. I don’t need to turn on LocalDevVPN, I’m
always on my WireGuard instance. I always forget to refresh myself,
servers don’t forget. Servers can’t expire, making me need to reinstall
everything. Servers don't take an app slot like a store app does.

- What's with the name? Naming things is hard, so the original name was
Jackson's App Server. A good friend suggested App Sensei since 'server'
is way overused in this ecosystem, but it was too late to change the
acronym from JAS.

- What about feature 'x'? This is very much a project that I designed
for me to use. People are welcome to PR features they want, but I designed
this for my use-case in mind.

- Should I use it? Idk, I'm not an expert at Apple servers, I'm probably
doing something dumb.

---

## Building

Prerequisites:

- Rust
- `cargo-leptos`: `cargo install --locked cargo-leptos`
- `wasm32-unknown-unknown` target: `rustup target add wasm32-unknown-unknown`
- OpenSSL on the host, or enable the `vendored-openssl` feature in the
`isideload` dependency

```bash
cargo leptos build --release
```

Output: a single binary at `target/release/jas` and a `target/site/` directory of
static assets. Both must be present at runtime (`LEPTOS_SITE_ROOT` points the
binary to the assets, configurable in `Cargo.toml` under `[package.metadata.leptos]`).

To run on Linux (Place /target/site next to the jas binary):

```bash
JAS_SECRET_KEY=<32-byte-hex> ./jas
```

The `JAS_SECRET_KEY` flag is optional but protects your data locally. You can build the project yourself or download a prebuilt binary from [GitHub Actions](https://github.com/jkcoxson/jas/actions).

### Docker

```bash
echo "JAS_SECRET_KEY=$(openssl rand -hex 32)" > .env  # once; keep it safe
mkdir -p data && sudo chown 10001:10001 data
docker compose up -d --build
```

The portal listens on port 3000, and data lives in the `jas-data` volume.
Compose uses host networking so mDNS works, which needs a Linux host. Elsewhere,
replace `network_mode: host` with `ports: ["3000:3000"]` and register devices by
IP.

Running JAS in Docker has only been tested on Linux so far.

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                    JAS Binary                       │
│                                                     │
│  ┌──────────────────────────────────────────────┐   │
│  │          Leptos + leptos_axum                │   │
│  │                                              │   │
│  │  Server Functions -> backend logic           │   │
│  │  SSR components   -> rendered HTML           │   │
│  │  WASM hydration   -> interactive frontend    │   │
│  └──────────────────┬───────────────────────────┘   │
│                     │                               │
│  ┌──────────────────▼───────────────────────────┐   │
│  │              SQLite (sqlx)                   │   │
│  │  devices | apps | accounts | jobs            │   │
│  └──────────────────┬───────────────────────────┘   │
│                     │                               │
│  ┌──────────────────▼───────────────────────────┐   │
│  │   isideload  +  idevice                      │   │
│  │   RSD-over-TCP transport for IP-reachable    │   │
│  │   devices; Apple ID auth + IPA signing       │   │
│  └──────────────────────────────────────────────┘   │
│                     │                               │
│  ┌──────────────────▼───────────────────────────┐   │
│  │         Background Task Pool (tokio)         │   │
│  │   refresh scheduler | install queue          │   │
│  └──────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────┘
          │ TCP (VPN IP or LAN IP + RSD)
          ▼
     iOS Devices
```

---

## Key Dependencies

| Crate | Purpose |
| --- | --- |
| `leptos` | Fullstack reactive UI framework |
| `leptos_axum` | Axum integration, server function routing |
| `axum` | Underlying HTTP server (managed by leptos_axum) |
| `sqlx` | Async SQLite with compile-time query checking |
| `isideload` | Apple ID auth, cert provisioning, IPA signing; |
| `idevice` | Device communication (lockdownd, install proxy, RSD) |
| `tokio` | Async runtime |
| `serde` / `serde_json` | Serialization |
| `tracing` + `tracing-subscriber` | Structured logging |
| `mdns-sd` | mDNS device discovery |
| `uuid` | Stable device/job IDs |
| `chrono` | Certificate expiry tracking |
| `aes-gcm` | Encryption for stored secrets |

---

## Device Model

Devices are identified by a **stable UUID** generated at first registration.
Each device record holds:

```sql
CREATE TABLE devices (
    id            TEXT NOT NULL PRIMARY KEY,  -- UUID
    name          TEXT NOT NULL,        -- auto-read from lockdown at registration
    udid          TEXT NOT NULL UNIQUE,
    ip            TEXT NOT NULL,        -- VPN IP or LAN IP (source of truth)
    port          INTEGER NOT NULL DEFAULT 49152,
    pairing_blob  BLOB NOT NULL,        -- encrypted RPPairing file
    last_seen     INTEGER,
    discovery     TEXT NOT NULL DEFAULT 'static',
    mdns_ip       TEXT,                 -- last LAN IP resolved via mDNS, if any
    mdns_seen_at  INTEGER
);
```

Devices are registered manually via the web portal with an explicit IP,
typically a VPN peer address.
The IP a user provides is the permanent source of truth.

The mDNS task (`_remotepairing._tcp.local.`) is a **LAN hint**.
It browses the local network and, for each resolved peer, verifies the peer
against each registered device's `alt_irk` from the pairing file.
On a match it stamps `mdns_ip` / `mdns_seen_at` on that device.
At connect time the transport tries `mdns_ip` first for a fast LAN path, then
falls back to the manual IP.

Every transport opens an **RSD (Remote Service Discovery)** tunnel over TCP to
the device's IP using the trusted RPPairing file the user uploads at
registration. This was chosen for VPN allowance on iOS 26.4+, doesn't require
a heartbeat (it's complicated), and is reliable in sleep mode.

---

## App & Account Model

```sql
CREATE TABLE apple_accounts (
    id           TEXT NOT NULL PRIMARY KEY,
    apple_id     TEXT NOT NULL UNIQUE,
    -- The password is NOT stored; only the encrypted SPD plist (containing the
    -- GsIdmsToken needed to mint xcode.auth tokens) lives here. Anisette state
    -- and the cached xcode.auth token are scoped per Apple ID in sideload_storage.
    session_blob BLOB NOT NULL,
    team_id      TEXT,
    team_name    TEXT
);

CREATE TABLE apps (
    id              TEXT NOT NULL PRIMARY KEY,
    device_id       TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    bundle_id       TEXT NOT NULL,
    display_name    TEXT NOT NULL,
    version         TEXT,
    ipa_path        TEXT,              -- NULL if not stored locally
    account_id      TEXT REFERENCES apple_accounts(id) ON DELETE SET NULL,
    installed_at    INTEGER,           -- NULL while an install job is in flight
    last_refreshed  INTEGER,
    refresh_enabled INTEGER NOT NULL DEFAULT 1,
    UNIQUE(device_id, bundle_id)
);

CREATE TABLE jobs (
    id          TEXT NOT NULL PRIMARY KEY,
    app_id      TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,                       -- 'install' | 'refresh'
    status      TEXT NOT NULL DEFAULT 'queued',      -- 'queued' | 'running' | 'done' | 'failed'
    error       TEXT,
    started_at  INTEGER,
    finished_at INTEGER,
    progress    INTEGER NOT NULL DEFAULT 0,
    stage       TEXT
);

-- Generic key/value store. Used by isideload for per-Apple-ID anisette state
-- and cached xcode.auth tokens, and by JAS for live-editable settings
-- (e.g. "_server/anisette_url").
CREATE TABLE sideload_storage (
    key   TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL
);
```

Certificate state is owned by `isideload` and persisted in `sideload_storage`.
JAS does not track certs in its own table, refresh decisions key off
`installed_at` / `last_refreshed` and Apple's fixed 7-day developer-cert lifetime.

---

## Signing & Installation Flow

Signing is delegated entirely to `isideload`:

1. **Account auth**: `AppleAccount` authenticates with Apple ID credentials via
Apple's private developer APIs. The password is used once; only the resulting
SPD (session token) and the minted `xcode.auth` app token are persisted (both encrypted).

2. **Certificate provisioning**: `DeveloperSession` fetches or creates the
device-scoped development certificate and provisioning profile each install;
`isideload` caches them in `sideload_storage` and reuses them until expiry.

3. **Transport**: an RSD tunnel is opened over TCP via the device's RPPairing
file to reach `installation_proxy`, `afc`, and `misagent`.

4. **Signing + install**: `sideload` re-signs the IPA, AFC-uploads it to
`PublicStaging/`, and asks `installation_proxy` to install.
Progress is written to the `jobs` table (`progress` / `stage`) and surfaced live
in the portal.

### IPA Storage

IPAs can be:

- **Stored** in a configurable directory on the server (`ipa_dir` in config).
The `ipa_path` column points to the file. Required for automatic refresh without
re-uploading.

- **Ephemeral**: uploaded, installed, then discarded. `ipa_path` stays NULL;
the app is tracked but the scheduler skips it.

---

## Refresh Scheduler

A `tokio` background task wakes on a configurable interval (default: every 2
hours) and queries apps whose certificate is expected to expire within
`refresh_window_days` (default: 3). Expiry is computed from the last
install/refresh timestamp plus the fixed 7-day Apple developer-cert lifetime:

```sql
SELECT *
FROM apps
WHERE refresh_enabled = 1
  AND ipa_path IS NOT NULL
  AND account_id IS NOT NULL
  AND installed_at IS NOT NULL
  AND COALESCE(last_refreshed, installed_at)
        < unixepoch() - ((7 - :window_days) * 86400)
```

Matching apps are first verified against the device's `installation_proxy`
listing. Anything missing on the device is dropped from the DB.
Survivors are enqueued into a `tokio::sync::mpsc` channel.
A worker pool (configurable, default: 2) drains the channel and, for each job,
first tries the fast refresh path (download a fresh provisioning profile and
push it to `misagent`); if that fails, it falls back to a full sign + install.
Results are written back to the `jobs` table.

---

## Web Portal

### Pages

**`/` — Dashboard**: Device grid with per-card app count, next expiry, expiring-soon
/ expired counts, plus quick-action buttons (Manage Apps, Refresh All).

**`/devices` — Device Management**: List of all registered devices. Add-device
form (IP + RPPairing file upload). The device's last LAN IP resolved via
mDNS appears as a sub-line under its manual IP. Delete cascades to apps.

**`/devices/:id` — Device Detail**: Installed app list with refresh toggle,
bundle ID, version, last-refreshed time. IPA upload form triggers a sign +
install job.
Live job progress shown inline. "Sync from device" reconciles the DB against
`installation_proxy` and prunes apps that no longer exist on the device.

**`/accounts` — Apple ID Management**: Add Apple ID via a two-step
`begin_login` / `complete_login` flow. The password is used once during the
initial GrandSlam handshake and never stored; only the SPD session and the
minted xcode.auth token are persisted, encrypted. When Apple requires 2FA,
the UI surfaces an inline code prompt that resumes the same server-side login.
Each row lists `apple_id`, `team_name (team_id)`, and three actions:

- **App IDs** — fetches and displays all registered App IDs for the team
  (name, bundle identifier, expiry date) with the slot count used vs. the
  team maximum.
- **Export LC Cert** — provisions or retrieves the current iOS development
  certificate and exports it as a PKCS#12 file (`.p` extension; rename to
  `.p12` in the Files app before importing into LiveContainer). The file
  password is shown alongside the download link.
- **Revoke Certs** — revokes every iOS development certificate on the team
  via Apple's developer API; apps signed with the revoked cert stop launching
  until reinstalled.
- **Remove** — deletes the account row from JAS; installed apps keep running
  until their existing cert expires.

**`/settings` — Server Config**: Read-only view of `jas.toml` values (bind
address, log level, storage paths, scheduler tuning, mDNS). Also contains a
live-editable **Anisette Server** field — changes take effect immediately and
persist across restarts.

---

## Configuration

Loaded from `jas.toml` (path overridable via `JAS_CONFIG` env var):

```toml
[server]
bind = "0.0.0.0:3000"
log_level = "info"

[storage]
database_path = "/var/lib/jas/jas.db"
ipa_dir = "/var/lib/jas/ipas"

[scheduler]
interval_hours = 2
refresh_window_days = 3
worker_threads = 2

[security]
# Set via JAS_SECRET_KEY env var in production.
# Used to encrypt stored private keys and Apple account session tokens.
secret_key = ""   # 32-byte hex string

[discovery]
mdns_enabled = true
mdns_interface = ""   # empty = all; named = enable that interface (hint, not exclusive); enable failure stops browsing
```

### Environment variables

| Variable | Description |
| --- | --- |
| `JAS_SECRET_KEY` | 32-byte hex encryption key (recommended over `jas.toml`) |
| `JAS_CONFIG` | Path to config file (default: `jas.toml`) |

---

## Security Considerations

- **Private keys and session tokens** are encrypted at rest with AES-256-GCM.
Raw values never touch SQLite unencrypted.
- **Apple ID passwords** are not stored after the initial auth handshake.
Only the session token is persisted.
- **The web portal has no built-in authentication.** It is intended to be
deployed behind a NAT.
- Jackson has no clue what he's doing, use at your own risk

---

## License

Non-commercial usage and modification of JAS-specific code is licensed
under the MIT license.

Commercial usage requires explicit, written permission from Jackson Coxson.

All dependencies remain under their original licenses.

# securechat

A self-hosted, end-to-end encrypted direct messenger built over Tailscale identity, libsodium (`X25519` + `Ed25519` + `XChaCha20-Poly1305` + `Argon2id`), BLAKE2b hash-chained message history, a ciphertext-only Python blind relay, Ed25519 verify-before-serve static asset delivery, an `nftables` default-deny egress fence, and 581 automated server and client tests (+ 6 Playwright E2E specs). Part of [github.com/ZainAlzh](https://github.com/ZainAlzh).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/security-boundary-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/security-boundary-light.png">
  <img alt="securechat four-zone zero-trust security boundary diagram covering browser crypto, Tailscale CGNAT and Ed25519 verify-before-serve gate, blind FastAPI relay, and nftables UID-972 default-deny egress fence" src="assets/security-boundary-dark.png">
</picture>

## Why I built this

Most team chat tools are either SaaS platforms that hold your plaintext and metadata, or federated self-hosted stacks with huge operational footprints. I wanted a tiny, auditable 1:1 hub-and-spoke messenger that runs on a single Tailscale host, never sees a byte of plaintext or private keys on the server, detects both server-side history tampering and silent key swaps on the client, and cannot initiate a single outbound TCP/UDP packet from its service UID even if the Python process were compromised.

## Security architecture

- **Client-side cryptography (`client/src/crypto/`):**
  - Identity generation uses `libsodium-wrappers-sumo` (`X25519` box keypair + `Ed25519` signing keypair, with `keyId = b64url(BLAKE2b-8(signPub || boxPub))`).
  - Master recovery uses an EFF 7,776-word diceware passphrase wrapped with `Argon2id` (`crypto_pwhash`) and `crypto_secretbox_easy` (with strict client-side KDF parameter bounds before hashing and `sodium.memzero` cleanup of temporary buffers).
  - Optional device-bound quick unlock layers a non-extractable WebCrypto `AES-GCM` device key in IndexedDB over an Argon2id-wrapped inner secretbox.
  - Every message canonicalizes its protocol version, conversation ID, message ID, sender/recipient key IDs, timestamp, sequence number, prior hash, body, attachment metadata, and reply target into a deterministic binary payload, signs it with `Ed25519`, seals a per-recipient `crypto_box_seal` ciphertext, and chains each message onto the previous BLAKE2b hash so forks, omissions, and rewrites fail loudly.
  - Out-of-band verification uses a symmetric, bias-free 60-digit safety number (`safetyNumber`) over both parties' `userId || boxPub || signPub`.
  - Attachments are downscaled and encrypted client-side with per-file random keys before upload; the server stores opaque random-ID ciphertext blobs with per-user and global quotas (`429`, never silent eviction) and serves them strictly as `application/octet-stream` + `Content-Disposition: attachment`.
- **Blind-relay server (`server/securechat_server/`):**
  - **Source-IP Tailscale auth (`identity_auth.py`):** Maps connecting CGNAT (`100.64.0.0/10`) peers via `tailscale whois --json`, explicitly rejecting loopback, RFC1918 LAN, link-local, and the relay host's own tailnet IP (`self_ips`) before calling `whois`. Never trusts `X-Forwarded-For`.
  - **Per-session Ed25519 challenge (`challenge.py`, `api.py`):** Every authenticated session must prove possession of its pinned `Ed25519` signing key; WebSockets authenticate before `accept()` using single-use 30-second tickets minted over the CSRF-protected REST route.
  - **Strict origin & browser hardening (`origin_guard.py`, `app.py`):** Exact same-origin CORS (zero wildcards), `X-SecureChat: 1` custom header + Fetch-Metadata CSRF enforcement, `TrustedHostMiddleware`, disabled OpenAPI docs, `Content-Security-Policy` with `require-trusted-types-for 'script'` and `'wasm-unsafe-eval'` (no `'unsafe-eval'`, no inline scripts, `worker-src 'none'`), plus mechanical XSS/service-worker source-scan tests.
  - **Verify-before-serve client releases (`release.py`, `release_tool.py`):** When `SECURECHAT_CLIENT_DIST` is set, the server verifies the detached `Ed25519` signature (`release-manifest.json.sig`) and every asset's SHA-256 against the pinned `SECURECHAT_RELEASE_PUBKEY`, rejects unlisted files and symlinks, and loads verified bytes into read-only in-memory `MappingProxyType` buffers to close post-boot TOCTOU races.
- **OS egress isolation (`deploy/`):**
  - `deploy/securechat-egress.nft` scopes a positive-match default-deny `nftables` output chain to the dedicated static `securechat` UID (`972`), permitting only `ct state established,related ct direction reply` packets and counting/dropping all new outbound IPv4/IPv6 TCP, UDP/DNS, and ICMP traffic (including loopback TCP and private LAN subnets).
  - `deploy/securechat.service` binds `Requires=securechat-egress.service`, verifies the active ruleset SHA-256 in `ExecStartPre`, binds `uvicorn` strictly to `tailscale0`, and enables full systemd filesystem/syscall sandboxing.

## Repository layout

- `server/securechat_server/`: FastAPI blind relay, SQLite WAL ciphertext store, opaque blob store, WebSocket push hub, verify-before-serve loader, and `securechat-admin` operator CLI.
- `server/tests/`: 285 pytest server, crypto-wire, membership, blob-quota, WebSocket, CLI, and verify-before-serve tests.
- `client/src/`: Preact + TypeScript browser client (`crypto/`, `api/`, `media/`, `store/`, `ui/`), with 296 Vitest unit and static security-scan tests.
- `client/e2e/`: Playwright CSP/XSS security tests and a two-browser live end-to-end messaging harness (`server/tests/e2e_harness.py`).
- `deploy/`: Linux `systemd` + `nftables` deployment templates, portable release sign/verify wrappers, identity-map provisioning helper, and egress isolation verifier.

## Quickstart & tests

### Server (Python 3.12+)

```sh
python3 -m venv server/.venv
source server/.venv/bin/activate
pip install -e "./server[dev]"
(cd server && pytest -q)
```

### Client (Node 22+)

```sh
cd client
npm ci
npm run typecheck
npm test
npm run build
```

### Static deployment checks & release signing

```sh
# Validate nftables default-deny fence & systemd unit statically
bash deploy/test_isolation.sh --self-check

# Generate an off-host Ed25519 release keypair and sign/verify a built bundle
securechat-admin gen-release-key --priv /tmp/sc-priv.pem --pub /tmp/sc-pub.pem
bash deploy/build_release.sh --key /tmp/sc-priv.pem --pubkey /tmp/sc-pub.pem --no-build
bash deploy/verify_release.sh --pubkey /tmp/sc-pub.pem
```

Operator maintenance commands are exposed via `securechat-admin` (`gen-release-key`, `sign-release`, `verify-release`, `confirm-key`, `gc-blobs`).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

# Verify-Before-Serve Release Contract

SecureChat's blind relay never serves an unverified client bundle. Whenever
`SECURECHAT_CLIENT_DIST` is set, the server verifies the static bundle before
opening its listening socket:

1. **Pinned Ed25519 public key (`SECURECHAT_RELEASE_PUBKEY`):** Required when
   `SECURECHAT_CLIENT_DIST` is configured. The private signing key stays off the
   relay host on the operator's build machine; only the SubjectPublicKeyInfo PEM
   public key is deployed read-only on the server.
2. **Detached signature verification:** On boot, `securechat_server.release.verify_release`
   reads `release-manifest.json` and `release-manifest.json.sig` once and verifies
   the raw Ed25519 signature over the exact manifest bytes.
3. **Complete asset hashing and non-regular file rejection:** Every regular file
   under the release directory must be listed in `release-manifest.json` with a
   matching SHA-256 digest and overall `release_hash`. Unlisted files, path
   traversal entries, symlinks, FIFOs, and missing `index.html` fail closed.
4. **Immutable in-memory serving (TOCTOU mitigation):** Verified bytes are loaded
   once into read-only `MappingProxyType` buffers in memory and served from RAM
   rather than re-reading disk per request.

## Signing and verifying a release

Generate an off-host Ed25519 keypair once:

```sh
securechat-admin gen-release-key \
  --priv ~/.config/securechat/release-signing.pem \
  --pub  /etc/securechat/release-pubkey.pem
```

Build and sign the client bundle (portable across Linux and macOS):

```sh
bash deploy/build_release.sh --key ~/.config/securechat/release-signing.pem
bash deploy/verify_release.sh --pubkey /etc/securechat/release-pubkey.pem
```

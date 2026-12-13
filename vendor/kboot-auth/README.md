# kboot-auth

100% Pure-K cryptography, authentication, and authorization package for [**KBoot**](https://github.com/kense-labs/kboot) — the full-stack web and microservices framework for the [K programming language](https://github.com/kense-labs/klang).

## Core Capabilities

- **Module**: `kboot_auth` (`kboot_auth.k`) — zero custom C/C++ wrappers.
- **Pure-K Crypto Primitives**: 16-word sliding-window SHA-256, 8-slot cached-midstate HMAC-SHA256, in-register `u32[8]` PBKDF2-SHA256, constant-time equality, and 128-byte LUT Base64URL codec.
- **Tokens & Identity**: HS256 JWT with strict `iss`/`aud`/`leeway` validation (`jwt_verify_hs256_strict`) and zero-downtime key rotation (`jwt_verify_hs256_rotated`), hash-only API keys (`api_key_generate` / `api_key_verify`), Personal Access Tokens (`pat_*`), CSRF double-submit tokens, OAuth 2.1 PKCE S256 (`oauth_*`), temporary signed URLs (`signed_url_*`), signed cookies, hierarchical scope RBAC, and DDD Policy Gate.

## Development & Testing

Mounted as a Git submodule at `packages/kboot-auth` inside [`kense-labs/kboot`](https://github.com/kense-labs/kboot):

```bash
git clone --recursive https://github.com/kense-labs/kboot.git
cd kboot/packages/kboot-auth
k test --locked
```

## License

MIT © Kense Labs

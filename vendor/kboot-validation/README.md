# kboot-validation

Compile-time typed input validation and zero-macro serialization for [**KBoot**](https://github.com/kense-labs/kboot) — the 100% Pure-K full-stack web and microservices framework for the [K programming language](https://github.com/kense-labs/klang).

## Core Capabilities

- **Module**: `kboot_validation` (`kboot_validation.k`) — zero runtime reflection, zero custom C/C++ wrappers.
- **Compile-Time Validators**: `@Required`, `@MinLen`, `@MaxLen`, `@Range`, `@Email`, `@Slug`, `@Uuid`, `@AlphaNum`, `@OneOf`, SSRF-hardened `@PublicUrl`, `@Sensitive` log redaction, `@JsonName`, and `@JsonIgnore`, expanded via `const for` with a 128-byte ASCII bitmask LUT.
- **Typed Codecs & Errors**: Zero-macro `fields<T>` Struct↔JSON & URL-encoded form/query codecs, tri-state `Patch<T>` partial updates, and RFC 422 JSON validation error bags.

## Development & Testing

Mounted as a Git submodule at `packages/kboot-validation` inside [`kense-labs/kboot`](https://github.com/kense-labs/kboot):

```bash
git clone --recursive https://github.com/kense-labs/kboot.git
cd kboot/packages/kboot-validation
k test --locked
```

## License

MIT © Kense Labs

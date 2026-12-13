# kboot-ddd

Zero-dependency Domain-Driven Design (DDD) kernel for [**KBoot**](https://github.com/kense-labs/kboot) — the 100% Pure-K full-stack web and microservices framework for the [K programming language](https://github.com/kense-labs/klang).

## Core Capabilities

- **Module**: `kboot_ddd` (`kboot_ddd.k`) — sits at the root of the KBoot dependency graph with zero internal dependencies.
- **Strategic & Tactical DDD Decorators**: `@BoundedContext`, `@Aggregate`, `@Entity`, `@ValueObject`, `@DomainEventMeta`, `@EventListener`, `@CommandHandler`, `@QueryHandler`, `@Policy`.
- **Invariants & Concurrency**: Checked overflow-safe `Money`, `EntityId`, `AggregateMeta` CAS optimistic locking, composable `Specification`, `EventCollector`, and `UnitOfWork` transactional outbox staging.

## Development & Testing

Mounted as a Git submodule at `packages/kboot-ddd` inside [`kense-labs/kboot`](https://github.com/kense-labs/kboot):

```bash
git clone --recursive https://github.com/kense-labs/kboot.git
cd kboot/packages/kboot-ddd
k test --locked
```

## License

MIT © Kense Labs

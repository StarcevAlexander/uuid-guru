# uuid-guru

**UUID parsing, formatting and generation for Rust** — canonical, braced, URN and simple forms, validation, nil/max UUIDs, version/variant introspection, timestamp-based v7 and random v4 with a deterministic xorshift PRNG. Zero dependencies.

## Install

```toml
[dependencies]
uuid-guru = "0.1"
```

## Use

```rust,ignore
use uuid_guru::{Uuid, Xorshift};

let id = Uuid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
assert_eq!(id.braced(), "{550e8400-e29b-41d4-a716-446655440000}");

let random = Uuid::v4_with(&mut Xorshift::seeded(42));
let ordered = Uuid::now_v7();
```

## What is covered

- Parsing canonical, braced `{...}`, URN `urn:uuid:` and 32-digit simple forms; case-insensitive.
- Formatting: `hyphenated`, `simple`, `braced`, `urn`, `Display`, `FromStr`.
- Version/variant introspection; nil and max constants with full ordering.
- v4 random UUIDs via xorshift64* (seedable, reproducible).
- v7 timestamp-ordered UUIDs: 48-bit Unix milliseconds, monotonic across time.

## License

MIT OR Apache-2.0

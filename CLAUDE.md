# CLAUDE.md

Guidance for Claude / Copilot agents working in this repository.

## Project

`netbox-rwhoisd` is a standalone, [tokio](https://tokio.rs)-based Rust **binary**
that serves the [Referral Whois (RWhois) protocol — RFC 2167](https://datatracker.ietf.org/doc/html/rfc2167),
sourcing IP-address data from a [NetBox](https://netbox.dev) 4.x instance over
its REST API.

It is glue: the wire-protocol work lives upstream in
[`rwhois-server`](https://github.com/ogital-net/rwhois-server) and the NetBox
HTTP client lives in [`netbox-client`](https://github.com/ogital-net/netbox-client).
This crate wires the two together, mapping NetBox prefix / IP / site / contact
records into rwhois `class:attr:value` records.

This is a **binary**, not a library. There is no public API surface.

## Upstream dependencies

Both upstream crates are owned by us. They are pinned as **git** dependencies
on `main` until they publish to crates.io.

- `rwhois-server` — tokio server library implementing the RFC 2167 wire
  protocol. We implement its `QueryHandler` trait (and, in v0.1, minimal
  `SchemaProvider` and `SoaProvider` impls).
- `netbox-client` — async, runtime-agnostic HTTP client for NetBox's REST API.
  We use the IPAM (`prefixes`, `ip_addresses`, `aggregates`), DCIM (`sites`),
  and tenancy / contacts / extras submodules.

### Upstream-first policy

These libraries are ours. **Do not add in-tree workarounds for missing or
broken behaviour.** When you hit a gap:

1. Leave a `// UPSTREAM(<crate>):` TODO comment at the call site describing
   what's missing and the minimal fix.
2. Mention the gap in the PR / commit message so it can be tracked.
3. Land the fix or new feature in the upstream crate, not here.

This applies equally to API gaps in `netbox-client`, missing model fields,
protocol-level bugs in `rwhois-server`, and anything else upstream-shaped.

## v0.1 scope

Queryable surface (read-only):

- IPAM **prefixes** (CIDR lookup — primary use case)
- IPAM **IP addresses** (host lookup)
- **Tenants** and **contacts** attached to a prefix
- **Sites** and locations
- **ASNs**, **RIRs**, **aggregates**

Lookup framing: *"return the downstream-assignment info we hold on this
address — typically the site associated with the matching prefix."*

### Lookup semantics

- IP address query → match the IP, then walk **up** the parent prefix chain.
- CIDR query → match the prefix, then walk **up** parent prefixes.
- Emit one record per containing prefix, **most-specific first**, terminated
  by `%ok`. Mirrors the multi-record shape real-world rwhois servers return
  (e.g. ARIN-referred Frontier rwhois returning both `47.176.208.128/27` and
  `47.176.0.0/16`).

### Out of scope for v0.1

- **Referrals** — flat directory only; no `%referral` blocks. The "R" is
  deferred to a later version.
- **Registration** (`-register`).
- **Slave / transfer** (`-xfer`).
- **Authentication** and IP ACLs — rely on network-level controls
  (firewall / reverse proxy).
- **Persistent storage** — cache only.
- **Indirect-handle (`;I`) resolution** — handles are emitted on records but
  follow-up handle queries are not answered. Handle namespace is kept stable
  so a future version can answer them.
- **Cache invalidation via NetBox webhooks** — TTL-only for now.

## Schema mapping

Two rwhois classes are exposed.

### `network` class

Attributes are emitted in this order to mirror real-world rwhois records:

| Attribute             | Source                                                                      |
| --------------------- | --------------------------------------------------------------------------- |
| `Auth-Area`           | Covering NetBox aggregate / RIR-equivalent prefix                           |
| `ID`                  | Stable handle `NET-<dashed-cidr>` derived from the NetBox prefix            |
| `Network-Name`        | NetBox prefix `name` (fallback: dashed CIDR)                                |
| `IP-Network`          | The CIDR                                                                    |
| `Org-Name;I`          | NetBox **site** `name` (indirect handle form). Tenant is *not* used here.   |
| `Street-Address`      | NetBox site physical address                                                |
| `City`                | NetBox site                                                                 |
| `State`               | NetBox site                                                                 |
| `Postal-Code`         | NetBox site                                                                 |
| `Country-Code`        | NetBox site                                                                 |
| `Tech-Contact;I`      | NetBox contact assignment via contact-role on prefix or site (handle)       |
| `Admin-Contact;I`     | NetBox contact assignment via contact-role (handle)                         |
| `Abuse-Contact;I`     | NetBox contact assignment via contact-role (handle)                         |
| `Updated`             | `last_updated` formatted `YYYYMMDD`                                         |
| `Updated-By`          | Best-effort; omitted if NetBox lacks audit author for the object            |
| `Class-Name`          | Literal `network`                                                           |

After the fixed attributes, **all** NetBox custom-fields on the prefix are
appended verbatim as `network:<cf-key>:<value>`. (PoC: dump everything; our
custom-fields are address-related and intentionally public.)

### `host` class

Mirrors the `network` shape, prefixed with host-specific fields:

| Attribute        | Source                                                       |
| ---------------- | ------------------------------------------------------------ |
| `IP`             | The address                                                  |
| `DNS-Name`       | NetBox `dns_name`                                            |
| `Description`    | NetBox `description`                                         |
| `Status`         | NetBox `status`                                              |
| `Role`           | NetBox `role`                                                |
| `Org-Name;I`     | Parent prefix's site name                                    |
| (address block)  | Inherited from parent prefix's site                          |
| (contacts)       | Inherited from parent prefix                                 |
| `Updated`        | `YYYYMMDD`                                                   |
| `Class-Name`     | Literal `host`                                               |

All NetBox custom-fields on the IP address are appended verbatim.

## Configuration

Env vars + CLI flags (clap) only — no config file.

| Setting                  | Env var                          | CLI flag             | Default            |
| ------------------------ | -------------------------------- | -------------------- | ------------------ |
| NetBox base URL          | `NETBOX_URL`                     | `--netbox-url`       | *(required)*       |
| NetBox API token         | `NETBOX_TOKEN`                   | `--netbox-token`     | *(required)*       |
| Bind address             | `RWHOISD_BIND`                   | `--bind`             | `0.0.0.0:4321`     |
| rwhois hostname (banner) | `RWHOISD_HOSTNAME`               | `--hostname`         | system hostname    |
| Cache TTL (seconds)      | `RWHOISD_CACHE_TTL`              | `--cache-ttl`        | `60`               |
| Idle timeout (seconds)   | `RWHOISD_IDLE_TIMEOUT`           | `--idle-timeout`     | `120`              |
| Max connections          | `RWHOISD_MAX_CONNECTIONS`        | `--max-connections`  | `256`              |
| Log filter               | `RUST_LOG`                       | `--log`              | `info`             |

## Crate layout

```
src/
  main.rs            clap parsing, env loading, tracing init, build
                     NetboxClient + Server, run
  config.rs          Config struct + env/CLI resolution
  cache.rs           moka-backed cache wrapping the NetBox source
  netbox/
    mod.rs           NetboxSource trait + NetboxApiSource impl over
                     NetboxClient
    lookup.rs        most-specific + walk-up prefix resolution; host
                     resolution
    map.rs           NetBox model -> rwhois (class, attr, value) tuples
  handler.rs         NetboxQueryHandler implementing
                     rwhois::handler::QueryHandler (plus minimal Schema /
                     SOA providers)
```

The server is wired as roughly:

```rust
let nb = NetboxClient::new(&cfg.netbox_url, &cfg.netbox_token)?;
let source = CachedSource::new(NetboxApiSource::new(nb), cfg.cache_ttl);
let handler = NetboxQueryHandler::new(source);

Server::builder()
    .hostname(&cfg.hostname)
    .query_handler(handler)
    // .schema_provider(...)
    // .soa_provider(...)
    .bind(cfg.bind)
    .await?
    .serve()
    .await
```

## Design conventions

- **Async-trait-free**: handler / provider traits return
  `futures::future::BoxFuture` (manually desugared). Implementations use
  `async move { … }.boxed()`. Do not pull in the `async-trait` crate.
- **No globals**: per-connection state lives in the rwhois `Session`; shared
  state (cache, NetBox client) is held by the handler behind `Arc`.
- **Errors**: a crate-local `thiserror`-based `Error`. Transport / NetBox
  failures map to rwhois protocol errors via response codes (see
  `rwhois::wire::code` and the C reference's `client_msgs.c`). `404`-shaped
  NetBox responses become `%error 230 No Objects Found`.
- **Tracing**: `tracing` crate; instrument the per-connection task and the
  per-query handler with spans (`peer`, `query`). No `println!` /
  `eprintln!` in code paths.
- **CRLF on the wire**: handled by `rwhois-server`; we never write to the
  socket directly.
- **Zero-copy where it matters**: prefer `&str` / `Cow<'_, str>` when
  formatting record values; the crate's `ResponseWriter::record_attr` takes
  `&str`.

## Working in this repo

```sh
cargo build
cargo test
cargo clippy --all-targets -- -W clippy::pedantic
```

Run all three before declaring a task done. Pedantic clippy is advisory —
suppress with `#[allow(...)]` and a brief justification when it conflicts
with readability or the Rust API Guidelines.

For protocol-wire questions, consult the
[`rwhois-server` CLAUDE.md](https://github.com/ogital-net/rwhois-server/blob/main/CLAUDE.md)
and the vendored C reference in that repo (`ref/rwhoisd/`).

For NetBox HTTP-shape questions (pagination, filters, error envelope),
consult the [`netbox-client` CLAUDE.md](https://github.com/ogital-net/netbox-client/blob/main/CLAUDE.md)
and `schema.json` in that repo.

## Future work (not in v0.1)

- `%referral` emission driven by a NetBox custom-field or tag on prefixes
  hosted by another rwhois server.
- Indirect-handle (`;I`) resolution as follow-up queries.
- Webhook-driven cache invalidation.
- Authentication / IP ACL surface (if not handled at the network layer).
- Periodic full sync into a local longest-prefix-match index for very large
  NetBox instances.

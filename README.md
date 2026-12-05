# Andon Cloud (`andon-cloud`)

**Best-in-class, provider-agnostic Rust SDKs for modern cloud & developer infrastructure — with native `L1` plan-and-approve diffs, zero-leak secret handling, and automatic retry/rate-limit resilience.**

Built in Rust 2024 (`#![forbid(unsafe_code)]`, `rustls`, zero OpenSSL dependency) as a modular Cargo workspace: pull in the standalone provider crate you need, or program against the unified `andon-cloud-core` traits so Cloudflare, exe.dev, Hostinger, Railway, Vercel, Neon, Supabase, PostHog, Sentry, Fly.io, Render, and AWS slip cleanly behind one abstraction.

```
                   ┌──────────────────────────────────────────────┐
                   │             andon-cloud-core                 │
                   │  DnsProvider · CustomDomainProvider          │
                   │  DeployProvider · EnvSecretProvider          │
                   │  TelemetryProvider · DatabaseProvider        │
                   │  PlanDiff (L1 dry-run) · SecretString · HTTP │
                   └──────────────────────┬───────────────────────┘
                                          │
      ┌───────────────┬───────────────────┼───────────────────┬──────────────┐
      ▼               ▼                   ▼                   ▼              ▼
andon-cloudflare  andon-exedev      andon-hostinger     andon-railway  andon-vercel
  (Full v4 API)  (HTTPS /exec VM)  (Domains/DNS/VPS)    andon-neon     andon-supabase
                                                        andon-fly      andon-posthog
                                                        andon-render   andon-sentry
                                                                       andon-aws
```

## Design Guarantees

- **Zero-leak secrets**: `SecretString` zeroizes memory on drop and always formats as `[REDACTED]` in `Debug` and `Display`.
- **Native `L1` Plan-and-Approve**: Every mutating trait exposes dry-run `PlanDiff` previews (`Create`, `Update`, `Delete`, `NoOp` + `BlastRadius`) before anything touches production.
- **Resilient by default**: Built-in `429 Retry-After` honoring, exponential backoff with jitter, idempotency headers, and structured `tracing` spans.
- **Complete native API + abstract traits**: Every provider crate exposes *both* its full native typed API (plus a typed raw escape hatch for brand-new beta endpoints) *and* implementations of the shared `andon-cloud-core` traits.
- **Zero `unsafe`, pure Rust TLS**: `#![forbid(unsafe_code)]` workspace-wide, `reqwest` over `rustls`.

## Crates

| Crate | Coverage | Abstract Traits Implemented |
|---|---|---|
| [`andon-cloud-core`](crates/andon-cloud-core) | Shared traits, `PlanDiff`, `SecretString`, `HttpTransport`, pagination, `CloudError` | Core definitions |
| [`andon-cloudflare`](crates/andon-cloudflare) | Full Cloudflare v4 API: Zones, DNS, DNSSEC, Custom Hostnames (SSL for SaaS), Workers (multipart ES modules + bindings, Custom Domains, Routes, Crons, Secrets, Tail, Deployments), KV, R2, D1, Queues, Hyperdrive, Durable Objects, Pages, WAF/Rulesets, Turnstile, Zero Trust, Accounts, Quotas, Email Routing, AI Gateway, Vectorize + raw v4 client | `DnsProvider`, `CustomDomainProvider`, `DeployProvider`, `EnvSecretProvider`, `TelemetryProvider`, `DatabaseProvider` |
| [`andon-exedev`](crates/andon-exedev) | exe.dev unified `POST /exec` control plane: persistent VM lifecycle (`new`/`ls`/`rm`/`restart`/`cp`/`rename`), custom domains & HTTPS sharing, remote `ssh` exec, `.env` secret sync, journald logs | `CustomDomainProvider`, `DeployProvider`, `EnvSecretProvider`, `TelemetryProvider` |
| [`andon-hostinger`](crates/andon-hostinger) | Hostinger Public REST API (`/api/domains/v1`, `/api/dns/v1`, `/api/vps/v1`, `/api/billing/v1`): Domain portfolio, DNS zone CRUD/validate/snapshots, VPS lifecycle/metrics/backups/snapshots, SSH keys, Firewalls, Docker Manager, Billing | `DnsProvider`, `DeployProvider`, `TelemetryProvider` |
| [`andon-railway`](crates/andon-railway) | Railway GraphQL v2 API: projects, services, deployments, rollbacks, variables, deployment logs | `DeployProvider`, `EnvSecretProvider`, `TelemetryProvider` |
| [`andon-vercel`](crates/andon-vercel) | Vercel REST v9/v13 API: projects, deployments, rollbacks, domains, DNS, env vars | `DnsProvider`, `CustomDomainProvider`, `DeployProvider`, `EnvSecretProvider` |
| [`andon-neon`](crates/andon-neon) | Neon Serverless Postgres API v2: projects, branches, databases | `DatabaseProvider` |
| [`andon-supabase`](crates/andon-supabase) | Supabase Management API v1: projects, branches, Edge Function secrets | `DatabaseProvider`, `EnvSecretProvider` |
| [`andon-posthog`](crates/andon-posthog) | PostHog REST & HogQL API: `$exception` error tracking issues, issue resolution, HogQL analytics | `TelemetryProvider` |
| [`andon-sentry`](crates/andon-sentry) | Sentry REST API v0: organizations, unresolved issues, issue status transitions | `TelemetryProvider` |
| [`andon-fly`](crates/andon-fly) | Fly.io Machines API v1: apps, machines, restarts, secrets | `DeployProvider`, `EnvSecretProvider` |
| [`andon-render`](crates/andon-render) | Render REST API v1: services, deploys, rollbacks, custom domains, env vars, managed Postgres | `CustomDomainProvider`, `DeployProvider`, `EnvSecretProvider`, `DatabaseProvider` |
| [`andon-aws`](crates/andon-aws) | Lightweight pure-Rust AWS SigV4 client: STS identity & Route53 DNS + generic SigV4 transport | `DnsProvider` |

## Quickstart (Cloudflare + L1 Dry-Run DNS Diff)

```rust,no_run
use andon_cloud_core::{
    DnsProvider, DnsRecordInput, DnsRecordType, SecretString,
};
use andon_cloudflare::{CloudflareAuth, CloudflareClient};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let token = SecretString::new(std::env::var("CLOUDFLARE_API_TOKEN")?);
    let cf = CloudflareClient::new(CloudflareAuth::api_token(token))?
        .with_account_id(std::env::var("CLOUDFLARE_ACCOUNT_ID")?);

    // 1. Free read: list zones via native Cloudflare v4 API
    let zones = cf.zones().list(Default::default()).await?;
    let zone_id = &zones.result[0].id;

    // 2. L1 Plan-and-Approve: compute exact diff without mutating production
    let desired = vec![DnsRecordInput {
        name: "app.example.test".into(),
        record_type: DnsRecordType::Cname,
        content: "example-app.pages.dev".into(),
        ttl: Some(1),
        proxied: Some(true),
        priority: None,
        comment: Some("Managed by Andon Cloud".into()),
    }];

    let plan = cf.plan_dns_sync(zone_id, &desired).await?;
    println!("{}", plan.render_summary());

    // 3. Apply only after explicit approval
    if !plan.is_empty() {
        let outcome = cf.apply_dns_plan(zone_id, &plan).await?;
        println!("Applied {} change(s)", outcome.applied);
    }
    Ok(())
}
```

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

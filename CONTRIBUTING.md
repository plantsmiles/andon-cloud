# Contributing to `andon-cloud`

## Standards

- **Rust 2024 edition** (`rust-version = "1.85"`), `#![forbid(unsafe_code)]`, `rustls` TLS (no OpenSSL).
- **Zero warnings**: `cargo clippy --workspace --all-targets -- -D warnings` must pass cleanly.
- **Secret hygiene**: Never accept or store API keys as plain `String`; use `andon_cloud_core::SecretString` and verify no secret value appears in logs or serialized `PlanDiff` payloads.
- **Provider-agnostic traits first**: Implement every applicable trait from `andon-cloud-core` (`DnsProvider`, `CustomDomainProvider`, `DeployProvider`, `EnvSecretProvider`, `TelemetryProvider`, `DatabaseProvider`) alongside the provider's native typed API.
- **Deterministic tests**: Every provider crate must ship `wiremock` integration tests requiring zero live credentials or external network access.

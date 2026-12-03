# Architecture

`andon-cloud` separates **provider-agnostic infrastructure orchestration** from **provider-specific APIs**:

1. **`andon-cloud-core`** defines small, object-safe async traits (`DnsProvider`, `CustomDomainProvider`, `DeployProvider`, `EnvSecretProvider`, `TelemetryProvider`, `DatabaseProvider`) so callers such as Andon OS can hold `Arc<dyn DnsProvider>` in a runtime registry configured purely from TOML.
2. **Plan-before-Apply (`L1`)**: Every mutating operation separates planning (`plan_* -> PlanDiff`) from execution (`apply_* -> ApplyOutcome`). Plans carry explicit `BlastRadius` (`ReadOnly`, `Low`, `Medium`, `High`, `Destructive`), per-field diffs, and optional `RollbackHandle` snapshots.
3. **Secret Hygiene**: All API keys and tokens are wrapped in `SecretString` (`zeroize` on drop, redacted `Debug`/`Display`). Secret values are never serialized into logs, errors, or plan outputs.
4. **Transport Resilience**: `HttpTransport` handles transient `429` (`Retry-After` header parsing) and `5xx` responses with bounded exponential backoff, jitter, configurable timeouts, and structured `tracing` instrumentation.
5. **No Lowest-Common-Denominator Lock-In**: Each provider crate exposes its *full* native typed API (e.g., `CloudflareClient::zones()`, `::dns()`, `::custom_hostnames()`, `::workers()`, `::pages()`, `::storage()`, `::security()`, `::accounts()`) plus a typed raw request escape hatch so callers never get blocked waiting for a wrapper release.

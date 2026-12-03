//! Example: read-only Cloudflare zone inspection + `L1` dry-run DNS diff plan.
//!
//! Run with:
//! `CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ZONE_ID=... cargo run -p andon-cloudflare --example dns_plan_and_apply`

use andon_cloud_core::{DnsProvider, DnsRecordInput, DnsRecordType, SecretString};
use andon_cloudflare::{CloudflareAuth, CloudflareClient};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let token = SecretString::new(std::env::var("CLOUDFLARE_API_TOKEN")?);
    let zone_id = std::env::var("CLOUDFLARE_ZONE_ID")?;
    let cf = CloudflareClient::new(CloudflareAuth::api_token(token))?;

    let desired = vec![DnsRecordInput {
        name: "app.example.test".into(),
        record_type: DnsRecordType::Cname,
        content: "example-app.pages.dev".into(),
        ttl: Some(1),
        proxied: Some(true),
        priority: None,
        comment: Some("Planned by andon-cloudflare".into()),
    }];

    let plan = cf.plan_dns_sync(&zone_id, &desired).await?;
    println!("{}", plan.render_summary());
    Ok(())
}

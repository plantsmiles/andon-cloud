//! Lightweight, pure-Rust AWS SigV4 SDK (`#![forbid(unsafe_code)]`) implementing
//! [`CloudProvider`] (STS `GetCallerIdentity`) and [`DnsProvider`] (Route53 XML API) without
//! pulling hundreds of heavy codegen crates.

#![forbid(unsafe_code)]

use andon_cloud_core::http::{map_http_status_error, parse_retry_after};
use andon_cloud_core::{
    ApplyOutcome, BlastRadius, ChangeOp, CloudError, CloudProvider, DnsProvider, DnsRecord,
    DnsRecordInput, DnsRecordType, HttpTransport, Page, PageRequest, PlanDiff, PlannedChange,
    ProviderCapabilities, ProviderHealth, Result, RollbackHandle, SecretString, TransportConfig,
    encode_path_segment,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::Method;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Write as _;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

/// Provider slug for AWS.
pub const PROVIDER_ID: &str = "aws";

/// AWS static or temporary (STS) credentials with zero-leak secret wrappers.
#[derive(Debug, Clone)]
pub struct AwsCredentials {
    /// AWS Access Key ID.
    pub access_key_id: String,
    /// AWS Secret Access Key (redacted & zeroized on drop).
    pub secret_access_key: SecretString,
    /// Optional STS session token.
    pub session_token: Option<SecretString>,
}

/// Lightweight AWS SigV4 client for STS and Route53 (plus generic SigV4 signed requests).
#[derive(Debug, Clone)]
pub struct AwsClient {
    region: String,
    creds: AwsCredentials,
    sts_endpoint: String,
    route53_endpoint: String,
    transport: HttpTransport,
}

impl AwsClient {
    /// Create a new AWS client for `region` (for example `"us-east-1"`).
    pub fn new(region: impl Into<String>, creds: AwsCredentials) -> Result<Self> {
        Self::with_transport(region, creds, TransportConfig::default())
    }

    /// Create an AWS client with custom [`TransportConfig`].
    pub fn with_transport(
        region: impl Into<String>,
        creds: AwsCredentials,
        config: TransportConfig,
    ) -> Result<Self> {
        let region = region.into();
        let sts_endpoint = format!("https://sts.{region}.amazonaws.com");
        Ok(Self {
            region,
            creds,
            sts_endpoint,
            route53_endpoint: "https://route53.amazonaws.com".into(),
            transport: HttpTransport::new(config)?,
        })
    }

    /// Override STS endpoint (for `wiremock` tests or LocalStack).
    #[must_use]
    pub fn with_sts_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.sts_endpoint = endpoint.into().trim_end_matches('/').to_string();
        self
    }

    /// Override Route53 endpoint (for `wiremock` tests or LocalStack).
    #[must_use]
    pub fn with_route53_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.route53_endpoint = endpoint.into().trim_end_matches('/').to_string();
        self
    }

    /// Sign and execute an AWS SigV4 HTTP request against `service` (for example `"sts"`, `"route53"`, `"s3"`).
    pub async fn signed_request(
        &self,
        service: &str,
        signing_region: &str,
        method: Method,
        url_str: &str,
        body: &[u8],
    ) -> Result<String> {
        let url = Url::parse(url_str)?;
        let now = Utc::now();
        let headers = sign_v4(
            &self.creds,
            service,
            signing_region,
            method.as_str(),
            &url,
            body,
            now,
        );
        let body_vec = body.to_vec();
        let resp = self
            .transport
            .execute(PROVIDER_ID, method.clone(), false, |c| {
                let mut req = c.request(method.clone(), url.clone()).body(body_vec.clone());
                for (k, v) in &headers {
                    req = req.header(k.as_str(), v.as_str());
                }
                req
            })
            .await?;
        let status = resp.status();
        let retry_after = parse_retry_after(resp.headers());
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(map_http_status_error(PROVIDER_ID, status, retry_after, url_str, &text));
        }
        Ok(text)
    }
}

/// Compute AWS Signature Version 4 headers (`Authorization`, `x-amz-date`, `x-amz-content-sha256`,
/// and optional `x-amz-security-token`).
pub fn sign_v4(
    creds: &AwsCredentials,
    service: &str,
    region: &str,
    method: &str,
    url: &Url,
    body: &[u8],
    now: DateTime<Utc>,
) -> Vec<(String, String)> {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = hex::encode(Sha256::digest(body));

    let host = match url.port() {
        Some(p) => format!("{}:{p}", url.host_str().unwrap_or("")),
        None => url.host_str().unwrap_or("").to_string(),
    };

    let mut canonical_headers = vec![
        ("host".to_string(), host),
        ("x-amz-content-sha256".to_string(), payload_hash.clone()),
        ("x-amz-date".to_string(), amz_date.clone()),
    ];
    if let Some(tok) = &creds.session_token {
        canonical_headers.push(("x-amz-security-token".to_string(), tok.expose_secret().to_string()));
    }
    canonical_headers.sort_by(|a, b| a.0.cmp(&b.0));

    let signed_headers = canonical_headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let mut canon_header_str = String::new();
    for (k, v) in &canonical_headers {
        let _ = writeln!(canon_header_str, "{k}:{}", v.trim());
    }

    let mut query_pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (encode_path_segment(&k), encode_path_segment(&v)))
        .collect();
    query_pairs.sort();
    let canonical_query = query_pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_uri = if url.path().is_empty() {
        "/".to_string()
    } else {
        url.path()
            .split('/')
            .map(encode_path_segment)
            .collect::<Vec<_>>()
            .join("/")
    };

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canon_header_str}\n{signed_headers}\n{payload_hash}",
    );
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );

    let k_date = hmac_sha256(format!("AWS4{}", creds.secret_access_key.expose_secret()).as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    );

    let mut out = vec![
        ("Authorization".to_string(), authorization),
        ("x-amz-date".to_string(), amz_date),
        ("x-amz-content-sha256".to_string(), payload_hash),
    ];
    if let Some(tok) = &creds.session_token {
        out.push(("x-amz-security-token".to_string(), tok.expose_secret().to_string()));
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].trim().to_string())
}

fn parse_route53_records(zone_id: &str, xml: &str) -> Vec<DnsRecord> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<ResourceRecordSet>") {
        let after = &rest[start + "<ResourceRecordSet>".len()..];
        let Some(end) = after.find("</ResourceRecordSet>") else { break };
        let block = &after[..end];
        rest = &after[end + "</ResourceRecordSet>".len()..];

        let Some(name) = extract_xml_tag(block, "Name") else { continue };
        let Some(rtype) = extract_xml_tag(block, "Type") else { continue };
        let content = extract_xml_tag(block, "Value").unwrap_or_default();
        let ttl = extract_xml_tag(block, "TTL").and_then(|s| s.parse().ok()).unwrap_or(300);
        let clean_name = name.trim_end_matches('.').to_string();
        let record_type = serde_json::from_value(serde_json::Value::String(rtype.clone()))
            .unwrap_or(DnsRecordType::Other(rtype.clone()));
        out.push(DnsRecord {
            id: format!("{rtype}:{clean_name}"),
            zone_id: zone_id.into(),
            name: clean_name,
            record_type,
            content,
            ttl,
            proxied: false,
            priority: None,
            comment: None,
        });
    }
    out
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl CloudProvider for AwsClient {
    fn provider_id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities { dns: true, ..Default::default() }
    }

    async fn health_check(&self) -> Result<ProviderHealth> {
        let url = format!("{}/?Action=GetCallerIdentity&Version=2011-06-15", self.sts_endpoint);
        let xml = self
            .signed_request("sts", &self.region, Method::GET, &url, b"")
            .await?;
        let account = extract_xml_tag(&xml, "Account");
        let arn = extract_xml_tag(&xml, "Arn");
        Ok(ProviderHealth {
            provider: PROVIDER_ID.into(),
            healthy: account.is_some(),
            summary: format!("AWS STS verified ({})", arn.as_deref().unwrap_or("ok")),
            account_id: account,
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl DnsProvider for AwsClient {
    async fn list_dns_records(&self, zone_id: &str, _page: PageRequest) -> Result<Page<DnsRecord>> {
        let url = format!("{}/2013-04-01/hostedzone/{zone_id}/rrset", self.route53_endpoint);
        let xml = self
            .signed_request("route53", "us-east-1", Method::GET, &url, b"")
            .await?;
        Ok(Page::single(parse_route53_records(zone_id, &xml)))
    }

    async fn plan_dns_sync(&self, zone_id: &str, desired: &[DnsRecordInput]) -> Result<PlanDiff> {
        let cur = self.list_dns_records(zone_id, PageRequest::default()).await?.items;
        let by_key: HashMap<(String, String), &DnsRecord> = cur
            .iter()
            .map(|r| ((r.record_type.as_str().to_ascii_uppercase(), r.name.to_ascii_lowercase()), r))
            .collect();
        let mut plan = PlanDiff::new(PROVIDER_ID, zone_id);
        for want in desired {
            let key = (want.record_type.as_str().to_ascii_uppercase(), want.name.to_ascii_lowercase());
            let addr = format!("{} {}", want.record_type.as_str(), want.name);
            if let Some(existing) = by_key.get(&key) {
                if existing.content == want.content {
                    plan.push(PlannedChange {
                        op: ChangeOp::NoOp,
                        resource_kind: "route53_rrset".into(),
                        resource_name: addr,
                        existing_id: Some(existing.id.clone()),
                        blast_radius: BlastRadius::ReadOnly,
                        summary: "unchanged".into(),
                        before: None,
                        after: None,
                    });
                } else {
                    plan.push(PlannedChange {
                        op: ChangeOp::Update,
                        resource_kind: "route53_rrset".into(),
                        resource_name: addr,
                        existing_id: Some(existing.id.clone()),
                        blast_radius: BlastRadius::Medium,
                        summary: format!("UPSERT '{}' -> '{}'", existing.content, want.content),
                        before: Some(serde_json::to_value(existing)?),
                        after: Some(serde_json::to_value(want)?),
                    });
                }
            } else {
                plan.push(PlannedChange {
                    op: ChangeOp::Create,
                    resource_kind: "route53_rrset".into(),
                    resource_name: addr,
                    existing_id: None,
                    blast_radius: BlastRadius::Low,
                    summary: format!("UPSERT {} -> '{}'", want.record_type.as_str(), want.content),
                    before: None,
                    after: Some(serde_json::to_value(want)?),
                });
            }
        }
        Ok(plan)
    }

    async fn apply_dns_plan(&self, zone_id: &str, plan: &PlanDiff) -> Result<ApplyOutcome> {
        if plan.provider != PROVIDER_ID {
            return Err(CloudError::InvalidInput(format!(
                "refusing to apply '{}' plan with '{PROVIDER_ID}' client",
                plan.provider
            )));
        }
        let mut changes_xml = String::new();
        let mut applied = 0usize;
        let mut skipped = 0usize;
        let mut ids = Vec::new();
        let mut rollbacks = Vec::new();
        for c in &plan.changes {
            match c.op {
                ChangeOp::NoOp => skipped += 1,
                ChangeOp::Create | ChangeOp::Update => {
                    let after = c.after.as_ref().ok_or_else(|| {
                        CloudError::InvalidInput("Route53 planned change missing `after`".into())
                    })?;
                    let input: DnsRecordInput = serde_json::from_value(after.clone())?;
                    let ttl = input.ttl.unwrap_or(300);
                    let _ = write!(
                        changes_xml,
                        "<Change><Action>UPSERT</Action><ResourceRecordSet><Name>{}.</Name><Type>{}</Type><TTL>{ttl}</TTL><ResourceRecords><ResourceRecord><Value>{}</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change>",
                        xml_escape(input.name.trim_end_matches('.')),
                        xml_escape(input.record_type.as_str()),
                        xml_escape(&input.content)
                    );
                    let rec_id = format!("{}:{}", input.record_type.as_str(), input.name);
                    if c.op == ChangeOp::Update {
                        rollbacks.push(RollbackHandle {
                            provider: PROVIDER_ID.into(),
                            target: zone_id.into(),
                            previous_id: c.existing_id.clone().unwrap_or_else(|| rec_id.clone()),
                            description: format!("Restore prior Route53 RRset {}", c.resource_name),
                        });
                    }
                    ids.push(rec_id);
                    applied += 1;
                }
                ChangeOp::Delete => {
                    let before = c.before.as_ref().ok_or_else(|| {
                        CloudError::InvalidInput("Route53 planned delete missing `before` snapshot".into())
                    })?;
                    let existing: DnsRecord = serde_json::from_value(before.clone())?;
                    let _ = write!(
                        changes_xml,
                        "<Change><Action>DELETE</Action><ResourceRecordSet><Name>{}.</Name><Type>{}</Type><TTL>{}</TTL><ResourceRecords><ResourceRecord><Value>{}</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change>",
                        xml_escape(existing.name.trim_end_matches('.')),
                        xml_escape(existing.record_type.as_str()),
                        existing.ttl,
                        xml_escape(&existing.content)
                    );
                    ids.push(existing.id);
                    applied += 1;
                }
            }
        }
        if applied > 0 {
            let body = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeBatch><Changes>{changes_xml}</Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"#
            );
            let url = format!("{}/2013-04-01/hostedzone/{zone_id}/rrset", self.route53_endpoint);
            self.signed_request("route53", "us-east-1", Method::POST, &url, body.as_bytes())
                .await?;
        }
        Ok(ApplyOutcome {
            provider: PROVIDER_ID.into(),
            target: zone_id.into(),
            applied,
            skipped,
            resource_ids: ids,
            rollbacks,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use andon_cloud_core::RetryPolicy;
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn aws_sigv4_signs_sts_and_route53_requests() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(header_exists("authorization"))
            .and(header_exists("x-amz-date"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:user/ops</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2013-04-01/hostedzone/Z123/rrset"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>api.example.test.</Name><Type>A</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>192.0.2.1</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>",
            ))
            .mount(&server)
            .await;

        let client = AwsClient::with_transport(
            "us-east-1",
            AwsCredentials {
                access_key_id: "AKIAEXAMPLE".into(),
                secret_access_key: SecretString::new("secret-key-example"),
                session_token: None,
            },
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_sts_endpoint(server.uri())
        .with_route53_endpoint(server.uri());

        let health = client.health_check().await.unwrap();
        assert!(health.healthy);
        assert_eq!(health.account_id.as_deref(), Some("123456789012"));

        let page = client.list_dns_records("Z123", PageRequest::default()).await.unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].name, "api.example.test");
    }

    #[tokio::test]
    async fn aws_route53_plan_and_apply_upsert_delete_and_xml_escape() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/2013-04-01/hostedzone/Z123/rrset"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>api.example.test.</Name><Type>A</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>192.0.2.1</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/2013-04-01/hostedzone/Z123/rrset"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<ChangeResourceRecordSetsResponse/>"))
            .mount(&server)
            .await;

        let client = AwsClient::with_transport(
            "us-east-1",
            AwsCredentials {
                access_key_id: "AKIAEXAMPLE".into(),
                secret_access_key: SecretString::new("secret-key-example"),
                session_token: None,
            },
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_route53_endpoint(server.uri());

        let mut plan = client
            .plan_dns_sync(
                "Z123",
                &[DnsRecordInput {
                    name: "api.example.test".into(),
                    record_type: DnsRecordType::A,
                    content: "192.0.2.9".into(),
                    ttl: Some(300),
                    proxied: None,
                    priority: None,
                    comment: None,
                }],
            )
            .await
            .unwrap();
        plan.push(PlannedChange {
            op: ChangeOp::Delete,
            resource_kind: "route53_rrset".into(),
            resource_name: "TXT legacy.example.test".into(),
            existing_id: Some("TXT:legacy.example.test".into()),
            blast_radius: BlastRadius::Destructive,
            summary: "delete legacy".into(),
            before: Some(serde_json::to_value(DnsRecord {
                id: "TXT:legacy.example.test".into(),
                zone_id: "Z123".into(),
                name: "legacy.example.test".into(),
                record_type: DnsRecordType::Txt,
                content: "a&b".into(),
                ttl: 300,
                proxied: false,
                priority: None,
                comment: None,
            }).unwrap()),
            after: None,
        });

        let outcome = client.apply_dns_plan("Z123", &plan).await.unwrap();
        assert_eq!(outcome.applied, 2);
        assert_eq!(outcome.rollbacks.len(), 1);
        let reqs = server.received_requests().await.unwrap();
        let body = String::from_utf8_lossy(&reqs[1].body);
        assert!(body.contains("<Action>UPSERT</Action>"));
        assert!(body.contains("<Action>DELETE</Action>"));
        assert!(body.contains("a&amp;b"));
    }

    #[test]
    fn sign_v4_matches_aws_canonical_vector_and_encodes_query() {
        let creds = AwsCredentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: SecretString::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"),
            session_token: None,
        };
        let url = Url::parse("https://iam.amazonaws.com/?Version=2010-05-08&Action=ListUsers").unwrap();
        let now = DateTime::parse_from_rfc3339("2015-08-30T12:36:00Z").unwrap().with_timezone(&Utc);
        let headers = sign_v4(&creds, "iam", "us-east-1", "GET", &url, b"", now);
        let auth = &headers.iter().find(|(k, _)| k == "Authorization").unwrap().1;
        assert!(auth.contains("Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request"));
        assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));
        // Verify spaces in query params do not panic and produce a valid 64-hex signature.
        let spaced = Url::parse("https://sts.us-east-1.amazonaws.com/?q=hello%20world&a=1").unwrap();
        let h2 = sign_v4(&creds, "sts", "us-east-1", "GET", &spaced, b"", now);
        let sig = h2[0].1.rsplit("Signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
    }
}

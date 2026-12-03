//! Comprehensive wiremock integration tests for `andon-cloudflare` and `andon-cloud-core`.

use andon_cloud_core::{
    BlastRadius, ChangeOp, CloudProvider, CustomDomainProvider, CustomHostnameInput,
    DatabaseProvider, DeployProvider, DeployStatus, DnsProvider, DnsRecordInput, DnsRecordType,
    EnvScope, EnvSecretProvider, EnvVarInput, PageRequest, RetryPolicy, SecretString,
    TelemetryProvider, TransportConfig,
};
use andon_cloudflare::{CloudflareAuth, CloudflareClient};
use serde_json::json;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn test_client(server: &MockServer) -> CloudflareClient {
    CloudflareClient::with_transport(
        CloudflareAuth::api_token(SecretString::new("cf-test-token")),
        TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
    )
    .unwrap()
    .with_base_url(server.uri())
    .with_account_id("acct-123")
}

#[tokio::test]
async fn health_check_verifies_bearer_token() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/user/tokens/verify"))
        .and(header("authorization", "Bearer cf-test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": { "id": "tok-1", "status": "active" }
        })))
        .mount(&server)
        .await;

    let cf = test_client(&server);
    let health = cf.health_check().await.unwrap();
    assert!(health.healthy);
    assert_eq!(health.provider, "cloudflare");
    assert_eq!(health.account_id.as_deref(), Some("acct-123"));
}

#[tokio::test]
async fn l1_dns_plan_and_apply_creates_and_updates_records() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/zones/zone-1/dns_records"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": [
                {
                    "id": "rec-existing",
                    "zone_id": "zone-1",
                    "type": "CNAME",
                    "name": "www.example.test",
                    "content": "old.pages.dev",
                    "ttl": 1,
                    "proxied": true
                }
            ],
            "result_info": { "page": 1, "per_page": 500, "total_count": 1, "total_pages": 1 }
        })))
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/zones/zone-1/dns_records/rec-existing"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": {
                "id": "rec-existing",
                "type": "CNAME",
                "name": "www.example.test",
                "content": "new.pages.dev",
                "ttl": 1,
                "proxied": true
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/zones/zone-1/dns_records"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": {
                "id": "rec-new",
                "type": "A",
                "name": "api.example.test",
                "content": "192.0.2.10",
                "ttl": 1,
                "proxied": true
            }
        })))
        .mount(&server)
        .await;

    let cf = test_client(&server);
    let desired = vec![
        DnsRecordInput {
            name: "www.example.test".into(),
            record_type: DnsRecordType::Cname,
            content: "new.pages.dev".into(),
            ttl: Some(1),
            proxied: Some(true),
            priority: None,
            comment: None,
        },
        DnsRecordInput {
            name: "api.example.test".into(),
            record_type: DnsRecordType::A,
            content: "192.0.2.10".into(),
            ttl: Some(1),
            proxied: Some(true),
            priority: None,
            comment: None,
        },
    ];

    let plan = cf.plan_dns_sync("zone-1", &desired).await.unwrap();
    assert_eq!(plan.mutating_count(), 2);
    assert_eq!(plan.max_blast_radius, BlastRadius::Medium);
    assert_eq!(plan.changes[0].op, ChangeOp::Update);
    assert_eq!(plan.changes[1].op, ChangeOp::Create);

    let outcome = cf.apply_dns_plan("zone-1", &plan).await.unwrap();
    assert_eq!(outcome.applied, 2);
    assert_eq!(outcome.resource_ids, vec!["rec-existing", "rec-new"]);
    assert_eq!(outcome.rollbacks.len(), 1);
}

#[tokio::test]
async fn custom_hostname_plan_warns_near_100_quota_and_reports_telemetry() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/zones/zone-1/custom_hostnames"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": [],
            "result_info": { "page": 1, "per_page": 1, "total_count": 96, "total_pages": 96 }
        })))
        .mount(&server)
        .await;

    let cf = test_client(&server);
    let plan = cf
        .plan_add_custom_hostname(
            "zone-1",
            &CustomHostnameInput {
                hostname: "stay.example.test".into(),
                custom_origin_server: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(plan.mutating_count(), 1);
    assert!(plan.warnings.iter().any(|w| w.contains("96 custom hostnames")));

    let quotas = cf.list_quotas("zone-1").await.unwrap();
    assert_eq!(quotas[0].used, 96);
    assert_eq!(quotas[0].limit, Some(100));
    assert_eq!(quotas[0].percent_used(), Some(96.0));
}

#[tokio::test]
async fn worker_secret_plan_redacts_values_and_pages_rollback_works() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/accounts/acct-123/workers/scripts/api-worker/secrets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": [{ "name": "DATABASE_URL", "type": "secret_text" }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/accounts/acct-123/workers/scripts/api-worker/secrets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": { "name": "DATABASE_URL", "type": "secret_text" }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/accounts/acct-123/pages/projects/marketing-site/deployments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": [{
                "id": "dep-99",
                "project_name": "marketing-site",
                "environment": "production",
                "url": "https://marketing.pages.dev",
                "latest_stage": { "name": "deploy", "status": "success" }
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/accounts/acct-123/pages/projects/marketing-site/deployments/dep-98/rollback",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": { "id": "dep-98", "project_name": "marketing-site" }
        })))
        .mount(&server)
        .await;

    let cf = test_client(&server);
    let desired = vec![EnvVarInput {
        key: "DATABASE_URL".into(),
        scope: EnvScope::Production,
        is_secret: true,
        value: SecretString::new("postgres://top-secret-password"),
    }];
    let plan = cf.plan_env_sync("api-worker", &desired).await.unwrap();
    let plan_json = serde_json::to_string(&plan).unwrap();
    assert!(!plan_json.contains("top-secret-password"));
    assert!(plan_json.contains("[REDACTED]"));

    let applied = cf.apply_env_sync("api-worker", &desired).await.unwrap();
    assert_eq!(applied.applied, 1);

    let deps = cf.list_deployments("marketing-site", PageRequest::default()).await.unwrap();
    assert_eq!(deps.items.len(), 1);
    assert_eq!(deps.items[0].status, DeployStatus::Ready);

    let rb = cf.rollback_deployment("marketing-site", "dep-98").await.unwrap();
    assert_eq!(rb.previous_id, "dep-98");
}

#[tokio::test]
async fn d1_and_observability_telemetry_implement_core_traits() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/accounts/acct-123/d1/database"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": [{ "uuid": "d1-001", "name": "app-prod" }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/accounts/acct-123/workers/observability/telemetry/query"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": {
                "events": {
                    "events": [{
                        "$metadata": { "id": "ev-1", "message": "Unhandled promise rejection", "level": "error" },
                        "$workers": { "outcome": "exception" }
                    }]
                }
            }
        })))
        .mount(&server)
        .await;

    let cf = test_client(&server);
    let dbs = cf.list_databases("acct-123").await.unwrap();
    assert_eq!(dbs.len(), 1);
    assert_eq!(dbs[0].name, "app-prod");
    assert_eq!(cf.list_branches("d1-001").await.unwrap().len(), 0);

    let issues = cf.list_error_issues("api-worker", 10).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].title, "Unhandled promise rejection");
}

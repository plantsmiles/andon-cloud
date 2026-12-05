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

#[tokio::test]
async fn worker_multipart_deploy_with_bindings_works() {
    use andon_cloudflare::workers::{WorkerBinding, WorkerDeployRequest, WorkerModule};

    let server = MockServer::start().await;

    Mock::given(method("PUT"))
        .and(path("/accounts/acct-123/workers/scripts/loop-api"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": {
                "id": "loop-api",
                "etag": "etag-abc",
                "compatibility_date": "2025-05-01"
            }
        })))
        .mount(&server)
        .await;

    let cf = test_client(&server);
    let mut deploy_req = WorkerDeployRequest::single_es_module(
        "index.js",
        b"export default { fetch() { return new Response('ok'); } };".to_vec(),
    );
    deploy_req.modules.push(WorkerModule::es_module("util.js", b"export const v = 1;".to_vec()));
    deploy_req.compatibility_date = Some("2025-05-01".into());
    deploy_req.compatibility_flags = vec!["nodejs_compat".into()];
    deploy_req.bindings = vec![
        WorkerBinding::KvNamespace { name: "CACHE".into(), namespace_id: "kv-1".into() },
        WorkerBinding::D1Database { name: "DB".into(), id: "d1-1".into() },
        WorkerBinding::R2Bucket { name: "ASSETS".into(), bucket_name: "acme-assets".into() },
        WorkerBinding::QueueProducer { name: "JOBS".into(), queue_name: "acme-jobs".into() },
        WorkerBinding::PlainText { name: "APP_ENV".into(), text: "production".into() },
        WorkerBinding::SecretText {
            name: "API_SECRET".into(),
            text: SecretString::new("super-secret-worker-key"),
        },
    ];
    assert!(!format!("{deploy_req:?}").contains("super-secret-worker-key"));

    let uploaded = cf.workers().deploy_script("loop-api", &deploy_req).await.unwrap().result;
    assert_eq!(uploaded.id, "loop-api");

    let reqs = server.received_requests().await.unwrap();
    let put_body = String::from_utf8_lossy(&reqs[0].body);
    assert!(put_body.contains("\"main_module\":\"index.js\""));
    assert!(put_body.contains("\"type\":\"kv_namespace\""));
    assert!(put_body.contains("\"type\":\"d1\""));
    assert!(put_body.contains("\"type\":\"r2_bucket\""));
    assert!(put_body.contains("\"type\":\"queue\""));
    assert!(put_body.contains("export default { fetch()"));
}

#[tokio::test]
async fn worker_routes_domains_crons_tails_and_deploy_provider_rollback_work() {
    use andon_cloudflare::workers::{PutWorkerDomainRequest, WorkerRouteRequest};

    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/zones/zone-1/workers/routes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": { "id": "rt-1", "pattern": "api.example.test/*", "script": "loop-api" }
        })))
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/accounts/acct-123/workers/domains"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": {
                "id": "wdom-1",
                "zone_id": "zone-1",
                "hostname": "api.example.test",
                "service": "loop-api",
                "environment": "production"
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/accounts/acct-123/workers/scripts/loop-api/schedules"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": { "schedules": [{ "cron": "*/5 * * * *" }] }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/accounts/acct-123/workers/scripts/loop-api/tails"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": { "id": "tail-1", "url": "wss://tail.example.test/tail-1" }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/accounts/acct-123/workers/scripts/loop-api/tails"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": [{ "id": "tail-1", "url": "wss://tail.example.test/tail-1" }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/accounts/acct-123/workers/scripts/loop-api/deployments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": {
                "deployments": [{
                    "id": "wdep-2",
                    "source": "api",
                    "strategy": "percentage",
                    "versions": [{ "version_id": "ver-2", "percentage": 100.0 }]
                }]
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/accounts/acct-123/workers/scripts/loop-api/deployments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": {
                "id": "wdep-3",
                "source": "api",
                "strategy": "percentage",
                "versions": [{ "version_id": "ver-1", "percentage": 100.0 }]
            }
        })))
        .mount(&server)
        .await;

    let cf = test_client(&server);
    let route = cf
        .workers()
        .create_route(
            "zone-1",
            &WorkerRouteRequest {
                pattern: "api.example.test/*".into(),
                script: Some("loop-api".into()),
            },
        )
        .await
        .unwrap()
        .result;
    assert_eq!(route.id, "rt-1");

    let domain = cf
        .workers()
        .put_domain(&PutWorkerDomainRequest {
            zone_id: "zone-1".into(),
            hostname: "api.example.test".into(),
            service: "loop-api".into(),
            environment: "production".into(),
        })
        .await
        .unwrap()
        .result;
    assert_eq!(domain.hostname, "api.example.test");

    let crons = cf.workers().put_schedules("loop-api", &["*/5 * * * *"]).await.unwrap().result;
    assert_eq!(crons.schedules.len(), 1);

    let tail = cf.workers().create_tail("loop-api").await.unwrap().result;
    assert_eq!(tail.id, "tail-1");
    let tails = cf.workers().list_tails("loop-api").await.unwrap().result;
    assert_eq!(tails.len(), 1);

    let deps = cf.list_deployments("worker:loop-api", PageRequest::default()).await.unwrap();
    assert_eq!(deps.items.len(), 1);
    assert_eq!(deps.items[0].commit_sha.as_deref(), Some("ver-2"));

    let rb = cf.rollback_deployment("worker:loop-api", "ver-1").await.unwrap();
    assert_eq!(rb.previous_id, "wdep-3");
}

#[tokio::test]
async fn storage_d1_kv_r2_and_queues_work() {
    use andon_cloudflare::storage::KvBulkItem;

    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/accounts/acct-123/d1/database/d1-001/query"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": [{
                "success": true,
                "results": [{ "count": 42 }],
                "meta": { "rows_read": 1 }
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/accounts/acct-123/storage/kv/namespaces/kv-1/bulk"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": null
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/accounts/acct-123/r2/buckets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": { "buckets": [{ "name": "acme-assets", "location": "enam" }] }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/accounts/acct-123/queues/q-1/consumers"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": { "consumer_id": "cons-1", "script": "loop-worker", "type": "worker" }
        })))
        .mount(&server)
        .await;

    let cf = test_client(&server);
    let qres = cf
        .storage()
        .query_d1_typed("d1-001", "SELECT COUNT(*) AS count FROM items", &[])
        .await
        .unwrap()
        .result;
    assert!(qres[0].success);
    assert_eq!(qres[0].results[0]["count"], 42);

    cf.storage()
        .write_kv_bulk(
            "kv-1",
            &[KvBulkItem {
                key: "k1".into(),
                value: "v1".into(),
                expiration_ttl: Some(300),
                metadata: None,
            }],
        )
        .await
        .unwrap();

    let buckets = cf.storage().list_r2_buckets().await.unwrap().result.buckets;
    assert_eq!(buckets[0].name, "acme-assets");

    let consumer = cf
        .storage()
        .create_queue_consumer("q-1", "loop-worker", None)
        .await
        .unwrap()
        .result;
    assert_eq!(consumer.consumer_id.as_deref(), Some("cons-1"));
}

#[tokio::test]
async fn pages_env_vars_plan_and_apply_redacts_secrets() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/accounts/acct-123/pages/projects/web-app"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": {
                "name": "web-app",
                "deployment_configs": {
                    "production": {
                        "env_vars": {
                            "PUBLIC_URL": { "type": "plain_text", "value": "https://example.test" },
                            "API_KEY": { "type": "secret_text" }
                        }
                    }
                }
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("PATCH"))
        .and(path("/accounts/acct-123/pages/projects/web-app"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": { "name": "web-app" }
        })))
        .mount(&server)
        .await;

    let cf = test_client(&server);
    let env_vars = cf.list_env_vars("pages:web-app", &EnvScope::Production).await.unwrap();
    assert_eq!(env_vars.len(), 2);
    assert_eq!(env_vars[0].key, "API_KEY");
    assert!(env_vars[0].is_secret);
    assert_eq!(env_vars[0].plain_value, None);
    assert_eq!(env_vars[1].key, "PUBLIC_URL");
    assert!(!env_vars[1].is_secret);
    assert_eq!(env_vars[1].plain_value.as_deref(), Some("https://example.test"));

    let desired = vec![EnvVarInput {
        key: "API_KEY".into(),
        scope: EnvScope::Production,
        is_secret: true,
        value: SecretString::new("super-secret-pages-key"),
    }];
    let plan = cf.plan_env_sync("pages:web-app", &desired).await.unwrap();
    assert_eq!(plan.changes[0].op, ChangeOp::Update);
    assert!(!serde_json::to_string(&plan).unwrap().contains("super-secret-pages-key"));

    let applied = cf.apply_env_sync("pages:web-app", &desired).await.unwrap();
    assert_eq!(applied.applied, 1);
}

#[tokio::test]
async fn dns_multi_txt_and_error_mapping_and_global_api_key_auth() {
    use andon_cloud_core::CloudError;
    use wiremock::matchers::query_param;

    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/zones/zone-1/dns_records"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": [
                {
                    "id": "txt-1",
                    "type": "TXT",
                    "name": "example.test",
                    "content": "v=spf1 include:_spf.example.test ~all",
                    "ttl": 1,
                    "proxied": false
                },
                {
                    "id": "txt-2",
                    "type": "TXT",
                    "name": "example.test",
                    "content": "verification=old",
                    "ttl": 1,
                    "proxied": false
                }
            ],
            "result_info": { "page": 1, "per_page": 500, "total_count": 2, "total_pages": 1 }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/zones/zone-1/custom_hostnames"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "success": false,
            "errors": [{ "code": 1406, "message": "Duplicate custom hostname found" }],
            "messages": [],
            "result": null
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(header("X-Auth-Email", "ops@example.test"))
        .and(header("X-Auth-Key", "global-key-123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": []
        })))
        .mount(&server)
        .await;

    let cf = test_client(&server);
    let desired = vec![
        DnsRecordInput {
            name: "example.test".into(),
            record_type: DnsRecordType::Txt,
            content: "v=spf1 include:_spf.example.test ~all".into(),
            ttl: Some(1),
            proxied: Some(false),
            priority: None,
            comment: None,
        },
        DnsRecordInput {
            name: "example.test".into(),
            record_type: DnsRecordType::Txt,
            content: "verification=new".into(),
            ttl: Some(1),
            proxied: Some(false),
            priority: None,
            comment: None,
        },
    ];
    let plan = cf.plan_dns_sync("zone-1", &desired).await.unwrap();
    assert_eq!(plan.changes[0].op, ChangeOp::NoOp);
    assert_eq!(plan.changes[1].op, ChangeOp::Create);

    let err = cf
        .add_custom_hostname(
            "zone-1",
            &CustomHostnameInput { hostname: "dup.example.test".into(), custom_origin_server: None },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CloudError::Conflict { .. }), "expected Conflict, got {err:?}");

    let global_cf = CloudflareClient::with_transport(
        CloudflareAuth::global_api_key("ops@example.test", SecretString::new("global-key-123")),
        TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
    )
    .unwrap()
    .with_base_url(server.uri());
    let zones = global_cf
        .zones()
        .list(andon_cloudflare::zones::ListZonesParams::default())
        .await
        .unwrap()
        .result;
    assert!(zones.is_empty());
}

#[tokio::test]
async fn kv_value_paths_percent_encode_special_characters() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/accounts/acct-123/storage/kv/namespaces/kv-1/values/tenant%2Ffoo%20bar"))
        .respond_with(ResponseTemplate::new(200).set_body_string("hello"))
        .mount(&server)
        .await;

    let cf = test_client(&server);
    let val = cf.storage().read_kv_value("kv-1", "tenant/foo bar").await.unwrap();
    assert_eq!(val, "hello");
}

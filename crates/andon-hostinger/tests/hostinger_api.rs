//! Deterministic `wiremock` integration tests for `andon-hostinger`.

use andon_cloud_core::{
    BlastRadius, ChangeOp, CloudError, CloudProvider, DeployProvider, DeployStatus,
    DeploymentTrigger, DnsProvider, DnsRecordInput, DnsRecordType, LogLevel, PageRequest,
    RetryPolicy, SecretString, TelemetryProvider, TransportConfig,
};
use andon_hostinger::HostingerClient;
use andon_hostinger::vps::{DeployDockerProjectRequest, FirewallRule, RecreateVmRequest};
use serde_json::json;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn test_client(server: &MockServer) -> HostingerClient {
    HostingerClient::with_transport(
        SecretString::new("hostinger-test-token"),
        TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
    )
    .unwrap()
    .with_base_url(server.uri())
}

#[tokio::test]
async fn health_check_domains_and_billing_work() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/vps/v1/virtual-machines"))
        .and(header("authorization", "Bearer hostinger-test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "id": 42,
                "hostname": "srv1.example.test",
                "state": "running",
                "plan": "KVM 2",
                "ipv4": [{ "address": "192.0.2.42" }]
            }
        ])))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/domains/v1/portfolio"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "id": 1, "domain": "example.test", "status": "active" }
        ])))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/billing/v1/subscriptions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "id": "sub_1", "name": "KVM 2", "status": "active", "is_auto_renewed": true }
        ])))
        .mount(&server)
        .await;

    let client = test_client(&server);
    let health = client.health_check().await.unwrap();
    assert!(health.healthy);
    assert_eq!(health.provider, "hostinger");

    let domains = client.domains().list_portfolio().await.unwrap();
    assert_eq!(domains.len(), 1);
    assert_eq!(domains[0].domain, "example.test");

    let subs = client.billing().list_subscriptions().await.unwrap();
    assert_eq!(subs[0].id, "sub_1");

    let quotas = client.list_quotas("").await.unwrap();
    assert_eq!(quotas.len(), 2);
    assert_eq!(quotas[0].used, 1);
    assert_eq!(quotas[1].used, 1);
}

#[tokio::test]
async fn l1_dns_plan_validate_and_apply_work() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/dns/v1/zones/example.test"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "name": "@",
                "type": "A",
                "ttl": 14400,
                "records": [{ "content": "192.0.2.10", "is_disabled": false }]
            },
            {
                "name": "www",
                "type": "CNAME",
                "ttl": 14400,
                "records": [{ "content": "old.example.test", "is_disabled": false }]
            }
        ])))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/dns/v1/zones/example.test/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "message": "valid" })))
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/api/dns/v1/zones/example.test"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "message": "updated" })))
        .mount(&server)
        .await;

    let client = test_client(&server);
    let listed = client.list_dns_records("example.test", PageRequest::default()).await.unwrap();
    assert_eq!(listed.items.len(), 2);
    assert_eq!(listed.items[0].name, "example.test");
    assert_eq!(listed.items[1].name, "www.example.test");

    let desired = vec![
        DnsRecordInput {
            name: "example.test".into(),
            record_type: DnsRecordType::A,
            content: "192.0.2.10".into(),
            ttl: Some(14400),
            proxied: None,
            priority: None,
            comment: None,
        },
        DnsRecordInput {
            name: "www.example.test".into(),
            record_type: DnsRecordType::Cname,
            content: "new.example.test".into(),
            ttl: Some(14400),
            proxied: None,
            priority: None,
            comment: None,
        },
        DnsRecordInput {
            name: "api.example.test".into(),
            record_type: DnsRecordType::A,
            content: "192.0.2.99".into(),
            ttl: Some(3600),
            proxied: None,
            priority: None,
            comment: None,
        },
    ];

    let plan = client.plan_dns_sync("example.test", &desired).await.unwrap();
    assert_eq!(plan.changes[0].op, ChangeOp::NoOp);
    assert_eq!(plan.changes[1].op, ChangeOp::Update);
    assert_eq!(plan.changes[2].op, ChangeOp::Create);
    assert_eq!(plan.max_blast_radius, BlastRadius::Medium);
    assert_eq!(plan.warnings, Vec::<String>::new());

    let applied = client.apply_dns_plan("example.test", &plan).await.unwrap();
    assert_eq!(applied.applied, 2);
    assert_eq!(applied.skipped, 1);
    assert_eq!(applied.rollbacks.len(), 1);
}

#[tokio::test]
async fn vps_lifecycle_firewalls_ssh_keys_and_l1_action_plans_work() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/vps/v1/virtual-machines/42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 42,
            "hostname": "srv1.example.test",
            "state": "running"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/vps/v1/virtual-machines/42/recreate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 900,
            "name": "recreate",
            "state": "started"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/vps/v1/virtual-machines/42/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "cpu_usage": { "unit": "%", "usage": { "1700000000": 12.5 } }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/vps/v1/public-keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 7,
            "name": "andon-deploy",
            "key": "ssh-ed25519 AAAAexample"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/vps/v1/firewall/10/rules"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 101,
            "action": "accept",
            "protocol": "TCP",
            "port": "443",
            "source": "any"
        })))
        .mount(&server)
        .await;

    let client = test_client(&server);
    let plan = client.plan_vps_action(42, "recreate").await.unwrap();
    assert_eq!(plan.max_blast_radius, BlastRadius::Destructive);

    let recreate_req = RecreateVmRequest {
        template_id: 1002,
        password: Some(SecretString::new("very-secret-root-pw")),
        post_install_script_id: None,
    };
    assert!(!format!("{recreate_req:?}").contains("very-secret-root-pw"));
    let act = client.vps().recreate_vm(42, &recreate_req).await.unwrap();
    assert_eq!(act.id, 900);

    let metrics = client.vps().get_metrics(42, "2026-12-01", "2026-12-04").await.unwrap();
    assert_eq!(metrics["cpu_usage"]["unit"], "%");

    let key = client.vps().create_public_key("andon-deploy", "ssh-ed25519 AAAAexample").await.unwrap();
    assert_eq!(key.id, 7);

    let rule = client
        .vps()
        .create_firewall_rule(
            10,
            &FirewallRule {
                id: None,
                action: "accept".into(),
                protocol: "TCP".into(),
                port: "443".into(),
                source: "any".into(),
                source_detail: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(rule.id, Some(101));
}

#[tokio::test]
async fn docker_deploy_provider_rollbacks_telemetry_and_errors_work() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/vps/v1/virtual-machines/42/docker"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "name": "andon-app", "status": "running", "path": "/docker/andon-app" }
        ])))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/vps/v1/virtual-machines/42/docker"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 501,
            "name": "docker_deploy",
            "state": "started"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/vps/v1/virtual-machines/42/docker/andon-app/update"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 502,
            "name": "docker_update",
            "state": "running"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/vps/v1/virtual-machines/42/backups/77/restore"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 503,
            "name": "restore_backup",
            "state": "started"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/vps/v1/virtual-machines/42/actions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [
                { "id": 1, "name": "restart", "state": "success" },
                { "id": 2, "name": "create_snapshot", "state": "error" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/vps/v1/virtual-machines/42/docker/andon-app/logs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "logs": "server started\nERROR connection refused\n"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/vps/v1/virtual-machines/999"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "message": "Virtual machine not found"
        })))
        .mount(&server)
        .await;

    let client = test_client(&server);
    let deps = client.list_deployments("42", PageRequest::default()).await.unwrap();
    assert_eq!(deps.items.len(), 1);
    assert_eq!(deps.items[0].status, DeployStatus::Ready);

    let act = client
        .vps()
        .deploy_docker_project(
            42,
            &DeployDockerProjectRequest {
                project_name: "andon-app".into(),
                content: "services:\n  web:\n    image: nginx:alpine\n".into(),
                environment: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(act.id, 501);

    let triggered = client
        .trigger_deployment("42:andon-app", &DeploymentTrigger::default())
        .await
        .unwrap();
    assert_eq!(triggered.id, "502");

    let rb = client.rollback_deployment("42", "77").await.unwrap();
    assert_eq!(rb.previous_id, "503");

    let issues = client.list_error_issues("42", 10).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert!(issues[0].title.contains("create_snapshot"));

    let logs = client.fetch_logs("42:andon-app", 10).await.unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[0].level, LogLevel::Info);
    assert_eq!(logs[1].level, LogLevel::Error);

    let err = client.vps().get_vm(999).await.unwrap_err();
    assert!(matches!(err, CloudError::NotFound { .. }), "{err:?}");
}

#[tokio::test]
async fn apply_dns_plan_groups_multiple_txt_records_into_single_rrset() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/dns/v1/zones/example.test"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/dns/v1/zones/example.test/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "message": "valid" })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/dns/v1/zones/example.test"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "message": "updated" })))
        .mount(&server)
        .await;

    let client = test_client(&server);
    let desired = vec![
        DnsRecordInput {
            name: "example.test".into(),
            record_type: DnsRecordType::Txt,
            content: "v=spf1 ~all".into(),
            ttl: Some(3600),
            proxied: None,
            priority: None,
            comment: None,
        },
        DnsRecordInput {
            name: "@".into(),
            record_type: DnsRecordType::Txt,
            content: "verify=abc".into(),
            ttl: Some(3600),
            proxied: None,
            priority: None,
            comment: None,
        },
    ];
    let plan = client.plan_dns_sync("example.test", &desired).await.unwrap();
    let outcome = client.apply_dns_plan("example.test", &plan).await.unwrap();
    assert_eq!(outcome.applied, 2);

    let reqs = server.received_requests().await.unwrap();
    let put_req = reqs.iter().find(|r| r.method == wiremock::http::Method::PUT).unwrap();
    let body: serde_json::Value = serde_json::from_slice(&put_req.body).unwrap();
    let zone = body["zone"].as_array().unwrap();
    assert_eq!(zone.len(), 1, "expected 1 grouped RRset, got {zone:?}");
    assert_eq!(zone[0]["records"].as_array().unwrap().len(), 2);
}

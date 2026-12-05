//! Deterministic `wiremock` integration tests for `andon-exedev`.

use andon_cloud_core::{
    BlastRadius, ChangeOp, CloudError, CloudProvider, CustomDomainProvider, CustomHostnameInput,
    CustomHostnameStatus, DeployProvider, DeployStatus, DeploymentTrigger, EnvScope,
    EnvSecretProvider, EnvVarInput, LogLevel, PageRequest, RetryPolicy, SecretString,
    TelemetryProvider, TransportConfig,
};
use andon_exedev::{CreateVmRequest, ExeDevClient};
use serde_json::json;
use wiremock::matchers::{body_string, body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn test_client(server: &MockServer) -> ExeDevClient {
    ExeDevClient::with_transport(
        SecretString::new("exe1.test-token"),
        TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
    )
    .unwrap()
    .with_base_url(server.uri())
}

#[tokio::test]
async fn health_check_and_vm_lifecycle_and_l1_plans_work() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(header("authorization", "Bearer exe1.test-token"))
        .and(body_string("ls --json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "vms": [
                {
                    "name": "app-prod",
                    "status": "running",
                    "url": "https://app-prod.exe.xyz",
                    "image": "ubuntu",
                    "public": true
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("new --name=worker-1 --image=ubuntu --disk=20G --cpus=2 --json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "worker-1",
            "status": "running",
            "image": "ubuntu"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("cp app-prod app-prod-snap --json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "app-prod-snap",
            "status": "running",
            "image": "ubuntu"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("restart app-prod"))
        .respond_with(ResponseTemplate::new(200).set_body_string("restarted app-prod"))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("rm app-prod"))
        .respond_with(ResponseTemplate::new(200).set_body_string("removed app-prod"))
        .mount(&server)
        .await;

    let client = test_client(&server);
    let health = client.health_check().await.unwrap();
    assert!(health.healthy);
    assert_eq!(health.provider, "exedev");
    assert!(health.summary.contains("1 VM(s)"));

    let create_req = CreateVmRequest {
        name: Some("worker-1".into()),
        image: Some("ubuntu".into()),
        disk: Some("20G".into()),
        cpus: Some(2),
        ..Default::default()
    };
    let create_plan = client.plan_vm_create(&create_req).await.unwrap();
    assert_eq!(create_plan.mutating_count(), 1);
    assert_eq!(create_plan.changes[0].op, ChangeOp::Create);

    let noop_plan = client
        .plan_vm_create(&CreateVmRequest { name: Some("app-prod".into()), ..Default::default() })
        .await
        .unwrap();
    assert!(noop_plan.is_empty());

    let del_plan = client.plan_vm_delete("app-prod").await.unwrap();
    assert_eq!(del_plan.max_blast_radius, BlastRadius::Destructive);
    assert_eq!(del_plan.changes[0].op, ChangeOp::Delete);

    let created = client.create_vm(&create_req).await.unwrap();
    assert_eq!(created.effective_url(), "https://worker-1.exe.xyz");

    let cloned = client.clone_vm("app-prod", "app-prod-snap").await.unwrap();
    assert_eq!(cloned.name, "app-prod-snap");

    client.restart_vm("app-prod").await.unwrap();
    client.delete_vm("app-prod").await.unwrap();
}

#[tokio::test]
async fn custom_domains_and_sharing_implement_core_traits() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("domain ls app-prod --json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "domains": [{
                "hostname": "existing.example.test",
                "status": "active",
                "ssl_status": "active"
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("domain add app-prod api.example.test --json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "hostname": "api.example.test",
            "status": "pending",
            "ssl_status": "pending"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("domain rm app-prod api.example.test"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("share set-public app-prod"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("share port app-prod 8080"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;

    let client = test_client(&server);
    let listed = client.list_custom_hostnames("app-prod", PageRequest::default()).await.unwrap();
    assert_eq!(listed.items.len(), 1);
    assert_eq!(listed.items[0].status, CustomHostnameStatus::Active);

    let plan = client
        .plan_add_custom_hostname(
            "app-prod",
            &CustomHostnameInput {
                hostname: "api.example.test".into(),
                custom_origin_server: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(plan.mutating_count(), 1);
    assert!(plan.warnings.iter().any(|w| w.contains("app-prod.exe.xyz")));

    let added = client
        .add_custom_hostname(
            "app-prod",
            &CustomHostnameInput {
                hostname: "api.example.test".into(),
                custom_origin_server: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(added.hostname, "api.example.test");
    assert_eq!(added.status, CustomHostnameStatus::Pending);

    client.delete_custom_hostname("app-prod", "api.example.test").await.unwrap();
    client.set_public("app-prod", true).await.unwrap();
    client.set_port("app-prod", 8080).await.unwrap();
}

#[tokio::test]
async fn deploy_and_env_secrets_traits_redact_values() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("ls --json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "name": "app-prod", "status": "running", "image": "ubuntu" }
        ])))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("ssh app-prod ./deploy.sh"))
        .respond_with(ResponseTemplate::new(200).set_body_string("deployed"))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("cp app-snap-1 app-prod-rollback --json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "app-prod-rollback",
            "status": "running"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string_contains("sed -n"))
        .respond_with(ResponseTemplate::new(200).set_body_string("DATABASE_URL\n"))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string_contains("umask 077"))
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .mount(&server)
        .await;

    let client = test_client(&server).with_deploy_command("./deploy.sh");

    let deps = client.list_deployments("app-prod", PageRequest::default()).await.unwrap();
    assert_eq!(deps.items.len(), 1);
    assert_eq!(deps.items[0].status, DeployStatus::Ready);

    let triggered = client
        .trigger_deployment(
            "app-prod",
            &DeploymentTrigger { environment: "production".into(), git_ref: Some("main".into()) },
        )
        .await
        .unwrap();
    assert_eq!(triggered.project, "app-prod");

    let rb = client.rollback_deployment("app-prod", "app-snap-1").await.unwrap();
    assert_eq!(rb.previous_id, "app-prod-rollback");

    let existing = client.list_env_vars("app-prod", &EnvScope::Production).await.unwrap();
    assert_eq!(existing.len(), 1);
    assert_eq!(existing[0].key, "DATABASE_URL");
    assert_eq!(existing[0].plain_value, None);

    let desired = vec![
        EnvVarInput {
            key: "DATABASE_URL".into(),
            scope: EnvScope::Production,
            is_secret: true,
            value: SecretString::new("postgres://top-secret-exe"),
        },
        EnvVarInput {
            key: "NEW_TOKEN".into(),
            scope: EnvScope::Production,
            is_secret: true,
            value: SecretString::new("tok-secret-999"),
        },
    ];
    let plan = client.plan_env_sync("app-prod", &desired).await.unwrap();
    let plan_json = serde_json::to_string(&plan).unwrap();
    assert!(!plan_json.contains("top-secret-exe"));
    assert!(!plan_json.contains("tok-secret-999"));
    assert_eq!(plan.changes[0].op, ChangeOp::Update);
    assert_eq!(plan.changes[1].op, ChangeOp::Create);

    let applied = client.apply_env_sync("app-prod", &desired).await.unwrap();
    assert_eq!(applied.applied, 2);
}

#[tokio::test]
async fn telemetry_logs_errors_and_quotas_work() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("ls --json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "name": "app-prod", "status": "running", "image": "ubuntu" }
        ])))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("ssh app-prod journalctl -p err -n 5 --no-pager --output=short-iso"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("2026-12-04T18:00:00Z app-prod ERROR boom\n"),
        )
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("ssh app-prod journalctl -n 5 --no-pager --output=short-iso"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("2026-12-04T18:00:00Z app-prod INFO started\n2026-12-04T18:00:01Z app-prod WARN slow query\n"),
        )
        .mount(&server)
        .await;

    let client = test_client(&server);
    let issues = client.list_error_issues("app-prod", 5).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert!(issues[0].title.contains("ERROR boom"));

    let logs = client.fetch_logs("app-prod", 5).await.unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[0].level, LogLevel::Info);
    assert_eq!(logs[0].timestamp.to_rfc3339(), "2026-12-04T18:00:00+00:00");
    assert_eq!(logs[1].level, LogLevel::Warn);

    let quotas = client.list_quotas("").await.unwrap();
    assert_eq!(quotas[0].used, 1);
}

#[tokio::test]
async fn env_sync_never_leaks_secret_in_error_and_quotes_special_chars() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string_contains("umask 077"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("X-Exe-Exit", "1")
                .set_body_string("no such vm: ghost-vm"),
        )
        .mount(&server)
        .await;

    let client = test_client(&server);
    let err = client
        .apply_env_sync(
            "ghost-vm",
            &[EnvVarInput {
                key: "WEBHOOK_SECRET".into(),
                scope: EnvScope::Production,
                is_secret: true,
                value: SecretString::new("pa'ss $word; with spaces"),
            }],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CloudError::NotFound { .. }), "{err:?}");
    let err_str = err.to_string();
    assert!(!err_str.contains("pa'ss"), "secret leaked into error: {err_str}");
    assert!(!err_str.contains("$word"), "secret leaked into error: {err_str}");
    assert!(err_str.contains("[REDACTED]"));

    let reqs = server.received_requests().await.unwrap();
    let sent = String::from_utf8_lossy(&reqs[0].body);
    assert!(sent.contains("'pa'\\''ss $word; with spaces'"));
}

#[tokio::test]
async fn error_mapping_and_input_validation_prevent_injection() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("rm missing-vm"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("X-Exe-Exit", "1")
                .set_body_string("no such vm: missing-vm"),
        )
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/exec"))
        .and(body_string("ls --json"))
        .respond_with(ResponseTemplate::new(401).set_body_string("invalid token"))
        .mount(&server)
        .await;

    let client = test_client(&server);
    let not_found = client.delete_vm("missing-vm").await.unwrap_err();
    assert!(matches!(not_found, CloudError::NotFound { .. }), "{not_found:?}");

    let auth_err = client.list_vms().await.unwrap_err();
    assert!(matches!(auth_err, CloudError::Auth { .. }), "{auth_err:?}");

    // Injection attempt rejected client-side before any HTTP call
    let bad = client.delete_vm("app; rm -rf /").await.unwrap_err();
    assert!(matches!(bad, CloudError::InvalidInput(_)), "{bad:?}");
}

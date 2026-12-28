//! The standalone `policy-artifact` command reproduces the service's policy:
//! it takes the tenant-ingress variant from its own environment unless the
//! request states one, and passes the request's log encryption on.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, process::Command};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::{TimeZone, Utc};
use ed25519_dalek::{Signer, SigningKey};
use enclava_policy_signing_service::{
    descriptor::{
        descriptor_canonical_bytes, DeploymentDescriptor, DeploymentDescriptorEnvelope,
        LogEncryptionConfig, OciRuntimeSpec, Port, Sidecars, SignerIdentity,
    },
    genpolicy::GenpolicyConfig,
    keyring::{canonical_keyring_bytes, Member, OrgKeyring, OrgKeyringEnvelope, Role},
    policy::{render_template, template_sha256},
    TEMPLATE_ID,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const MARKER: &str = "# enclava-cap-tenant-ingress: reload-v1\n";

fn fake_genpolicy_output() -> String {
    let containers = [
        ("web", vec!["/state"]),
        ("attestation-proxy", vec!["/data", "/state"]),
        ("enclava-init", vec!["/state", "/state/tls-state"]),
    ]
    .map(|(name, destinations)| {
        let mounts: Vec<Value> = destinations
            .into_iter()
            .map(|destination| {
                let volume = if destination == "/state/tls-state" {
                    "tls-state-mount"
                } else {
                    "state-mount"
                };
                json!({
                    "destination": destination, "type_": "bind",
                    "source": format!("^/run/kata-containers/sandbox/ephemeral/{volume}$"),
                    "options": ["rbind", "rprivate", "rw"]
                })
            })
            .collect();
        json!({"OCI": {"Annotations": {"io.kubernetes.cri.container-name": name}, "Mounts": mounts}})
    });
    format!(
        "package agent_policy\n\npolicy_data := {}",
        json!({"containers": containers, "common": {"sfprefix": "MANIFEST", "cpath": ""}})
    )
}

fn descriptor() -> DeploymentDescriptor {
    DeploymentDescriptor {
        schema_version: "v1".to_string(),
        org_id: Uuid::from_u128(1),
        org_slug: "abcd1234".to_string(),
        app_id: Uuid::from_u128(2),
        app_name: "demo".to_string(),
        deploy_id: Uuid::from_u128(3),
        created_at: Utc.with_ymd_and_hms(2026, 4, 1, 12, 0, 0).unwrap(),
        nonce: [7; 32],
        app_domain: "demo.abcd1234.enclava.dev".to_string(),
        tee_domain: "demo.abcd1234.tee.enclava.dev".to_string(),
        custom_domains: vec![],
        pod_supplemental_groups: None,
        namespace: "cap-abcd1234-demo".to_string(),
        service_account: "cap-demo-sa".to_string(),
        identity_hash: [9; 32],
        image_ref: "ghcr.io/enclava-labs/demo@sha256:aaaa".to_string(),
        image_digest: "sha256:aaaa".to_string(),
        signer_identity: SignerIdentity {
            subject: "https://github.com/x/y/.github/workflows/build.yml".to_string(),
            issuer: "https://token.actions.githubusercontent.com".to_string(),
        },
        oci_runtime_spec: OciRuntimeSpec {
            command: vec!["/app".to_string()],
            args: vec![],
            env: vec![],
            ports: vec![Port {
                container_port: 3000,
                protocol: "TCP".to_string(),
            }],
            mounts: vec![],
            capabilities: Default::default(),
            security_context: Default::default(),
            resources: Default::default(),
        },
        sidecars: Sidecars {
            attestation_proxy_digest: "sha256:1111".to_string(),
            caddy_digest: "sha256:2222".to_string(),
        },
        api_signing_pubkey: "test-api-signing-pubkey".to_string(),
        independent_verification: false,
        expected_firmware_measurement: [3; 32].into(),
        expected_runtime_class: "kata-qemu-snp".to_string(),
        kbs_resource_path: "default/cap-abcd1234-demo-tls-owner".to_string(),
        unlock_mode: "password".to_string(),
        policy_template_id: TEMPLATE_ID.to_string(),
        policy_template_sha256: template_sha256(),
        platform_release_version: "platform-2026.04".to_string(),
        expected_agent_policy_hash: [0; 32],
        expected_cc_init_data_hash: [5; 32],
        expected_kbs_policy_hash: [0; 32],
    }
}

#[test]
fn standalone_variant_follows_its_environment_unless_the_request_states_one() {
    let work = tempfile::tempdir().unwrap();
    let policy = work.path().join("policy.rego");
    fs::write(&policy, fake_genpolicy_output()).unwrap();
    let genpolicy = work.path().join("fake-genpolicy");
    // `$2` is the pod manifest: the policy differs whenever the manifest does.
    fs::write(
        &genpolicy,
        format!(
            "#!/bin/sh\ndigest=$(sha256sum \"$2\" | cut -c1-64)\nsed \"s/MANIFEST/$digest/\" '{}'\n",
            policy.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&genpolicy, fs::Permissions::from_mode(0o755)).unwrap();
    // Only test in this binary, so the process environment is its own.
    std::env::set_var("TENANT_CADDY_TLS_MODE", "dns01-broker");
    std::env::set_var("GENPOLICY_BIN", &genpolicy);
    std::env::set_var("GENPOLICY_VERSION_PIN", "genpolicy@test");
    // Never pulled: the fake generator ignores the manifest.
    std::env::set_var("ENCLAVA_INIT_IMAGE", "example/init@sha256:aaaa");
    std::env::remove_var("GENPOLICY_SETTINGS_DIR");
    std::env::remove_var("TENANT_INGRESS_RELOAD_MARKER");

    let owner = SigningKey::from_bytes(&[0x11; 32]);
    let deployer = SigningKey::from_bytes(&[0x22; 32]);
    let added_at = Utc.with_ymd_and_hms(2026, 4, 1, 12, 0, 0).unwrap();
    let keyring = OrgKeyring {
        org_id: Uuid::from_u128(1),
        version: 1,
        members: [(&owner, Role::Owner), (&deployer, Role::Deployer)]
            .into_iter()
            .enumerate()
            .map(|(i, (key, role))| Member {
                user_id: Uuid::from_u128(10 + i as u128),
                pubkey: key.verifying_key(),
                role,
                added_at,
            })
            .collect(),
        updated_at: added_at,
    };
    let keyring = OrgKeyringEnvelope {
        signature: owner.sign(&canonical_keyring_bytes(&keyring)),
        signing_pubkey: owner.verifying_key(),
        keyring,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let log_encryption = LogEncryptionConfig {
        algorithm: "x25519-hpke-v1".to_string(),
        key_id: "logs-cli".to_string(),
        public_key_base64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        public_key_sha256: "sha256:Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU".to_string(),
    };

    for (setting, requested, reload, encrypted) in [
        (None, None, false, false),
        (Some("1"), None, true, false),
        (None, Some(true), true, false),
        (Some("1"), Some(false), false, false),
        (Some("1"), None, true, true),
        (None, Some(true), true, true),
        (Some("1"), Some(false), false, true),
    ] {
        let log_encryption = encrypted.then_some(&log_encryption);
        let mut descriptor = descriptor();
        // What the signer expects: the service's policy for this request.
        let generated = runtime
            .block_on(GenpolicyConfig::from_env().run_with_log_encryption(
                &descriptor,
                log_encryption,
                Some(reload),
            ))
            .unwrap();
        descriptor.expected_agent_policy_hash = Sha256::digest(&generated.policy_text).into();
        descriptor.expected_kbs_policy_hash =
            Sha256::digest(render_template(&descriptor).unwrap()).into();
        let envelope = DeploymentDescriptorEnvelope {
            signature: deployer.sign(&descriptor_canonical_bytes(&descriptor)),
            signing_key_id: "deployer".to_string(),
            signing_pubkey: deployer.verifying_key(),
            descriptor: descriptor.clone(),
        };
        let mut request = json!({
            "app_id": descriptor.app_id,
            "deploy_id": descriptor.deploy_id,
            "platform_release_version": descriptor.platform_release_version,
            "customer_descriptor_blob": B64.encode(serde_json::to_vec(&envelope).unwrap()),
            "org_keyring_blob": B64.encode(serde_json::to_vec(&keyring).unwrap()),
        });
        if let Some(requested) = requested {
            request["tenant_ingress_reload"] = json!(requested);
        }
        if let Some(log_encryption) = log_encryption {
            request["log_encryption"] = serde_json::to_value(log_encryption).unwrap();
        }
        let request_path = work.path().join("request.json");
        fs::write(&request_path, serde_json::to_vec(&request).unwrap()).unwrap();

        let mut command = Command::new(env!("CARGO_BIN_EXE_policy-artifact"));
        command
            .arg("--request")
            .arg(&request_path)
            .args(["--owner-pubkey-hex", &hex::encode(owner.verifying_key())])
            .args(["--signing-seed-hex", &hex::encode(deployer.to_bytes())])
            .args(["--key-id", "deployer"]);
        if let Some(setting) = setting {
            command.env("TENANT_INGRESS_RELOAD_MARKER", setting);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{setting:?} {requested:?} encrypted={encrypted}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let artifact: Value = serde_json::from_slice(&output.stdout).unwrap();
        let text = artifact["agent_policy_text"].as_str().unwrap();
        assert_eq!(text, generated.policy_text, "{setting:?} {requested:?}");
        assert_eq!(text.contains(MARKER), reload, "{setting:?} {requested:?}");
    }
}

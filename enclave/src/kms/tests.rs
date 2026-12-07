//! `kms` unit tests.
//!
//! The Recipient envelope tests are in `envelope` (`kms-recipient`). The KMS
//! exchanges are canned HTTP responses through the SDK replay client, so the
//! signed request and the reply checks run without AWS. The exchange cases
//! need `mock-attestation`, which drops the Recipient (no `/dev/nsm`).

use std::time::{Duration, Instant};

use super::*;

const KEY_ARN: &str = "arn:aws:kms:eu-west-1:123456789012:key/12345678-1234-1234-1234-123456789012";

fn config() -> KmsConfig {
    KmsConfig {
        key_arn: KEY_ARN.into(),
        region: "eu-west-1".into(),
        seed_id: "mint-pool-1".into(),
    }
}

fn credentials() -> AwsCredentials {
    AwsCredentials::new("AKIDEXAMPLE".into(), "secret".into(), "token".into()).unwrap()
}

#[cfg(feature = "kms-recipient")]
mod envelope;

#[test]
fn configuration_rejects_endpoint_injection_alias_and_wrong_region() {
    assert!(config().validate().is_ok());
    assert_eq!(
        endpoint_host(&config().region),
        "kms.eu-west-1.amazonaws.com"
    );
    for region in [
        "eu-west-1.attacker.example/",
        "eu-west-1:443",
        "cn-north-1",
        "us-gov-west-1",
    ] {
        let mut value = config();
        value.region = region.into();
        assert!(value.validate().is_err());
    }
    let mut value = config();
    value.key_arn = value.key_arn.replace("key/", "alias/");
    assert!(value.validate().is_err());
    let mut value = config();
    value.region = "eu-west-2".into();
    assert!(value.validate().is_err());
    value.key_arn = value.key_arn.replace("eu-west-1", "eu-west-2");
    assert!(value.validate().is_ok());
    let mut value = config();
    value.seed_id = "../other-pool".into();
    assert!(value.validate().is_err());
}

#[test]
fn credentials_reject_control_characters() {
    assert!(AwsCredentials::new("AKID".into(), "secret".into(), "token\r\nforged".into()).is_err());
}

#[test]
fn service_errors_map_to_fixed_categories() {
    for (status, code, expected) in [
        (403, None, CustodyFailure::AccessDenied),
        (401, Some("Anything"), CustodyFailure::AccessDenied),
        (429, None, CustodyFailure::Unavailable),
        (503, Some("ServiceUnavailable"), CustodyFailure::Unavailable),
        (
            400,
            Some("AccessDeniedException"),
            CustodyFailure::AccessDenied,
        ),
        (
            400,
            Some("ExpiredTokenException"),
            CustodyFailure::AccessDenied,
        ),
        (
            400,
            Some("ThrottlingException"),
            CustodyFailure::Unavailable,
        ),
        (
            400,
            Some("KMSInternalException"),
            CustodyFailure::Unavailable,
        ),
        (
            400,
            Some("InvalidCiphertextException"),
            CustodyFailure::KeyOrCiphertext,
        ),
        (
            400,
            Some("NotFoundException"),
            CustodyFailure::KeyOrCiphertext,
        ),
        (
            400,
            Some("ValidationException"),
            CustodyFailure::Configuration,
        ),
        (
            400,
            Some("SomethingNewException"),
            CustodyFailure::InvalidResponse,
        ),
        (400, None, CustodyFailure::InvalidResponse),
        (302, None, CustodyFailure::InvalidResponse),
    ] {
        assert_eq!(
            classify_service(status, code),
            expected,
            "{status} {code:?}"
        );
    }
    assert_eq!(
        kms_error_name("com.amazonaws.kms#AccessDeniedException"),
        "AccessDeniedException"
    );
    assert_eq!(
        kms_error_name("AccessDeniedException"),
        "AccessDeniedException"
    );
}

#[test]
fn expired_deadline_never_starts_a_call() {
    let client = KmsClient::new(config(), credentials(), Network::Bitcoin).unwrap();
    let error = client.generate_ciphertext(Instant::now()).unwrap_err();
    assert!(matches!(error, EnclaveError::Io(ref e) if e.kind() == std::io::ErrorKind::TimedOut));
    let error = client.decrypt_seed(&[1; 32], Instant::now()).unwrap_err();
    assert!(matches!(error, EnclaveError::Io(ref e) if e.kind() == std::io::ErrorKind::TimedOut));
    assert!(client
        .decrypt_seed(&[], Instant::now() + Duration::from_secs(1))
        .is_err());
    assert!(client
        .decrypt_seed(
            &[0; MAX_CIPHERTEXT_BYTES + 1],
            Instant::now() + Duration::from_secs(1)
        )
        .is_err());
}

/// Canned KMS exchanges. Under `mock-attestation` KMS gets no Recipient and
/// answers with `Plaintext`.
#[cfg(feature = "mock-attestation")]
mod exchanges {
    use super::*;
    use aws_smithy_http_client::test_util::{ReplayEvent, StaticReplayClient};
    use aws_smithy_types::body::SdkBody;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;
    use serde_json::{json, Value};

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn placeholder_request() -> http::Request<SdkBody> {
        http::Request::builder()
            .method("POST")
            .uri("https://kms.eu-west-1.amazonaws.com/")
            .body(SdkBody::empty())
            .unwrap()
    }

    fn response(status: u16, body: Value) -> http::Response<SdkBody> {
        http::Response::builder()
            .status(status)
            .header("content-type", "application/x-amz-json-1.1")
            .body(SdkBody::from(body.to_string()))
            .unwrap()
    }

    fn client_with(status: u16, body: Value) -> (KmsClient, StaticReplayClient) {
        let replay = StaticReplayClient::new(vec![ReplayEvent::new(
            placeholder_request(),
            response(status, body),
        )]);
        let mut client = KmsClient::new(config(), credentials(), Network::Bitcoin).unwrap();
        client.test_transport = Some(SharedHttpClient::new(replay.clone()));
        (client, replay)
    }

    fn sent_body(replay: &StaticReplayClient) -> Value {
        let request = replay.actual_requests().next().expect("one request");
        serde_json::from_slice(request.body().bytes().expect("in-memory body")).unwrap()
    }

    fn assert_custody(error: EnclaveError, expected: CustodyFailure) {
        match error {
            EnclaveError::Custody { failure, .. } => assert_eq!(failure, expected),
            other => panic!("expected custody failure {expected:?}, got {other:?}"),
        }
    }

    #[test]
    fn decrypt_sends_the_measured_mint_request_and_returns_the_seed() {
        let seed = [42u8; 64];
        let (client, replay) = client_with(
            200,
            json!({
                "KeyId": KEY_ARN,
                "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
                "Plaintext": BASE64.encode(seed),
            }),
        );
        let recovered = client.decrypt_seed(&[9; 100], deadline()).unwrap();
        assert_eq!(*recovered, seed);

        let request = replay.actual_requests().next().unwrap();
        assert_eq!(
            request.uri().to_string(),
            "https://kms.eu-west-1.amazonaws.com/"
        );
        assert_eq!(
            request.headers().get("x-amz-target"),
            Some("TrentService.Decrypt")
        );
        assert!(request
            .headers()
            .get("authorization")
            .unwrap()
            .starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"));
        assert_eq!(request.headers().get("x-amz-security-token"), Some("token"));

        let body = sent_body(&replay);
        assert_eq!(body["KeyId"], KEY_ARN);
        assert_eq!(body["EncryptionAlgorithm"], "SYMMETRIC_DEFAULT");
        assert_eq!(body["CiphertextBlob"], BASE64.encode([9; 100]));
        assert_eq!(
            body["EncryptionContext"],
            json!({
                "application": "utexo-enclave-signer",
                "flow": "rgb-mint",
                "seed_id": "mint-pool-1",
                "bitcoin_network": "bitcoin",
            })
        );
        // KMS rejects mock attestation documents, so no Recipient is sent.
        assert!(body.get("Recipient").is_none());
    }

    #[test]
    fn generate_sends_the_mint_context_and_returns_only_the_durable_ciphertext() {
        let (client, replay) = client_with(
            200,
            json!({
                "KeyId": KEY_ARN,
                "CiphertextBlob": BASE64.encode([17; 200]),
                "Plaintext": BASE64.encode([1; 64]),
            }),
        );
        assert_eq!(client.generate_ciphertext(deadline()).unwrap(), [17; 200]);
        let request = replay.actual_requests().next().unwrap();
        assert_eq!(
            request.headers().get("x-amz-target"),
            Some("TrentService.GenerateDataKey")
        );
        let body = sent_body(&replay);
        assert_eq!(body["NumberOfBytes"], 64);
        assert_eq!(body["KeyId"], KEY_ARN);
        assert_eq!(
            body["EncryptionContext"],
            json!({
                "application": "utexo-enclave-signer",
                "flow": "rgb-mint",
                "seed_id": "mint-pool-1",
                "bitcoin_network": "bitcoin",
            })
        );
        assert!(body.get("KeySpec").is_none());
        assert!(body.get("Recipient").is_none());
    }

    #[test]
    fn responses_are_bound_to_the_key_and_the_seed_length() {
        let good = || {
            json!({
                "KeyId": KEY_ARN,
                "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
                "Plaintext": BASE64.encode([3; 64]),
            })
        };
        let other_arn = KEY_ARN.replace("eu-west-1", "eu-west-2");
        let mut wrong_key = good();
        wrong_key["KeyId"] = json!(other_arn);
        let mut rsa_algorithm = good();
        rsa_algorithm["EncryptionAlgorithm"] = json!("RSAES_OAEP_SHA_256");
        let mut short_seed = good();
        short_seed["Plaintext"] = json!(BASE64.encode([3; 32]));
        let mut empty_seed = good();
        empty_seed["Plaintext"] = json!("");
        let mut no_seed = good();
        no_seed.as_object_mut().unwrap().remove("Plaintext");

        for body in [wrong_key, rsa_algorithm, short_seed, empty_seed, no_seed] {
            let (client, _) = client_with(200, body);
            assert_custody(
                client.decrypt_seed(&[9; 100], deadline()).unwrap_err(),
                CustodyFailure::InvalidResponse,
            );
        }

        // Generation checks the seed length too, and bounds the blob.
        let mut huge = json!({
            "KeyId": KEY_ARN,
            "CiphertextBlob": BASE64.encode(vec![1; MAX_CIPHERTEXT_BYTES + 1]),
            "Plaintext": BASE64.encode([1; 64]),
        });
        let (client, _) = client_with(200, huge.clone());
        assert_custody(
            client.generate_ciphertext(deadline()).unwrap_err(),
            CustodyFailure::InvalidResponse,
        );
        huge["CiphertextBlob"] = json!(BASE64.encode([1; 8]));
        huge["Plaintext"] = json!(BASE64.encode([1; 65]));
        let (client, _) = client_with(200, huge.clone());
        assert_custody(
            client.generate_ciphertext(deadline()).unwrap_err(),
            CustodyFailure::InvalidResponse,
        );
        huge.as_object_mut().unwrap().remove("Plaintext");
        let (client, _) = client_with(200, huge);
        assert_custody(
            client.generate_ciphertext(deadline()).unwrap_err(),
            CustodyFailure::InvalidResponse,
        );
    }

    #[test]
    fn service_failures_become_fixed_categories_without_service_text() {
        for (status, body, expected) in [
            (
                400,
                json!({"__type": "AccessDeniedException", "message": "sensitive detail"}),
                CustodyFailure::AccessDenied,
            ),
            (
                400,
                json!({"__type": "com.amazonaws.kms#InvalidCiphertextException", "message": "sensitive"}),
                CustodyFailure::KeyOrCiphertext,
            ),
            (
                400,
                json!({"__type": "ThrottlingException", "message": "sensitive"}),
                CustodyFailure::Unavailable,
            ),
            (
                500,
                json!({"__type": "KMSInternalException", "message": "sensitive"}),
                CustodyFailure::Unavailable,
            ),
            (
                403,
                json!({"message": "sensitive"}),
                CustodyFailure::AccessDenied,
            ),
            (200, json!("not an object"), CustodyFailure::InvalidResponse),
        ] {
            let (client, _) = client_with(status, body);
            let error = client.decrypt_seed(&[9; 100], deadline()).unwrap_err();
            assert!(!error.to_string().contains("sensitive"));
            assert_custody(error, expected);
        }
    }
}

fn ids(list: &[&str]) -> Vec<String> {
    list.iter().map(|id| id.to_string()).collect()
}

#[test]
fn account_pin_refuses_a_key_in_another_account() {
    let cfg = config();
    // KEY_ARN is in account 123456789012.
    cfg.validate_account(&ids(&["123456789012"]), false)
        .unwrap();
    cfg.validate_account(&ids(&["111111111111", "123456789012"]), false)
        .unwrap();
    let e = cfg
        .validate_account(&ids(&["999999999999"]), false)
        .unwrap_err()
        .to_string();
    assert!(e.contains("does not pin"), "{e}");
    let foreign = KmsConfig {
        key_arn: "arn:aws:kms:eu-west-1:999999999999:key/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            .into(),
        ..config()
    };
    foreign.validate().unwrap();
    assert!(foreign
        .validate_account(&ids(&["123456789012"]), true)
        .is_err());
}

/// With no list, a release build refuses every key and a dev or test build
/// skips the check.
#[test]
fn a_release_build_with_no_account_list_refuses() {
    let e = config()
        .validate_account(&[], false)
        .unwrap_err()
        .to_string();
    assert!(e.contains("not pinned"), "{e}");
    config().validate_account(&[], true).unwrap();
}

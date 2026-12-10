use super::*;
use crate::proto::SetEndpointsRequest;

#[test]
fn endpoints_sha256_env_does_not_affect_bridge_configuration() {
    const CHILD: &str = "UTEXO_TEST_ENDPOINTS_ENV_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let config = BridgeConfig::from_env();
        config.validate_public_signet().unwrap();
        assert_eq!(config.chain_id, 42161);
        assert_eq!(config.bridge_contract, [1; 20]);
        assert_eq!(config.funds_in_contract, [2; 20]);
        assert_eq!(config.token_contract, [3; 20]);
        assert_eq!(
            config.rgb_asset_id.as_str(),
            "rgb:S6ei9rMO-zGFYJ8l-7y8rlZE-iwOQyCM-lNMcqy5-BcehdQk"
        );
        return;
    }

    // An `ENDPOINTS_SHA256` env value must not pin endpoints or stop
    // startup, even when it is malformed. A child process isolates the env.
    for value in [String::new(), "ab".repeat(32), "not-a-digest".into()] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "config::tests::endpoints_sha256_env_does_not_affect_bridge_configuration",
                "--nocapture",
            ])
            .env_clear()
            .env(CHILD, "1")
            .env("ENDPOINTS_SHA256", value)
            .env("BITCOIN_NETWORK", "signet")
            .env("BTC_RELAY_MODE", "none")
            .env("EVM_CHAIN_ID", "42161")
            .env("EVM_PROXY_CONTRACT_ADDRESS", "01".repeat(20))
            .env("FUNDS_IN_CONTRACT", "02".repeat(20))
            .env("TOKEN_CONTRACT", "03".repeat(20))
            .env(
                "RGB_ASSET_ID",
                "rgb:S6ei9rMO-zGFYJ8l-7y8rlZE-iwOQyCM-lNMcqy5-BcehdQk",
            )
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }
}

/// Every name the SPV chain runs on attests the network a verifier
/// expects for that same name (testnet4 attested as mainnet).
#[test]
fn attested_network_matches_the_spv_network() {
    use crate::networks::rgb::spv::Network;
    for name in [
        "bitcoin",
        "mainnet",
        "signet",
        "signetcustom",
        "testnet",
        "testnet3",
        "testnet4",
        "regtest",
    ] {
        let spv = Network::from_env_str(name).unwrap();
        assert_eq!(
            Some(spv.attested()),
            BitcoinNetwork::from_env_str(name),
            "{name}"
        );
    }
}

#[test]
fn finality_tag_env_defaults_only_when_absent() {
    assert_eq!(
        parse_evm_finality_tag(Err(std::env::VarError::NotPresent)).unwrap(),
        EvmFinalityTag::Finalized
    );
    for (value, tag) in [
        ("latest", EvmFinalityTag::Latest),
        ("safe", EvmFinalityTag::Safe),
        ("finalized", EvmFinalityTag::Finalized),
    ] {
        assert_eq!(parse_evm_finality_tag(Ok(value.into())).unwrap(), tag);
    }
    for value in ["", "finilized", "pending", "Safe", " safe "] {
        assert!(parse_evm_finality_tag(Ok(value.into())).is_err());
    }
    assert!(parse_evm_finality_tag(Err(std::env::VarError::NotUnicode(
        std::ffi::OsString::new()
    )))
    .is_err());
}

#[test]
fn parse_eth_address_with_prefix() {
    let a = parse_eth_address("0x0102030405060708090a0b0c0d0e0f1011121314").unwrap();
    assert_eq!(
        a,
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]
    );
}

#[test]
fn parse_eth_address_without_prefix() {
    let a = parse_eth_address("0102030405060708090a0b0c0d0e0f1011121314").unwrap();
    assert_eq!(a[0], 1);
    assert_eq!(a[19], 20);
}

#[test]
fn btc_relay_mode_defaults_to_required() {
    for unset in [None, Some(""), Some("  ")] {
        assert_eq!(BtcRelayMode::parse(unset), Ok(BtcRelayMode::Required));
    }
    assert_eq!(
        BtcRelayMode::parse(Some("required")),
        Ok(BtcRelayMode::Required)
    );
}

#[test]
fn btc_relay_mode_none_must_be_spelled_out() {
    assert_eq!(BtcRelayMode::parse(Some("none")), Ok(BtcRelayMode::None));
    assert_eq!(BtcRelayMode::parse(Some(" None ")), Ok(BtcRelayMode::None));
}

/// A typo must stop the boot: it never relaxes the relay check, and it never
/// passes for a setting the operator did not write.
#[test]
fn btc_relay_mode_refuses_an_unknown_value() {
    for v in ["off", "false", "0", "disabled", "nope", "requried"] {
        let err = BtcRelayMode::parse(Some(v)).unwrap_err();
        assert!(err.contains("BTC_RELAY_MODE") && err.contains(v), "{err}");
    }
}

#[test]
fn a_number_setting_is_zero_when_unset_and_refuses_a_non_number() {
    for unset in [None, Some("")] {
        assert_eq!(parse_u64_setting("EVM_CHAIN_ID", unset), Ok(0));
    }
    assert_eq!(parse_u64_setting("EVM_CHAIN_ID", Some("42161")), Ok(42161));
    // The value is read as written: `verify-launch` refuses these too.
    for v in [
        " ",
        " 42161",
        "42161 ",
        "0x1",
        "one",
        "-1",
        "1.5",
        "42161 arbitrum",
        "99999999999999999999",
    ] {
        let err = parse_u64_setting("EVM_CHAIN_ID", Some(v)).unwrap_err();
        assert!(err.contains("EVM_CHAIN_ID") && err.contains(v), "{err}");
    }
}

#[test]
fn an_address_setting_is_none_when_unset_and_refuses_a_non_address() {
    for unset in [None, Some("")] {
        assert_eq!(parse_address_setting("TOKEN_CONTRACT", unset), Ok(None));
    }
    let address = "11".repeat(20);
    for v in [address.clone(), format!("0x{address}")] {
        assert_eq!(
            parse_address_setting("TOKEN_CONTRACT", Some(&v)),
            Ok(Some([0x11; 20])),
            "{v}"
        );
    }
    // The value is read as written: `verify-launch` refuses these too.
    for v in [
        " ",
        &format!(" 0x{address}"),
        &format!("0x{address} "),
        &address[2..],
        "0xzz",
        "token",
        &format!("{address}00"),
    ] {
        let err = parse_address_setting("TOKEN_CONTRACT", Some(v)).unwrap_err();
        assert!(err.contains("TOKEN_CONTRACT"), "{v}: {err}");
    }
}

/// The zero address would sign what the attested policy shows as unset.
#[test]
fn the_gas_tx_destination_refuses_the_zero_address() {
    for unset in [None, Some("")] {
        assert_eq!(parse_gas_tx_allowed_to(unset), Ok(None));
    }
    let pin = format!("0x{}", "44".repeat(20));
    assert_eq!(parse_gas_tx_allowed_to(Some(&pin)), Ok(Some([0x44; 20])));
    let zero = "00".repeat(20);
    for v in [zero.clone(), format!("0x{zero}")] {
        let err = parse_gas_tx_allowed_to(Some(&v)).unwrap_err();
        assert!(
            err.contains("GAS_TX_ALLOWED_TO is the zero address"),
            "{v}: {err}"
        );
    }
    let err = parse_gas_tx_allowed_to(Some("0x1234")).unwrap_err();
    assert!(err.contains("GAS_TX_ALLOWED_TO"), "{err}");
}

#[test]
fn the_selector_list_refuses_a_malformed_entry() {
    for unset in [None, Some(""), Some(" , ")] {
        assert_eq!(parse_gas_tx_selectors(unset), Ok(Vec::new()));
    }
    assert_eq!(
        parse_gas_tx_selectors(Some("0xdeadbeef, 01020304,")),
        Ok(vec![[0xde, 0xad, 0xbe, 0xef], [1, 2, 3, 4]])
    );
    // One bad entry refuses the list: the good ones do not stay.
    for v in [
        "0xdeadbeef,0xdead",
        "0xdeadbeef00",
        "transfer",
        "0xdeadbeef;0x01020304",
    ] {
        let err = parse_gas_tx_selectors(Some(v)).unwrap_err();
        assert!(err.contains("GAS_TX_ALLOWED_SELECTORS"), "{v}: {err}");
    }
}

/// `from_env` uses the strict parsers: each malformed value stops the boot
/// with the name of its variable, and so does a zero gas pin. A child process
/// isolates the env.
#[test]
fn a_malformed_image_setting_stops_the_boot() {
    const CHILD: &str = "UTEXO_TEST_MALFORMED_SETTING_CHILD";
    if std::env::var_os(CHILD).is_some() {
        BridgeConfig::from_env();
        return;
    }

    let run = |name: &str, value: &std::ffi::OsStr| {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "config::tests::a_malformed_image_setting_stops_the_boot",
                "--nocapture",
            ])
            .env_clear()
            .env(CHILD, "1")
            .env(name, value)
            .output()
            .unwrap()
    };
    let refused = |name: &str, value: &std::ffi::OsStr, reason: &str| {
        let output = run(name, value);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{name}={value:?} booted");
        assert!(stderr.contains(reason), "{name}={value:?}: {stderr}");
    };
    // An empty value is an unset one.
    assert!(run("EVM_CHAIN_ID", "".as_ref()).status.success());
    let spaced_address = format!(" 0x{}", "11".repeat(20));
    for (name, value) in [
        ("EVM_CHAIN_ID", "arbitrum"),
        // Surrounding whitespace is not trimmed: `verify-launch` reads the same
        // values from the image env as written, so it would refuse the image.
        ("EVM_CHAIN_ID", " 42161"),
        ("EVM_CHAIN_ID", "42161 "),
        ("EVM_PROXY_CONTRACT_ADDRESS", spaced_address.as_str()),
        ("TOKEN_CONTRACT", spaced_address.as_str()),
        ("FUNDS_IN_CONTRACT", spaced_address.as_str()),
        ("GAS_TX_ALLOWED_TO", spaced_address.as_str()),
        ("BTC_MAX_TOTAL_SATS", " 1000000"),
        ("EVM_PROXY_CONTRACT_ADDRESS", "0x1234"),
        ("TOKEN_CONTRACT", "usdt"),
        ("GAS_TX_ALLOWED_TO", "0x1234"),
        ("GAS_TX_ALLOWED_SELECTORS", "0xdeadbeef,0xdead"),
        ("BTC_MAX_TOTAL_SATS", "1 btc"),
        ("BTC_RELAY_MODE", "off"),
        ("MAX_CONSIGNMENT_BYTES", "4MiB"),
    ] {
        refused(name, value.as_ref(), name);
    }
    let zero = format!("0x{}", "00".repeat(20));
    refused(
        "GAS_TX_ALLOWED_TO",
        zero.as_ref(),
        "GAS_TX_ALLOWED_TO is the zero address",
    );
    // A value that is not Unicode is no unset one, also where unset has a
    // default.
    #[cfg(unix)]
    for name in ["EVM_CHAIN_ID", "SPV_MIN_CONFIRMATIONS", "FUNDS_IN_CONTRACT"] {
        use std::os::unix::ffi::OsStrExt;

        refused(
            name,
            std::ffi::OsStr::from_bytes(&[0xff]),
            &format!("{name} is not valid Unicode"),
        );
    }
}

#[test]
fn spv_min_confirmations_defaults_to_three_when_unset() {
    assert_eq!(parse_spv_min_confirmations(None), Ok(3));
    assert_eq!(parse_spv_min_confirmations(Some(" ")), Ok(3));
}

#[test]
fn spv_min_confirmations_accepts_a_positive_number() {
    assert_eq!(parse_spv_min_confirmations(Some("1")), Ok(1));
    assert_eq!(parse_spv_min_confirmations(Some(" 12 ")), Ok(12));
}

#[test]
fn spv_min_confirmations_rejects_zero_and_garbage() {
    for v in ["0", "-1", "six", "6.5", "99999999999"] {
        let err = parse_spv_min_confirmations(Some(v)).unwrap_err();
        assert!(err.contains("at least 1"), "{v}: {err}");
    }
}

/// `MAX_CONSIGNMENT_BYTES` may lower the limit, never raise it past the
/// size the memory model is sized for.
#[test]
fn the_consignment_limit_cannot_be_raised_above_the_default() {
    let max = DEFAULT_MAX_CONSIGNMENT_BYTES;
    for unset in [None, Some(""), Some("0")] {
        assert_eq!(parse_consignment_limit(unset), Ok(max), "{unset:?}");
    }
    for garbage in [" ", " 1048576", "ten", "-1", "4MiB"] {
        let err = parse_consignment_limit(Some(garbage)).unwrap_err();
        assert!(err.contains("not a whole number"), "{garbage}: {err}");
    }
    assert_eq!(parse_consignment_limit(Some("1048576")), Ok(1024 * 1024));
    assert_eq!(parse_consignment_limit(Some(&max.to_string())), Ok(max));
    for above in [max + 1, 12 * 1024 * 1024, 1 << 30] {
        let err = parse_consignment_limit(Some(&above.to_string())).unwrap_err();
        assert!(err.contains("memory model"), "{above}: {err}");
    }
}

#[test]
fn mint_witness_sat_defaults_to_1500_when_unset() {
    assert_eq!(parse_mint_witness_sat(None), Ok(1_500));
    assert_eq!(parse_mint_witness_sat(Some(" ")), Ok(1_500));
}

#[test]
fn mint_witness_sat_accepts_values_in_bounds() {
    assert_eq!(parse_mint_witness_sat(Some("546")), Ok(546));
    assert_eq!(parse_mint_witness_sat(Some(" 1500 ")), Ok(1_500));
    assert_eq!(parse_mint_witness_sat(Some("10000")), Ok(10_000));
}

#[test]
fn mint_witness_sat_rejects_dust_values_above_the_cap_and_garbage() {
    for v in [
        "0",
        "545",
        "10001",
        "-1",
        "1.5",
        "abc",
        "99999999999999999999",
    ] {
        let err = parse_mint_witness_sat(Some(v)).unwrap_err();
        assert!(err.contains("from 546 to 10000"), "{v}: {err}");
    }
}

#[test]
fn parse_eth_address_rejects_wrong_length() {
    assert!(parse_eth_address("0xabcd").is_err());
}

#[test]
fn parse_eth_address_rejects_non_hex() {
    assert!(parse_eth_address("0xzz02030405060708090a0b0c0d0e0f1011121314").is_err());
}

#[test]
fn unconfigured_when_all_unset() {
    let c = BridgeConfig {
        chain_id: 0,
        bridge_contract: [0u8; 20],
        rgb_asset_id: AssetPin::default(),
        ..Default::default()
    };
    assert!(!c.is_configured());
    assert!(!c.is_partially_configured());
}

#[test]
fn configured_only_when_all_three_set() {
    let c = BridgeConfig {
        chain_id: 1,
        bridge_contract: [1u8; 20],
        rgb_asset_id: crate::config::AssetPin::parse(
            "rgb:S6ei9rMO-zGFYJ8l-7y8rlZE-iwOQyCM-lNMcqy5-BcehdQk",
        )
        .unwrap(),
        gas_tx_allowed_to: None,
        ..Default::default()
    };
    assert!(c.is_configured());
    assert!(!c.is_partially_configured());
}

#[test]
fn partial_config_is_not_configured() {
    // Contract zero: an OR check accepts a request for the zero address.
    let c = BridgeConfig {
        chain_id: 1,
        bridge_contract: [0u8; 20],
        rgb_asset_id: crate::config::AssetPin::parse(
            "rgb:S6ei9rMO-zGFYJ8l-7y8rlZE-iwOQyCM-lNMcqy5-BcehdQk",
        )
        .unwrap(),
        ..Default::default()
    };
    assert!(!c.is_configured());
    assert!(c.is_partially_configured());
}

#[test]
fn zero_chain_id_is_not_configured() {
    let c = BridgeConfig {
        chain_id: 0,
        bridge_contract: [1u8; 20],
        rgb_asset_id: crate::config::AssetPin::parse(
            "rgb:S6ei9rMO-zGFYJ8l-7y8rlZE-iwOQyCM-lNMcqy5-BcehdQk",
        )
        .unwrap(),
        gas_tx_allowed_to: None,
        ..Default::default()
    };
    assert!(!c.is_configured());
    assert!(c.is_partially_configured());
}

const CA_HEX: &str = include_str!("../../tests/fixtures/evm_rpc_tls/ca_a.der.hex");

/// A valid set for this build: only the values it uses.
fn valid() -> SetEndpointsRequest {
    let mut req = SetEndpointsRequest::default();
    if cfg!(feature = "rgb-validation") {
        req.evm_rpc_host = "RPC.Test".into();
        req.evm_rpc_ca_der = hex::decode(CA_HEX.trim()).unwrap();
        req.evm_rpc_tls_port = 443;
    }
    if cfg!(feature = "kms-persistence") {
        req.kms_key_arn = KEY_ARN.into();
        req.kms_region = "eu-west-1".into();
        req.kms_seed_id = "seed-1".into();
    }
    req
}

const KEY_ARN: &str = "arn:aws:kms:eu-west-1:123456789012:key/mrk-0123456789abcdef0123456789abcdef";

fn parse_with(
    edit: impl FnOnce(&mut SetEndpointsRequest),
) -> std::result::Result<Endpoints, String> {
    let mut req = valid();
    edit(&mut req);
    Endpoints::parse(&req, &[], true)
}

#[cfg(feature = "kms-persistence")]
#[test]
fn the_account_list_parses_ids_and_refuses_a_malformed_entry() {
    assert_eq!(parse_kms_allowed_accounts(None), Ok(vec![]));
    assert_eq!(parse_kms_allowed_accounts(Some(" , ")), Ok(vec![]));
    assert_eq!(
        parse_kms_allowed_accounts(Some(" 111111111111 , 123456789012 ")),
        Ok(vec!["111111111111".to_string(), "123456789012".to_string()])
    );
    for bad in ["12345", "12345678901a", "123456789012,abc"] {
        assert!(parse_kms_allowed_accounts(Some(bad)).is_err(), "{bad}");
    }
}

#[test]
fn valid_endpoints_parse_and_hosts_are_lowercased() {
    let e = parse_with(|_| {}).unwrap();
    assert_eq!(e.evm_rpc_tls.is_some(), cfg!(feature = "rgb-validation"));
    if let Some(tls) = e.evm_rpc_tls {
        assert_eq!(tls.host, "rpc.test");
        assert_eq!(tls.tls_port, 443);
    }
}

#[cfg(feature = "rgb-validation")]
#[test]
fn evm_rpc_host_must_be_a_host_name() {
    // A DNS name up to 253 bytes total, no label over 63.
    let long = [
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(61),
    ]
    .join(".");
    assert_eq!(long.len(), 253);
    for host in ["rpc.test", "a", "rpc-1.Example.com", &long] {
        assert!(
            parse_with(|r| r.evm_rpc_host = host.into()).is_ok(),
            "{host}"
        );
    }
    let too_long_label = "a".repeat(64);
    for host in [
        "",
        ".rpc.test",
        "rpc.test.",
        "rpc..test",
        "-rpc.test",
        "https://rpc.test",
        "rpc.test/v2",
        "rpc.test:443",
        "rpc test",
        "rpc.test\n",
        "rpc_test",
        "127.0.0.1",
        &too_long_label,
    ] {
        assert!(
            parse_with(|r| r.evm_rpc_host = host.into()).is_err(),
            "{host:?}"
        );
    }
}

#[cfg(feature = "rgb-validation")]
#[test]
fn evm_rpc_ca_must_be_a_valid_certificate() {
    let der = hex::decode(CA_HEX.trim()).unwrap();
    let truncated = der[..der.len() - 10].to_vec();
    for ca in [Vec::new(), b"not der".to_vec(), truncated] {
        assert!(
            parse_with(|r| r.evm_rpc_ca_der = ca.clone()).is_err(),
            "{ca:?}"
        );
    }
    let err =
        parse_with(|r| r.evm_rpc_ca_der = vec![0x30; MAX_EVM_RPC_CA_DER_BYTES + 1]).unwrap_err();
    assert!(err.contains("the limit is"), "{err}");
}

/// Each `SetEndpoints` string over the limit is refused before any parse.
/// A key ARN of colons would split into one part per colon: the
/// measurement shows the refusal stays within the request bound.
#[test]
fn a_set_endpoints_string_over_the_limit_is_refused_before_the_parse() {
    use crate::memory::peak;

    type Set = fn(&mut SetEndpointsRequest, String);
    let fields: [(&str, Set); 5] = [
        ("evm_rpc_host", |r, v| r.evm_rpc_host = v),
        ("kms_key_arn", |r, v| r.kms_key_arn = v),
        ("kms_region", |r, v| r.kms_region = v),
        ("kms_seed_id", |r, v| r.kms_seed_id = v),
        ("kms_expected_evm_address", |r, v| {
            r.kms_expected_evm_address = v
        }),
    ];
    for (name, set) in fields {
        let err = parse_with(|r| set(r, ":".repeat(MAX_ENDPOINT_STRING_BYTES + 1))).unwrap_err();
        assert!(
            err.starts_with(name) && err.contains("the limit is"),
            "{err}"
        );
    }

    let (arn, result, peak) = peak::measure(
        || ":".repeat(4 * 1024 * 1024),
        |arn| parse_with(|r| r.kms_key_arn = arn.clone()),
    );
    assert!(result.unwrap_err().contains("the limit is"));
    peak::assert_within_request_bound("SetEndpoints with a 4 MiB key ARN", arn.len(), peak);
}

#[cfg(feature = "rgb-validation")]
#[test]
fn evm_rpc_tls_port_must_be_a_port() {
    for port in [0, 65536] {
        assert!(parse_with(|r| r.evm_rpc_tls_port = port).is_err(), "{port}");
    }
}

#[cfg(not(feature = "rgb-validation"))]
#[test]
fn unsupported_rpc_paths_are_refused_without_echoing_them() {
    Endpoints::parse(&valid(), &[], true).unwrap();
    for path in [
        "/",
        "/v2/private-api-key",
        "https://other.test/private-api-key",
    ] {
        let err = parse_with(|r| r.evm_rpc_path = path.into()).unwrap_err();
        assert_eq!(err, "evm_rpc_path is set, but this build does not use it");
    }
}

#[cfg(feature = "rgb-validation")]
#[test]
fn rpc_path_is_parsed_and_debug_redacted() {
    let root = parse_with(|_| {}).unwrap();
    assert_eq!(root.evm_rpc_tls.unwrap().path, "/");
    let e = parse_with(|r| r.evm_rpc_path = "/v3/fixture-secret".into()).unwrap();
    assert_eq!(e.evm_rpc_tls.as_ref().unwrap().path, "/v3/fixture-secret");
    assert!(!format!("{e:?}").contains("fixture-secret"));
    assert!(format!("{e:?}").contains("[REDACTED]"));
}

/// The CA can be as long as its limit allows, and `SetEndpoints` logs this
/// form.
#[cfg(feature = "rgb-validation")]
#[test]
fn the_ca_is_debug_printed_as_its_hash() {
    let tls = parse_with(|_| {}).unwrap().evm_rpc_tls.unwrap();
    let printed = format!("{tls:?}");
    assert!(printed.contains(&hex::encode(tls.ca_sha256())), "{printed}");
    assert!(!printed.contains(&format!("{:?}", tls.ca_der)), "{printed}");
    assert!(printed.len() < 512, "{} bytes", printed.len());
}

#[cfg(feature = "rgb-validation")]
#[test]
fn rpc_path_rejects_authority_query_fragment_and_normalization() {
    for bad in [
        "https://other.test/key",
        "//other.test/key",
        "key",
        "/x?key=y",
        "/x#key",
        "/x\\key",
        "/x\r\nheader",
        "/x/../key",
        "/./key",
        "/%2e%2e/key",
        "/clé",
        "/key with space",
    ] {
        let err = parse_with(|r| r.evm_rpc_path = bad.into()).unwrap_err();
        assert!(err.contains("evm_rpc_path"));
        assert!(!err.contains(bad));
    }
    assert!(parse_with(|r| r.evm_rpc_path = format!("/{}", "a".repeat(2048))).is_err());
}

#[test]
fn a_value_the_build_does_not_use_is_refused() {
    if !cfg!(feature = "rgb-validation") {
        assert!(parse_with(|r| r.evm_rpc_host = "rpc.test".into()).is_err());
        assert!(parse_with(|r| r.evm_rpc_ca_der = vec![1]).is_err());
        assert!(parse_with(|r| r.evm_rpc_tls_port = 443).is_err());
    }
}

#[cfg(feature = "kms-persistence")]
#[test]
fn kms_values_are_checked_at_launch() {
    let edits: [fn(&mut SetEndpointsRequest); 7] = [
        |r| r.kms_key_arn = "arn:aws:kms:eu-west-1:123456789012:alias/seed".into(),
        |r| r.kms_key_arn = KEY_ARN.replace("eu-west-1", "eu-west-2"),
        |r| {
            r.kms_region = "cn-north-1".into();
            r.kms_key_arn = KEY_ARN.replace("eu-west-1", "cn-north-1");
        },
        |r| r.kms_seed_id = "seed 1".into(),
        |r| r.kms_expected_evm_address = "00".repeat(19),
        |r| r.kms_expected_evm_address = "zz".repeat(20),
        |r| {
            r.kms_region.clear();
            r.kms_seed_id.clear();
        },
    ];
    for edit in edits {
        assert!(parse_with(edit).is_err());
    }
    if cfg!(feature = "allow-seed-import") {
        let e = parse_with(|r| {
            r.kms_key_arn.clear();
            r.kms_region.clear();
            r.kms_seed_id.clear();
        })
        .unwrap();
        assert_eq!(e.kms, None);
    }
    let e = parse_with(|r| r.kms_expected_evm_address = format!("0x{}", "ab".repeat(20))).unwrap();
    assert_eq!(
        e.kms,
        Some(crate::policy::KmsPin {
            key_arn: KEY_ARN.into(),
            region: "eu-west-1".into(),
            seed_id: "seed-1".into(),
            expected_evm_address: Some([0xab; 20]),
        })
    );
    assert_eq!(
        parse_with(|_| {})
            .unwrap()
            .kms
            .unwrap()
            .expected_evm_address,
        None
    );
}

#[cfg(not(feature = "kms-persistence"))]
#[test]
fn kms_values_are_refused_without_kms_persistence() {
    let edits: [fn(&mut SetEndpointsRequest); 4] = [
        |r| r.kms_key_arn = KEY_ARN.into(),
        |r| r.kms_region = "eu-west-1".into(),
        |r| r.kms_seed_id = "seed-1".into(),
        |r| r.kms_expected_evm_address = "ab".repeat(20),
    ];
    for edit in edits {
        assert!(parse_with(edit).is_err());
    }
}

#[test]
fn an_unset_funds_in_contract_is_the_bridge_contract() {
    assert_eq!(parse_funds_in_contract(None, [7; 20]), Ok([7; 20]));
}

#[test]
fn a_set_funds_in_contract_is_used() {
    let addr = format!("0x{}", "ab".repeat(20));
    assert_eq!(
        parse_funds_in_contract(Some(&addr), [7; 20]),
        Ok([0xab; 20])
    );
}

#[test]
fn a_malformed_funds_in_contract_is_refused_not_replaced() {
    let spaced = format!(" 0x{} ", "ab".repeat(20));
    for bad in ["", " ", "0x1234", "not-an-address", spaced.as_str()] {
        assert!(
            parse_funds_in_contract(Some(bad), [7; 20]).is_err(),
            "{bad}"
        );
    }
}

fn lz(chain_id: u64, eid: u32) -> crate::proto::LzRoute {
    crate::proto::LzRoute { chain_id, eid }
}

#[test]
fn lz_routes_are_parsed_and_kept() {
    let got = parse_with(|r| r.lz_routes = vec![lz(1, 30101), lz(137, 30109)]).unwrap();
    assert_eq!(
        got.lz_routes,
        vec![
            crate::config::LzRoute {
                chain_id: 1,
                eid: 30101
            },
            crate::config::LzRoute {
                chain_id: 137,
                eid: 30109
            }
        ]
    );
    assert!(parse_with(|_| {}).unwrap().lz_routes.is_empty());
}

#[test]
fn bad_lz_routes_are_refused() {
    let many: Vec<_> = (1..=(MAX_LZ_ROUTES as u64 + 1))
        .map(|n| lz(n, n as u32))
        .collect();
    for (name, routes) in [
        ("zero chain", vec![lz(0, 30101)]),
        ("zero eid", vec![lz(1, 0)]),
        ("repeated chain", vec![lz(1, 30101), lz(1, 30102)]),
        ("repeated eid", vec![lz(1, 30101), lz(2, 30101)]),
        ("exact repeat", vec![lz(1, 30101), lz(1, 30101)]),
        ("too many", many),
    ] {
        let err = parse_with(|r| r.lz_routes = routes).unwrap_err();
        assert!(err.contains("lz_routes"), "{name}: {err}");
    }
    // The limit itself is accepted.
    let at_limit: Vec<_> = (1..=MAX_LZ_ROUTES as u64)
        .map(|n| lz(n, n as u32))
        .collect();
    assert!(parse_with(|r| r.lz_routes = at_limit).is_ok());
}

#[test]
fn an_empty_asset_id_is_no_pin() {
    let pin = AssetPin::parse("").unwrap();
    assert!(pin.is_empty());
    assert_eq!(pin, AssetPin::default());
    #[cfg(feature = "rgb-validation")]
    assert!(pin.contract().is_none());
}

/// A signer reads the pin once, at launch: the mint rules compare contract
/// ids, and the burn validation, the replay key and the attested bundle use
/// the id as written. So the launch takes only the form rgb-lib writes.
#[cfg(feature = "rgb-validation")]
mod asset_pin_of_a_signer {
    use super::*;
    use std::str::FromStr;

    const CANONICAL: &str = "rgb:S6ei9rMO-zGFYJ8l-7y8rlZE-iwOQyCM-lNMcqy5-BcehdQk";

    #[test]
    fn keeps_the_contract_of_a_canonical_id() {
        let contract = rgb_lib::ContractId::from_str(CANONICAL).unwrap();
        let pin = AssetPin::parse(CANONICAL).unwrap();
        assert_eq!(pin.as_str(), CANONICAL);
        assert_eq!(pin.contract(), Some(contract));
        assert_eq!(AssetPin::from(contract), pin);
    }

    #[test]
    fn refuses_an_id_that_is_not_a_contract_id() {
        let err = AssetPin::parse("rgb:not-a-contract").unwrap_err();
        assert!(err.contains("is not a contract id"), "{err}");
    }

    #[test]
    fn refuses_an_id_not_written_in_canonical_form() {
        let contract = rgb_lib::ContractId::from_str(CANONICAL).unwrap();
        for other in [
            CANONICAL.strip_prefix("rgb:").unwrap().to_owned(),
            CANONICAL.replace('-', ""),
            format!("{contract:#}"),
        ] {
            let err = AssetPin::parse(&other).unwrap_err();
            assert!(err.contains("not in canonical form"), "{other}: {err}");
        }
    }
}

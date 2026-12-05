//! The `algorithm` argument of the `ctx.auth.signJwt` syscall.

use std::time::{
    Duration,
    SystemTime,
};

use common::{
    components::ComponentPath,
    knobs::DEPLOYMENT_JWT_ML_DSA,
};
use errors::ErrorMetadataAnyhowExt;
use keybroker::DeploymentJwtKeys;
use serde_json::{
    json,
    Value as JsonValue,
};

const ORIGIN: &str = "https://happy-animal-123.convex.cloud";

fn keys(ml_dsa_signing: bool) -> DeploymentJwtKeys {
    DeploymentJwtKeys::from_root_key_bytes([1; 32]).with_ml_dsa_signing(ml_dsa_signing)
}

/// Calls the syscall with these arguments and returns the token's header.
fn sign(keys: &DeploymentJwtKeys, args: JsonValue) -> anyhow::Result<JsonValue> {
    let token = udf::deployment_jwt::mint(
        keys,
        ORIGIN,
        ComponentPath::root(),
        args,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
    )?;
    let header = token.split('.').next().unwrap();
    Ok(serde_json::from_slice(&base64::decode_config(
        header,
        base64::URL_SAFE_NO_PAD,
    )?)?)
}

fn args(algorithm: JsonValue) -> JsonValue {
    json!({ "claims": { "aud": "my-app" }, "expiresInSeconds": 60, "algorithm": algorithm })
}

#[test]
fn es256_is_the_default() -> anyhow::Result<()> {
    for ml_dsa_signing in [false, true] {
        let keys = keys(ml_dsa_signing);
        let without_algorithm = json!({ "claims": { "aud": "my-app" }, "expiresInSeconds": 60 });
        for args in [without_algorithm, args(json!(null)), args(json!("ES256"))] {
            assert_eq!(sign(&keys, args)?["alg"], "ES256");
        }
    }
    Ok(())
}

/// Nothing here sets the knob: the keys are built the way a deployment builds
/// them, and no test run sets `DEPLOYMENT_JWT_ML_DSA`. So this is what
/// `ctx.auth.signJwt` does by default.
#[test]
fn by_default_the_syscall_refuses_ml_dsa_44() -> anyhow::Result<()> {
    assert!(
        !*DEPLOYMENT_JWT_ML_DSA,
        "DEPLOYMENT_JWT_ML_DSA must be off by default, and unset when the tests run"
    );
    let keys = DeploymentJwtKeys::from_root_key_bytes([1; 32]);
    let error = sign(&keys, args(json!("ML-DSA-44"))).expect_err("the knob is off by default");
    assert!(error.is_bad_request(), "{error:#}");
    assert_eq!(error.short_msg(), "MlDsaSigningNotEnabled");
    // The same keys sign ES256, so the refusal is about the algorithm.
    assert_eq!(sign(&keys, args(json!("ES256")))?["alg"], "ES256");
    Ok(())
}

#[test]
fn ml_dsa_44_is_signed_where_enabled() -> anyhow::Result<()> {
    assert_eq!(
        sign(&keys(true), args(json!("ML-DSA-44")))?["alg"],
        "ML-DSA-44"
    );
    Ok(())
}

#[test]
fn ml_dsa_44_is_refused_where_not_enabled() {
    let error = sign(&keys(false), args(json!("ML-DSA-44"))).expect_err("signing is disabled");
    assert!(error.is_bad_request(), "{error:#}");
    assert_eq!(error.short_msg(), "MlDsaSigningNotEnabled");
    assert_eq!(error.msg(), "This backend cannot sign ML-DSA tokens yet.");
}

/// Names are compared exactly, and ML-DSA-44 is the only ML-DSA parameter
/// set that signs. Enabling ML-DSA signing changes neither.
#[test]
fn other_names_are_invalid_arguments() {
    for ml_dsa_signing in [false, true] {
        let keys = keys(ml_dsa_signing);
        for name in [
            "ml-dsa-44",
            "es256",
            "ML-DSA-65",
            "ML-DSA-87",
            "RS256",
            "none",
            "",
        ] {
            let error = sign(&keys, args(json!(name))).expect_err(name);
            assert!(error.is_bad_request(), "{name}: {error:#}");
            assert_eq!(error.short_msg(), "InvalidArguments", "{name}");
            assert_eq!(
                error.msg(),
                r#"Invalid arguments for auth.signJwt: algorithm must be "ES256" or "ML-DSA-44""#,
                "{name}"
            );
        }
        // Not a string at all.
        let error = sign(&keys, args(json!(44))).expect_err("a number");
        assert_eq!(error.short_msg(), "InvalidArguments");
    }
}

/// The name is checked before the claims, and so is whether the backend signs
/// ML-DSA at all.
#[test]
fn the_algorithm_is_checked_before_the_claims() {
    let no_audience =
        |algorithm: &str| json!({ "claims": {}, "expiresInSeconds": 60, "algorithm": algorithm });
    let error = sign(&keys(true), no_audience("ML-DSA-65")).expect_err("unknown name");
    assert_eq!(error.short_msg(), "InvalidArguments");
    let error = sign(&keys(false), no_audience("ML-DSA-44")).expect_err("signing is disabled");
    assert_eq!(error.short_msg(), "MlDsaSigningNotEnabled");
    // With both in order, the claims are what is wrong.
    let error = sign(&keys(true), no_audience("ML-DSA-44")).expect_err("no aud");
    assert_eq!(error.short_msg(), "InvalidJwtRequest");
}

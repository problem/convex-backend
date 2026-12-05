//! ML-DSA-44 deployment JWTs: which key signs them, where it is published,
//! and when `DeploymentJwtKeys::mint` signs with it.
//!
//! These are unit tests because they set whether signing is enabled, which
//! only tests can do.

use std::time::{
    Duration,
    SystemTime,
};

use aws_lc_rs::{
    agreement,
    kdf,
    signature::{
        UnparsedPublicKey,
        ML_DSA_44,
    },
};
use common::{
    components::ComponentPath,
    knobs::DEPLOYMENT_JWT_ML_DSA,
};
use errors::ErrorMetadataAnyhowExt;
use serde_json::{
    json,
    Value as JsonValue,
};

use super::{
    DeploymentJwtAlgorithm,
    DeploymentJwtKeys,
    DeploymentJwtRequest,
    MlDsa44DeploymentJwtKey,
};
use crate::Secret;

const ROOT: [u8; 32] = [1; 32];
const ORIGIN: &str = "https://happy-animal-123.convex.cloud";
/// Seconds since the epoch at which every token here is signed.
const NOW: u64 = 1_800_000_000;

// Key ids for fixed inputs. The ML-DSA-44 ones were computed outside this
// codebase, with a hand-written KBKDF and OpenSSL's ML-DSA. The ES256 ones
// were recorded before ML-DSA-44 was added, so they show that ES256 keys are
// derived as before.
const ML_DSA_44_KID_ROOT_1_GENERATION_0: &str = "bzqTokC049hXd83plCQFkOebMR9DofXC2HHyPNNS1TY";
const ML_DSA_44_KID_ROOT_1_GENERATION_1: &str = "O1MahXUZscz8QWH7X-XjUXdkN_4h9fZuSqoViXcJ6jI";
const ML_DSA_44_KID_SECRET_2: &str = "qtRQRLj3Ojg1vm7O6gFuiUjJK8NAF-A89XT3I6lX_hg";
const ES256_KID_ROOT_1_GENERATION_0: &str = "IitBTV5--VpdVv_489BTIdhW0dUhdywtrIJ5oc3x7To";
const ES256_KID_ROOT_1_GENERATION_1: &str = "XGaHNBeSoE37T-LdgEXr7VfGhSL9cupgOTKSAVakmLc";
const ES256_KID_SECRET_2: &str = "GdeaIUMBiOwjK3zehKAG35F38BaQPeCcrddd-nahQtg";

fn keys(ml_dsa_signing: bool) -> DeploymentJwtKeys {
    DeploymentJwtKeys::from_root_key_bytes(ROOT).with_ml_dsa_signing(ml_dsa_signing)
}

fn request(algorithm: DeploymentJwtAlgorithm, claims: JsonValue) -> DeploymentJwtRequest {
    let JsonValue::Object(claims) = claims else {
        panic!("claims must be an object");
    };
    DeploymentJwtRequest {
        origin: ORIGIN.to_string(),
        signer: ComponentPath::root(),
        claims,
        expires_in: Duration::from_secs(60),
        algorithm,
    }
}

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(NOW)
}

fn unb64(encoded: &str) -> Vec<u8> {
    base64::decode_config(encoded, base64::URL_SAFE_NO_PAD).unwrap()
}

fn part(token: &str, index: usize) -> Vec<u8> {
    unb64(token.split('.').nth(index).unwrap())
}

fn header_of(token: &str) -> JsonValue {
    serde_json::from_slice(&part(token, 0)).unwrap()
}

fn claims_of(token: &str) -> JsonValue {
    serde_json::from_slice(&part(token, 1)).unwrap()
}

/// KBKDF in counter mode with HMAC-SHA256, 32 bytes out.
fn kbkdf(key: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let algorithm =
        kdf::get_kbkdf_ctr_hmac_algorithm(kdf::KbkdfCtrHmacAlgorithmId::Sha256).unwrap();
    let mut out = [0; 32];
    kdf::kbkdf_ctr_hmac(algorithm, key, label, &mut out).unwrap();
    out
}

/// RFC 9964 Appendix A.1 gives the ML-DSA-44 key for the all-zero seed.
#[test]
fn the_rfc_9964_seed_gives_the_rfc_9964_key() -> anyhow::Result<()> {
    let rfc: JsonValue = serde_json::from_str(include_str!("rfc9964_ml_dsa_44_public_jwk.json"))?;
    let key = MlDsa44DeploymentJwtKey::from_seed(&[0; 32])?;
    assert_eq!(key.kid, "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o");
    assert_eq!(
        key.jwks(),
        json!({ "keys": [{
            "kty": "AKP",
            "alg": "ML-DSA-44",
            "pub": rfc["pub"],
            "kid": rfc["kid"],
            "use": "sig",
        }] })
    );
    Ok(())
}

#[test]
fn keys_for_fixed_inputs_are_the_known_ones() -> anyhow::Result<()> {
    let keys = DeploymentJwtKeys::from_root_key_bytes(ROOT);
    assert_eq!(
        keys.ml_dsa_44_generation(0)?.kid,
        ML_DSA_44_KID_ROOT_1_GENERATION_0
    );
    assert_eq!(
        keys.ml_dsa_44_generation(1)?.kid,
        ML_DSA_44_KID_ROOT_1_GENERATION_1
    );
    assert_eq!(keys.generation(0)?.kid(), ES256_KID_ROOT_1_GENERATION_0);
    assert_eq!(keys.generation(1)?.kid(), ES256_KID_ROOT_1_GENERATION_1);
    // A second read comes from the cache.
    assert_eq!(
        keys.ml_dsa_44_generation(0)?.kid,
        ML_DSA_44_KID_ROOT_1_GENERATION_0
    );

    let from_secret = DeploymentJwtKeys::derive_from_secret(&Secret::from([2; 32]))?;
    assert_eq!(
        from_secret.ml_dsa_44_generation(0)?.kid,
        ML_DSA_44_KID_SECRET_2
    );
    assert_eq!(from_secret.generation(0)?.kid(), ES256_KID_SECRET_2);
    // A function runner rebuilds the same keys from the root alone.
    let rebuilt = DeploymentJwtKeys::from_root_key_bytes(from_secret.root_key_bytes());
    assert_eq!(rebuilt.ml_dsa_44_generation(0)?.kid, ML_DSA_44_KID_SECRET_2);
    Ok(())
}

/// The ML-DSA-44 seed and the ES256 private key are two outputs of the KDF,
/// under two labels.
#[test]
fn the_ml_dsa_44_seed_is_not_the_es256_private_key() -> anyhow::Result<()> {
    let keys = DeploymentJwtKeys::from_root_key_bytes(ROOT);

    // The ML-DSA-44 seed: its own label, then the generation.
    let mut seed_label = b"deployment jwt ml-dsa-44 seed".to_vec();
    seed_label.extend_from_slice(&0u32.to_be_bytes());
    let seed = kbkdf(&ROOT, &seed_label);
    assert_eq!(
        MlDsa44DeploymentJwtKey::from_seed(&seed)?.kid,
        keys.ml_dsa_44_generation(0)?.kid
    );

    // The ES256 private key: the existing label, then the generation and the
    // first attempt. It is this root's ES256 key, because its public point is
    // the one the key set publishes.
    let mut key_label = b"deployment jwt signing key".to_vec();
    key_label.extend_from_slice(&0u32.to_be_bytes());
    key_label.push(0);
    let es256_private_key = kbkdf(&ROOT, &key_label);
    let point = agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, &es256_private_key)
        .unwrap()
        .compute_public_key()
        .unwrap();
    let es256_jwk = &serde_json::to_value(keys.jwks()?)?["keys"][0];
    assert_eq!(
        es256_jwk["x"],
        base64::encode_config(&point.as_ref()[1..33], base64::URL_SAFE_NO_PAD)
    );
    assert_eq!(
        es256_jwk["y"],
        base64::encode_config(&point.as_ref()[33..65], base64::URL_SAFE_NO_PAD)
    );

    assert_ne!(seed, es256_private_key);
    Ok(())
}

#[test]
fn algorithm_names_are_matched_exactly() {
    assert_eq!(
        DeploymentJwtAlgorithm::from_name("ES256"),
        Some(DeploymentJwtAlgorithm::Es256)
    );
    assert_eq!(
        DeploymentJwtAlgorithm::from_name("ML-DSA-44"),
        Some(DeploymentJwtAlgorithm::MlDsa44)
    );
    for name in [
        "ml-dsa-44",
        "es256",
        "ML-DSA-65",
        "ML-DSA-87",
        "RS256",
        "none",
        "",
    ] {
        assert_eq!(DeploymentJwtAlgorithm::from_name(name), None, "{name}");
    }
    assert_eq!(DeploymentJwtAlgorithm::Es256.as_str(), "ES256");
    assert_eq!(DeploymentJwtAlgorithm::MlDsa44.as_str(), "ML-DSA-44");
}

/// Nothing here sets the knob. These keys are built the two ways the backend
/// and the function runner build them, and no test run sets
/// `DEPLOYMENT_JWT_ML_DSA`, so this is the shipped default.
#[test]
fn by_default_no_key_signs_ml_dsa_44() -> anyhow::Result<()> {
    assert!(
        !*DEPLOYMENT_JWT_ML_DSA,
        "DEPLOYMENT_JWT_ML_DSA must be off by default, and unset when the tests run"
    );
    for keys in [
        DeploymentJwtKeys::from_root_key_bytes(ROOT),
        DeploymentJwtKeys::derive_from_secret(&Secret::from([2; 32]))?,
    ] {
        let error = keys
            .mint(
                request(DeploymentJwtAlgorithm::MlDsa44, json!({ "aud": "my-app" })),
                now(),
            )
            .expect_err("ML-DSA-44 with the knob at its default");
        assert!(error.is_bad_request(), "{error:#}");
        assert_eq!(error.short_msg(), "MlDsaSigningNotEnabled");
        // The same keys sign ES256, so the refusal is about the algorithm.
        let token = keys.mint(
            request(DeploymentJwtAlgorithm::Es256, json!({ "aud": "my-app" })),
            now(),
        )?;
        assert_eq!(header_of(&token)["alg"], "ES256");
    }
    Ok(())
}

#[test]
fn ml_dsa_44_is_refused_unless_signing_is_enabled() -> anyhow::Result<()> {
    let keys = keys(false);
    for claims in [
        json!({ "aud": "my-app" }),
        // The refusal doesn't depend on the claims: these have no `aud`.
        json!({}),
    ] {
        let error = keys
            .mint(request(DeploymentJwtAlgorithm::MlDsa44, claims), now())
            .expect_err("ML-DSA-44 while signing is disabled");
        assert!(error.is_bad_request(), "{error:#}");
        assert_eq!(error.short_msg(), "MlDsaSigningNotEnabled");
        assert_eq!(error.msg(), "This backend cannot sign ML-DSA tokens yet.");
    }
    // ES256 doesn't depend on the setting.
    let token = keys.mint(
        request(DeploymentJwtAlgorithm::Es256, json!({ "aud": "my-app" })),
        now(),
    )?;
    assert_eq!(header_of(&token)["alg"], "ES256");
    Ok(())
}

#[test]
fn ml_dsa_44_is_signed_when_enabled() -> anyhow::Result<()> {
    let keys = keys(true);
    let token = keys.mint(
        request(
            DeploymentJwtAlgorithm::MlDsa44,
            json!({ "aud": "my-app", "sub": "user-1", "jti": "token-1" }),
        ),
        now(),
    )?;
    assert_eq!(
        header_of(&token),
        json!({ "alg": "ML-DSA-44", "typ": "JWT", "kid": ML_DSA_44_KID_ROOT_1_GENERATION_0 })
    );
    assert_eq!(
        claims_of(&token),
        json!({
            "aud": "my-app",
            "sub": "user-1",
            "jti": "token-1",
            "iss": ORIGIN,
            "iat": NOW,
            "exp": NOW + 60,
        })
    );

    // The signature is an ML-DSA-44 one, over the first two parts, under the
    // key the ML-DSA-44 key set lists.
    let signature = part(&token, 2);
    assert_eq!(signature.len(), 2420);
    let jwks = keys.jwks_for(DeploymentJwtAlgorithm::MlDsa44)?;
    let public_key = unb64(jwks["keys"][0]["pub"].as_str().unwrap());
    assert_eq!(public_key.len(), 1312);
    let (signing_input, _) = token.rsplit_once('.').unwrap();
    let verifier = UnparsedPublicKey::new(&ML_DSA_44, &public_key);
    assert!(verifier
        .verify(signing_input.as_bytes(), &signature)
        .is_ok());
    assert!(verifier
        .verify(format!("{signing_input}x").as_bytes(), &signature)
        .is_err());
    Ok(())
}

/// ES256 tokens are the same whether or not ML-DSA signing is enabled.
#[test]
fn es256_tokens_do_not_depend_on_the_setting() -> anyhow::Result<()> {
    for ml_dsa_signing in [false, true] {
        let token = keys(ml_dsa_signing).mint(
            request(DeploymentJwtAlgorithm::Es256, json!({ "aud": "my-app" })),
            now(),
        )?;
        assert_eq!(
            header_of(&token),
            json!({ "alg": "ES256", "typ": "JWT", "kid": ES256_KID_ROOT_1_GENERATION_0 })
        );
        assert_eq!(part(&token, 2).len(), 64);
    }
    Ok(())
}

/// Some JWT libraries refuse a whole key set that holds a key type they don't
/// know, so the default set never lists the ML-DSA key.
#[test]
fn the_default_key_set_only_ever_holds_the_es256_key() -> anyhow::Result<()> {
    for ml_dsa_signing in [false, true] {
        let keys = keys(ml_dsa_signing);
        if ml_dsa_signing {
            keys.mint(
                request(DeploymentJwtAlgorithm::MlDsa44, json!({ "aud": "my-app" })),
                now(),
            )?;
        }
        let default_set = serde_json::to_value(keys.jwks()?)?;
        let listed = default_set["keys"].as_array().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["kty"], "EC");
        assert_eq!(listed[0]["alg"], "ES256");
        assert_eq!(listed[0]["kid"], ES256_KID_ROOT_1_GENERATION_0);
        assert_eq!(keys.jwks_for(DeploymentJwtAlgorithm::Es256)?, default_set);
    }
    Ok(())
}

/// The ML-DSA-44 key set holds that key and no other, and lists it whether or
/// not this backend signs with it.
#[test]
fn the_ml_dsa_44_key_set_holds_that_key_alone() -> anyhow::Result<()> {
    for ml_dsa_signing in [false, true] {
        let jwks = keys(ml_dsa_signing).jwks_for(DeploymentJwtAlgorithm::MlDsa44)?;
        assert_eq!(
            jwks,
            json!({ "keys": [{
                "kty": "AKP",
                "alg": "ML-DSA-44",
                "pub": jwks["keys"][0]["pub"],
                "kid": ML_DSA_44_KID_ROOT_1_GENERATION_0,
                "use": "sig",
            }] })
        );
    }
    Ok(())
}

/// What `/.well-known/jwks.json?alg=...` serves for each `alg` value.
#[test]
fn a_key_set_is_served_under_its_exact_algorithm_name() -> anyhow::Result<()> {
    for ml_dsa_signing in [false, true] {
        let keys = keys(ml_dsa_signing);
        assert_eq!(
            keys.jwks_for_name("ES256")?,
            serde_json::to_value(keys.jwks()?)?
        );
        let ml_dsa_44 = keys.jwks_for_name("ML-DSA-44")?;
        assert_eq!(ml_dsa_44, keys.jwks_for(DeploymentJwtAlgorithm::MlDsa44)?);
        assert_eq!(ml_dsa_44["keys"][0]["kty"], "AKP");

        // Any other value is refused. None of them gets the default key set.
        for name in [
            "",
            "es256",
            "ml-dsa-44",
            "ML-DSA-65",
            "RS256",
            " ES256",
            "ES256,ML-DSA-44",
        ] {
            let error = keys.jwks_for_name(name).expect_err(name);
            assert!(error.is_bad_request(), "{name}: {error:#}");
            assert_eq!(error.short_msg(), "UnknownJwksAlgorithm", "{name}");
            assert_eq!(
                error.msg(),
                r#"alg must be "ES256" or "ML-DSA-44""#,
                "{name}"
            );
        }
    }
    Ok(())
}

#[test]
fn the_claim_rules_and_the_size_limit_apply_to_ml_dsa_44() -> anyhow::Result<()> {
    let keys = keys(true);
    for (claims, message) in [
        (json!({}), "The 'aud' claim is required"),
        (
            json!({ "aud": "my-app", "iss": "https://elsewhere.example" }),
            "The 'iss' claim is set by Convex",
        ),
        (
            json!({ "aud": "my-app", "convexRole": "admin" }),
            "claim names starting with 'convex' or 'cvx' are reserved",
        ),
    ] {
        let error = keys
            .mint(request(DeploymentJwtAlgorithm::MlDsa44, claims), now())
            .expect_err(message);
        assert_eq!(error.short_msg(), "InvalidJwtRequest");
        assert!(error.msg().contains(message), "{error:#}");
    }

    // These claims fit under the limit with a 64-byte ES256 signature and not
    // with a 2,420-byte ML-DSA-44 one.
    let claims = json!({ "aud": "my-app", "padding": "x".repeat(3500) });
    let es256 = keys.mint(
        request(DeploymentJwtAlgorithm::Es256, claims.clone()),
        now(),
    )?;
    assert!(es256.len() < 8000);
    let error = keys
        .mint(request(DeploymentJwtAlgorithm::MlDsa44, claims), now())
        .expect_err("over the size limit");
    assert_eq!(error.short_msg(), "InvalidJwtRequest");
    assert!(
        error.msg().contains("over the 8000 byte limit"),
        "{error:#}"
    );
    Ok(())
}

/// A key signs only its own algorithm, so a header can't name one algorithm
/// over another's signature.
#[test]
fn a_key_signs_only_its_own_algorithm() -> anyhow::Result<()> {
    let keys = keys(true);
    let claims = json!({ "aud": "my-app" });
    assert!(keys
        .generation(0)?
        .mint(
            request(DeploymentJwtAlgorithm::MlDsa44, claims.clone()),
            now()
        )
        .is_err());
    assert!(keys
        .ml_dsa_44_generation(0)?
        .mint(request(DeploymentJwtAlgorithm::Es256, claims), now())
        .is_err());
    Ok(())
}

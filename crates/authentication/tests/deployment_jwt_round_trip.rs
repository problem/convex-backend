//! A token from `ctx.auth.signJwt` verifies at a `customJwt` provider that
//! reads the deployment's own key set, for ML-DSA-44 and for ES256.
//!
//! The key set is a `data:` URL here. A deployment serves the same JSON at
//! `/.well-known/jwks.json`, and with `?alg=ML-DSA-44` for the ML-DSA key.

use std::time::{
    Duration,
    SystemTime,
};

use authentication::{
    validate_id_token,
    AuthIdToken,
};
use common::{
    auth::{
        AuthInfo,
        SignatureAlgorithm,
    },
    components::ComponentPath,
};
use errors::ErrorMetadataAnyhowExt;
use keybroker::{
    deployment_jwt_issuer,
    DeploymentJwtAlgorithm,
    DeploymentJwtKeys,
    DeploymentJwtRequest,
    UserIdentity,
};
use oauth2::{
    HttpRequest,
    HttpResponse,
};
use openidconnect::IssuerUrl;
use serde_json::{
    json,
    Value as JsonValue,
};

const ORIGIN: &str = "https://happy-animal-123.convex.cloud";
const NOW: u64 = 1_800_000_000;

fn keys() -> DeploymentJwtKeys {
    DeploymentJwtKeys::from_root_key_bytes([1; 32]).with_ml_dsa_signing(true)
}

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(NOW)
}

/// A token for `audience`, signed as the component at `signer`.
fn mint(algorithm: DeploymentJwtAlgorithm, signer: &ComponentPath, audience: &str) -> String {
    let JsonValue::Object(claims) = json!({ "aud": audience, "sub": "user-1" }) else {
        unreachable!()
    };
    keys()
        .mint(
            DeploymentJwtRequest {
                origin: ORIGIN.to_string(),
                signer: signer.clone(),
                claims,
                expires_in: Duration::from_secs(60),
                algorithm,
            },
            now(),
        )
        .unwrap()
}

/// The provider an app would configure for tokens signed by `signer`.
fn provider(
    algorithm: SignatureAlgorithm,
    signer: &ComponentPath,
    audience: &str,
    jwks: &JsonValue,
) -> AuthInfo {
    AuthInfo::CustomJwt {
        application_id: Some(audience.to_string()),
        issuer: IssuerUrl::new(deployment_jwt_issuer(ORIGIN, signer)).unwrap(),
        jwks: format!(
            "data:text/plain;charset=utf-8;base64,{}",
            base64::encode(serde_json::to_vec(jwks).unwrap())
        ),
        algorithm,
    }
}

async fn validate(token: String, providers: Vec<AuthInfo>) -> anyhow::Result<UserIdentity> {
    async fn no_network(_request: HttpRequest) -> Result<HttpResponse, std::io::Error> {
        Err(std::io::Error::other("these tests fetch nothing"))
    }
    validate_id_token(AuthIdToken(token), no_network, providers, now(), false).await
}

#[tokio::test]
async fn an_ml_dsa_44_token_verifies_against_the_ml_dsa_44_key_set() -> anyhow::Result<()> {
    let signer: ComponentPath = "auth".parse()?;
    let token = mint(DeploymentJwtAlgorithm::MlDsa44, &signer, "my-app");
    let jwks = keys().jwks_for(DeploymentJwtAlgorithm::MlDsa44)?;
    let identity = validate(
        token.clone(),
        vec![provider(
            SignatureAlgorithm::MlDsa44,
            &signer,
            "my-app",
            &jwks,
        )],
    )
    .await?;
    assert_eq!(identity.subject, "user-1");
    assert_eq!(identity.issuer, format!("{ORIGIN}/components/auth"));
    assert_eq!(
        identity.expiration,
        SystemTime::UNIX_EPOCH + Duration::from_secs(NOW + 60)
    );
    assert_eq!(identity.original_token, token);
    Ok(())
}

#[tokio::test]
async fn an_es256_token_verifies_against_the_default_key_set() -> anyhow::Result<()> {
    let signer = ComponentPath::root();
    let token = mint(DeploymentJwtAlgorithm::Es256, &signer, "my-app");
    let jwks = serde_json::to_value(keys().jwks()?)?;
    let identity = validate(
        token,
        vec![provider(
            SignatureAlgorithm::ES256,
            &signer,
            "my-app",
            &jwks,
        )],
    )
    .await?;
    assert_eq!(identity.subject, "user-1");
    assert_eq!(identity.issuer, ORIGIN);
    Ok(())
}

/// Neither key set verifies the other algorithm's tokens, so a verifier that
/// reads one of them can't be handed the other kind.
#[tokio::test]
async fn a_key_set_verifies_only_its_own_algorithm() -> anyhow::Result<()> {
    let signer = ComponentPath::root();
    let ml_dsa_jwks = keys().jwks_for(DeploymentJwtAlgorithm::MlDsa44)?;
    let default_jwks = serde_json::to_value(keys().jwks()?)?;

    for (token_algorithm, provider_algorithm, jwks) in [
        // The right provider for the token, reading the wrong key set.
        (
            DeploymentJwtAlgorithm::MlDsa44,
            SignatureAlgorithm::MlDsa44,
            &default_jwks,
        ),
        (
            DeploymentJwtAlgorithm::Es256,
            SignatureAlgorithm::ES256,
            &ml_dsa_jwks,
        ),
        // The right key set for the token, at a provider for the other
        // algorithm.
        (
            DeploymentJwtAlgorithm::MlDsa44,
            SignatureAlgorithm::ES256,
            &ml_dsa_jwks,
        ),
        (
            DeploymentJwtAlgorithm::Es256,
            SignatureAlgorithm::MlDsa44,
            &default_jwks,
        ),
    ] {
        let error = validate(
            mint(token_algorithm, &signer, "my-app"),
            vec![provider(provider_algorithm, &signer, "my-app", jwks)],
        )
        .await
        .expect_err("a token at the wrong key set or provider");
        assert!(error.is_unauthenticated(), "{error:#}");
        assert_eq!(error.short_msg(), "InvalidAuthHeader", "{error:#}");
    }
    Ok(())
}

/// One issuer, two providers: each algorithm has its own audience, so a token
/// reaches the provider for its algorithm whatever the order they are listed
/// in. This is how an app moves from ES256 to ML-DSA-44 without signing
/// everyone out.
#[tokio::test]
async fn two_providers_for_one_issuer_are_told_apart_by_audience() -> anyhow::Result<()> {
    let signer: ComponentPath = "auth".parse()?;
    let es256 = provider(
        SignatureAlgorithm::ES256,
        &signer,
        "convex-auth",
        &serde_json::to_value(keys().jwks()?)?,
    );
    let ml_dsa = provider(
        SignatureAlgorithm::MlDsa44,
        &signer,
        "convex-auth-ml-dsa-44",
        &keys().jwks_for(DeploymentJwtAlgorithm::MlDsa44)?,
    );
    for providers in [
        vec![es256.clone(), ml_dsa.clone()],
        vec![ml_dsa.clone(), es256.clone()],
    ] {
        let identity = validate(
            mint(DeploymentJwtAlgorithm::Es256, &signer, "convex-auth"),
            providers.clone(),
        )
        .await?;
        assert_eq!(identity.subject, "user-1");
        let identity = validate(
            mint(
                DeploymentJwtAlgorithm::MlDsa44,
                &signer,
                "convex-auth-ml-dsa-44",
            ),
            providers.clone(),
        )
        .await?;
        assert_eq!(identity.subject, "user-1");

        // A token under the other algorithm's audience is refused, not tried
        // against the next provider.
        let error = validate(
            mint(DeploymentJwtAlgorithm::MlDsa44, &signer, "convex-auth"),
            providers,
        )
        .await
        .expect_err("an ML-DSA-44 token under the ES256 audience");
        assert!(error.is_unauthenticated(), "{error:#}");
    }
    Ok(())
}

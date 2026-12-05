use axum::response::IntoResponse;
use common::{
    http::{
        extract::{
            Json,
            MtState,
            Query,
        },
        HttpResponseError,
    },
    knobs::DEPLOYMENT_JWKS_MAX_AGE,
};
use http::header::CACHE_CONTROL;
use serde::Deserialize;

use crate::LocalAppState;

#[derive(Deserialize)]
pub struct DeploymentJwksArgs {
    /// The JOSE `alg` whose keys to list. Absent means the default key set.
    alg: Option<String>,
}

/// Public keys for the deployment's JWT signing key. Verifiers, including this
/// deployment's own `customJwt` providers, fetch it to check tokens from
/// `ctx.auth.signJwt`.
///
/// Without an `alg` this is the default key set, which only ever holds the
/// ES256 key. `?alg=ML-DSA-44` lists the ML-DSA-44 key instead, and only that
/// key. It is kept out of the default set because some JWT libraries refuse a
/// whole key set that holds a key type they don't know.
///
/// Any other `alg` is a bad request, and so is an `alg` given twice. A cache
/// in front of this route must key on the query: the two key sets share a
/// path.
pub async fn deployment_jwks(
    MtState(st): MtState<LocalAppState>,
    Query(DeploymentJwksArgs { alg }): Query<DeploymentJwksArgs>,
) -> Result<impl IntoResponse, HttpResponseError> {
    let jwks = match alg {
        None => st.application.deployment_jwks().await?,
        Some(alg) => st.application.deployment_jwks_for(&alg).await?,
    };
    Ok((
        [(
            CACHE_CONTROL,
            format!("public, max-age={}", DEPLOYMENT_JWKS_MAX_AGE.as_secs()),
        )],
        Json(jwks),
    ))
}

#[cfg(test)]
mod query_tests {
    use axum::extract::FromRequestParts;
    use common::http::extract::Query;
    use errors::ErrorMetadataAnyhowExt;
    use http::Request;

    use super::DeploymentJwksArgs;

    /// The `alg` the handler gets for a request, through its own extractor.
    async fn alg_of(uri: &str) -> anyhow::Result<Option<String>> {
        let (mut parts, ()) = Request::get(uri).body(())?.into_parts();
        let Query(DeploymentJwksArgs { alg }) = Query::from_request_parts(&mut parts, &()).await?;
        Ok(alg)
    }

    #[tokio::test]
    async fn a_request_names_at_most_one_algorithm() -> anyhow::Result<()> {
        const PATH: &str = "/.well-known/jwks.json";
        // No `alg`: the default key set, whatever else the query holds.
        assert_eq!(alg_of(PATH).await?, None);
        assert_eq!(alg_of(&format!("{PATH}?")).await?, None);
        assert_eq!(alg_of(&format!("{PATH}?kid=1")).await?, None);

        assert_eq!(
            alg_of(&format!("{PATH}?alg=ML-DSA-44")).await?.as_deref(),
            Some("ML-DSA-44")
        );
        // An empty `alg` is still an `alg`: it is not the default key set.
        assert_eq!(alg_of(&format!("{PATH}?alg=")).await?.as_deref(), Some(""));

        // Given twice, neither value is picked: the request is refused.
        for query in ["alg=ES256&alg=ML-DSA-44", "alg=ES256&alg=ES256"] {
            let error = alg_of(&format!("{PATH}?{query}")).await.expect_err(query);
            assert!(error.is_bad_request(), "{query}: {error:#}");
            assert_eq!(error.short_msg(), "BadQueryArgs", "{query}");
        }
        Ok(())
    }
}

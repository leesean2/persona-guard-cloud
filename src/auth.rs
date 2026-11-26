use axum::{
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts},
};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{domain::Role, error::AppError, AppState};

/// Claims of an authenticated user. HS256 tokens carry them directly (shared secret, the MVP);
/// OIDC tokens are mapped onto them (see `oidc`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: Uuid,
    pub role: Role,
    pub exp: usize,
    /// Optional profile claims, used only to fill the `users` row on first sight (see `provision`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

const MAX_TOKEN_BYTES: usize = 16_384;

/// Checks a bearer token. The token's algorithm picks the path, never its contents: HS256 is
/// verified with the shared secret (and only when one is configured), RS256/ES256 with the SSO's
/// published keys (and only when SSO is configured). Anything else, including `none`, is refused.
pub async fn authenticate(state: &AppState, token: &str) -> Result<Claims, AppError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(AppError::Unauthorized);
    }
    let header = decode_header(token).map_err(|_| AppError::Unauthorized)?;
    match header.alg {
        Algorithm::HS256 if !state.jwt_secret.is_empty() => verify(token, &state.jwt_secret),
        Algorithm::RS256 | Algorithm::ES256 => match &state.oidc {
            Some(oidc) => oidc.verify(token).await,
            None => Err(AppError::Unauthorized),
        },
        _ => Err(AppError::Unauthorized),
    }
}

/// HS256 token signed with the shared secret.
pub fn verify(token: &str, secret: &str) -> Result<Claims, AppError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(AppError::Unauthorized);
    }
    crate::jwt_crypto::install();
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_nbf = true;
    // jsonwebtoken 12 refuses an empty HMAC key; with no usable secret no token is valid.
    let key = DecodingKey::from_secret(secret.as_bytes()).map_err(|_| AppError::Unauthorized)?;
    decode::<Claims>(token, &key, &validation)
        .map(|d| d.claims)
        .map_err(|_| AppError::Unauthorized)
}

/// Extractor: rejects the request with 401 unless a valid bearer token is present.
pub struct Auth(pub Claims);

/// How the caller's token was issued. Extract it next to [`Auth`], which has verified the token
/// with exactly this algorithm (see [`authenticate`]).
///
/// A shared-secret token proves that its issuer knew `JWT_SECRET`, not who is calling: whoever
/// holds the secret can mint a token for any user id. An SSO token names one person the identity
/// provider signed in. Where that difference matters — one analyst, one vote — handlers ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSource {
    /// HS256, signed with `JWT_SECRET`.
    SharedSecret,
    /// RS256/ES256, signed by the company identity provider (OIDC).
    Sso,
}

impl FromRequestParts<AppState> for TokenSource {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(AppError::Unauthorized)?;
        match decode_header(token)
            .map_err(|_| AppError::Unauthorized)?
            .alg
        {
            Algorithm::HS256 => Ok(Self::SharedSecret),
            Algorithm::RS256 | Algorithm::ES256 => Ok(Self::Sso),
            _ => Err(AppError::Unauthorized),
        }
    }
}

// axum 0.8: the extractor traits use native `async fn`, no `#[async_trait]`.
impl FromRequestParts<AppState> for Auth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(AppError::Unauthorized)?;
        let claims = authenticate(state, token).await?;
        crate::provision::ensure(state, &claims).await?;
        Ok(Auth(claims))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn token(role: Role, exp: usize, secret: &str) -> String {
        crate::jwt_crypto::install();
        encode(
            &Header::default(),
            &Claims {
                sub: Uuid::new_v4(),
                role,
                exp,
                email: None,
                name: None,
            },
            &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    fn far_future() -> usize {
        (chrono::Utc::now().timestamp() + 3600) as usize
    }

    #[test]
    fn valid_token_round_trips() {
        let c = verify(&token(Role::Analyst, far_future(), SECRET), SECRET).unwrap();
        assert_eq!(c.role, Role::Analyst);
    }

    #[test]
    fn wrong_secret_and_expired_tokens_are_rejected() {
        assert!(verify(
            &token(
                Role::Admin,
                far_future(),
                "another-secret-another-secret-12345"
            ),
            SECRET
        )
        .is_err());
        assert!(verify(&token(Role::Admin, 1, SECRET), SECRET).is_err());
        assert!(verify("not-a-jwt", SECRET).is_err());

        // Future nbf on an HS256 token must be rejected.
        let future_nbf = encode(
            &Header::default(),
            &serde_json::json!({
                "sub": Uuid::new_v4(),
                "role": Role::Analyst,
                "nbf": far_future(),
                "exp": far_future() + 3600,
            }),
            &EncodingKey::from_secret(SECRET.as_bytes()).unwrap(),
        )
        .unwrap();
        assert!(verify(&future_nbf, SECRET).is_err());
    }
}

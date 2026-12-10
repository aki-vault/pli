use crate::store::Member;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openidconnect::core::{CoreClient, CoreGenderClaim, CoreProviderMetadata, CoreResponseType};
use openidconnect::http::StatusCode;
use openidconnect::{
    AccessToken, AdditionalClaims, AuthenticationFlow, AuthorizationCode, ClientId, ClientSecret,
    CsrfToken, EndpointMaybeSet, EndpointNotSet, EndpointSet, IssuerUrl, Nonce,
    OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RequestTokenError,
    Scope, SubjectIdentifier, UserInfoClaims, UserInfoError, reqwest,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Display;

pub(crate) const CALLBACK_PATH: &str = "/auth/callback";
const PENDING_SEPARATOR: char = '.';

type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub public_url: String,
    pub group: String,
    pub admin_group: Option<String>,
    pub rescue_key: String,
}

pub struct Oidc {
    client: Client,
    http: reqwest::Client,
    group: String,
    admin_group: Option<String>,
    pub(crate) rescue_key: String,
    pub(crate) secure_cookies: bool,
    pub(crate) login: CliLogin,
}

#[derive(Clone, Serialize)]
pub(crate) struct CliLogin {
    issuer: String,
    client_id: String,
}

pub(crate) enum AuthError {
    Rejected,
    Provider(String),
}

#[derive(Debug, Deserialize, Serialize)]
struct Groups {
    #[serde(default)]
    groups: Vec<String>,
}

impl AdditionalClaims for Groups {}

fn provider(error: impl Display) -> AuthError {
    AuthError::Provider(error.to_string())
}

fn same_secret(a: &str, b: &str) -> bool {
    pli_crypto::token_verifier(a.as_bytes()) == pli_crypto::token_verifier(b.as_bytes())
}

fn issued_to(token: &str, client_id: &str) -> bool {
    let claims = token
        .split('.')
        .nth(1)
        .and_then(|payload| URL_SAFE_NO_PAD.decode(payload).ok())
        .and_then(|json| serde_json::from_slice::<Value>(&json).ok())
        .unwrap_or_default();
    [&claims["aud"], &claims["azp"]]
        .into_iter()
        .any(|claim| match claim {
            Value::String(audience) => audience == client_id,
            Value::Array(audiences) => audiences.iter().any(|audience| audience == client_id),
            _ => false,
        })
}

impl Oidc {
    pub async fn discover(config: OidcConfig) -> Result<Self, Box<dyn std::error::Error>> {
        let http = reqwest::ClientBuilder::new()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let login = CliLogin {
            issuer: config.issuer.clone(),
            client_id: config.client_id.clone(),
        };
        let metadata =
            CoreProviderMetadata::discover_async(IssuerUrl::new(config.issuer)?, &http).await?;
        let public_url = config.public_url.trim_end_matches('/');
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(config.client_id),
            config.client_secret.map(ClientSecret::new),
        )
        .set_redirect_uri(RedirectUrl::new(format!("{public_url}{CALLBACK_PATH}"))?);
        Ok(Oidc {
            client,
            http,
            group: config.group,
            admin_group: config.admin_group,
            rescue_key: config.rescue_key,
            secure_cookies: public_url.starts_with("https://"),
            login,
        })
    }

    pub(crate) fn login(&self) -> (String, String) {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = self
            .client
            .authorize_url(
                AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_scope(Scope::new("profile".to_string()))
            .add_scope(Scope::new("email".to_string()))
            .set_pkce_challenge(challenge)
            .url();
        let pending = [state.secret(), verifier.secret(), nonce.secret()]
            .map(String::as_str)
            .join(&PENDING_SEPARATOR.to_string());
        (url.to_string(), pending)
    }

    pub(crate) async fn complete(
        &self,
        pending: &str,
        state: &str,
        code: &str,
    ) -> Result<Option<Member>, AuthError> {
        let [expected, verifier, nonce] = pending
            .split(PENDING_SEPARATOR)
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| AuthError::Rejected)?;
        if !same_secret(expected, state) {
            return Err(AuthError::Rejected);
        }
        let tokens = self
            .client
            .exchange_code(AuthorizationCode::new(code.to_string()))
            .map_err(provider)?
            .set_pkce_verifier(PkceCodeVerifier::new(verifier.to_string()))
            .request_async(&self.http)
            .await
            .map_err(|e| match e {
                RequestTokenError::ServerResponse(_) => AuthError::Rejected,
                e => provider(e),
            })?;
        let id_token = tokens
            .extra_fields()
            .id_token()
            .ok_or_else(|| provider("no ID token in the token response"))?;
        let claims = id_token
            .claims(
                &self.client.id_token_verifier(),
                &Nonce::new(nonce.to_string()),
            )
            .map_err(provider)?;
        self.member(
            tokens.access_token().clone(),
            Some(claims.subject().clone()),
        )
        .await
    }

    pub(crate) async fn member_from_token(&self, token: &str) -> Result<Option<Member>, AuthError> {
        if !issued_to(token, &self.login.client_id) {
            return Err(AuthError::Rejected);
        }
        self.member(AccessToken::new(token.to_string()), None).await
    }

    async fn member(
        &self,
        token: AccessToken,
        subject: Option<SubjectIdentifier>,
    ) -> Result<Option<Member>, AuthError> {
        let claims: UserInfoClaims<Groups, CoreGenderClaim> = self
            .client
            .user_info(token, subject)
            .map_err(provider)?
            .request_async(&self.http)
            .await
            .map_err(|e| match e {
                UserInfoError::Response(status, ..)
                    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN =>
                {
                    AuthError::Rejected
                }
                e => provider(e),
            })?;
        let groups = &claims.additional_claims().groups;
        Ok(groups.contains(&self.group).then(|| Member {
            subject: claims.subject().to_string(),
            email: claims.email().map(|email| email.as_str().to_string()),
            admin: self
                .admin_group
                .as_ref()
                .is_some_and(|admin| groups.contains(admin)),
        }))
    }
}

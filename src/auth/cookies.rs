use crate::rpc::Failure;
use axum::http::{HeaderMap, StatusCode};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Failure> {
    let mut values = headers
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|s| s.trim().split_once('='))
        .filter(|(key, _)| *key == name)
        .map(|(_, value)| value);
    let value = values.next().ok_or(Failure::UNAUTHORIZED)?;
    if values.next().is_some() {
        return Err(Failure::UNAUTHORIZED);
    }
    Ok(value)
}
pub fn csrf(headers: &HeaderMap, origin: &str) -> Result<(), Failure> {
    if headers.get("origin").and_then(|v| v.to_str().ok()) != Some(origin) {
        return Err(Failure::FORBIDDEN);
    }
    let cookie = cookie(headers, "__Host-CsrfToken")?;
    let header = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .ok_or(Failure::FORBIDDEN)?;
    let cookie = URL_SAFE_NO_PAD
        .decode(cookie)
        .map_err(|_| Failure::FORBIDDEN)?;
    let header = URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| Failure::FORBIDDEN)?;
    if cookie.len() != 32 || header.len() != 32 {
        return Err(Failure::FORBIDDEN);
    }
    let difference = cookie
        .iter()
        .zip(header)
        .fold(0u8, |diff, (a, b)| diff | (a ^ b));
    if difference != 0 {
        return Err(Failure::FORBIDDEN);
    }
    Ok(())
}
pub fn refresh_token(headers: &HeaderMap) -> Result<Vec<u8>, Failure> {
    let encoded = cookie(headers, "__Host-RefreshToken")?;
    let token = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| Failure(StatusCode::UNAUTHORIZED, 30))?;
    if token.len() != 32 {
        return Err(Failure(StatusCode::UNAUTHORIZED, 30));
    }
    Ok(token)
}
pub fn refresh_cookie(token: &[u8]) -> String {
    if token.is_empty() {
        "__Host-RefreshToken=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".into()
    } else {
        // Session cookie: rotation cannot extend the fixed DB session expiry.
        format!(
            "__Host-RefreshToken={}; Secure; HttpOnly; SameSite=Strict; Path=/",
            URL_SAFE_NO_PAD.encode(token)
        )
    }
}

use super::Application;
use crate::rpc::{self, Failure};
use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

pub(super) async fn boundary(
    State(state): State<Application>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    if request.version() != axum::http::Version::HTTP_2 {
        return Failure::BAD_REQUEST.into_response();
    }
    if request.uri().path().ends_with("/GuildBattleSortie")
        && request
            .headers()
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .any(|value| value.as_bytes() != b"identity")
    {
        return Failure(StatusCode::UNSUPPORTED_MEDIA_TYPE, 0).into_response();
    }
    let origin = request.headers().get(header::ORIGIN).cloned();
    let valid_origin = origin
        .as_ref()
        .is_some_and(|v| v.as_bytes() == state.client_origin.as_bytes());
    if origin.as_ref().is_some_and(|v| {
        v.as_bytes() != state.client_origin.as_bytes()
            && v.as_bytes() != state.public_origin.as_bytes()
    }) {
        return Failure::FORBIDDEN.into_response();
    }
    let mut response = rpc::normalize_response(next.run(request).await);
    if valid_origin {
        response.headers_mut().insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static("Content-Encoding"),
        );
        if let Some(origin) = origin {
            response
                .headers_mut()
                .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        }
        response
            .headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Origin"));
    }
    response
}
pub(super) async fn preflight(
    State(state): State<Application>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&state.client_origin)
        || headers
            .get(header::ACCESS_CONTROL_REQUEST_METHOD)
            .and_then(|v| v.to_str().ok())
            != Some("POST")
    {
        return Err(Failure::FORBIDDEN);
    }
    Ok((
        StatusCode::NO_CONTENT,
        [
            (header::ACCESS_CONTROL_ALLOW_METHODS, "POST, OPTIONS"),
            (
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                "Authorization, Content-Type",
            ),
        ],
    )
        .into_response())
}

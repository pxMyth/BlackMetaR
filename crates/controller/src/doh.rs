use std::io;

use bytes::Bytes;
use concord_api::Control;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::Incoming;

use crate::CLIENT_TIMEOUT;
use crate::http::{Body, empty, full, query};

const MEDIA_TYPE: &str = "application/dns-message";

pub(super) async fn answer(control: &Control, request: Request<Incoming>) -> Response<Body> {
    let result = tokio::time::timeout(CLIENT_TIMEOUT, async {
        let wire = request_wire(request).await?;
        control
            .engine()
            .controller_dns_query(&wire)
            .await
            .map_err(|err| match err.kind() {
                io::ErrorKind::NotConnected => StatusCode::SERVICE_UNAVAILABLE,
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => StatusCode::BAD_REQUEST,
                _ => StatusCode::BAD_GATEWAY,
            })
    })
    .await;
    let mut response = match result {
        Ok(Ok(wire)) => {
            let mut response = Response::new(full(wire));
            response
                .headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
            response
        }
        Ok(Err(status)) => empty(status),
        Err(_) => empty(StatusCode::GATEWAY_TIMEOUT),
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if response.status() == StatusCode::METHOD_NOT_ALLOWED {
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, POST"));
    }
    response
}

async fn request_wire(request: Request<Incoming>) -> Result<Bytes, StatusCode> {
    // RFC 8484 section 6 caps application/dns-message at 65,535 bytes.
    let max_message = usize::from(u16::MAX);
    match *request.method() {
        Method::GET => {
            let text = query(request.uri(), "dns").ok_or(StatusCode::BAD_REQUEST)?;
            if text.len() > (max_message * 4).div_ceil(3) {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            Control::decode_controller_dns_query(&text)
                .map(Bytes::from)
                .ok_or(StatusCode::BAD_REQUEST)
        }
        Method::POST => {
            let content_type = request.headers().get(header::CONTENT_TYPE);
            if !content_type
                .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(MEDIA_TYPE.as_bytes()))
            {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            Limited::new(request.into_body(), max_message)
                .collect()
                .await
                .map(|body| body.to_bytes())
                .map_err(|err| {
                    if err.downcast_ref::<LengthLimitError>().is_some() {
                        StatusCode::PAYLOAD_TOO_LARGE
                    } else {
                        StatusCode::BAD_REQUEST
                    }
                })
        }
        _ => Err(StatusCode::METHOD_NOT_ALLOWED),
    }
}

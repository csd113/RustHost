use super::{StatusCode, method_not_allowed_with_allow};

#[test]
fn invalid_response_headers_cannot_turn_into_success() {
    let response = method_not_allowed_with_allow("GET\r\ninvalid");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

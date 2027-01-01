//! Postboard's feed is public. Its drafts, edits and deletions are private.
//! Unlike a private gallery, a rejected upload must never publish just its text.

use super::{Answer, Instance, MULTIPART, TestResult, Visitor, approve, stored, with_app};
use serde_json::Value;

fn page_token(visitor: &mut Visitor) -> TestResult<String> {
    let session: Value = serde_json::from_str(&visitor.get("/session")?.body)?;
    Ok(session
        .get("token")
        .and_then(Value::as_str)
        .ok_or("missing page token")?
        .to_owned())
}

fn submit(visitor: &mut Visitor, token: &str, path: &str, body: &str) -> TestResult<Answer> {
    let headers = format!(
        "Content-Type: application/x-www-form-urlencoded\r\n\
         Sec-Fetch-Site: same-origin\r\nX-CSRF-Token: {token}\r\n"
    );
    visitor.send("POST", path, &headers, body)
}

fn register(visitor: &mut Visitor, name: &str) -> TestResult<String> {
    let token = page_token(visitor)?;
    let form = format!("name={name}&password=sample+passphrase");
    assert_eq!(submit(visitor, &token, "/account", &form)?.status, 200);
    page_token(visitor)
}

#[test]
#[ignore = "needs Postboard built for wasm32-wasip2"]
fn only_intended_posts_become_public_without_converters() -> TestResult {
    let scratch = with_app("rustpost_demo", "tests/fixtures/rustpost-demo/app", "")?;
    let _instance = Instance::start(&scratch)?;
    approve(&scratch)?;
    let mut author = Visitor::new(&scratch);
    let mut other = Visitor::new(&scratch);
    let mut reader = Visitor::new(&scratch);
    let original = register(&mut author, "ann")?;
    let current = register(&mut other, "ben")?;

    // An old tab still sends the original page token with the new cookie.
    let stale = submit(&mut other, &original, "/posts", "text=stale")?;
    assert_eq!(stale.status, 409);
    let made = submit(&mut author, &original, "/posts", "text=public")?;
    assert_eq!(made.status, 201);
    let post: Value = serde_json::from_str(&made.body)?;
    let id = post.get("id").and_then(Value::as_str).ok_or("no post ID")?;
    for action in ["edit", "delete"] {
        let path = format!("/posts/{id}/{action}");
        let answer = submit(&mut other, &current, &path, "text=changed")?;
        assert_eq!(answer.status, 404);
    }

    let headers = format!("{MULTIPART}X-CSRF-Token: {original}\r\n");
    // A browser expands a textarea newline to CRLF. This is still exactly
    // 1,000 characters, so the refusal must come from the missing converter.
    let body = format!(
        "--XyZ\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\n{}\r\nz\r\n\
         --XyZ\r\nContent-Disposition: form-data; name=\"source\"; filename=\"a.png\"\r\n\
         Content-Type: image/png\r\n\r\nunused\r\n--XyZ--\r\n",
        "x".repeat(998)
    );
    let rejected = author.send("POST", "/posts/image", &headers, &body)?;
    assert_eq!(rejected.status, 503);
    assert_eq!(stored(&scratch, "rustpost-demo")?, 0);
    let feed: Value = serde_json::from_str(&reader.get("/posts")?.body)?;
    let Some([item]) = feed
        .get("posts")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
    else {
        return Err("expected exactly one published post".into());
    };
    assert_eq!(item.get("text").and_then(Value::as_str), Some("public"));
    assert_eq!(item.get("mine").and_then(Value::as_bool), Some(false));
    Ok(())
}

//! Forms as browsers send them, in pieces of any size.

use std::convert::Infallible;

use bytes::Bytes;
use http_body_util::{BodyExt as _, StreamBody};
use hyper::body::Frame;

use super::{Body, BodyReader, FormKind, MAX_PART_HEADER_BYTES, MAX_PARTS};
use crate::{
    app::{database::open_writer, files::FileStore},
    test_support::TestSite,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn body(text: &str, piece: usize) -> Body {
    let mut bytes = Bytes::copy_from_slice(text.as_bytes());
    let frames = std::iter::from_fn(move || {
        if bytes.is_empty() {
            return None;
        }
        let data = bytes.split_to(piece.min(bytes.len()));
        Some(Ok::<_, Infallible>(Frame::data(data)))
    });
    StreamBody::new(futures::stream::iter(frames))
        .map_err(|never| match never {})
        .boxed_unsync()
}

const TYPE: &str = "multipart/form-data; charset=x; boundary=\"-a b\"";
/// With things that look like the end of a part, but are not.
const PARTS: &str = "---a b\r\nContent-Disposition: form-data; name=\"one\"\r\n\r\n\
    \r\n---a\r\n\r\n---a b\r\nContent-Type: text/plain\r\n\
    content-disposition: form-data; name=\"two\"; filename=\"C:\\x\\a \\\"b\\\".txt\"\r\n\r\n\
    --a b\r\n---a b\r\nContent-Disposition: form-data; name=\"empty\"\r\n\r\n\r\n---a b--\r\n";

/// Detects content that is lost, added or put into the wrong field when a
/// delimiter arrives in two pieces, and a part that ends too early.
#[tokio::test]
async fn pieces_of_any_size_give_the_same_form() -> TestResult {
    let site = TestSite::new()?;
    let link = open_writer(site.data_dir(), 1 << 20).map_err(|error| error.message)?;
    let store = FileStore::open(site.data_dir(), &link, 1 << 20).map_err(|error| error.message)?;
    let kind = FormKind::of(TYPE).ok_or("not a form")?;
    for piece in 1..PARTS.len() {
        let mut reader = BodyReader::new(body(PARTS, piece), 10_000);
        let form = reader.form(&kind, Some(&store)).await;
        let form = form.map_err(|error| format!("{piece}: {}", error.message))?;
        let fields: Vec<_> = form
            .fields
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        assert_eq!(fields, [("one", "\r\n---a\r\n"), ("empty", "")], "{piece}");
        let [file] = form.files.as_slice() else {
            return Err("there is one file".into());
        };
        assert_eq!((file.field.as_str(), file.file.size()), ("two", 5));
        assert_eq!(std::fs::read(store.locate(file.file.id())?)?, b"--a b");
        assert_eq!(file.file_name, "C:\\x\\a \"b\".txt");
    }
    Ok(())
}

/// The closing delimiter is not a part. The delimiter and a partial blank
/// line must never consume header space, even at the exact limit.
#[tokio::test]
async fn form_limits_are_independent_of_chunk_boundaries() -> TestResult {
    const PART: &str = "---a b\r\nContent-Disposition: form-data; name=x\r\n\r\nv\r\n";
    let kind = FormKind::of(TYPE).ok_or("not a form")?;
    for count in [MAX_PARTS, MAX_PARTS + 1] {
        for (text, form) in [
            (format!("{}---a b--\r\n", PART.repeat(count)), &kind),
            ("x=v&".repeat(count), &FormKind::Encoded),
        ] {
            let mut reader = BodyReader::new(body(&text, 113), 1 << 20);
            let parsed = reader.form(form, None).await;
            if count == MAX_PARTS {
                assert_eq!(parsed.map_err(|e| e.message)?.fields.len(), count);
            } else {
                assert!(parsed.is_err());
            }
        }
    }
    let header = "Content-Disposition: form-data; name=x\r\nX-Pad: ";
    for size in [MAX_PART_HEADER_BYTES, MAX_PART_HEADER_BYTES + 1] {
        let pad = "x".repeat(size - header.len());
        let text = format!("---a b\r\n{header}{pad}\r\n\r\nv\r\n---a b--\r\n");
        for piece in [1, text.len()] {
            let mut reader = BodyReader::new(body(&text, piece), 1 << 20);
            assert_eq!(
                reader.form(&kind, None).await.is_ok(),
                size == MAX_PART_HEADER_BYTES
            );
        }
    }
    Ok(())
}

/// Cancelling the reader while creation is still queued must leave no
/// incoming file. A normal completed upload never exercises this ordering.
#[test]
fn a_cancelled_upload_cleans_up_after_delayed_creation() -> TestResult {
    let site = TestSite::new()?;
    let link = open_writer(site.data_dir(), 1 << 20).map_err(|e| e.message)?;
    let store = FileStore::open(site.data_dir(), &link, 1 << 20).map_err(|e| e.message)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()?;
    runtime.block_on(async {
        let (release, blocked) = std::sync::mpsc::channel();
        let busy = tokio::task::spawn_blocking(move || blocked.recv());
        let mut create = Box::pin(store.create("text/plain"));
        assert!(futures::poll!(create.as_mut()).is_pending());
        drop(create);
        release.send(())?;
        busy.await??;
        TestResult::Ok(())
    })?;
    drop(runtime);
    let incoming = site.data_dir().join("files/incoming");
    assert!(std::fs::read_dir(incoming)?.next().is_none());
    Ok(())
}

/// Detects a limit that holds only for bodies that announce their length, and
/// an unfinished form that is taken for a whole one.
#[tokio::test]
async fn too_long_and_broken_forms_are_refused() -> TestResult {
    let kind = FormKind::of(TYPE).ok_or("not a form")?;
    let mut reader = BodyReader::new(body(PARTS, 10), 100);
    assert!(reader.form(&kind, None).await.is_err());
    assert!(reader.is_too_large);
    for end in [30, 60, PARTS.len() - 8] {
        let half = PARTS.get(..end).ok_or("too short")?;
        let mut reader = BodyReader::new(body(half, 7), 10_000);
        assert!(reader.form(&kind, None).await.is_err(), "{end}");
        assert!(!reader.is_too_large);
    }
    assert_eq!(FormKind::of("multipart/form-data"), None);
    let mut reader = BodyReader::new(body("a=1+2%26&b&=%zz&a=%C3%A9", 2), 100);
    let form = reader.form(&FormKind::Encoded, None).await;
    let fields = form.map_err(|error| error.message)?.fields;
    let pairs: Vec<_> = fields
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    assert_eq!(pairs, [("a", "1 2&"), ("b", ""), ("", "%zz"), ("a", "é")]);
    Ok(())
}

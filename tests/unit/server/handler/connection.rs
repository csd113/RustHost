use super::{MAX_REQUEST_BUFFER_BYTES, PrefixedStream, preflight_initial_headers_inner};
use std::io;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex};

#[tokio::test]
async fn replays_a_split_terminator_and_pipelined_bytes_once() -> io::Result<()> {
    let mut request = vec![b'a'; 4094];
    request.extend_from_slice(b"\r\n\r\nnext request");
    let (mut client, mut server) = duplex(request.len());
    client.write_all(&request).await?;
    client.shutdown().await?;
    let prefix = preflight_initial_headers_inner(&mut server, true)
        .await?
        .ok_or_else(|| io::Error::other("split header was rejected"))?;
    let mut stream = PrefixedStream::new(prefix, server);
    let mut replayed = vec![0; 3];
    stream.read_exact(&mut replayed).await?;
    stream.read_to_end(&mut replayed).await?;
    assert_eq!(replayed, request);
    Ok(())
}

#[tokio::test]
async fn header_limit_includes_the_terminator() -> io::Result<()> {
    for size in [MAX_REQUEST_BUFFER_BYTES, MAX_REQUEST_BUFFER_BYTES + 1] {
        let (mut client, mut server) = duplex(size);
        let mut request = vec![b'a'; size.saturating_sub(4)];
        request.extend_from_slice(b"\r\n\r\n");
        client.write_all(&request).await?;
        client.shutdown().await?;
        let prefix = preflight_initial_headers_inner(&mut server, true).await?;
        drop(server);
        if size == MAX_REQUEST_BUFFER_BYTES {
            assert_eq!(prefix, Some(request));
        } else {
            assert!(prefix.is_none());
            let mut response = String::new();
            client.read_to_string(&mut response).await?;
            assert!(response.starts_with("HTTP/1.1 431 "));
        }
    }
    Ok(())
}

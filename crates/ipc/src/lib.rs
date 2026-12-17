//! Versioned request/response IPC protocol over newline-delimited JSON on Unix sockets.

pub mod client;
pub mod codec;
pub mod protocol;

pub use client::{Client, server_handshake};
pub use codec::{IpcError, MAX_FRAME_BYTES, read_frame, write_frame};
pub use protocol::{
    ApiError, BlockInfo, ClientHello, ClientProof, DaemonStatus, LockInfo, LockSpec, PROTOCOL_VERSION, Request,
    Response, ServerHello,
};

#[cfg(test)]
mod tests {
    use tokio::io::BufReader;
    use tokio::net::UnixStream;
    use uuid::Uuid;

    use super::*;

    #[tokio::test]
    async fn handshake_and_round_trip() {
        let (server_stream, client_stream) = UnixStream::pair().unwrap();

        let server_task = tokio::spawn(async move {
            let mut reader = BufReader::new(server_stream);
            let (read_half, mut write_half) = reader.get_mut().split();
            let mut read_half = BufReader::new(read_half);
            let hello = server_handshake(&mut read_half, &mut write_half, "0.1.0").await.unwrap();
            assert_eq!(hello.version, PROTOCOL_VERSION);

            let req: Request = read_frame(&mut read_half).await.unwrap().unwrap();
            assert_eq!(req, Request::ListBlocks);
            write_frame(&mut write_half, &Response::Blocks { blocks: vec![] }).await.unwrap();

            let eof: Option<Request> = read_frame(&mut read_half).await.unwrap();
            assert!(eof.is_none());
        });

        let mut client = Client::from_stream(client_stream).await.unwrap();
        assert_eq!(client.server_hello().daemon_version, "0.1.0");
        let resp = client.call(&Request::ListBlocks).await.unwrap();
        assert_eq!(resp, Response::Blocks { blocks: vec![] });
        drop(client);

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn handshake_rejects_mismatched_version() {
        let (server_stream, mut client_stream) = UnixStream::pair().unwrap();

        let server_task = tokio::spawn(async move {
            let (read_half, mut write_half) = server_stream.into_split();
            let mut read_half = BufReader::new(read_half);
            server_handshake(&mut read_half, &mut write_half, "0.1.0").await
        });

        write_frame(&mut client_stream, &ClientHello { version: 999 }).await.unwrap();
        let mut reader = BufReader::new(client_stream);
        let ack: ServerHello = read_frame(&mut reader).await.unwrap().unwrap();
        assert!(!ack.compatible);
        assert_eq!(ack.version, PROTOCOL_VERSION);

        let err = server_task.await.unwrap().unwrap_err();
        assert!(matches!(err, IpcError::VersionMismatch { client: 999, server: PROTOCOL_VERSION }));
    }

    #[tokio::test]
    async fn rejects_oversized_frame() {
        let oversized = vec![b'a'; MAX_FRAME_BYTES + 10];
        let mut cursor = std::io::Cursor::new(oversized);
        let err = read_frame::<_, serde_json::Value>(&mut cursor).await.unwrap_err();
        assert!(matches!(err, IpcError::FrameTooLarge));
    }

    #[test]
    fn request_and_error_serde_shapes() {
        let id = Uuid::from_u128(42);
        let req = Request::DeleteBlock { id, proof: ClientProof::Password { password: "pw".into() } };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["op"], "delete_block");
        assert_eq!(json["proof"]["kind"], "password");
        let round: Request = serde_json::from_value(json).unwrap();
        assert_eq!(round, req);

        let err = ApiError::NotFound { id };
        let resp = Response::Error { error: err };
        let json = serde_json::to_string(&resp).unwrap();
        let parsed: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, resp);
    }
}

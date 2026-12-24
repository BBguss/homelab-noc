use axum::body::{Body, Bytes};
use axum::http::{Response, header};
use noc_app::Bus;
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

/// Broadcast fan-out of pre-formatted SSE frames (capacity 256, slow clients drop frames).
pub struct SseBus {
    tx: broadcast::Sender<Arc<str>>,
}

impl SseBus {
    pub fn new() -> SseBus {
        SseBus {
            tx: broadcast::channel(256).0,
        }
    }

    pub(crate) fn response(&self) -> Response<Body> {
        let frames = BroadcastStream::new(self.tx.subscribe())
            .filter_map(|r| r.ok()) // lagged: drop, client resyncs on reconnect
            .map(|f| Ok::<Bytes, Infallible>(Bytes::from(f.as_bytes().to_vec())));
        let first = tokio_stream::once(Ok::<Bytes, Infallible>(Bytes::from_static(
            b"retry: 3000\n\n",
        )));
        Response::builder()
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-store")
            .header("X-Accel-Buffering", "no")
            .body(Body::from_stream(first.chain(frames)))
            .expect("static headers")
    }
}

impl Default for SseBus {
    fn default() -> Self {
        Self::new()
    }
}

impl Bus for SseBus {
    fn publish(&self, kind: &'static str, json: String) {
        // Err = no subscribers; fine.
        let _ = self
            .tx
            .send(Arc::from(format!("event: {kind}\ndata: {json}\n\n")));
    }
}

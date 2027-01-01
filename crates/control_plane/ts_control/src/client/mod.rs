//! Functionality for connecting to and communicating with the Tailscale control server.

use futures_util::Stream;
use ts_http_util::{BytesBody, Http2};
use url::Url;

use crate::{Error, map_request_builder::MapRequestBuilder};

mod connect;
mod map_stream;
mod ping;
mod prefixed_reader;
mod register;

pub use connect::{
    CONTROL_PROTOCOL_VERSION, connect, connect_with_underlay, fetch_control_key,
    fetch_control_key_with_underlay, read_challenge_packet, upgrade_ts2021,
};
pub use map_stream::{
    DnsView, FilterUpdate, PeerUpdate, StateUpdate, map_stream, map_stream_with, send_map_request,
};
pub use ping::handle_ping;
pub use register::{RegistrationError, register, register_with_host};

/// Type of the underlying http2 connection to the control server.
pub type HttpConn = Http2<BytesBody>;

/// Restricted handle on the device's already registered TS2021 connection.
#[derive(Clone)]
pub struct DnsWriter {
    server: Url,
    key: ts_keys::NodePublicKey,
    conn: HttpConn,
}

impl DnsWriter {
    /// Bind a writer to a registered node.
    pub fn new(server: Url, key: ts_keys::NodePublicKey, conn: HttpConn) -> Self {
        Self { server, key, conn }
    }

    fn request(&self, name: &str, value: &str) -> serde_json::Value {
        serde_json::json!({
            "Version": ts_capabilityversion::CapabilityVersion::CURRENT,
            "NodeKey": self.key,
            "Name": name, "Type":"TXT", "Value":value,
        })
    }

    /// Write a TXT record. Neither request material nor server errors are logged.
    pub async fn set_txt(&self, name: &str, value: &str) -> Result<(), &'static str> {
        use ts_http_util::ClientExt;
        let url = self
            .server
            .join("/machine/set-dns")
            .map_err(|_| "control URL")?;
        let body = bytes::Bytes::from(self.request(name, value).to_string());
        let response = self
            .conn
            .post(
                &url,
                [(
                    "ts-lb".parse().map_err(|_| "header")?,
                    self.key.to_string().parse().map_err(|_| "node key")?,
                )],
                body.into(),
            )
            .await
            .map_err(|_| "control DNS transport")?;
        if response.status().as_u16() != 200 {
            return Err("control DNS refused");
        }
        Ok(())
    }
}

/// Start the netmap stream. This connection should already be registered successfully.
///
/// This is a convenience helper for callers without a strong opinion on the information
/// included in their initial map request: sophisticated callers that have hostinfo/netinfo or other
/// fields to populate should manually [`send_map_request`] with their desired request and
/// [`map_stream`] on the result.
pub async fn start_stream(
    control_url: &Url,
    node_keys: &ts_keys::NodeState,
    config: &crate::Config,
    conn: HttpConn,
) -> Result<impl Stream<Item = StateUpdate> + use<>, Error> {
    let builder = MapRequestBuilder::new(node_keys).as_stream();

    let request = if let Some(hostname) = &config.hostname {
        builder.hostname(hostname)
    } else {
        builder
    }
    .build();

    let map_url = control_url.join("machine/map").unwrap();

    let reader = send_map_request(request, &map_url, &conn).await?;
    tracing::info!("netmap stream started");
    Ok(map_stream(reader))
}

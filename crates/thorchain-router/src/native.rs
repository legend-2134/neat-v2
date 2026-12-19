//! Native blocking transport (ureq) and system clock. Not compiled for wasm.

use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result};
use crate::transport::{Clock, HttpResponse, Transport};

const MAX_BODY: u64 = 16 * 1024 * 1024;

pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    pub fn new(timeout: Duration) -> Self {
        let agent = ureq::AgentBuilder::new().timeout(timeout).user_agent("thorchain-router/0.1").build();
        Self { agent }
    }

    fn finish(resp: ureq::Response) -> Result<HttpResponse> {
        let status = resp.status();
        let mut body = Vec::new();
        resp.into_reader().take(MAX_BODY).read_to_end(&mut body).map_err(|e| Error::Transport(e.to_string()))?;
        Ok(HttpResponse { status, body })
    }

    fn handle(r: core::result::Result<ureq::Response, ureq::Error>) -> Result<HttpResponse> {
        match r {
            Ok(resp) | Err(ureq::Error::Status(_, resp)) => Self::finish(resp),
            Err(e) => Err(Error::Transport(e.to_string())),
        }
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new(Duration::from_secs(20))
    }
}

impl Transport for UreqTransport {
    fn get(&self, url: &str) -> Result<HttpResponse> {
        Self::handle(self.agent.get(url).call())
    }

    fn post_json(&self, url: &str, body: &str, headers: &[(&str, &str)]) -> Result<HttpResponse> {
        let mut req = self.agent.post(url).set("Content-Type", "application/json");
        for (k, v) in headers {
            req = req.set(k, v);
        }
        Self::handle(req.send_string(body))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    }
    fn sleep_ms(&self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// Mainnet client with ureq + system clock.
pub fn mainnet_client() -> crate::client::ThorClient<UreqTransport, SystemClock> {
    crate::client::ThorClient::new(crate::client::ClientConfig::mainnet(), UreqTransport::default(), SystemClock)
}

/// Stagenet client with ureq + system clock.
pub fn stagenet_client() -> crate::client::ThorClient<UreqTransport, SystemClock> {
    crate::client::ThorClient::new(crate::client::ClientConfig::stagenet(), UreqTransport::default(), SystemClock)
}

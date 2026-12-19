//! Blocking HTTP client for the OTC board API (also used by the test taker).

use std::time::Duration;

use otc_board::wire::*;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use crate::Error;

pub struct BoardClient {
    base: String,
    agent: ureq::Agent,
}

fn api_err(e: ureq::Error) -> Error {
    match e {
        ureq::Error::Status(status, resp) => {
            let body: Option<ErrorBody> = resp.into_json().ok();
            let (code, message) = body.map(|b| (b.error, b.message)).unwrap_or_else(|| ("http".into(), String::new()));
            Error::BoardApi { status, code, message }
        }
        other => Error::Board(other.to_string()),
    }
}

impl BoardClient {
    pub fn new(base_url: &str) -> Self {
        BoardClient {
            base: base_url.trim_end_matches('/').to_string(),
            agent: ureq::AgentBuilder::new().timeout(Duration::from_secs(40)).build(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn json<T: DeserializeOwned>(r: Result<ureq::Response, ureq::Error>) -> Result<T, Error> {
        r.map_err(api_err)?.into_json().map_err(|e| Error::Board(format!("bad response: {e}")))
    }

    fn post<B: Serialize, T: DeserializeOwned>(&self, path: &str, body: &B) -> Result<T, Error> {
        Self::json(self.agent.post(&self.url(path)).send_json(body))
    }

    pub fn post_offer(&self, o: &Offer) -> Result<OfferView, Error> {
        self.post("/api/otc/offers", o)
    }

    pub fn list_offers(&self) -> Result<Vec<OfferView>, Error> {
        let v: Value = Self::json(self.agent.get(&self.url("/api/otc/offers")).call())?;
        serde_json::from_value(v["offers"].clone()).map_err(|e| Error::Board(e.to_string()))
    }

    pub fn cancel_offer(&self, offer_id: &str, req: &CancelRequest) -> Result<(), Error> {
        let _: Value = Self::json(self.agent.delete(&self.url(&format!("/api/otc/offers/{offer_id}"))).send_json(req))?;
        Ok(())
    }

    pub fn take(&self, req: &TakeRequest) -> Result<RoomView, Error> {
        self.post("/api/otc/swaps", req)
    }

    pub fn list_swaps(&self, party: &str) -> Result<Vec<RoomView>, Error> {
        let v: Value = Self::json(self.agent.get(&self.url("/api/otc/swaps")).query("party", party).call())?;
        serde_json::from_value(v["swaps"].clone()).map_err(|e| Error::Board(e.to_string()))
    }

    pub fn get_swap(&self, swap_id: &str) -> Result<RoomView, Error> {
        Self::json(self.agent.get(&self.url(&format!("/api/otc/swaps/{swap_id}"))).call())
    }

    pub fn post_message(&self, swap_id: &str, m: &PostMessage) -> Result<MessageView, Error> {
        self.post(&format!("/api/otc/swaps/{swap_id}/messages"), m)
    }

    pub fn messages(&self, swap_id: &str, auth: &ReadAuth, since: u64, wait_ms: u64) -> Result<MessagesResponse, Error> {
        Self::json(
            self.agent
                .get(&self.url(&format!("/api/otc/swaps/{swap_id}/messages")))
                .query("since", &since.to_string())
                .query("wait_ms", &wait_ms.to_string())
                .set(HDR_PUBKEY, &auth.pubkey)
                .set(HDR_TIMESTAMP, &auth.timestamp.to_string())
                .set(HDR_SIGNATURE, &auth.signature)
                .call(),
        )
    }
}

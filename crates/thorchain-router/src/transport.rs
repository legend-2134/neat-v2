//! HTTP transport + clock abstractions (mockable; the native impl lives in `native`).

use std::sync::Mutex;

use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self { status: 200, body: body.into() }
    }
    pub fn status(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self { status, body: body.into() }
    }
}

/// Blocking HTTP. `Err` means the request never produced an HTTP status (DNS, TLS, I/O).
pub trait Transport {
    fn get(&self, url: &str) -> Result<HttpResponse>;
    fn post_json(&self, url: &str, body: &str, headers: &[(&str, &str)]) -> Result<HttpResponse>;
}

impl<T: Transport + ?Sized> Transport for &T {
    fn get(&self, url: &str) -> Result<HttpResponse> {
        (**self).get(url)
    }
    fn post_json(&self, url: &str, body: &str, headers: &[(&str, &str)]) -> Result<HttpResponse> {
        (**self).post_json(url, body, headers)
    }
}

pub trait Clock {
    fn now_ms(&self) -> u64;
    fn sleep_ms(&self, ms: u64);
    fn now_unix(&self) -> i64 {
        (self.now_ms() / 1000) as i64
    }
}

impl<C: Clock + ?Sized> Clock for &C {
    fn now_ms(&self) -> u64 {
        (**self).now_ms()
    }
    fn sleep_ms(&self, ms: u64) {
        (**self).sleep_ms(ms)
    }
}

/// Minimum spacing between calls (THORNode asks for <= 1 req/s on /quote/swap).
#[derive(Debug)]
pub struct RateLimiter {
    min_interval_ms: u64,
    last_ms: Mutex<Option<u64>>,
}

impl RateLimiter {
    pub fn new(min_interval_ms: u64) -> Self {
        Self { min_interval_ms, last_ms: Mutex::new(None) }
    }

    /// Sleeps (via the clock) until the next slot is free, then claims it.
    pub fn acquire(&self, clock: &dyn Clock) {
        let mut last = self.last_ms.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = *last {
            let next = prev.saturating_add(self.min_interval_ms);
            let now = clock.now_ms();
            if now < next {
                clock.sleep_ms(next - now);
            }
        }
        *last = Some(clock.now_ms());
    }

    /// Milliseconds until a slot is free (0 = now). Does not claim.
    pub fn wait_ms(&self, now_ms: u64) -> u64 {
        let last = self.last_ms.lock().unwrap_or_else(|e| e.into_inner());
        match *last {
            Some(prev) => prev.saturating_add(self.min_interval_ms).saturating_sub(now_ms),
            None => 0,
        }
    }
}

/// Test doubles, public so integration tests and the web/wasm layer can reuse them.
pub mod mock {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Recorded {
        pub method: &'static str,
        pub url: String,
        pub body: Option<String>,
        pub headers: Vec<(String, String)>,
    }

    type Route = (String, Box<dyn Fn() -> Result<HttpResponse> + Send>);

    /// Routes by URL substring; later routes win. Unmatched URLs return 404.
    #[derive(Default)]
    pub struct MockTransport {
        routes: Mutex<Vec<Route>>,
        pub log: Mutex<Vec<Recorded>>,
    }

    impl MockTransport {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn route(self, contains: &str, resp: HttpResponse) -> Self {
            self.route_fn(contains, move || Ok(resp.clone()))
        }

        pub fn route_json(self, contains: &str, body: &str) -> Self {
            self.route(contains, HttpResponse::ok(body.as_bytes().to_vec()))
        }

        pub fn route_err(self, contains: &str, err: &str) -> Self {
            let e = err.to_string();
            self.route_fn(contains, move || Err(Error::Transport(e.clone())))
        }

        pub fn route_fn(self, contains: &str, f: impl Fn() -> Result<HttpResponse> + Send + 'static) -> Self {
            self.routes.lock().unwrap().push((contains.to_string(), Box::new(f)));
            self
        }

        pub fn add_route(&self, contains: &str, resp: HttpResponse) {
            self.routes.lock().unwrap().push((contains.to_string(), Box::new(move || Ok(resp.clone()))));
        }

        pub fn requests(&self) -> Vec<Recorded> {
            self.log.lock().unwrap().clone()
        }

        pub fn count(&self, contains: &str) -> usize {
            self.log.lock().unwrap().iter().filter(|r| r.url.contains(contains)).count()
        }

        fn dispatch(&self, url: &str) -> Result<HttpResponse> {
            let routes = self.routes.lock().unwrap();
            match routes.iter().rev().find(|(k, _)| url.contains(k.as_str())) {
                Some((_, f)) => f(),
                None => Ok(HttpResponse::status(404, format!("{{\"code\":5,\"message\":\"no mock route for {url}\"}}"))),
            }
        }
    }

    impl Transport for MockTransport {
        fn get(&self, url: &str) -> Result<HttpResponse> {
            self.log.lock().unwrap().push(Recorded { method: "GET", url: url.into(), body: None, headers: vec![] });
            self.dispatch(url)
        }

        fn post_json(&self, url: &str, body: &str, headers: &[(&str, &str)]) -> Result<HttpResponse> {
            self.log.lock().unwrap().push(Recorded {
                method: "POST",
                url: url.into(),
                body: Some(body.into()),
                headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            });
            self.dispatch(url)
        }
    }

    /// Manual clock: `sleep_ms` advances time and records the sleep.
    #[derive(Debug, Default)]
    pub struct ManualClock {
        pub now: Mutex<u64>,
        pub sleeps: Mutex<Vec<u64>>,
    }

    impl ManualClock {
        pub fn at_ms(ms: u64) -> Self {
            Self { now: Mutex::new(ms), sleeps: Mutex::new(vec![]) }
        }
        pub fn advance(&self, ms: u64) {
            *self.now.lock().unwrap() += ms;
        }
        pub fn total_slept(&self) -> u64 {
            self.sleeps.lock().unwrap().iter().sum()
        }
    }

    impl Clock for ManualClock {
        fn now_ms(&self) -> u64 {
            *self.now.lock().unwrap()
        }
        fn sleep_ms(&self, ms: u64) {
            self.sleeps.lock().unwrap().push(ms);
            self.advance(ms);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock::ManualClock;
    use super::*;

    #[test]
    fn rate_limiter_spaces_calls_one_second_apart() {
        let clock = ManualClock::at_ms(10_000);
        let rl = RateLimiter::new(1_000);
        rl.acquire(&clock);
        assert_eq!(clock.total_slept(), 0);
        clock.advance(300);
        assert_eq!(rl.wait_ms(clock.now_ms()), 700);
        rl.acquire(&clock);
        assert_eq!(*clock.sleeps.lock().unwrap(), vec![700]);
        assert_eq!(clock.now_ms(), 11_000);
        clock.advance(5_000);
        rl.acquire(&clock);
        assert_eq!(clock.total_slept(), 700);
        // Back-to-back calls each wait a full interval.
        rl.acquire(&clock);
        rl.acquire(&clock);
        assert_eq!(clock.total_slept(), 2_700);
    }
}

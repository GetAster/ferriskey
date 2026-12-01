//! The client address and browser of the request being served.
//!
//! The HTTP layer sets it once per request. The audit store reads it for
//! every event that does not name its own, so no service has to carry the
//! values through its inputs. Work outside a request (background tasks, or a
//! task spawned from a request) has none, which is the truth for that work.

use std::future::Future;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestOrigin {
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

tokio::task_local! {
    static CURRENT: RequestOrigin;
}

/// Runs `future` as the request from `origin`.
pub async fn scope<F: Future>(origin: RequestOrigin, future: F) -> F::Output {
    CURRENT.scope(origin, future).await
}

/// The origin of the request being served, if any.
pub fn current() -> Option<RequestOrigin> {
    CURRENT.try_with(Clone::clone).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_origin_is_visible_inside_its_request_only() {
        assert_eq!(current(), None);
        let origin = RequestOrigin {
            ip_address: Some("203.0.113.7".into()),
            user_agent: Some("probe/1.0".into()),
        };
        let seen = scope(origin.clone(), async {
            tokio::task::yield_now().await;
            current()
        })
        .await;
        assert_eq!(seen, Some(origin));
        assert_eq!(current(), None);
    }
}

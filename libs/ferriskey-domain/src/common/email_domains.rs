//! Email domains no self-service account may use: throwaway-address services.
//!
//! The built-in list is the CC0 disposable-email-domains project, vendored at a
//! pinned commit (`disposable_email_domains.txt`, refreshed with
//! `tools/refresh-disposable-domains.sh`). A hand-kept list cannot keep up with
//! these services. Operators add domains with `BLOCKED_EMAIL_DOMAINS` without a
//! release. A listed domain also refuses its subdomains, because these services
//! hand out addresses on arbitrary subdomains.
//!
//! The refusal depends only on the address's domain, so it says nothing about
//! whether an account exists.

use std::collections::HashSet;
use std::sync::{Arc, LazyLock};

const BUILT_IN: &str = include_str!("disposable_email_domains.txt");

static BUILT_IN_DOMAINS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    BUILT_IN
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
});

#[derive(Debug, Clone, Default)]
pub struct EmailDomainPolicy {
    extra: Arc<HashSet<String>>,
}

impl EmailDomainPolicy {
    /// The built-in list plus `extra` (comma-separated, `@` and case ignored).
    pub fn with_extra(extra: &str) -> Result<Self, String> {
        let mut domains = HashSet::new();
        for raw in extra.split(',').map(str::trim).filter(|d| !d.is_empty()) {
            let domain = raw.trim_start_matches('@').to_ascii_lowercase();
            let valid = domain.contains('.')
                && domain.split('.').all(|label| {
                    !label.is_empty()
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
            if !valid {
                return Err(format!("`{raw}` is not a domain"));
            }
            domains.insert(domain);
        }
        Ok(Self {
            extra: Arc::new(domains),
        })
    }

    fn listed(&self, domain: &str) -> bool {
        BUILT_IN_DOMAINS.contains(domain) || self.extra.contains(domain)
    }

    /// The listed domain `email` belongs to, if any. `email` must already be
    /// normalised (trimmed, lower-case). An address without a domain is not
    /// this policy's to refuse.
    pub fn refused_domain(&self, email: &str) -> Option<String> {
        let (_, domain) = email.rsplit_once('@')?;
        let domain = domain.trim_end_matches('.');
        let mut rest = domain;
        loop {
            if rest.contains('.') && self.listed(rest) {
                return Some(rest.to_string());
            }
            rest = rest.split_once('.')?.1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_list_is_loaded_and_spares_ordinary_providers() {
        assert!(BUILT_IN_DOMAINS.len() > 5_000);
        let policy = EmailDomainPolicy::default();
        assert_eq!(
            policy.refused_domain("someone@mailinator.com").as_deref(),
            Some("mailinator.com")
        );
        for ok in [
            "someone@gmail.com",
            "someone@outlook.com",
            "someone@icloud.com",
            "someone@proton.me",
            "someone@getaster.now",
        ] {
            assert_eq!(policy.refused_domain(ok), None, "{ok}");
        }
    }

    #[test]
    fn a_subdomain_of_a_listed_domain_is_refused_and_a_lookalike_is_not() {
        let policy = EmailDomainPolicy::default();
        assert_eq!(
            policy.refused_domain("a@x.y.mailinator.com").as_deref(),
            Some("mailinator.com")
        );
        assert_eq!(
            policy.refused_domain("a@mailinator.com.").as_deref(),
            Some("mailinator.com")
        );
        assert_eq!(policy.refused_domain("a@notreallymailinator.example"), None);
        assert_eq!(policy.refused_domain("a@mailinator.com.example.org"), None);
        assert_eq!(policy.refused_domain("no-domain"), None);
        assert_eq!(policy.refused_domain("a@com"), None);
    }

    #[test]
    fn operators_add_domains_without_a_release() {
        let policy = EmailDomainPolicy::with_extra(" @Throwaway.Example, other.example ").unwrap();
        assert_eq!(
            policy.refused_domain("i1@throwaway.example").as_deref(),
            Some("throwaway.example")
        );
        assert_eq!(
            policy.refused_domain("i1@sub.other.example").as_deref(),
            Some("other.example")
        );
        assert_eq!(
            EmailDomainPolicy::default().refused_domain("i1@throwaway.example"),
            None
        );
        assert!(EmailDomainPolicy::with_extra("").is_ok());
        for bad in ["com", "a..b", "bad domain.com", "*.evil.com"] {
            assert!(EmailDomainPolicy::with_extra(bad).is_err(), "{bad}");
        }
    }
}

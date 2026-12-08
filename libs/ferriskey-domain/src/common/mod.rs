pub mod app_errors;
pub mod builder_tree;
pub mod email;
pub mod email_domains;
pub mod email_limits;
pub mod locale;
pub mod pagination;
pub mod policies;
pub mod request_origin;

/// A URL-safe secret from the thread-local cryptographic RNG.
pub fn generate_random_token() -> String {
    use rand::{RngExt, distr::Alphanumeric};

    rand::rng()
        .sample_iter(&Alphanumeric)
        .take(43)
        .map(char::from)
        .collect()
}

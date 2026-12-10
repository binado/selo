//! Greeting API.

/// Return a greeting that includes this package's name.
#[must_use]
pub fn hello() -> String {
    format!("Hello from {}!", env!("CARGO_PKG_NAME"))
}

#[cfg(test)]
mod tests {
    use super::hello;

    #[test]
    fn greeting_names_the_crate() {
        assert_eq!(hello(), format!("Hello from {}!", env!("CARGO_PKG_NAME")));
    }
}

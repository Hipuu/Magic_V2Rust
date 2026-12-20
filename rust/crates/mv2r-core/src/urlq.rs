//! `URLSearchParams` equivalent: decoded query pairs in order, first match
//! wins, `+` means space (application/x-www-form-urlencoded).

use url::Url;

#[derive(Debug, Clone, Default)]
pub struct QueryParams {
    pairs: Vec<(String, String)>,
}

impl QueryParams {
    pub fn from_pairs(pairs: Vec<(String, String)>) -> Self {
        Self { pairs }
    }

    pub fn from_url(url: &Url) -> Self {
        Self {
            pairs: url
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect(),
        }
    }

    /// `new URLSearchParams(str)`: a leading `?` is ignored.
    pub fn parse(s: &str) -> Self {
        let s = s.strip_prefix('?').unwrap_or(s);
        Self {
            pairs: url::form_urlencoded::parse(s.as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect(),
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// `p.get(a) || p.get(b)`: first truthy value.
    pub fn get_or(&self, a: &str, b: &str) -> Option<&str> {
        match self.get(a) {
            Some(v) if !v.is_empty() => Some(v),
            _ => match self.get(b) {
                Some(v) if !v.is_empty() => Some(v),
                _ => None,
            },
        }
    }

    /// `p.get(a) || p.get(b) || p.get(c)`.
    pub fn get_or3(&self, a: &str, b: &str, c: &str) -> Option<&str> {
        match self.get_or(a, b) {
            Some(v) => Some(v),
            None => match self.get(c) {
                Some(v) if !v.is_empty() => Some(v),
                _ => None,
            },
        }
    }
}

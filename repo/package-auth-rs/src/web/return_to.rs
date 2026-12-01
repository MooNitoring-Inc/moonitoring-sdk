//! Where the browser goes after a sign-in: a path of this site, never another site.

/// `candidate` when it is a path of this site, else `/`. A path starts with one `/`, has no `\` and no control
/// character, so `//evil.example`, `/\evil.example`, `https://evil.example` and `javascript:` all become `/`: a
/// link cannot use the sign-in to send the person to another site (an open redirect).
pub fn safe_return_to(candidate: Option<&str>) -> String {
    match candidate {
        Some(path)
            if path.starts_with('/')
                && !path.starts_with("//")
                && !path.contains('\\')
                && !path.chars().any(char::is_control)
                && path.len() <= 2048 =>
        {
            path.to_string()
        }
        _ => "/".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_paths_of_this_site_are_kept() {
        for good in ["/", "/herd", "/herd?tab=calvings#top", "/a/b%2F%2Fc"] {
            assert_eq!(safe_return_to(Some(good)), good);
        }
        for bad in [
            "//evil.example",
            "/\\evil.example",
            "\\\\evil.example",
            "https://evil.example",
            "javascript:alert(1)",
            "evil.example",
            "/\tevil",
            "/\nLocation: https://evil.example",
            "",
        ] {
            assert_eq!(safe_return_to(Some(bad)), "/", "{bad:?}");
        }
        assert_eq!(safe_return_to(None), "/");
        assert_eq!(safe_return_to(Some(&format!("/{}", "a".repeat(3000)))), "/");
    }
}

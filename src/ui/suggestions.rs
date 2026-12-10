use crate::storage::LearnedHistory;
use super::messages::EditorField;

pub fn has_suggestions(field: EditorField) -> bool {
    matches!(
        field,
        EditorField::Mask4
            | EditorField::Gw4
            | EditorField::Prefix6
            | EditorField::Gw6
            | EditorField::Dns4Primary
            | EditorField::Dns4Secondary
            | EditorField::Dns6Primary
            | EditorField::Dns6Secondary
            | EditorField::DohUrl
            | EditorField::DotHost
            | EditorField::ProxyUrl
            | EditorField::ProxyUpstream
    )
}

pub fn suggestions_for(field: EditorField, query: &str, learned: &LearnedHistory) -> Vec<String> {
    let (learned_slice, defaults): (&[String], &[&str]) = match field {
        EditorField::Mask4 => (&learned.subnets, &["255.255.255.0", "255.255.0.0", "255.255.255.128", "255.0.0.0"]),
        EditorField::Gw4 => (&learned.gateways, &["192.168.1.1", "192.168.0.1", "10.0.0.1", "192.168.1.254"]),
        EditorField::Prefix6 => (&[], &["64", "48", "56", "128"]),
        EditorField::Gw6 => (&[], &["fe80::1", "2001:db8::1"]),
        EditorField::Dns4Primary | EditorField::Dns4Secondary => (&learned.dns4, &["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "94.140.14.14"]),
        EditorField::Dns6Primary | EditorField::Dns6Secondary => (&learned.dns6, &["2606:4700:4700::1111", "2001:4860:4860::8888", "2620:fe::fe"]),
        EditorField::DohUrl => (&learned.doh_urls, &["https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query", "https://dns.quad9.net/dns-query", "https://dns.adguard-dns.com/dns-query"]),
        EditorField::DotHost => (&learned.dot_hosts, &["one.one.one.one", "dns.google", "dns.quad9.net", "dns.adguard-dns.com"]),
        EditorField::ProxyUrl => (&learned.proxies, &["socks5://127.0.0.1:10808", "socks5://127.0.0.1:1080", "http://127.0.0.1:10809", "http://127.0.0.1:8080"]),
        EditorField::ProxyUpstream => (&learned.doh_urls, &["https://cloudflare-dns.com/dns-query", "1.1.1.1:53", "8.8.8.8:53"]),
        _ => return Vec::new(),
    };

    let q = query.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    for item in learned_slice.iter().map(String::as_str).chain(defaults.iter().copied()) {
        if (q.is_empty() || item.to_ascii_lowercase().contains(&q))
            && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(item))
        {
            out.push(item.to_string());
            if out.len() >= 5 { break; }
        }
    }
    out
}
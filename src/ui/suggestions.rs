use crate::domain::profile::DnsEndpointKind;
use crate::storage::LearnedHistory;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuggestField {
    DnsTarget,
    DnsSecondary,
    Mask4,
    Gw4,
    Prefix6,
    Gw6,
}

impl SuggestField {
    pub const fn from_index(idx: i32) -> Option<Self> {
        match idx {
            1 => Some(Self::DnsTarget),
            2 => Some(Self::DnsSecondary),
            3 => Some(Self::Mask4),
            4 => Some(Self::Gw4),
            5 => Some(Self::Prefix6),
            6 => Some(Self::Gw6),
            _ => None,
        }
    }
}

pub fn suggestions_for(
    field: SuggestField,
    query: &str,
    kind: DnsEndpointKind,
    learned: &LearnedHistory,
) -> Vec<String> {
    let (learned_slice, defaults): (&[String], &[&str]) = match field {
        SuggestField::Mask4 => (
            &learned.subnets,
            &[
                "255.255.255.0",
                "255.255.0.0",
                "255.255.255.128",
                "255.0.0.0",
            ],
        ),
        SuggestField::Gw4 => (
            &learned.gateways,
            &["192.168.1.1", "192.168.0.1", "10.0.0.1", "192.168.100.1"],
        ),
        SuggestField::Prefix6 => (&[], &["64", "48", "56", "128"]),
        SuggestField::Gw6 => (&[], &["fe80::1", "2001:db8::1"]),
        SuggestField::DnsTarget => match kind {
            DnsEndpointKind::Plain => (
                &learned.dns4,
                &[
                    "1.1.1.1",
                    "1.0.0.1",
                    "8.8.8.8",
                    "8.8.4.4",
                    "9.9.9.9",
                    "94.140.14.14",
                ],
            ),
            DnsEndpointKind::DoH => (
                &learned.doh_urls,
                &[
                    "https://cloudflare-dns.com/dns-query",
                    "https://dns.google/dns-query",
                    "https://dns.quad9.net/dns-query",
                    "https://dns.adguard-dns.com/dns-query",
                ],
            ),
            DnsEndpointKind::DoT | DnsEndpointKind::DoQ => (
                &learned.dot_hosts,
                &[
                    "one.one.one.one:853",
                    "dns.google:853",
                    "dns.quad9.net:853",
                    "dns.adguard-dns.com:853",
                ],
            ),
            DnsEndpointKind::Proxy => (
                &learned.proxies,
                &[
                    "socks5://127.0.0.1:2080",
                    "socks5://127.0.0.1:3080",
                    "socks5://127.0.0.1:10808",
                    "http://127.0.0.1:10809",
                ],
            ),
        },
        SuggestField::DnsSecondary => match kind {
            DnsEndpointKind::Proxy => (
                &learned.doh_urls,
                &[
                    "https://1.1.1.1/dns-query",
                    "https://cloudflare-dns.com/dns-query",
                    "8.8.8.8:53",
                    "1.1.1.1:53",
                ],
            ),
            DnsEndpointKind::DoH | DnsEndpointKind::DoT | DnsEndpointKind::DoQ => (
                &learned.dns4,
                &["1.1.1.1", "8.8.8.8", "9.9.9.9", "94.140.14.14"],
            ),
            DnsEndpointKind::Plain => (
                &learned.dns6,
                &[
                    "2606:4700:4700::1111",
                    "2606:4700:4700::1001",
                    "2001:4860:4860::8888",
                    "2620:fe::fe",
                ],
            ),
        },
    };

    let q = query.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    for item in learned_slice
        .iter()
        .map(String::as_str)
        .chain(defaults.iter().copied())
    {
        if (q.is_empty() || item.to_ascii_lowercase().contains(&q))
            && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(item))
        {
            let limit = if item.len() > 22 { 2 } else { 4 };
            out.push(item.to_string());
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

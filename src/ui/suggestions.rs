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
    if matches!(field, SuggestField::DnsTarget | SuggestField::DnsSecondary) {
        let mut items =
            learned.endpoint_suggestions(kind, matches!(field, SuggestField::DnsSecondary), query);
        let limit = if items.iter().any(|s| s.len() > 22) {
            2
        } else {
            4
        };
        items.truncate(limit);
        return items;
    }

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
        SuggestField::DnsTarget | SuggestField::DnsSecondary => unreachable!(),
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

//! Generic, policy-agnostic `Scope` visibility filtering for CrustComP (`ADR-0007`).

/// Station metadata passed to a [`ScopeProvider`] for visibility evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedStation<'a> {
    /// Network code (`NET`).
    pub network: &'a str,
    /// Station code (`STA`).
    pub station: &'a str,
    /// Generic `tags` resolved from `Station Binding` / `Binding Profile` configuration layers.
    pub tags: &'a [String],
}

/// Parsed built-in `Scope` filter rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeRule {
    /// Match stations carrying a specific `Station Binding` tag (`tag:<tag>`).
    Tag(String),
    /// Match stations in a network pattern (`net:<NET>`).
    Net(String),
    /// Match stations against `<NET>.<STA>` wildcard patterns (`station:<NET.STA>` or `<NET.STA>`).
    Station {
        /// Network pattern (supports `*` and `?` wildcards).
        network: String,
        /// Station pattern (supports `*` and `?` wildcards).
        station: String,
    },
}

impl ScopeRule {
    /// Parse one generic `Scope` filter rule (`tag:<tag>`, `net:<NET>`, `station:<NET.STA>`, or `<NET.STA>`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        if let Some(tag) = raw.strip_prefix("tag:") {
            if tag.is_empty() {
                return Err("empty tag in scope rule 'tag:'".to_string());
            }
            return Ok(Self::Tag(tag.to_string()));
        }

        if let Some(net) = raw.strip_prefix("net:") {
            if net.is_empty() || net.contains('.') {
                return Err(format!("invalid network pattern in scope rule '{raw}'"));
            }
            return Ok(Self::Net(net.to_string()));
        }

        if let Some(pattern) = raw.strip_prefix("station:") {
            return parse_station_pattern(pattern, raw);
        }

        if raw.contains('.') {
            return parse_station_pattern(raw, raw);
        }

        Err(format!(
            "invalid scope rule '{raw}': expected tag:<tag>, net:<NET>, station:<NET.STA>, or NET.STA pattern"
        ))
    }

    /// Evaluate whether `station` matches this rule.
    pub fn matches(&self, station: &ScopedStation<'_>) -> bool {
        match self {
            Self::Tag(tag) => station.tags.iter().any(|t| t == tag),
            Self::Net(net_pat) => glob_match(net_pat, station.network),
            Self::Station {
                network: net_pat,
                station: sta_pat,
            } => glob_match(net_pat, station.network) && glob_match(sta_pat, station.station),
        }
    }
}

fn parse_station_pattern(pattern: &str, raw: &str) -> Result<ScopeRule, String> {
    let Some((network, station)) = pattern.split_once('.') else {
        return Err(format!(
            "invalid station pattern in scope rule '{raw}': expected NET.STA"
        ));
    };
    if network.is_empty() || station.is_empty() || station.contains('.') {
        return Err(format!(
            "invalid station pattern in scope rule '{raw}': expected NET.STA"
        ));
    }
    Ok(ScopeRule::Station {
        network: network.to_string(),
        station: station.to_string(),
    })
}

/// Generic station-visibility filter hook (`ADR-0007`).
///
/// Core remains policy-agnostic; optional external Plugins (e.g., `crust-scope`) may supply a
/// custom `ScopeProvider` implementation while the SDK defaults to [`ScopeFilter`].
pub trait ScopeProvider: Send {
    /// Validate a set of scope rules before applying them.
    fn validate_rules(&self, rules: &[String]) -> Result<(), String> {
        for rule in rules {
            ScopeRule::parse(rule)?;
        }
        Ok(())
    }

    /// Return `true` if `station` is visible under `rules`.
    ///
    /// An empty `rules` slice means unrestricted visibility.
    fn allows(&self, rules: &[String], station: &ScopedStation<'_>) -> bool;
}

/// Built-in generic [`ScopeProvider`] supporting `tag:<tag>`, `net:<NET>`, `station:<NET.STA>`,
/// and wildcard `NET.STA` patterns.
#[derive(Debug, Default, Clone, Copy)]
pub struct ScopeFilter;

impl ScopeFilter {
    /// Parse and validate all raw `Scope` rule strings once for reuse across many stations.
    pub fn parse_rules(rules: &[String]) -> Result<Vec<ScopeRule>, String> {
        rules.iter().map(|raw| ScopeRule::parse(raw)).collect()
    }

    /// Evaluate a single rule string against `station`.
    pub fn matches_rule(rule: &str, station: &ScopedStation<'_>) -> Result<bool, String> {
        Ok(ScopeRule::parse(rule)?.matches(station))
    }

    /// Return `true` if `rules` is empty or at least one pre-parsed rule matches `station`.
    pub fn matches_parsed(rules: &[ScopeRule], station: &ScopedStation<'_>) -> bool {
        if rules.is_empty() {
            return true;
        }
        rules.iter().any(|rule| rule.matches(station))
    }

    /// Return `true` if `rules` is empty or at least one rule matches `station`.
    pub fn matches_rules(rules: &[String], station: &ScopedStation<'_>) -> bool {
        if rules.is_empty() {
            return true;
        }
        rules
            .iter()
            .filter_map(|raw| ScopeRule::parse(raw).ok())
            .any(|parsed| parsed.matches(station))
    }
}

impl ScopeProvider for ScopeFilter {
    fn allows(&self, rules: &[String], station: &ScopedStation<'_>) -> bool {
        Self::matches_rules(rules, station)
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        return glob_match_slice(pattern.as_bytes(), text.as_bytes(), b'*', b'?');
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t, '*', '?')
}

fn glob_match_slice<T: PartialEq + Copy>(p: &[T], t: &[T], star: T, question: T) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == question || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == star {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == star {
        pi += 1;
    }

    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_rule_parsing_and_matching_covers_tags_nets_and_wildcards() {
        let tags = vec!["mediterranean".to_string(), "island".to_string()];
        let station = ScopedStation {
            network: "GE",
            station: "APE",
            tags: &tags,
        };

        assert!(ScopeFilter::matches_rule("tag:island", &station).expect("tag rule"));
        assert!(!ScopeFilter::matches_rule("tag:arctic", &station).expect("tag rule"));
        assert!(ScopeFilter::matches_rule("net:GE", &station).expect("net rule"));
        assert!(ScopeFilter::matches_rule("net:G?", &station).expect("net wildcard"));
        assert!(ScopeFilter::matches_rule("station:GE.APE", &station).expect("station rule"));
        assert!(ScopeFilter::matches_rule("GE.*", &station).expect("wildcard rule"));
        assert!(ScopeFilter::matches_rule("*.A?E", &station).expect("wildcard rule"));
        assert!(!ScopeFilter::matches_rule("IU.*", &station).expect("non-matching wildcard"));

        assert!(ScopeRule::parse("").is_err());
        assert!(ScopeRule::parse("tag:").is_err());
        assert!(ScopeRule::parse("net:").is_err());
        assert!(ScopeRule::parse("station:IUANMO").is_err());
        assert!(ScopeRule::parse("bareword").is_err());
    }
}

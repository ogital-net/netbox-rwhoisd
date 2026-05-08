//! Helpers for interpreting query input as an address or CIDR.
//!
//! `rwhois-server` parses the line into a [`Query`] AST but doesn't classify
//! the leaf token; that's our job. We accept either a bare IP address
//! (`47.176.208.134`) or a CIDR (`47.176.208.128/27`).

use std::net::IpAddr;
use std::str::FromStr;

use ipnetwork::IpNetwork;
use rwhois::query::{Expr, Query, Term, Value};

/// Classified query target derived from the rwhois request line.
#[derive(Debug, Clone)]
pub enum Target {
    /// A bare IP address — host lookup, then walk up parents.
    Address(IpAddr),
    /// A CIDR — prefix lookup, then walk up parents.
    Network(IpNetwork),
}

impl Target {
    /// Inspect the query and pull out the leftmost bare value, classifying
    /// it as IP / CIDR. Returns `None` for anything more complex
    /// (booleans, attr=value clauses) — the handler will respond with
    /// `%error 350` in that case.
    pub fn from_query(q: &Query) -> Option<Self> {
        let term = leftmost_bare(&q.expr)?;
        Self::from_str(&term).ok()
    }
}

impl FromStr for Target {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if let Ok(net) = s.parse::<IpNetwork>() {
            // ipnetwork accepts both `1.2.3.4` and `1.2.3.0/24`. Treat the
            // /32 (or /128) host case as `Address` so the host lookup
            // path is preferred.
            let is_host = match net {
                IpNetwork::V4(n) => n.prefix() == 32,
                IpNetwork::V6(n) => n.prefix() == 128,
            };
            if is_host && !s.contains('/') {
                return Ok(Target::Address(net.ip()));
            }
            return Ok(Target::Network(net));
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Target::Address(ip));
        }
        Err(())
    }
}

fn leftmost_bare(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Term(Term::Value(Value { text, .. })) => Some(text.clone()),
        Expr::And(l, _) | Expr::Or(l, _) => leftmost_bare(l),
        Expr::Term(Term::AttrEq { .. } | Term::AttrNe { .. }) => None,
    }
}

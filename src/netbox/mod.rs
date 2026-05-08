//! Adapter between [`netbox_client`] and the rwhois handler layer.
//!
//! The [`NetboxSource`] trait abstracts the small set of `NetBox` queries we
//! actually issue, so we can layer caching ([`crate::cache`]) and write tests
//! against an in-memory fake.

use std::net::IpAddr;
use std::sync::Arc;

use futures::future::BoxFuture;
use futures::FutureExt;
use futures_util::TryStreamExt as _;

use netbox_client::ipam::{AggregateFilter, IpAddressFilter, PrefixFilter};
use netbox_client::{Aggregate, IpAddress, NetboxClient, Prefix, Site};

use crate::Result;

pub mod lookup;
pub mod map;

/// One resolved record returned by a lookup: the prefix or host plus the
/// site (if any) we will quote address fields from, plus the covering
/// `NetBox` aggregate (used as the rwhois `Auth-Area`).
#[derive(Debug, Clone)]
pub struct PrefixRecord {
    pub prefix: Prefix,
    pub site: Option<Site>,
    pub aggregate: Option<Aggregate>,
}

/// Resolved IP address record (host) plus the parent-prefix chain.
#[derive(Debug, Clone)]
pub struct HostRecord {
    pub ip: IpAddress,
    pub parents: Vec<PrefixRecord>,
}

/// Read-only access to the `NetBox` data we expose over rwhois.
pub trait NetboxSource: Send + Sync + 'static {
    /// Look up a single CIDR and walk up its parents (most-specific first).
    fn prefix_chain<'a>(
        &'a self,
        cidr: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PrefixRecord>>>;

    /// Look up a host by IP and return the host record plus parent chain.
    fn host_chain<'a>(
        &'a self,
        ip: IpAddr,
    ) -> BoxFuture<'a, Result<Option<HostRecord>>>;
}

/// `NetboxSource` backed by a live [`NetboxClient`].
#[derive(Debug, Clone)]
pub struct NetboxApiSource {
    client: Arc<NetboxClient>,
}

impl NetboxApiSource {
    pub fn new(client: NetboxClient) -> Self {
        Self {
            client: Arc::new(client),
        }
    }

    /// Resolve a [`Prefix`]'s site (when its `scope_type == "dcim.site"`).
    async fn site_for_prefix(&self, prefix: &Prefix) -> Result<Option<Site>> {
        if prefix.scope_type.as_deref() == Some("dcim.site")
            && let Some(id) = prefix.scope_id
        {
            let site = self.client.site(id).await?;
            return Ok(Some(site));
        }
        Ok(None)
    }

    /// Find the covering aggregate for a prefix.
    ///
    /// [`AggregateFilter`] doesn't expose `contains`, but `NetBox`'s free-text
    /// `q=<ip>` performs a longest-prefix match against aggregates; we feed
    /// it the bare network address from the prefix's CIDR.
    async fn aggregate_for_prefix(&self, prefix: &Prefix) -> Result<Option<Aggregate>> {
        let needle = prefix.prefix.split('/').next().unwrap_or(&prefix.prefix);
        let filter = AggregateFilter {
            q: Some(needle.to_owned()),
            ..Default::default()
        };
        let mut aggregates: Vec<Aggregate> =
            self.client.aggregates(&filter).try_collect().await?;
        // Most-specific (longest mask) first.
        aggregates.sort_by_key(|a| std::cmp::Reverse(mask_len(&a.prefix)));
        Ok(aggregates.into_iter().next())
    }
}

impl NetboxSource for NetboxApiSource {
    fn prefix_chain<'a>(
        &'a self,
        cidr: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PrefixRecord>>> {
        async move { self.prefixes_containing(cidr).await }.boxed()
    }

    fn host_chain<'a>(
        &'a self,
        ip: IpAddr,
    ) -> BoxFuture<'a, Result<Option<HostRecord>>> {
        async move {
            // NetBox stores IP addresses as `<ip>/<masklen>`. Match on the
            // bare IP via the `q` free-text filter; fall back to scanning
            // the result set in case more than one mask matches.
            let needle = ip.to_string();
            let filter = IpAddressFilter {
                q: Some(needle.clone()),
                ..Default::default()
            };
            let candidates: Vec<IpAddress> = self
                .client
                .ip_addresses(&filter)
                .try_collect()
                .await?;

            let Some(host) = candidates.into_iter().find(|ipa| {
                ipa.address
                    .split('/')
                    .next()
                    .is_some_and(|head| head == needle)
            }) else {
                return Ok(None);
            };

            let parents = self.prefixes_containing(&needle).await?;
            Ok(Some(HostRecord { ip: host, parents }))
        }
        .boxed()
    }
}

impl NetboxApiSource {
    /// Fetch the prefixes that contain `needle` (a CIDR or bare IP),
    /// most-specific first. The needle's own exact-match prefix is
    /// included if it exists.
    async fn prefixes_containing(&self, needle: &str) -> Result<Vec<PrefixRecord>> {
        let filter = PrefixFilter {
            contains: Some(needle.to_owned()),
            ..Default::default()
        };
        let mut prefixes: Vec<Prefix> = self
            .client
            .prefixes(&filter)
            .try_collect()
            .await?;

        // Most-specific first: longer mask wins. Use the textual mask as a
        // fallback secondary sort to keep ordering stable across families.
        prefixes.sort_by(|a, b| {
            mask_len(&b.prefix)
                .cmp(&mask_len(&a.prefix))
                .then_with(|| a.prefix.cmp(&b.prefix))
        });

        let mut out = Vec::with_capacity(prefixes.len());
        for prefix in prefixes {
            let site = self.site_for_prefix(&prefix).await?;
            let aggregate = self.aggregate_for_prefix(&prefix).await?;
            out.push(PrefixRecord {
                prefix,
                site,
                aggregate,
            });
        }
        Ok(out)
    }
}

fn mask_len(cidr: &str) -> u8 {
    cidr.rsplit_once('/')
        .and_then(|(_, m)| m.parse().ok())
        .unwrap_or(0)
}

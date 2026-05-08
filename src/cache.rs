//! TTL cache wrapping a [`NetboxSource`](crate::netbox::NetboxSource).
//!
//! Keyed by the textual query target so we naturally collapse repeated
//! lookups during a burst.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use moka::future::Cache;

use crate::Result;
use crate::netbox::{HostRecord, NetboxSource, PrefixRecord};

/// Cached wrapper around any [`NetboxSource`] implementation.
#[derive(Clone)]
pub struct CachedSource<S> {
    inner: Arc<S>,
    prefixes: Cache<String, Arc<Vec<PrefixRecord>>>,
    hosts: Cache<IpAddr, Arc<Option<HostRecord>>>,
}

impl<S> std::fmt::Debug for CachedSource<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedSource")
            .field("prefix_entries", &self.prefixes.entry_count())
            .field("host_entries", &self.hosts.entry_count())
            .finish_non_exhaustive()
    }
}

impl<S: NetboxSource> CachedSource<S> {
    /// Wrap `inner` with a cache that expires entries after `ttl`.
    pub fn new(inner: S, ttl: Duration) -> Self {
        Self {
            inner: Arc::new(inner),
            prefixes: Cache::builder().time_to_live(ttl).max_capacity(4096).build(),
            hosts: Cache::builder().time_to_live(ttl).max_capacity(4096).build(),
        }
    }
}

impl<S: NetboxSource> NetboxSource for CachedSource<S> {
    fn prefix_chain<'a>(
        &'a self,
        cidr: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PrefixRecord>>> {
        async move {
            if let Some(hit) = self.prefixes.get(cidr).await {
                return Ok((*hit).clone());
            }
            let fresh = self.inner.prefix_chain(cidr).await?;
            let arc = Arc::new(fresh.clone());
            self.prefixes.insert(cidr.to_owned(), arc).await;
            Ok(fresh)
        }
        .boxed()
    }

    fn host_chain<'a>(
        &'a self,
        ip: IpAddr,
    ) -> BoxFuture<'a, Result<Option<HostRecord>>> {
        async move {
            if let Some(hit) = self.hosts.get(&ip).await {
                return Ok((*hit).clone());
            }
            let fresh = self.inner.host_chain(ip).await?;
            let arc = Arc::new(fresh.clone());
            self.hosts.insert(ip, arc).await;
            Ok(fresh)
        }
        .boxed()
    }
}

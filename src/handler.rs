//! `rwhois::handler` implementations backed by a [`NetboxSource`].

use std::sync::Arc;

use futures::FutureExt;
use futures::future::BoxFuture;

use rwhois::handler::{HandlerFuture, QueryHandler, SchemaProvider, SoaProvider};
use rwhois::query::Query;
use rwhois::wire::response::ResponseWriter;
use rwhois::{Error as RwError, ResponseCode, Result as RwResult};

use crate::netbox::lookup::Target;
use crate::netbox::map::{HOST_CLASS, NETWORK_CLASS, write_host, write_prefix};
use crate::netbox::NetboxSource;

/// Wires `NetBox` lookups into the rwhois query path.
pub struct NetboxQueryHandler<S: NetboxSource> {
    source: Arc<S>,
}

impl<S: NetboxSource> NetboxQueryHandler<S> {
    pub fn new(source: S) -> Self {
        Self {
            source: Arc::new(source),
        }
    }
}

impl<S: NetboxSource> std::fmt::Debug for NetboxQueryHandler<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetboxQueryHandler").finish_non_exhaustive()
    }
}

impl<S: NetboxSource> QueryHandler for NetboxQueryHandler<S> {
    fn handle<'a>(
        &'a self,
        query: &'a Query,
        out: &'a mut ResponseWriter,
    ) -> HandlerFuture<'a> {
        async move {
            let Some(target) = Target::from_query(query) else {
                return Err(RwError::protocol(
                    ResponseCode::INVALID_QUERY_SYNTAX,
                    format!("expected an IP address or CIDR, got {:?}", query.raw),
                ));
            };

            tracing::debug!(?target, raw = %query.raw, "rwhois query");

            match target {
                Target::Network(net) => {
                    let chain = self
                        .source
                        .prefix_chain(&net.to_string())
                        .await
                        .map_err(RwError::from)?;
                    if chain.is_empty() {
                        return Err(RwError::protocol(
                            ResponseCode::NO_OBJECTS_FOUND,
                            format!("no NetBox prefix matches {net}"),
                        ));
                    }
                    let mut first = true;
                    for rec in &chain {
                        if !first {
                            out.blank_line();
                        }
                        first = false;
                        write_prefix(rec, out);
                    }
                    Ok(())
                }
                Target::Address(ip) => {
                    let host = self
                        .source
                        .host_chain(ip)
                        .await
                        .map_err(RwError::from)?;
                    let Some(host) = host else {
                        // Host not found — fall back to a prefix lookup
                        // for the bare IP so a `whois 47.176.208.134`
                        // still returns the covering network.
                        let chain = self
                            .source
                            .prefix_chain(&ip.to_string())
                            .await
                            .map_err(RwError::from)?;
                        if chain.is_empty() {
                            return Err(RwError::protocol(
                                ResponseCode::NO_OBJECTS_FOUND,
                                format!("no NetBox object matches {ip}"),
                            ));
                        }
                        let mut first = true;
                        for rec in &chain {
                            if !first {
                                out.blank_line();
                            }
                            first = false;
                            write_prefix(rec, out);
                        }
                        return Ok(());
                    };
                    write_host(&host, out);
                    Ok(())
                }
            }
        }
        .boxed()
    }
}

/// Minimal `%schema` provider returning a static description of the two
/// classes we expose.
#[derive(Debug, Default)]
pub struct StaticSchemaProvider;

impl SchemaProvider for StaticSchemaProvider {
    fn list<'a>(
        &'a self,
        auth_area: &'a str,
        classes: &'a [String],
        out: &'a mut ResponseWriter,
    ) -> HandlerFuture<'a> {
        async move {
            let _ = auth_area;
            let want = |c: &str| classes.is_empty() || classes.iter().any(|x| x == c);
            if want(NETWORK_CLASS) {
                write_schema_class(out, NETWORK_CLASS, NETWORK_SCHEMA);
            }
            if want(HOST_CLASS) {
                write_schema_class(out, HOST_CLASS, HOST_SCHEMA);
            }
            Ok::<_, RwError>(())
        }
        .boxed()
    }
}

/// Minimal `%soa` provider — returns a static, single-area SOA so clients
/// that probe `-soa` get a sane answer.
#[derive(Debug, Clone)]
pub struct StaticSoaProvider {
    pub auth_area: String,
    pub hostname: String,
}

impl SoaProvider for StaticSoaProvider {
    fn list<'a>(
        &'a self,
        auth_areas: &'a [String],
        out: &'a mut ResponseWriter,
    ) -> HandlerFuture<'a> {
        async move {
            let want = |a: &str| auth_areas.is_empty() || auth_areas.iter().any(|x| x == a);
            if want(&self.auth_area) {
                write_soa(out, &self.auth_area, &self.hostname);
            }
            Ok::<_, RwError>(())
        }
        .boxed()
    }
}

fn write_schema_class(out: &mut ResponseWriter, class: &str, fields: &[&str]) {
    use rwhois::wire::response::Tag;
    out.tagged(Tag::Schema, &format!("class-name:{class}"));
    for f in fields {
        out.tagged(Tag::Schema, &format!("attribute:{f}"));
    }
    out.end_block(Tag::Schema);
}

fn write_soa(out: &mut ResponseWriter, area: &str, hostname: &str) {
    use rwhois::wire::response::Tag;
    out.tagged(Tag::Soa, &format!("Authority-Area:{area}"));
    out.tagged(Tag::Soa, &format!("Primary-Server:{hostname}"));
    out.tagged(Tag::Soa, "Serial-Number:1");
    out.end_block(Tag::Soa);
}

const NETWORK_SCHEMA: &[&str] = &[
    "Auth-Area",
    "ID",
    "Network-Name",
    "IP-Network",
    "Org-Name;I",
    "Street-Address",
    "City",
    "State",
    "Postal-Code",
    "Country-Code",
    "Tech-Contact;I",
    "Admin-Contact;I",
    "Abuse-Contact;I",
    "Updated",
    "Class-Name",
];

const HOST_SCHEMA: &[&str] = &[
    "IP",
    "DNS-Name",
    "Description",
    "Status",
    "Role",
    "Org-Name;I",
    "Updated",
    "Class-Name",
];

// Suppress unused-import warning when only certain paths are exercised.
#[allow(unused)]
fn _phantom(_: BoxFuture<'static, RwResult<()>>) {}

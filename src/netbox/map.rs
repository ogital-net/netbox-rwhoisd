//! Map `NetBox` model objects onto rwhois `class:attr:value` records.
//!
//! Per `CLAUDE.md`, two classes are exposed: `network` and `host`. The
//! attribute order mirrors what real-world rwhois servers (Frontier/ARIN
//! etc.) emit so client tooling stays happy.

use netbox_client::{JsonValue, Site};
use rwhois::wire::response::ResponseWriter;

use super::{HostRecord, PrefixRecord};

/// rwhois class name for a prefix record.
pub const NETWORK_CLASS: &str = "network";
/// rwhois class name for a host (IP address) record.
pub const HOST_CLASS: &str = "host";

/// Append a `network:…` record block to `out` for one [`PrefixRecord`].
pub fn write_prefix(rec: &PrefixRecord, out: &mut ResponseWriter) {
    let p = &rec.prefix;
    let dashed = dashed_cidr(&p.prefix);

    // Auth-Area: the covering aggregate when NetBox knows one; otherwise
    // fall back to the prefix itself.
    let auth_area = rec
        .aggregate
        .as_ref()
        .map_or(p.prefix.as_str(), |a| a.prefix.as_str());
    attr(out, NETWORK_CLASS, "Auth-Area", auth_area);
    attr(out, NETWORK_CLASS, "ID", &format!("NET-{dashed}"));

    let name = if p.description.is_empty() {
        dashed.clone()
    } else {
        p.description.clone()
    };
    attr(out, NETWORK_CLASS, "Network-Name", &name);
    attr(out, NETWORK_CLASS, "IP-Network", &p.prefix);

    if let Some(site) = &rec.site {
        attr(out, NETWORK_CLASS, "Org-Name;I", &site.name);
        write_site_address(site, NETWORK_CLASS, out);
    }

    // UPSTREAM(netbox-client): no `tenancy` / contacts module yet, so
    // Tech-Contact;I / Admin-Contact;I / Abuse-Contact;I cannot be
    // emitted. Add the `tenancy` submodule (ContactAssignment +
    // ContactRole) and the assignments for prefixes/sites will plug in
    // here.

    if let Some(updated) = &p.last_updated {
        attr(
            out,
            NETWORK_CLASS,
            "Updated",
            &format_yyyymmdd(&updated.to_string()),
        );
    }

    attr(out, NETWORK_CLASS, "Class-Name", NETWORK_CLASS);

    write_custom_fields(NETWORK_CLASS, p.custom_fields.as_ref(), out);
}

/// Append a `host:…` record block plus each parent prefix.
pub fn write_host(rec: &HostRecord, out: &mut ResponseWriter) {
    let host_address = rec.ip.address.split('/').next().unwrap_or(&rec.ip.address);
    attr(out, HOST_CLASS, "IP", host_address);

    if let Some(name) = rec.ip.dns_name.as_deref()
        && !name.is_empty()
    {
        attr(out, HOST_CLASS, "DNS-Name", name);
    }
    if !rec.ip.description.is_empty() {
        attr(out, HOST_CLASS, "Description", &rec.ip.description);
    }
    if let Some(status) = rec.ip.status.as_ref().and_then(|s| s.value.as_deref()) {
        attr(out, HOST_CLASS, "Status", status);
    }
    if let Some(role) = rec.ip.role.as_ref().and_then(|s| s.value.as_deref()) {
        attr(out, HOST_CLASS, "Role", role);
    }

    // Inherit org / address from the most-specific parent prefix that has
    // a site attached.
    if let Some(site) = rec.parents.iter().find_map(|p| p.site.as_ref()) {
        attr(out, HOST_CLASS, "Org-Name;I", &site.name);
        write_site_address(site, HOST_CLASS, out);
    }

    if let Some(updated) = &rec.ip.last_updated {
        attr(
            out,
            HOST_CLASS,
            "Updated",
            &format_yyyymmdd(&updated.to_string()),
        );
    }
    attr(out, HOST_CLASS, "Class-Name", HOST_CLASS);

    write_custom_fields(HOST_CLASS, rec.ip.custom_fields.as_ref(), out);

    // Then one `network:…` block per containing prefix, most-specific
    // first (the source layer is responsible for ordering).
    for parent in &rec.parents {
        out.blank_line();
        write_prefix(parent, out);
    }
}

fn attr(out: &mut ResponseWriter, class: &str, key: &str, value: &str) {
    if value.is_empty() {
        return;
    }
    let line = format!("{class}:{key}:{value}");
    out.raw_line(&line);
}

fn write_site_address(site: &Site, class: &str, out: &mut ResponseWriter) {
    // NetBox's Site stores the postal address as a single freeform string.
    // We emit it verbatim under Street-Address. Splitting into
    // Street/City/State/Postal-Code/Country is not possible without a
    // structured schema upstream.
    if !site.physical_address.is_empty() {
        attr(out, class, "Street-Address", &site.physical_address);
    }
}

fn write_custom_fields(class: &str, cf: Option<&JsonValue>, out: &mut ResponseWriter) {
    let Some(JsonValue::Object(map)) = cf else {
        return;
    };
    for (key, value) in map {
        let rendered = render_cf_value(value);
        if rendered.is_empty() {
            continue;
        }
        attr(out, class, key, &rendered);
    }
}

fn render_cf_value(v: &JsonValue) -> String {
    match v {
        JsonValue::Null => String::new(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Number(n) => n.to_string(),
        JsonValue::String(s) => s.clone(),
        // Arrays / objects: best-effort one-line JSON dump. Multi-line
        // values would break rwhois framing.
        other => other.to_string(),
    }
}

/// Format a CIDR like `47.176.208.128/27` as `47-176-208-128-27` for use
/// in a stable rwhois `ID` handle.
fn dashed_cidr(cidr: &str) -> String {
    cidr.replace(['.', '/', ':'], "-")
}

/// Trim a `YYYY-MM-DDTHH:MM:SSZ` timestamp down to `YYYYMMDD`.
fn format_yyyymmdd(rfc3339: &str) -> String {
    let date = rfc3339.split('T').next().unwrap_or(rfc3339);
    date.replace('-', "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashed_cidr_v4() {
        assert_eq!(dashed_cidr("47.176.208.128/27"), "47-176-208-128-27");
    }

    #[test]
    fn dashed_cidr_v6() {
        // `:` and `/` collapse to `-`; `::/` becomes `---`.
        assert_eq!(dashed_cidr("2001:db8::/32"), "2001-db8---32");
    }

    #[test]
    fn yyyymmdd_strips_time_and_dashes() {
        assert_eq!(format_yyyymmdd("2022-02-01T12:34:56Z"), "20220201");
    }
}

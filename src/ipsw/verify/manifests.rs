//! Compare embedded AP, Cryptex and Centauri measurements with the selected build identities.
use super::{FtabDigests, Ipsw, ManifestVerification};
use crate::{
    img4,
    ipsw::{
        MAX_IM4M, component_digest, component_path,
        identity::{FileTypes, component_type, manifest_location},
    },
    wire,
};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, HashMap, HashSet};

impl Ipsw {
    pub(super) fn verify_embedded_manifest(
        &mut self,
        path: &str,
        types: &FileTypes,
        wireless: &HashMap<String, FtabDigests>,
    ) -> Result<ManifestVerification> {
        let bytes = self.read_limited(path, MAX_IM4M, 0)?;
        let ticket = img4::Manifest::parse(&bytes)
            .with_context(|| format!("parsing embedded IM4M {path}"))?;
        ticket.number(b"CHIP")?.context("embedded IM4M has no CHIP")?;
        ticket.number(b"BORD")?.context("embedded IM4M has no BORD")?;
        let digests = ticket.digests()?;
        let mut report = ManifestVerification { path: path.into(), ..Default::default() };
        let mut parts = path.rsplit('/');
        let basename = parts.next().context("invalid IM4M path")?;
        let parent = parts.next().context("invalid IM4M variant")?;
        let centauri = parent == "centauri" && basename.starts_with("centauri.");
        let (variant, prefix) = if centauri {
            (parts.next().context("missing Centauri variant")?, "centauri.")
        } else {
            (parent, "apticket.")
        };
        let mut candidate = false;
        let mut matching_hardware = false;
        let mut mapped = false;
        for (index, value) in self.identity_values() {
            let (declared_variant, class) = if centauri {
                (
                    wire::string(value, &["Info", "Variant"])?,
                    wire::string(value, &["Info", "DeviceClass"])?,
                )
            } else {
                manifest_location(value)?
            };
            if declared_variant != variant
                || !basename
                    .strip_prefix(prefix)
                    .and_then(|name| name.strip_prefix(class))
                    .is_some_and(|suffix| suffix.starts_with('.'))
            {
                continue;
            }
            candidate = true;
            if centauri {
                if !wireless_hardware(&ticket, value)? {
                    continue;
                }
            } else {
                // Build identities require both IDs; generic AP requests may omit them.
                wire::get(value, &["ApChipID"])?;
                wire::get(value, &["ApBoardID"])?;
                if ticket.check_hardware(value).is_err() {
                    continue;
                }
            }
            matching_hardware = true;
            if digests.is_empty() {
                continue;
            }
            // A shared tag matches if any component with that tag has the
            // ticket's digest. Count it once, independent of manifest order.
            let manifest = wire::dictionary_at(value, &["Manifest"])?;
            let matches = if centauri {
                wireless_matches(manifest, wireless, &digests)?
            } else {
                let mut matches = HashMap::new();
                for (name, entry) in manifest {
                    if let Some(tag) =
                        component_type(name, entry, types)?.or_else(|| raw_image_tag(name))
                        && let Some(&actual) = digests.get(&tag)
                        && let Some(expected) = component_digest(entry)?
                    {
                        *matches.entry(tag).or_insert(false) |= actual == expected;
                    }
                }
                matches
            };
            if matches.is_empty() {
                continue;
            }
            mapped = true;
            if matches.values().any(|matched| !matched) {
                continue;
            }
            report.verified_digests = if report.identity_indexes.is_empty() {
                matches.len()
            } else {
                report.verified_digests.min(matches.len())
            };
            report.identity_indexes.push(index);
            for tag in digests.keys() {
                if !matches.contains_key(tag) {
                    report
                        .unmapped_payload_types
                        .push(String::from_utf8_lossy(tag).into_owned());
                }
            }
        }
        if !candidate {
            report.skipped_reason =
                Some("embedded IM4M path does not select a supported identity".into());
        } else {
            ensure!(matching_hardware, "embedded IM4M hardware mismatch: {path}");
            if digests.is_empty() {
                report.skipped_reason = Some("embedded IM4M contains no component digests".into());
            } else if report.identity_indexes.is_empty() {
                // Distinguish an unsupported namespace from a known digest mismatch.
                ensure!(!mapped, "embedded IM4M digest mismatch: {path}");
                report.unmapped_payload_types = digests
                    .keys()
                    .map(|tag| String::from_utf8_lossy(tag).into_owned())
                    .collect();
                report.skipped_reason =
                    Some("embedded IM4M namespace has no mapped manifest digests".into());
            }
        }
        report.unmapped_payload_types.sort_unstable();
        report.unmapped_payload_types.dedup();
        Ok(report)
    }
}

// Raw disk images have no IM4P header. Limit these names to offline ticket
// comparisons and always prefer an explicit manifest or file payload type.
fn raw_image_tag(name: &str) -> Option<[u8; 4]> {
    Some(*match name {
        "BaseSystem" => b"bsys",
        "OS" => b"rosi",
        "Ap,ExclaveOS" => b"exos",
        "Cryptex1,AppOS" => b"caos",
        "Cryptex1,RosettaOS" => b"cros",
        "Cryptex1,SystemOS" => b"csos",
        _ => return None,
    })
}

fn wireless_hardware(ticket: &img4::Manifest<'_>, id: &plist::Value) -> Result<bool> {
    for (field, tag) in [
        ("Wireless1,ChipID", b"CHIP"),
        ("Wireless1,BoardID", b"BORD"),
        ("Wireless1,SecurityDomain", b"SDOM"),
    ] {
        let Some(value) = wire::optional(id, &[field])? else {
            return Ok(false);
        };
        if ticket.number(tag)? != Some(wire::number(value)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

// Require agreement between the selected identity, the FTAB row carrying
// this exact tag and the ticket's measurement.
fn wireless_matches(
    manifest: &plist::Dictionary,
    wireless: &HashMap<String, FtabDigests>,
    digests: &BTreeMap<[u8; 4], &[u8]>,
) -> Result<HashMap<[u8; 4], bool>> {
    let mut expected = HashMap::<_, HashSet<_>>::new();
    for (name, entry) in manifest {
        if name.starts_with("Wireless1,")
            && let Some(path) = component_path(entry)?
            && let Some(digest) = component_digest(entry)?
        {
            expected.entry(path).or_default().insert(digest);
        }
    }
    let mut matches = HashMap::new();
    for (file, allowed) in expected {
        let Some(rows) = wireless.get(file) else {
            continue;
        };
        for (tag, measured) in rows {
            if let Some(&actual) = digests.get(tag) {
                *matches.entry(*tag).or_insert(false) |=
                    measured.as_ref() == actual && allowed.contains(actual);
            }
        }
    }
    Ok(matches)
}

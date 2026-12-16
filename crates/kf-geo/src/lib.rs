use kf_core::PassiveSignals;
use maxminddb::geoip2;
use std::net::IpAddr;
use std::path::Path;
use thiserror::Error;
use tracing::info;

#[derive(Debug, Error)]
pub enum GeoError {
    #[error("failed to open MaxMind MMDB at {path}: {source}")]
    Open {
        path: String,
        #[source]
        source: maxminddb::MaxMindDBError,
    },
}

/// Offline MaxMind GeoLite2 City + ASN reader for enriching `PassiveSignals`
/// on direct-TLS or non-Cloudflare deployments (and filling ASN on Cloudflare Free plans).
pub struct GeoLookup {
    city_db: Option<maxminddb::Reader<Vec<u8>>>,
    asn_db: Option<maxminddb::Reader<Vec<u8>>>,
}

impl GeoLookup {
    pub fn empty() -> Self {
        Self {
            city_db: None,
            asn_db: None,
        }
    }

    pub fn from_paths(city_path: Option<&str>, asn_path: Option<&str>) -> Result<Self, GeoError> {
        let city_db = match city_path.filter(|s| !s.trim().is_empty()) {
            Some(p) => {
                let reader = maxminddb::Reader::open_readfile(Path::new(p)).map_err(|e| {
                    GeoError::Open {
                        path: p.to_string(),
                        source: e,
                    }
                })?;
                info!(path = p, "loaded GeoLite2 City MMDB");
                Some(reader)
            }
            None => None,
        };

        let asn_db = match asn_path.filter(|s| !s.trim().is_empty()) {
            Some(p) => {
                let reader = maxminddb::Reader::open_readfile(Path::new(p)).map_err(|e| {
                    GeoError::Open {
                        path: p.to_string(),
                        source: e,
                    }
                })?;
                info!(path = p, "loaded GeoLite2 ASN MMDB");
                Some(reader)
            }
            None => None,
        };

        Ok(Self { city_db, asn_db })
    }

    /// Construct from in-memory MMDB byte buffers (useful for testing or embedded DBs).
    pub fn from_buffers(
        city_bytes: Option<Vec<u8>>,
        asn_bytes: Option<Vec<u8>>,
    ) -> Result<Self, maxminddb::MaxMindDBError> {
        let city_db = match city_bytes {
            Some(b) => Some(maxminddb::Reader::from_source(b)?),
            None => None,
        };
        let asn_db = match asn_bytes {
            Some(b) => Some(maxminddb::Reader::from_source(b)?),
            None => None,
        };
        Ok(Self { city_db, asn_db })
    }

    pub fn is_enabled(&self) -> bool {
        self.city_db.is_some() || self.asn_db.is_some()
    }

    /// Fill missing `country`, `city`, `lat`, `lon`, and `asn` fields on `PassiveSignals`
    /// using `passive.ip`. Existing upstream/Cloudflare header values are preserved.
    pub fn enrich(&self, passive: &mut PassiveSignals) {
        if !self.is_enabled() {
            return;
        }
        let Some(ip_str) = passive.ip.as_deref() else {
            return;
        };
        let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
            return;
        };
        if is_private_or_loopback(ip) {
            return;
        }

        if let Some(db) = &self.city_db
            && (passive.country.is_none()
                || passive.city.is_none()
                || passive.lat.is_none()
                || passive.lon.is_none())
            && let Ok(city_rec) = db.lookup::<geoip2::City<'_>>(ip)
        {
            if passive.country.is_none()
                && let Some(iso) = city_rec.country.and_then(|c| c.iso_code)
            {
                passive.country = Some(iso.to_string());
            }
            if passive.city.is_none()
                && let Some(name) = city_rec
                    .city
                    .and_then(|c| c.names)
                    .and_then(|mut m| m.remove("en"))
            {
                passive.city = Some(name.to_string());
            }
            if let Some(loc) = city_rec.location {
                if passive.lat.is_none() {
                    passive.lat = loc.latitude;
                }
                if passive.lon.is_none() {
                    passive.lon = loc.longitude;
                }
            }
        }

        if let Some(db) = &self.asn_db
            && passive.asn.is_none()
            && let Ok(asn_rec) = db.lookup::<geoip2::Asn<'_>>(ip)
            && let Some(num) = asn_rec.autonomous_system_number
        {
            passive.asn = Some(format!("AS{num}"));
        }
    }
}

fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal, spec-compliant MaxMind DB v2.0 (IPv4-only, 24-bit records, 1-node tree)
    /// that maps every IPv4 address to `data_payload`.
    fn build_single_record_mmdb(data_payload: &[u8]) -> Vec<u8> {
        // Tree: 1 node of 24-bit left + 24-bit right (6 bytes total).
        // Data pointer value = node_count (1) + 16 + data_offset (0) = 17 (0x000011).
        let mut out = Vec::new();
        out.extend_from_slice(&[0x00, 0x00, 0x11, 0x00, 0x00, 0x11]);
        // 16-byte zero separator between search tree and data section
        out.extend_from_slice(&[0u8; 16]);
        // Data section
        out.extend_from_slice(data_payload);
        // Metadata marker
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        // Metadata map (9 entries) matching MaxMind DB v2.0 spec:
        out.push(0xe0 | 9);
        encode_utf8(&mut out, "node_count");
        encode_u32(&mut out, 1);
        encode_utf8(&mut out, "record_size");
        encode_u16(&mut out, 24);
        encode_utf8(&mut out, "ip_version");
        encode_u16(&mut out, 4);
        encode_utf8(&mut out, "database_type");
        encode_utf8(&mut out, "TestDB");
        encode_utf8(&mut out, "binary_format_major_version");
        encode_u16(&mut out, 2);
        encode_utf8(&mut out, "binary_format_minor_version");
        encode_u16(&mut out, 0);
        encode_utf8(&mut out, "build_epoch");
        out.push(0x01); // extended type 9 (uint64) -> type_byte=0x00|len, ext_type=9-7=2
        out.push(0x02);
        out.push(0x01); // value 1
        encode_utf8(&mut out, "languages");
        out.push(0x01); // array of 1: ext type 11 -> ext_byte = 11-7 = 4
        out.push(0x04);
        encode_utf8(&mut out, "en");
        encode_utf8(&mut out, "description");
        out.push(0xe0 | 1);
        encode_utf8(&mut out, "en");
        encode_utf8(&mut out, "Synthetic test DB");
        out
    }

    fn encode_utf8(out: &mut Vec<u8>, s: &str) {
        assert!(s.len() < 29);
        out.push(0x40 | (s.len() as u8));
        out.extend_from_slice(s.as_bytes());
    }

    fn encode_u16(out: &mut Vec<u8>, v: u16) {
        if v == 0 {
            out.push(0xa0);
        } else if v <= 0xff {
            out.push(0xa1);
            out.push(v as u8);
        } else {
            out.push(0xa2);
            out.extend_from_slice(&v.to_be_bytes());
        }
    }

    fn encode_u32(out: &mut Vec<u8>, v: u32) {
        let bytes = v.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(4);
        let len = 4 - first_nz;
        out.push(0xc0 | (len as u8));
        out.extend_from_slice(&bytes[first_nz..]);
    }

    fn encode_f64(out: &mut Vec<u8>, v: f64) {
        out.push(0x68); // type 3 (double), size 8
        out.extend_from_slice(&v.to_be_bytes());
    }

    #[test]
    fn enriches_city_coordinates_and_asn_without_overwriting_existing_headers() {
        // City payload: {"country":{"iso_code":"JP"},"city":{"names":{"en":"Tokyo"}},"location":{"latitude":35.6762,"longitude":139.6503}}
        let mut city_data = Vec::new();
        city_data.push(0xe0 | 3);
        encode_utf8(&mut city_data, "country");
        city_data.push(0xe0 | 1);
        encode_utf8(&mut city_data, "iso_code");
        encode_utf8(&mut city_data, "JP");

        encode_utf8(&mut city_data, "city");
        city_data.push(0xe0 | 1);
        encode_utf8(&mut city_data, "names");
        city_data.push(0xe0 | 1);
        encode_utf8(&mut city_data, "en");
        encode_utf8(&mut city_data, "Tokyo");

        encode_utf8(&mut city_data, "location");
        city_data.push(0xe0 | 2);
        encode_utf8(&mut city_data, "latitude");
        encode_f64(&mut city_data, 35.6762);
        encode_utf8(&mut city_data, "longitude");
        encode_f64(&mut city_data, 139.6503);

        // ASN payload: {"autonomous_system_number":2516}
        let mut asn_data = Vec::new();
        asn_data.push(0xe0 | 1);
        encode_utf8(&mut asn_data, "autonomous_system_number");
        encode_u32(&mut asn_data, 2516);

        let geo = GeoLookup::from_buffers(
            Some(build_single_record_mmdb(&city_data)),
            Some(build_single_record_mmdb(&asn_data)),
        )
        .expect("parse synthetic MMDB");

        // 1. Direct-TLS public IP with empty headers gets full enrichment
        let mut passive = PassiveSignals {
            ip: Some("203.0.113.10".into()),
            ..PassiveSignals::default()
        };
        geo.enrich(&mut passive);
        assert_eq!(passive.country.as_deref(), Some("JP"));
        assert_eq!(passive.city.as_deref(), Some("Tokyo"));
        assert!((passive.lat.unwrap() - 35.6762).abs() < 1e-4);
        assert!((passive.lon.unwrap() - 139.6503).abs() < 1e-4);
        assert_eq!(passive.asn.as_deref(), Some("AS2516"));

        // 2. Existing Cloudflare header (e.g. country="US") is preserved while missing ASN is filled
        let mut cf_passive = PassiveSignals {
            ip: Some("203.0.113.10".into()),
            country: Some("US".into()),
            ..PassiveSignals::default()
        };
        geo.enrich(&mut cf_passive);
        assert_eq!(cf_passive.country.as_deref(), Some("US"));
        assert_eq!(cf_passive.asn.as_deref(), Some("AS2516"));

        // 3. Private/loopback IP is ignored
        let mut lan = PassiveSignals {
            ip: Some("127.0.0.1".into()),
            ..PassiveSignals::default()
        };
        geo.enrich(&mut lan);
        assert!(lan.country.is_none());
        assert!(lan.asn.is_none());
    }
}

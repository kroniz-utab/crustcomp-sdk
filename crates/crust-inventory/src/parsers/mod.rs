use std::fs;
use std::path::Path;

use quick_xml::Reader;
use quick_xml::events::Event;

use crate::error::InventoryError;
use crate::model::InventorySnapshot;
use crate::parsers::xml_util::format_system_time_iso;
use crate::response::ResponseInventorySnapshot;

mod response_xml;
mod sc3ml;
mod seed;
mod stationxml;
mod xml_util;

/// Supported native seismic Inventory file formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InventoryFormat {
    /// FDSN StationXML (`<FDSNStationXML>`).
    StationXml,
    /// SeisComP XML (`<seiscomp>` / `<Inventory>`).
    Sc3ml,
    /// SEED v2.x Dataless SEED logical volume.
    DatalessSeed,
}

impl InventoryFormat {
    /// Human-readable format name used in diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StationXml => "StationXML",
            Self::Sc3ml => "SC3ML",
            Self::DatalessSeed => "Dataless SEED",
        }
    }
}

/// Auto-detect Inventory format from file contents and optional file extension hint.
pub fn detect_format(path: Option<&Path>, bytes: &[u8]) -> Result<InventoryFormat, InventoryError> {
    let display_path = path.unwrap_or_else(|| Path::new("<memory>"));

    match xml_root_name(bytes).as_deref() {
        Some("FDSNStationXML") => return Ok(InventoryFormat::StationXml),
        Some("seiscomp" | "Inventory") => return Ok(InventoryFormat::Sc3ml),
        _ => {}
    }

    if seed::looks_like_seed_volume(bytes) {
        return Ok(InventoryFormat::DatalessSeed);
    }

    if let Some(ext) = path.and_then(|p| p.extension()).and_then(|e| e.to_str()) {
        match ext.to_ascii_lowercase().as_str() {
            "sc3ml" => return Ok(InventoryFormat::Sc3ml),
            "dataless" | "seed" | "dlsv" => return Ok(InventoryFormat::DatalessSeed),
            _ => {}
        }
    }

    Err(InventoryError::UnknownFormat {
        path: display_path.to_path_buf(),
        reason: "expected FDSN StationXML (<FDSNStationXML>), SeisComP SC3ML (<seiscomp>), or Dataless SEED volume".to_string(),
    })
}

/// Local name of the first start element, skipping BOM, prolog, comments, PIs and DOCTYPE.
fn xml_root_name(bytes: &[u8]) -> Option<String> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if bytes.trim_ascii_start().first() != Some(&b'<') {
        return None;
    }
    let mut reader = Reader::from_reader(bytes);
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf).ok()? {
            Event::Start(e) | Event::Empty(e) => {
                return Some(e.local_name().as_ref().to_string());
            }
            Event::Eof => return None,
            _ => buf.clear(),
        }
    }
}

/// Decode XML bytes as UTF-8, naming the declared (or invalid) encoding when that is impossible.
fn xml_text<'a>(
    format: InventoryFormat,
    bytes: &'a [u8],
    path: &Path,
) -> Result<&'a str, InventoryError> {
    let declared = Reader::from_reader(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes))
        .read_event_into(&mut Vec::new())
        .ok()
        .and_then(|ev| match ev {
            Event::Decl(d) => d.encoding()?.ok().map(|e| e.into_owned()),
            _ => None,
        });
    // Pure ASCII is byte-identical in every ASCII-compatible encoding, so only reject real transcoding needs.
    let non_utf8 = declared.filter(|e| {
        !bytes.is_ascii()
            && !["utf-8", "utf8", "us-ascii", "ascii"].contains(&e.to_ascii_lowercase().as_str())
    });
    let failure = match (non_utf8, std::str::from_utf8(bytes)) {
        (Some(name), _) => name,
        (None, Ok(text)) => return Ok(text),
        (None, Err(err)) => format!("(invalid UTF-8 at byte {})", err.valid_up_to()),
    };
    Err(InventoryError::Parse {
        format: format.as_str(),
        path: path.to_path_buf(),
        reason: format!("unsupported encoding {failure}; convert the file to UTF-8"),
    })
}

/// Parse an Inventory payload from raw bytes, auto-detecting the native format.
pub fn parse_inventory_bytes(
    path: Option<&Path>,
    bytes: &[u8],
) -> Result<InventorySnapshot, InventoryError> {
    let display_path = path.unwrap_or_else(|| Path::new("<memory>"));
    let format = detect_format(path, bytes)?;
    match format {
        InventoryFormat::StationXml => {
            let text = xml_text(format, bytes, display_path)?;
            stationxml::parse_stationxml(text, display_path)
        }
        InventoryFormat::Sc3ml => {
            let text = xml_text(format, bytes, display_path)?;
            sc3ml::parse_sc3ml(text, display_path)
        }
        InventoryFormat::DatalessSeed => seed::parse_dataless_seed(bytes, display_path),
    }
}

/// Read and parse an Inventory file from disk, auto-detecting its native format.
pub fn parse_inventory_file(path: &Path) -> Result<InventorySnapshot, InventoryError> {
    let bytes = fs::read(path).map_err(|source| InventoryError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_inventory_bytes(Some(path), &bytes)
}

fn parse_response_inventory_bytes_with_updated(
    path: Option<&Path>,
    bytes: &[u8],
    updated: Option<&str>,
) -> Result<ResponseInventorySnapshot, InventoryError> {
    let display_path = path.unwrap_or_else(|| Path::new("<memory>"));
    let format = detect_format(path, bytes)?;
    match format {
        InventoryFormat::StationXml => {
            let text = xml_text(format, bytes, display_path)?;
            stationxml::parse_stationxml_responses(text, display_path, updated)
        }
        InventoryFormat::Sc3ml => {
            let text = xml_text(format, bytes, display_path)?;
            sc3ml::parse_sc3ml_responses(text, display_path, updated)
        }
        InventoryFormat::DatalessSeed => {
            seed::parse_dataless_seed_responses(bytes, display_path, updated)
        }
    }
}

/// Parse full metadata and response cascades from raw bytes, auto-detecting the native format.
pub fn parse_response_inventory_bytes(
    path: Option<&Path>,
    bytes: &[u8],
) -> Result<ResponseInventorySnapshot, InventoryError> {
    parse_response_inventory_bytes_with_updated(path, bytes, None)
}

/// Read and parse full metadata and response cascades from disk, auto-detecting its native format.
pub fn parse_response_inventory_file(
    path: &Path,
) -> Result<ResponseInventorySnapshot, InventoryError> {
    let bytes = fs::read(path).map_err(|source| InventoryError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let updated = fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(format_system_time_iso);
    parse_response_inventory_bytes_with_updated(Some(path), &bytes, updated.as_deref())
}

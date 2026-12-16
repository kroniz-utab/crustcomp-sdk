use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use crate::error::InventoryError;
use crate::model::{Channel, InventorySnapshot, Network, Station};
use crate::parsers::response_xml::{
    cf_transfer_function_type, fir_symmetry_name, pz_transfer_function_type,
    render_channel_response_xml,
};
use crate::parsers::xml_util::{derive_channel_source_id, normalize_seed_timestamp};
use crate::response::{
    ChannelResponse, CommentEntry, ComplexNumber, DecimationStage, EquipmentEntry,
    InstrumentPolynomial, InstrumentSensitivity, ResponseChannel, ResponseFilter,
    ResponseInventorySnapshot, ResponseListElement, ResponseNetwork, ResponsePoolBuilder,
    ResponseStage, ResponseStation, RestrictedStatus,
};

const FORMAT: &str = "Dataless SEED";

/// Quickly sniff whether a buffer begins with a SEED Volume Index Control Record (`000001V ` + `010`).
pub(crate) fn looks_like_seed_volume(bytes: &[u8]) -> bool {
    if bytes.len() < 15 {
        return false;
    }
    let header = &bytes[..8];
    header[..6].iter().all(u8::is_ascii_digit)
        && matches!(header[6], b'V' | b'A' | b'S' | b'T')
        && matches!(header[7], b' ' | b'*')
        && &bytes[8..11] == b"010"
}

pub(crate) fn parse_dataless_seed(
    bytes: &[u8],
    path: &Path,
) -> Result<InventorySnapshot, InventoryError> {
    if bytes.len() < 20 || !looks_like_seed_volume(bytes) {
        return Err(InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: "missing SEED Volume Identifier record (000001V / Blockette 010)".to_string(),
        });
    }

    let record_len = parse_logical_record_length(bytes, path)?;
    let records = split_control_records(bytes, record_len, path)?;
    let blockettes = extract_blockettes(&records, path)?;

    let mut abbreviations: HashMap<u32, String> = HashMap::new();
    let mut units: HashMap<u32, String> = HashMap::new();
    let mut stations: Vec<Station> = Vec::new();
    let mut current_station: Option<Station> = None;
    let mut current_channel_stage0: Option<(usize, u32)> = None;

    for (kind, payload) in blockettes {
        match kind.as_str() {
            "033" => {
                if let Some((code, desc)) = parse_b033(&payload) {
                    abbreviations.insert(code, desc);
                }
            }
            "034" => {
                if let Some((code, unit_name)) = parse_b034(&payload) {
                    units.insert(code, unit_name);
                }
            }
            "050" => {
                if let Some(sta) = current_station.take() {
                    stations.push(sta);
                }
                current_channel_stage0 = None;
                let sta = parse_b050(&payload, path)?;
                current_station = Some(sta);
            }
            "052" => {
                let sta = current_station
                    .as_mut()
                    .ok_or_else(|| InventoryError::Parse {
                        format: FORMAT,
                        path: path.to_path_buf(),
                        reason:
                            "Blockette 052 (Channel) encountered before Blockette 050 (Station)"
                                .to_string(),
                    })?;
                let ch = parse_b052(&payload, &abbreviations, &units, path)?;
                sta.channels.push(ch);
                current_channel_stage0 = Some((sta.channels.len() - 1, u32::MAX));
            }
            "058" => {
                if let (Some(sta), Some((ch_idx, prev_stage))) =
                    (current_station.as_mut(), current_channel_stage0.as_mut())
                {
                    let (stage, gain) = parse_b058(&payload, path)?;
                    if stage == 0
                        || *prev_stage == u32::MAX
                        || (stage < *prev_stage && *prev_stage != 0)
                    {
                        if let Some(ch) = sta.channels.get_mut(*ch_idx) {
                            ch.stage_gain = gain;
                        }
                        *prev_stage = stage;
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(sta) = current_station.take() {
        stations.push(sta);
    }

    let mut snapshot = InventorySnapshot::empty("files");
    for sta in stations {
        if let Some(net) = snapshot.networks.iter_mut().find(|n| n.code == sta.network) {
            net.stations.push(sta);
        } else {
            snapshot.networks.push(Network {
                code: sta.network.clone(),
                description: None,
                start: None,
                end: None,
                stations: vec![sta],
            });
        }
    }

    Ok(snapshot)
}

fn parse_logical_record_length(bytes: &[u8], path: &Path) -> Result<usize, InventoryError> {
    let exp_str = std::str::from_utf8(bytes.get(19..21).unwrap_or(b"")).map_err(|err| {
        InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: format!("invalid Blockette 010 record length exponent: {err}"),
        }
    })?;
    let exp: u32 = exp_str
        .trim()
        .parse()
        .map_err(|err| InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: format!("invalid Blockette 010 record length exponent '{exp_str}': {err}"),
        })?;
    if !(8..=16).contains(&exp) {
        return Err(InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: format!(
                "unsupported SEED logical record length exponent {exp} (expected 8..=16)"
            ),
        });
    }
    Ok(1usize << exp)
}

struct ControlRecord<'a> {
    rec_type: u8,
    cont: bool,
    payload: &'a [u8],
}

fn split_control_records<'a>(
    bytes: &'a [u8],
    record_len: usize,
    path: &Path,
) -> Result<Vec<ControlRecord<'a>>, InventoryError> {
    if !bytes.len().is_multiple_of(record_len) {
        return Err(InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: format!(
                "SEED volume length {} is not a multiple of logical record size {record_len}",
                bytes.len()
            ),
        });
    }

    let mut records = Vec::with_capacity(bytes.len() / record_len);
    for (idx, chunk) in bytes.chunks_exact(record_len).enumerate() {
        let seq_ok = chunk[..6].iter().all(u8::is_ascii_digit);
        let rec_type = chunk[6];
        let cont_byte = chunk[7];
        if !seq_ok
            || !matches!(rec_type, b'V' | b'A' | b'S' | b'T')
            || !matches!(cont_byte, b' ' | b'*')
        {
            return Err(InventoryError::Parse {
                format: FORMAT,
                path: path.to_path_buf(),
                reason: format!("invalid SEED control record header at record {}", idx + 1),
            });
        }
        records.push(ControlRecord {
            rec_type,
            cont: cont_byte == b'*',
            payload: &chunk[8..],
        });
    }
    Ok(records)
}

fn extract_blockettes(
    records: &[ControlRecord<'_>],
    path: &Path,
) -> Result<Vec<(String, Vec<u8>)>, InventoryError> {
    // Group contiguous records of the same control type; continuation records extend the stream.
    let mut streams: Vec<Vec<u8>> = Vec::new();
    let mut prev_type: Option<u8> = None;

    for rec in records {
        if rec.cont {
            match streams.last_mut() {
                Some(last) if prev_type == Some(rec.rec_type) => {
                    last.extend_from_slice(rec.payload);
                    continue;
                }
                _ => {
                    return Err(InventoryError::Parse {
                        format: FORMAT,
                        path: path.to_path_buf(),
                        reason: "orphaned SEED continuation record ('*')".to_string(),
                    });
                }
            }
        }
        streams.push(rec.payload.to_vec());
        prev_type = Some(rec.rec_type);
    }

    let mut blockettes = Vec::new();
    for stream in streams {
        let mut cursor = 0usize;
        while cursor < stream.len() {
            // Trailing spaces pad the remainder of a fixed-length SEED control record.
            if stream[cursor..].iter().all(|b| *b == b' ' || *b == b'\0') {
                break;
            }
            if stream[cursor] == b' ' {
                cursor += 1;
                continue;
            }
            if cursor + 7 > stream.len() {
                return Err(InventoryError::Parse {
                    format: FORMAT,
                    path: path.to_path_buf(),
                    reason: "truncated SEED blockette header".to_string(),
                });
            }
            let kind = std::str::from_utf8(&stream[cursor..cursor + 3])
                .map_err(|err| InventoryError::Parse {
                    format: FORMAT,
                    path: path.to_path_buf(),
                    reason: format!("non-ASCII blockette type: {err}"),
                })?
                .to_string();
            let len_str = std::str::from_utf8(&stream[cursor + 3..cursor + 7]).map_err(|err| {
                InventoryError::Parse {
                    format: FORMAT,
                    path: path.to_path_buf(),
                    reason: format!("non-ASCII blockette length: {err}"),
                }
            })?;
            let total_len: usize = len_str
                .trim()
                .parse()
                .map_err(|err| InventoryError::Parse {
                    format: FORMAT,
                    path: path.to_path_buf(),
                    reason: format!("invalid blockette {kind} length '{len_str}': {err}"),
                })?;
            if total_len < 7 || cursor + total_len > stream.len() {
                return Err(InventoryError::Parse {
                    format: FORMAT,
                    path: path.to_path_buf(),
                    reason: format!("blockette {kind} length {total_len} out of bounds"),
                });
            }
            blockettes.push((kind, stream[cursor..cursor + total_len].to_vec()));
            cursor += total_len;
        }
    }

    Ok(blockettes)
}

fn slice_str<'a>(
    buf: &'a [u8],
    range: std::ops::Range<usize>,
    label: &str,
    path: &Path,
) -> Result<&'a str, InventoryError> {
    let bytes = buf.get(range).ok_or_else(|| InventoryError::Parse {
        format: FORMAT,
        path: path.to_path_buf(),
        reason: format!("truncated field '{label}' in SEED blockette"),
    })?;
    std::str::from_utf8(bytes).map_err(|err| InventoryError::Parse {
        format: FORMAT,
        path: path.to_path_buf(),
        reason: format!("invalid UTF-8/ASCII in SEED field '{label}': {err}"),
    })
}

fn parse_seed_f64(
    buf: &[u8],
    range: std::ops::Range<usize>,
    label: &str,
    path: &Path,
) -> Result<f64, InventoryError> {
    let raw = slice_str(buf, range, label, path)?;
    let val = raw
        .trim()
        .parse::<f64>()
        .map_err(|err| InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: format!("invalid float in SEED field '{label}' ('{raw}'): {err}"),
        })?;
    if !val.is_finite() {
        return Err(InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: format!("non-finite float in SEED field '{label}' ('{raw}')"),
        });
    }
    Ok(val)
}

fn read_tilde_field<'a>(
    buf: &'a [u8],
    cursor: &mut usize,
    label: &str,
    path: &Path,
) -> Result<&'a str, InventoryError> {
    let rest = buf.get(*cursor..).ok_or_else(|| InventoryError::Parse {
        format: FORMAT,
        path: path.to_path_buf(),
        reason: format!("unexpected end of SEED blockette reading '{label}'"),
    })?;
    let rel_end = rest
        .iter()
        .position(|b| *b == b'~')
        .ok_or_else(|| InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: format!("missing '~' terminator for SEED field '{label}'"),
        })?;
    let field = std::str::from_utf8(&rest[..rel_end]).map_err(|err| InventoryError::Parse {
        format: FORMAT,
        path: path.to_path_buf(),
        reason: format!("invalid text in SEED field '{label}': {err}"),
    })?;
    *cursor += rel_end + 1;
    Ok(field)
}

fn parse_b033(payload: &[u8]) -> Option<(u32, String)> {
    let code = std::str::from_utf8(payload.get(7..10)?)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()?;
    let rest = payload.get(10..)?;
    let end = rest.iter().position(|b| *b == b'~')?;
    let desc = std::str::from_utf8(&rest[..end]).ok()?.trim().to_string();
    Some((code, desc))
}

fn parse_b034(payload: &[u8]) -> Option<(u32, String)> {
    let code = std::str::from_utf8(payload.get(7..10)?)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()?;
    let rest = payload.get(10..)?;
    let end = rest.iter().position(|b| *b == b'~')?;
    let unit = std::str::from_utf8(&rest[..end]).ok()?.trim().to_string();
    Some((code, unit))
}

fn parse_b050(payload: &[u8], path: &Path) -> Result<Station, InventoryError> {
    let code = slice_str(payload, 7..12, "050.station", path)?
        .trim()
        .to_string();
    let latitude = parse_seed_f64(payload, 12..22, "050.latitude", path)?;
    let longitude = parse_seed_f64(payload, 22..33, "050.longitude", path)?;
    let elevation = parse_seed_f64(payload, 33..40, "050.elevation", path)?;
    // Skip 40..44 (channel count) and 44..47 (comment count)
    let mut cursor = 47usize;
    let site_name = read_tilde_field(payload, &mut cursor, "050.site_name", path)?
        .trim()
        .to_string();
    // Network id lookup (3) + 32-bit word order (4) + 16-bit word order (2) = 9 bytes
    cursor += 9;
    let start = super::xml_util::normalize_seed_timestamp(
        read_tilde_field(payload, &mut cursor, "050.start", path)?,
        false,
    );
    let end = super::xml_util::normalize_seed_timestamp(
        read_tilde_field(payload, &mut cursor, "050.end", path)?,
        true,
    );
    // Update flag (1 byte)
    cursor += 1;
    let network = if payload.len() >= cursor + 2 {
        let net = slice_str(payload, cursor..cursor + 2, "050.network", path)?
            .trim()
            .to_string();
        // Blank 050.network maps to "XX" in both tiers (valid FDSN sourceIDs, same key).
        if net.is_empty() {
            "XX".to_string()
        } else {
            net
        }
    } else {
        "XX".to_string()
    };

    Ok(Station {
        network,
        code,
        latitude,
        longitude,
        elevation,
        site_name,
        start,
        end,
        channels: Vec::new(),
    })
}

fn parse_b052(
    payload: &[u8],
    abbreviations: &HashMap<u32, String>,
    units: &HashMap<u32, String>,
    path: &Path,
) -> Result<Channel, InventoryError> {
    let location = slice_str(payload, 7..9, "052.location", path)?
        .trim()
        .to_string();
    let code = slice_str(payload, 9..12, "052.channel", path)?
        .trim()
        .to_string();
    // Skip 12..16 subchannel identifier
    let inst_code = slice_str(payload, 16..19, "052.instrument", path)?
        .trim()
        .parse::<u32>()
        .unwrap_or(0);
    let mut cursor = 19usize;
    let _comment = read_tilde_field(payload, &mut cursor, "052.comment", path)?;

    let signal_unit_code = slice_str(payload, cursor..cursor + 3, "052.signal_unit", path)?
        .trim()
        .parse::<u32>()
        .unwrap_or(0);
    cursor += 3;
    // Calibration input unit (3)
    cursor += 3;

    let latitude = parse_seed_f64(payload, cursor..cursor + 10, "052.latitude", path)?;
    cursor += 10;
    let longitude = parse_seed_f64(payload, cursor..cursor + 11, "052.longitude", path)?;
    cursor += 11;
    let elevation = parse_seed_f64(payload, cursor..cursor + 7, "052.elevation", path)?;
    cursor += 7;
    let depth = parse_seed_f64(payload, cursor..cursor + 5, "052.depth", path)?;
    cursor += 5;
    let azimuth = parse_seed_f64(payload, cursor..cursor + 5, "052.azimuth", path)?;
    cursor += 5;
    let dip = parse_seed_f64(payload, cursor..cursor + 5, "052.dip", path)?;
    cursor += 5;
    // Data format (4) + data record length (2)
    cursor += 6;
    let sample_rate = parse_seed_f64(payload, cursor..cursor + 10, "052.sample_rate", path)?;
    cursor += 10;
    // Max clock drift (10) + number of comments (4)
    cursor += 14;
    let _flags = read_tilde_field(payload, &mut cursor, "052.flags", path)?;
    let start = super::xml_util::normalize_seed_timestamp(
        read_tilde_field(payload, &mut cursor, "052.start", path)?,
        false,
    );
    let end = super::xml_util::normalize_seed_timestamp(
        read_tilde_field(payload, &mut cursor, "052.end", path)?,
        true,
    );

    let sensor_description = abbreviations.get(&inst_code).cloned().unwrap_or_default();
    let gain_units = units.get(&signal_unit_code).cloned().unwrap_or_default();

    Ok(Channel {
        location,
        code,
        latitude,
        longitude,
        elevation,
        depth,
        azimuth,
        dip,
        sample_rate,
        sensor_description,
        stage_gain: 0.0,
        gain_units,
        start,
        end,
    })
}

fn parse_b058(payload: &[u8], path: &Path) -> Result<(u32, f64), InventoryError> {
    let stage = slice_str(payload, 7..9, "058.stage", path)?
        .trim()
        .parse::<u32>()
        .map_err(|err| InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: format!("invalid Blockette 058 stage number: {err}"),
        })?;
    let gain = parse_seed_f64(payload, 9..21, "058.gain", path)?;
    Ok((stage, gain))
}

fn parse_seed_u32(
    buf: &[u8],
    range: std::ops::Range<usize>,
    label: &str,
    path: &Path,
) -> Result<u32, InventoryError> {
    let raw = slice_str(buf, range, label, path)?;
    raw.trim()
        .parse::<u32>()
        .map_err(|err| InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: format!("invalid unsigned int in SEED field '{label}' ('{raw}'): {err}"),
        })
}

fn parse_seed_i32(
    buf: &[u8],
    range: std::ops::Range<usize>,
    label: &str,
    path: &Path,
) -> Result<i32, InventoryError> {
    let raw = slice_str(buf, range, label, path)?;
    raw.trim()
        .parse::<i32>()
        .map_err(|err| InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: format!("invalid signed int in SEED field '{label}' ('{raw}'): {err}"),
        })
}

#[derive(Clone)]
struct SeedPzData {
    transfer_type: String,
    in_unit: u32,
    out_unit: u32,
    a0: f64,
    norm_freq: f64,
    zeros: Vec<ComplexNumber>,
    poles: Vec<ComplexNumber>,
}

#[derive(Clone)]
struct SeedCoeffData {
    transfer_type: String,
    in_unit: u32,
    out_unit: u32,
    numerators: Vec<f64>,
    denominators: Vec<f64>,
}

#[derive(Clone)]
struct SeedRlistData {
    in_unit: u32,
    out_unit: u32,
    elements: Vec<ResponseListElement>,
}

#[derive(Clone)]
struct SeedFirData {
    symmetry: String,
    in_unit: u32,
    out_unit: u32,
    coeffs: Vec<f64>,
}

#[derive(Clone)]
struct SeedPolyData {
    in_unit: u32,
    out_unit: u32,
    approx_type: String,
    freq_lower: f64,
    freq_upper: f64,
    approx_lower: f64,
    approx_upper: f64,
    max_error: f64,
    coeffs: Vec<f64>,
}

#[derive(Clone)]
enum SeedDictEntry {
    Pz(SeedPzData),
    Coeff(SeedCoeffData),
    Rlist(SeedRlistData),
    Fir(SeedFirData),
    Poly(SeedPolyData),
    Decim(DecimationStage),
    Gain(f64, f64),
}

#[derive(Default)]
struct SeedStageData {
    pz: Option<SeedPzData>,
    coeff: Option<SeedCoeffData>,
    rlist: Option<SeedRlistData>,
    fir: Option<SeedFirData>,
    poly: Option<SeedPolyData>,
    decim: Option<DecimationStage>,
    gain: Option<f64>,
    gain_frequency: Option<f64>,
}

struct SeedChannelData {
    channel: ResponseChannel,
    signal_unit: String,
    stage0: Option<(f64, f64)>,
    stages: BTreeMap<u32, SeedStageData>,
}

struct SeedStationData {
    station: ResponseStation,
    channels: Vec<SeedChannelData>,
}

fn parse_b031(payload: &[u8]) -> Option<(u32, String)> {
    let code = std::str::from_utf8(payload.get(7..11)?)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()?;
    let rest = payload.get(12..)?;
    let end = rest.iter().position(|b| *b == b'~')?;
    let desc = std::str::from_utf8(&rest[..end]).ok()?.trim().to_string();
    Some((code, desc))
}

fn parse_b034_full(payload: &[u8]) -> Option<(u32, (String, Option<String>))> {
    let code = std::str::from_utf8(payload.get(7..10)?)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()?;
    let rest = payload.get(10..)?;
    let end = rest.iter().position(|b| *b == b'~')?;
    let unit = std::str::from_utf8(&rest[..end]).ok()?.trim().to_string();
    let after = rest.get(end + 1..)?;
    let desc = after
        .iter()
        .position(|b| *b == b'~')
        .and_then(|d_end| std::str::from_utf8(&after[..d_end]).ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Some((code, (unit, desc)))
}

fn parse_pz_body(
    payload: &[u8],
    mut cursor: usize,
    has_stage: bool,
    path: &Path,
) -> Result<(u32, SeedPzData), InventoryError> {
    let transfer_type = slice_str(payload, cursor..cursor + 1, "pz.type", path)?.to_string();
    cursor += 1;
    let stage = if has_stage {
        let s = parse_seed_u32(payload, cursor..cursor + 2, "053.stage", path)?;
        cursor += 2;
        s
    } else {
        0
    };
    let in_unit = parse_seed_u32(payload, cursor..cursor + 3, "pz.in_unit", path)?;
    cursor += 3;
    let out_unit = parse_seed_u32(payload, cursor..cursor + 3, "pz.out_unit", path)?;
    cursor += 3;
    let a0 = parse_seed_f64(payload, cursor..cursor + 12, "pz.a0", path)?;
    cursor += 12;
    let norm_freq = parse_seed_f64(payload, cursor..cursor + 12, "pz.norm_freq", path)?;
    cursor += 12;

    let n_zeros = parse_seed_u32(payload, cursor..cursor + 3, "pz.n_zeros", path)?;
    cursor += 3;
    let mut zeros = Vec::with_capacity(n_zeros as usize);
    for _ in 0..n_zeros {
        let real = parse_seed_f64(payload, cursor..cursor + 12, "pz.zero_real", path)?;
        let imaginary = parse_seed_f64(payload, cursor + 12..cursor + 24, "pz.zero_imag", path)?;
        cursor += 48;
        zeros.push(ComplexNumber { real, imaginary });
    }

    let n_poles = parse_seed_u32(payload, cursor..cursor + 3, "pz.n_poles", path)?;
    cursor += 3;
    let mut poles = Vec::with_capacity(n_poles as usize);
    for _ in 0..n_poles {
        let real = parse_seed_f64(payload, cursor..cursor + 12, "pz.pole_real", path)?;
        let imaginary = parse_seed_f64(payload, cursor + 12..cursor + 24, "pz.pole_imag", path)?;
        cursor += 48;
        poles.push(ComplexNumber { real, imaginary });
    }

    Ok((
        stage,
        SeedPzData {
            transfer_type,
            in_unit,
            out_unit,
            a0,
            norm_freq,
            zeros,
            poles,
        },
    ))
}

fn parse_coeff_body(
    payload: &[u8],
    mut cursor: usize,
    has_stage: bool,
    path: &Path,
) -> Result<(u32, SeedCoeffData), InventoryError> {
    let transfer_type = slice_str(payload, cursor..cursor + 1, "coeff.type", path)?.to_string();
    cursor += 1;
    let stage = if has_stage {
        let s = parse_seed_u32(payload, cursor..cursor + 2, "054.stage", path)?;
        cursor += 2;
        s
    } else {
        0
    };
    let in_unit = parse_seed_u32(payload, cursor..cursor + 3, "coeff.in_unit", path)?;
    cursor += 3;
    let out_unit = parse_seed_u32(payload, cursor..cursor + 3, "coeff.out_unit", path)?;
    cursor += 3;

    let n_num = parse_seed_u32(payload, cursor..cursor + 4, "coeff.n_num", path)?;
    cursor += 4;
    let mut numerators = Vec::with_capacity(n_num as usize);
    for _ in 0..n_num {
        numerators.push(parse_seed_f64(
            payload,
            cursor..cursor + 12,
            "coeff.num",
            path,
        )?);
        cursor += 24;
    }

    let n_den = parse_seed_u32(payload, cursor..cursor + 4, "coeff.n_den", path)?;
    cursor += 4;
    let mut denominators = Vec::with_capacity(n_den as usize);
    for _ in 0..n_den {
        denominators.push(parse_seed_f64(
            payload,
            cursor..cursor + 12,
            "coeff.den",
            path,
        )?);
        cursor += 24;
    }

    Ok((
        stage,
        SeedCoeffData {
            transfer_type,
            in_unit,
            out_unit,
            numerators,
            denominators,
        },
    ))
}

fn parse_rlist_body(
    payload: &[u8],
    mut cursor: usize,
    path: &Path,
) -> Result<SeedRlistData, InventoryError> {
    let in_unit = parse_seed_u32(payload, cursor..cursor + 3, "rlist.in_unit", path)?;
    cursor += 3;
    let out_unit = parse_seed_u32(payload, cursor..cursor + 3, "rlist.out_unit", path)?;
    cursor += 3;
    let n_elems = parse_seed_u32(payload, cursor..cursor + 4, "rlist.n_elems", path)?;
    cursor += 4;

    let mut elements = Vec::with_capacity(n_elems as usize);
    for _ in 0..n_elems {
        let frequency = parse_seed_f64(payload, cursor..cursor + 12, "rlist.freq", path)?;
        let amplitude = parse_seed_f64(payload, cursor + 12..cursor + 24, "rlist.amp", path)?;
        let phase = parse_seed_f64(payload, cursor + 36..cursor + 48, "rlist.phase", path)?;
        cursor += 60;
        elements.push(ResponseListElement {
            frequency,
            amplitude,
            phase,
        });
    }

    Ok(SeedRlistData {
        in_unit,
        out_unit,
        elements,
    })
}

fn parse_fir_body(
    payload: &[u8],
    mut cursor: usize,
    path: &Path,
) -> Result<SeedFirData, InventoryError> {
    let symmetry = slice_str(payload, cursor..cursor + 1, "fir.symmetry", path)?.to_string();
    cursor += 1;
    let in_unit = parse_seed_u32(payload, cursor..cursor + 3, "fir.in_unit", path)?;
    cursor += 3;
    let out_unit = parse_seed_u32(payload, cursor..cursor + 3, "fir.out_unit", path)?;
    cursor += 3;
    let n_coeffs = parse_seed_u32(payload, cursor..cursor + 4, "fir.n_coeffs", path)?;
    cursor += 4;

    let mut coeffs = Vec::with_capacity(n_coeffs as usize);
    for _ in 0..n_coeffs {
        coeffs.push(parse_seed_f64(
            payload,
            cursor..cursor + 14,
            "fir.coeff",
            path,
        )?);
        cursor += 14;
    }

    Ok(SeedFirData {
        symmetry,
        in_unit,
        out_unit,
        coeffs,
    })
}

fn parse_poly_body(
    payload: &[u8],
    mut cursor: usize,
    has_stage: bool,
    path: &Path,
) -> Result<(u32, SeedPolyData), InventoryError> {
    // Transfer function type (1 byte)
    cursor += 1;
    let stage = if has_stage {
        let s = parse_seed_u32(payload, cursor..cursor + 2, "062.stage", path)?;
        cursor += 2;
        s
    } else {
        0
    };
    let in_unit = parse_seed_u32(payload, cursor..cursor + 3, "poly.in_unit", path)?;
    cursor += 3;
    let out_unit = parse_seed_u32(payload, cursor..cursor + 3, "poly.out_unit", path)?;
    cursor += 3;
    let approx_code = slice_str(payload, cursor..cursor + 1, "poly.approx_type", path)?;
    let approx_type = match approx_code.trim() {
        "M" => "MACLAURIN".to_string(),
        other if !other.is_empty() => other.to_string(),
        _ => "MACLAURIN".to_string(),
    };
    cursor += 1;
    // Valid frequency units (1 byte)
    cursor += 1;
    let freq_lower = parse_seed_f64(payload, cursor..cursor + 12, "poly.freq_lower", path)?;
    cursor += 12;
    let freq_upper = parse_seed_f64(payload, cursor..cursor + 12, "poly.freq_upper", path)?;
    cursor += 12;
    let approx_lower = parse_seed_f64(payload, cursor..cursor + 12, "poly.approx_lower", path)?;
    cursor += 12;
    let approx_upper = parse_seed_f64(payload, cursor..cursor + 12, "poly.approx_upper", path)?;
    cursor += 12;
    let max_error = parse_seed_f64(payload, cursor..cursor + 12, "poly.max_error", path)?;
    cursor += 12;
    let n_coeffs = parse_seed_u32(payload, cursor..cursor + 3, "poly.n_coeffs", path)?;
    cursor += 3;

    let mut coeffs = Vec::with_capacity(n_coeffs as usize);
    for _ in 0..n_coeffs {
        coeffs.push(parse_seed_f64(
            payload,
            cursor..cursor + 12,
            "poly.coeff",
            path,
        )?);
        cursor += 24;
    }

    Ok((
        stage,
        SeedPolyData {
            in_unit,
            out_unit,
            approx_type,
            freq_lower,
            freq_upper,
            approx_lower,
            approx_upper,
            max_error,
            coeffs,
        },
    ))
}

fn parse_decim_body(
    payload: &[u8],
    mut cursor: usize,
    path: &Path,
) -> Result<DecimationStage, InventoryError> {
    let input_sample_rate = parse_seed_f64(payload, cursor..cursor + 10, "decim.sr", path)?;
    cursor += 10;
    let factor = parse_seed_u32(payload, cursor..cursor + 5, "decim.factor", path)?;
    cursor += 5;
    let offset = parse_seed_i32(payload, cursor..cursor + 5, "decim.offset", path)?;
    cursor += 5;
    let delay = parse_seed_f64(payload, cursor..cursor + 11, "decim.delay", path)?;
    cursor += 11;
    let correction = parse_seed_f64(payload, cursor..cursor + 11, "decim.correction", path)?;

    Ok(DecimationStage {
        input_sample_rate,
        factor,
        offset,
        delay,
        correction,
    })
}

fn parse_gain_body(
    payload: &[u8],
    cursor: usize,
    path: &Path,
) -> Result<(f64, f64), InventoryError> {
    let gain = parse_seed_f64(payload, cursor..cursor + 12, "gain.value", path)?;
    let freq = if payload.len() >= cursor + 24 {
        parse_seed_f64(payload, cursor + 12..cursor + 24, "gain.freq", path)?
    } else {
        0.0
    };
    Ok((gain, freq))
}

fn parse_comment_blockette(
    payload: &[u8],
    comment_dict: &HashMap<u32, String>,
    path: &Path,
) -> Result<Option<CommentEntry>, InventoryError> {
    let mut cursor = 7usize;
    let begin_effective = normalize_seed_timestamp(
        read_tilde_field(payload, &mut cursor, "comment.begin", path)?,
        false,
    );
    let end_effective = normalize_seed_timestamp(
        read_tilde_field(payload, &mut cursor, "comment.end", path)?,
        true,
    );
    let code = parse_seed_u32(payload, cursor..cursor + 4, "comment.code", path)?;
    let Some(value) = comment_dict.get(&code) else {
        return Ok(None);
    };
    Ok(Some(CommentEntry {
        id: Some(code),
        subject: None,
        value: value.clone(),
        begin_effective,
        end_effective,
        authors: Vec::new(),
    }))
}

fn parse_resp_b050(
    payload: &[u8],
    path: &Path,
    updated: Option<&str>,
) -> Result<ResponseStation, InventoryError> {
    let code = slice_str(payload, 7..12, "050.station", path)?
        .trim()
        .to_string();
    let latitude = parse_seed_f64(payload, 12..22, "050.latitude", path)?;
    let longitude = parse_seed_f64(payload, 22..33, "050.longitude", path)?;
    let elevation = parse_seed_f64(payload, 33..40, "050.elevation", path)?;
    let mut cursor = 47usize;
    let site_name = read_tilde_field(payload, &mut cursor, "050.site_name", path)?
        .trim()
        .to_string();
    cursor += 9;
    let start = normalize_seed_timestamp(
        read_tilde_field(payload, &mut cursor, "050.start", path)?,
        false,
    );
    let end = normalize_seed_timestamp(
        read_tilde_field(payload, &mut cursor, "050.end", path)?,
        true,
    );
    cursor += 1;
    let network = if payload.len() >= cursor + 2 {
        let net = slice_str(payload, cursor..cursor + 2, "050.network", path)?
            .trim()
            .to_string();
        // Blank 050.network maps to "XX" in both tiers (valid FDSN sourceIDs, same key).
        if net.is_empty() {
            "XX".to_string()
        } else {
            net
        }
    } else {
        "XX".to_string()
    };

    Ok(ResponseStation {
        network,
        code,
        latitude,
        longitude,
        elevation,
        site_name,
        start,
        end,
        updated: updated.map(str::to_string),
        restricted_status: RestrictedStatus::Open,
        ..ResponseStation::default()
    })
}

fn parse_resp_b052(
    payload: &[u8],
    network: &str,
    station: &str,
    abbreviations: &HashMap<u32, String>,
    units: &HashMap<u32, (String, Option<String>)>,
    path: &Path,
    updated: Option<&str>,
) -> Result<SeedChannelData, InventoryError> {
    let location = slice_str(payload, 7..9, "052.location", path)?
        .trim()
        .to_string();
    let code = slice_str(payload, 9..12, "052.channel", path)?
        .trim()
        .to_string();
    let inst_code = slice_str(payload, 16..19, "052.instrument", path)?
        .trim()
        .parse::<u32>()
        .unwrap_or(0);
    let mut cursor = 19usize;
    let _comment = read_tilde_field(payload, &mut cursor, "052.comment", path)?;

    let signal_unit_code = slice_str(payload, cursor..cursor + 3, "052.signal_unit", path)?
        .trim()
        .parse::<u32>()
        .unwrap_or(0);
    cursor += 3;
    let calib_unit_code = slice_str(payload, cursor..cursor + 3, "052.calib_unit", path)?
        .trim()
        .parse::<u32>()
        .unwrap_or(0);
    cursor += 3;

    let latitude = parse_seed_f64(payload, cursor..cursor + 10, "052.latitude", path)?;
    cursor += 10;
    let longitude = parse_seed_f64(payload, cursor..cursor + 11, "052.longitude", path)?;
    cursor += 11;
    let elevation = parse_seed_f64(payload, cursor..cursor + 7, "052.elevation", path)?;
    cursor += 7;
    let depth = parse_seed_f64(payload, cursor..cursor + 5, "052.depth", path)?;
    cursor += 5;
    let azimuth = parse_seed_f64(payload, cursor..cursor + 5, "052.azimuth", path)?;
    cursor += 5;
    let dip = parse_seed_f64(payload, cursor..cursor + 5, "052.dip", path)?;
    cursor += 5;
    // Data format (4) + data record length (2)
    cursor += 6;
    let sample_rate = parse_seed_f64(payload, cursor..cursor + 10, "052.sample_rate", path)?;
    cursor += 10;
    let clock_drift = parse_seed_f64(payload, cursor..cursor + 10, "052.clock_drift", path)?;
    cursor += 10;
    // Number of comments (4)
    cursor += 4;
    let _flags = read_tilde_field(payload, &mut cursor, "052.flags", path)?;
    let start = normalize_seed_timestamp(
        read_tilde_field(payload, &mut cursor, "052.start", path)?,
        false,
    );
    let end = normalize_seed_timestamp(
        read_tilde_field(payload, &mut cursor, "052.end", path)?,
        true,
    );

    let sensor_description = abbreviations.get(&inst_code).cloned().unwrap_or_default();
    let sensor = if sensor_description.is_empty() {
        None
    } else {
        Some(EquipmentEntry {
            description: Some(sensor_description.clone()),
            ..EquipmentEntry::default()
        })
    };
    let signal_unit = units
        .get(&signal_unit_code)
        .map(|(u, _)| u.clone())
        .unwrap_or_default();
    let calibration_units = if calib_unit_code != 0 {
        units.get(&calib_unit_code).cloned()
    } else {
        None
    };

    let source_id = derive_channel_source_id(network, station, &location, &code);
    let channel = ResponseChannel {
        network: network.to_string(),
        station: station.to_string(),
        location,
        code,
        latitude,
        longitude,
        elevation,
        depth,
        azimuth,
        dip,
        sample_rate,
        clock_drift: Some(clock_drift),
        calibration_units,
        sensor_description,
        sensor,
        gain_units: signal_unit.clone(),
        start,
        end,
        updated: updated.map(str::to_string),
        restricted_status: RestrictedStatus::Open,
        source_id,
        ..ResponseChannel::default()
    };

    Ok(SeedChannelData {
        channel,
        signal_unit,
        stage0: None,
        stages: BTreeMap::new(),
    })
}

fn resolve_unit(
    code: u32,
    units: &HashMap<u32, (String, Option<String>)>,
    fallback: &str,
) -> (String, Option<String>) {
    units
        .get(&code)
        .cloned()
        .unwrap_or_else(|| (fallback.to_string(), None))
}

fn apply_dict_entry(stage_no: u32, entry: &SeedDictEntry, ch: &mut SeedChannelData) {
    match entry {
        SeedDictEntry::Gain(g, f) if stage_no == 0 => {
            ch.stage0 = Some((*g, *f));
        }
        _ => {
            let stage = ch.stages.entry(stage_no).or_default();
            match entry {
                SeedDictEntry::Pz(pz) => stage.pz = Some(pz.clone()),
                SeedDictEntry::Coeff(cf) => stage.coeff = Some(cf.clone()),
                SeedDictEntry::Rlist(rl) => stage.rlist = Some(rl.clone()),
                SeedDictEntry::Fir(fir) => stage.fir = Some(fir.clone()),
                SeedDictEntry::Poly(poly) => stage.poly = Some(poly.clone()),
                SeedDictEntry::Decim(dec) => stage.decim = Some(*dec),
                SeedDictEntry::Gain(g, f) => {
                    stage.gain = Some(*g);
                    stage.gain_frequency = Some(*f);
                }
            }
        }
    }
}

fn compile_seed_response(
    ch: &mut SeedChannelData,
    units: &HashMap<u32, (String, Option<String>)>,
    pool: &mut ResponsePoolBuilder,
    path: &Path,
) -> Result<(), InventoryError> {
    if ch.stage0.is_none() && ch.stages.is_empty() {
        return Ok(());
    }

    let mut stages = Vec::with_capacity(ch.stages.len());
    let mut polynomial: Option<InstrumentPolynomial> = None;
    let mut is_polynomial = false;

    for (&stage_no, data) in &ch.stages {
        let mut filter: Option<ResponseFilter> = None;
        let mut stage_is_poly = false;

        if let Some(pz) = &data.pz {
            let (in_u, in_d) = resolve_unit(pz.in_unit, units, &ch.signal_unit);
            let (out_u, out_d) = resolve_unit(pz.out_unit, units, "V");
            filter = Some(ResponseFilter::PolesZeros {
                input_units: in_u,
                input_units_description: in_d,
                output_units: out_u,
                output_units_description: out_d,
                pz_transfer_function_type: pz_transfer_function_type(&pz.transfer_type).to_string(),
                normalization_factor: pz.a0,
                normalization_frequency: pz.norm_freq,
                zeros: pz.zeros.clone(),
                poles: pz.poles.clone(),
            });
        } else if let Some(cf) = &data.coeff {
            let (in_u, in_d) = resolve_unit(cf.in_unit, units, "V");
            let (out_u, out_d) = resolve_unit(cf.out_unit, units, "COUNTS");
            filter = Some(ResponseFilter::Coefficients {
                input_units: in_u,
                input_units_description: in_d,
                output_units: out_u,
                output_units_description: out_d,
                cf_transfer_function_type: cf_transfer_function_type(&cf.transfer_type).to_string(),
                numerators: cf.numerators.clone(),
                denominators: cf.denominators.clone(),
            });
        } else if let Some(rl) = &data.rlist {
            let (in_u, in_d) = resolve_unit(rl.in_unit, units, &ch.signal_unit);
            let (out_u, out_d) = resolve_unit(rl.out_unit, units, "V");
            filter = Some(ResponseFilter::ResponseList {
                input_units: in_u,
                input_units_description: in_d,
                output_units: out_u,
                output_units_description: out_d,
                elements: rl.elements.clone(),
            });
        } else if let Some(fir) = &data.fir {
            let (in_u, in_d) = resolve_unit(fir.in_unit, units, "COUNTS");
            let (out_u, out_d) = resolve_unit(fir.out_unit, units, "COUNTS");
            filter = Some(ResponseFilter::Fir {
                input_units: in_u,
                input_units_description: in_d,
                output_units: out_u,
                output_units_description: out_d,
                symmetry: fir_symmetry_name(&fir.symmetry).to_string(),
                numerator_coefficients: fir.coeffs.clone(),
            });
        } else if let Some(poly) = &data.poly {
            let (in_u, in_d) = resolve_unit(poly.in_unit, units, &ch.signal_unit);
            let (out_u, out_d) = resolve_unit(poly.out_unit, units, "COUNTS");
            let built_poly = InstrumentPolynomial {
                input_units: in_u,
                input_units_description: in_d,
                output_units: out_u,
                output_units_description: out_d,
                approximation_type: poly.approx_type.clone(),
                frequency_lower_bound: poly.freq_lower,
                frequency_upper_bound: poly.freq_upper,
                approximation_lower_bound: poly.approx_lower,
                approximation_upper_bound: poly.approx_upper,
                maximum_error: poly.max_error,
                coefficients: poly.coeffs.clone(),
            };
            is_polynomial = true;
            stage_is_poly = true;
            polynomial = Some(built_poly.clone());
            filter = Some(ResponseFilter::Polynomial(built_poly));
        }

        stages.push(ResponseStage {
            number: stage_no,
            filter,
            decimation: data.decim,
            stage_gain: if stage_is_poly { None } else { data.gain },
            stage_gain_frequency: if stage_is_poly {
                None
            } else {
                data.gain_frequency
            },
        });
    }

    let sensitivity = if !is_polynomial {
        let overall = ch.stage0.or_else(|| {
            let mut prod = 1.0;
            let mut any = false;
            for s in &stages {
                if let Some(g) = s.stage_gain {
                    prod *= g;
                    any = true;
                }
            }
            if any {
                let freq = stages
                    .first()
                    .and_then(|s| s.stage_gain_frequency)
                    .unwrap_or(1.0);
                Some((prod, freq))
            } else {
                None
            }
        });

        overall.map(|(value, frequency)| {
            let (in_u, in_d) = stages
                .first()
                .and_then(|s| s.filter.as_ref())
                .map(filter_units)
                .map(|(u, d, _, _)| (u, d))
                .unwrap_or_else(|| (ch.signal_unit.clone(), None));
            let (out_u, out_d) = stages
                .last()
                .and_then(|s| s.filter.as_ref())
                .map(filter_units)
                .map(|(_, _, u, d)| (u, d))
                .unwrap_or_else(|| ("COUNTS".to_string(), None));

            InstrumentSensitivity {
                value,
                frequency,
                input_units: if !in_u.is_empty() {
                    in_u
                } else {
                    ch.signal_unit.clone()
                },
                input_units_description: in_d,
                output_units: if !out_u.is_empty() {
                    out_u
                } else {
                    "COUNTS".to_string()
                },
                output_units_description: out_d,
            }
        })
    } else {
        None
    };

    if let Some(sens) = &sensitivity {
        ch.channel.stage_gain = sens.value;
        ch.channel.gain_frequency = Some(sens.frequency);
        if !sens.input_units.is_empty() {
            ch.channel.gain_units = sens.input_units.clone();
        }
    } else if let Some(poly) = &polynomial
        && !poly.input_units.is_empty()
    {
        ch.channel.gain_units = poly.input_units.clone();
    }

    let mut resp = ChannelResponse {
        sensitivity,
        polynomial,
        stages,
        response_xml: None,
    };
    resp.response_xml = Some(render_channel_response_xml(&resp, FORMAT, path)?);
    ch.channel.response_id = Some(pool.intern(resp)?);
    Ok(())
}

fn filter_units(filter: &ResponseFilter) -> (String, Option<String>, String, Option<String>) {
    match filter {
        ResponseFilter::PolesZeros {
            input_units,
            input_units_description,
            output_units,
            output_units_description,
            ..
        }
        | ResponseFilter::Coefficients {
            input_units,
            input_units_description,
            output_units,
            output_units_description,
            ..
        }
        | ResponseFilter::Fir {
            input_units,
            input_units_description,
            output_units,
            output_units_description,
            ..
        }
        | ResponseFilter::ResponseList {
            input_units,
            input_units_description,
            output_units,
            output_units_description,
            ..
        } => (
            input_units.clone(),
            input_units_description.clone(),
            output_units.clone(),
            output_units_description.clone(),
        ),
        ResponseFilter::Polynomial(poly) => (
            poly.input_units.clone(),
            poly.input_units_description.clone(),
            poly.output_units.clone(),
            poly.output_units_description.clone(),
        ),
    }
}

pub(crate) fn parse_dataless_seed_responses(
    bytes: &[u8],
    path: &Path,
    updated: Option<&str>,
) -> Result<ResponseInventorySnapshot, InventoryError> {
    if bytes.len() < 20 || !looks_like_seed_volume(bytes) {
        return Err(InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: "missing SEED Volume Identifier record (000001V / Blockette 010)".to_string(),
        });
    }

    let record_len = parse_logical_record_length(bytes, path)?;
    let records = split_control_records(bytes, record_len, path)?;
    let blockettes = extract_blockettes(&records, path)?;

    let mut comment_dict: HashMap<u32, String> = HashMap::new();
    let mut abbreviations: HashMap<u32, String> = HashMap::new();
    let mut units: HashMap<u32, (String, Option<String>)> = HashMap::new();
    let mut resp_dict: HashMap<u32, SeedDictEntry> = HashMap::new();
    let mut ignored_resp_dict: HashSet<u32> = HashSet::new();

    let mut stations: Vec<SeedStationData> = Vec::new();
    let mut cur_station: Option<SeedStationData> = None;

    for (kind, payload) in blockettes {
        match kind.as_str() {
            "031" => {
                if let Some((code, desc)) = parse_b031(&payload) {
                    comment_dict.insert(code, desc);
                }
            }
            "033" => {
                if let Some((code, desc)) = parse_b033(&payload) {
                    abbreviations.insert(code, desc);
                }
            }
            "034" => {
                if let Some((code, pair)) = parse_b034_full(&payload) {
                    units.insert(code, pair);
                }
            }
            "041" => {
                let key = parse_seed_u32(&payload, 7..11, "041.key", path)?;
                let mut cursor = 11usize;
                let _name = read_tilde_field(&payload, &mut cursor, "041.name", path)?;
                let fir = parse_fir_body(&payload, cursor, path)?;
                resp_dict.insert(key, SeedDictEntry::Fir(fir));
            }
            "042" => {
                let key = parse_seed_u32(&payload, 7..11, "042.key", path)?;
                let mut cursor = 11usize;
                let _name = read_tilde_field(&payload, &mut cursor, "042.name", path)?;
                let (_, poly) = parse_poly_body(&payload, cursor, false, path)?;
                resp_dict.insert(key, SeedDictEntry::Poly(poly));
            }
            "043" => {
                let key = parse_seed_u32(&payload, 7..11, "043.key", path)?;
                let mut cursor = 11usize;
                let _name = read_tilde_field(&payload, &mut cursor, "043.name", path)?;
                let (_, pz) = parse_pz_body(&payload, cursor, false, path)?;
                resp_dict.insert(key, SeedDictEntry::Pz(pz));
            }
            "044" => {
                let key = parse_seed_u32(&payload, 7..11, "044.key", path)?;
                let mut cursor = 11usize;
                let _name = read_tilde_field(&payload, &mut cursor, "044.name", path)?;
                let (_, cf) = parse_coeff_body(&payload, cursor, false, path)?;
                resp_dict.insert(key, SeedDictEntry::Coeff(cf));
            }
            "045" => {
                let key = parse_seed_u32(&payload, 7..11, "045.key", path)?;
                let mut cursor = 11usize;
                let _name = read_tilde_field(&payload, &mut cursor, "045.name", path)?;
                let rl = parse_rlist_body(&payload, cursor, path)?;
                resp_dict.insert(key, SeedDictEntry::Rlist(rl));
            }
            "046" => {
                let key = parse_seed_u32(&payload, 7..11, "046.key", path)?;
                ignored_resp_dict.insert(key);
            }
            "047" => {
                let key = parse_seed_u32(&payload, 7..11, "047.key", path)?;
                let mut cursor = 11usize;
                let _name = read_tilde_field(&payload, &mut cursor, "047.name", path)?;
                let dec = parse_decim_body(&payload, cursor, path)?;
                resp_dict.insert(key, SeedDictEntry::Decim(dec));
            }
            "048" => {
                let key = parse_seed_u32(&payload, 7..11, "048.key", path)?;
                let mut cursor = 11usize;
                let _name = read_tilde_field(&payload, &mut cursor, "048.name", path)?;
                let (g, f) = parse_gain_body(&payload, cursor, path)?;
                resp_dict.insert(key, SeedDictEntry::Gain(g, f));
            }
            "050" => {
                if let Some(sta) = cur_station.take() {
                    stations.push(sta);
                }
                let sta = parse_resp_b050(&payload, path, updated)?;
                cur_station = Some(SeedStationData {
                    station: sta,
                    channels: Vec::new(),
                });
            }
            "051" => {
                if let Some(sta) = cur_station.as_mut()
                    && let Some(comment) = parse_comment_blockette(&payload, &comment_dict, path)?
                {
                    sta.station.comments.push(comment);
                }
            }
            "052" => {
                let sta = cur_station.as_mut().ok_or_else(|| InventoryError::Parse {
                    format: FORMAT,
                    path: path.to_path_buf(),
                    reason: "Blockette 052 (Channel) encountered before Blockette 050 (Station)"
                        .to_string(),
                })?;
                let ch = parse_resp_b052(
                    &payload,
                    &sta.station.network,
                    &sta.station.code,
                    &abbreviations,
                    &units,
                    path,
                    updated,
                )?;
                sta.channels.push(ch);
            }
            "059" => {
                if let Some(sta) = cur_station.as_mut()
                    && let Some(ch) = sta.channels.last_mut()
                    && let Some(comment) = parse_comment_blockette(&payload, &comment_dict, path)?
                {
                    ch.channel.comments.push(comment);
                }
            }
            "053" => {
                if let Some(ch) = cur_station.as_mut().and_then(|s| s.channels.last_mut()) {
                    let (stage_no, pz) = parse_pz_body(&payload, 7, true, path)?;
                    ch.stages.entry(stage_no).or_default().pz = Some(pz);
                }
            }
            "054" => {
                if let Some(ch) = cur_station.as_mut().and_then(|s| s.channels.last_mut()) {
                    let (stage_no, cf) = parse_coeff_body(&payload, 7, true, path)?;
                    ch.stages.entry(stage_no).or_default().coeff = Some(cf);
                }
            }
            "055" => {
                if let Some(ch) = cur_station.as_mut().and_then(|s| s.channels.last_mut()) {
                    let stage_no = parse_seed_u32(&payload, 7..9, "055.stage", path)?;
                    let rl = parse_rlist_body(&payload, 9, path)?;
                    ch.stages.entry(stage_no).or_default().rlist = Some(rl);
                }
            }
            "057" => {
                if let Some(ch) = cur_station.as_mut().and_then(|s| s.channels.last_mut()) {
                    let stage_no = parse_seed_u32(&payload, 7..9, "057.stage", path)?;
                    let dec = parse_decim_body(&payload, 9, path)?;
                    ch.stages.entry(stage_no).or_default().decim = Some(dec);
                }
            }
            "058" => {
                if let Some(ch) = cur_station.as_mut().and_then(|s| s.channels.last_mut()) {
                    let stage_no = parse_seed_u32(&payload, 7..9, "058.stage", path)?;
                    let (gain, freq) = parse_gain_body(&payload, 9, path)?;
                    if stage_no == 0 {
                        ch.stage0 = Some((gain, freq));
                    } else {
                        let st = ch.stages.entry(stage_no).or_default();
                        st.gain = Some(gain);
                        st.gain_frequency = Some(freq);
                    }
                }
            }
            "060" => {
                if let Some(ch) = cur_station.as_mut().and_then(|s| s.channels.last_mut()) {
                    let num_stages = parse_seed_u32(&payload, 7..9, "060.num_stages", path)?;
                    let mut cursor = 9usize;
                    for _ in 0..num_stages {
                        let stage_no =
                            parse_seed_u32(&payload, cursor..cursor + 2, "060.stage", path)?;
                        cursor += 2;
                        let num_refs =
                            parse_seed_u32(&payload, cursor..cursor + 2, "060.num_refs", path)?;
                        cursor += 2;
                        for _ in 0..num_refs {
                            let key =
                                parse_seed_u32(&payload, cursor..cursor + 4, "060.ref", path)?;
                            cursor += 4;
                            if let Some(entry) = resp_dict.get(&key) {
                                apply_dict_entry(stage_no, entry, ch);
                            } else if !ignored_resp_dict.contains(&key) {
                                return Err(InventoryError::Parse {
                                    format: FORMAT,
                                    path: path.to_path_buf(),
                                    reason: format!(
                                        "Blockette 060 references unknown response dictionary key {key:04} for stage {stage_no}"
                                    ),
                                });
                            }
                        }
                    }
                }
            }
            "061" => {
                if let Some(ch) = cur_station.as_mut().and_then(|s| s.channels.last_mut()) {
                    let stage_no = parse_seed_u32(&payload, 7..9, "061.stage", path)?;
                    let mut cursor = 9usize;
                    let _name = read_tilde_field(&payload, &mut cursor, "061.name", path)?;
                    let fir = parse_fir_body(&payload, cursor, path)?;
                    ch.stages.entry(stage_no).or_default().fir = Some(fir);
                }
            }
            "062" => {
                if let Some(ch) = cur_station.as_mut().and_then(|s| s.channels.last_mut()) {
                    let (stage_no, poly) = parse_poly_body(&payload, 7, true, path)?;
                    ch.stages.entry(stage_no).or_default().poly = Some(poly);
                }
            }
            _ => {}
        }
    }

    if let Some(sta) = cur_station.take() {
        stations.push(sta);
    }

    let mut snapshot = ResponseInventorySnapshot::empty("files");
    let mut pool = ResponsePoolBuilder::new();
    for mut sta_data in stations {
        for mut ch_data in sta_data.channels {
            compile_seed_response(&mut ch_data, &units, &mut pool, path)?;
            sta_data.station.channels.push(ch_data.channel);
        }
        if let Some(net) = snapshot
            .networks
            .iter_mut()
            .find(|n| n.code == sta_data.station.network)
        {
            net.stations.push(sta_data.station);
        } else {
            snapshot.networks.push(ResponseNetwork {
                code: sta_data.station.network.clone(),
                updated: updated.map(str::to_string),
                restricted_status: RestrictedStatus::Open,
                stations: vec![sta_data.station],
                ..ResponseNetwork::default()
            });
        }
    }

    snapshot.responses = pool.into_responses();
    Ok(snapshot)
}

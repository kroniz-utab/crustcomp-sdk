use std::io::Cursor;
use std::path::Path;

use quick_xml::Writer;
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};

use crate::error::InventoryError;
use crate::response::{ChannelResponse, InstrumentPolynomial, ResponseFilter};

pub(crate) fn pz_transfer_function_type(code: &str) -> &'static str {
    match code.trim() {
        "B" | "LAPLACE (HERTZ)" => "LAPLACE (HERTZ)",
        "D" | "DIGITAL (Z-TRANSFORM)" => "DIGITAL (Z-TRANSFORM)",
        _ => "LAPLACE (RADIANS/SECOND)",
    }
}

pub(crate) fn cf_transfer_function_type(code: &str) -> &'static str {
    match code.trim() {
        "A" | "ANALOG (RADIANS/SECOND)" => "ANALOG (RADIANS/SECOND)",
        "B" | "ANALOG (HERTZ)" => "ANALOG (HERTZ)",
        _ => "DIGITAL",
    }
}

pub(crate) fn fir_symmetry_name(code: &str) -> &'static str {
    match code.trim() {
        "B" | "ODD" => "ODD",
        "C" | "EVEN" => "EVEN",
        _ => "NONE",
    }
}

fn xml_err(err: impl std::fmt::Display, format: &'static str, path: &Path) -> InventoryError {
    InventoryError::Parse {
        format,
        path: path.to_path_buf(),
        reason: format!("failed to render canonical StationXML <Response>: {err}"),
    }
}

fn write_text_elem(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    tag: &str,
    text: &str,
    format: &'static str,
    path: &Path,
) -> Result<(), InventoryError> {
    writer
        .write_event(Event::Start(BytesStart::new(tag)))
        .map_err(|e| xml_err(e, format, path))?;
    writer
        .write_event(Event::Text(BytesText::new(text)))
        .map_err(|e| xml_err(e, format, path))?;
    writer
        .write_event(Event::End(BytesEnd::new(tag)))
        .map_err(|e| xml_err(e, format, path))
}

fn write_units(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    tag: &str,
    name: &str,
    description: Option<&str>,
    format: &'static str,
    path: &Path,
) -> Result<(), InventoryError> {
    writer
        .write_event(Event::Start(BytesStart::new(tag)))
        .map_err(|e| xml_err(e, format, path))?;
    write_text_elem(writer, "Name", name, format, path)?;
    if let Some(desc) = description.filter(|d| !d.is_empty()) {
        write_text_elem(writer, "Description", desc, format, path)?;
    }
    writer
        .write_event(Event::End(BytesEnd::new(tag)))
        .map_err(|e| xml_err(e, format, path))
}

fn write_polynomial_body(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    tag: &str,
    poly: &InstrumentPolynomial,
    format: &'static str,
    path: &Path,
) -> Result<(), InventoryError> {
    writer
        .write_event(Event::Start(BytesStart::new(tag)))
        .map_err(|e| xml_err(e, format, path))?;
    write_units(
        writer,
        "InputUnits",
        &poly.input_units,
        poly.input_units_description.as_deref(),
        format,
        path,
    )?;
    write_units(
        writer,
        "OutputUnits",
        &poly.output_units,
        poly.output_units_description.as_deref(),
        format,
        path,
    )?;
    write_text_elem(
        writer,
        "ApproximationType",
        &poly.approximation_type,
        format,
        path,
    )?;
    write_text_elem(
        writer,
        "FrequencyLowerBound",
        &poly.frequency_lower_bound.to_string(),
        format,
        path,
    )?;
    write_text_elem(
        writer,
        "FrequencyUpperBound",
        &poly.frequency_upper_bound.to_string(),
        format,
        path,
    )?;
    write_text_elem(
        writer,
        "ApproximationLowerBound",
        &poly.approximation_lower_bound.to_string(),
        format,
        path,
    )?;
    write_text_elem(
        writer,
        "ApproximationUpperBound",
        &poly.approximation_upper_bound.to_string(),
        format,
        path,
    )?;
    write_text_elem(
        writer,
        "MaximumError",
        &poly.maximum_error.to_string(),
        format,
        path,
    )?;
    for (idx, coeff) in poly.coefficients.iter().enumerate() {
        let mut elem = BytesStart::new("Coefficient");
        let num_str = (idx + 1).to_string();
        elem.push_attribute(("number", num_str.as_str()));
        writer
            .write_event(Event::Start(elem))
            .map_err(|e| xml_err(e, format, path))?;
        let val = coeff.to_string();
        writer
            .write_event(Event::Text(BytesText::new(&val)))
            .map_err(|e| xml_err(e, format, path))?;
        writer
            .write_event(Event::End(BytesEnd::new("Coefficient")))
            .map_err(|e| xml_err(e, format, path))?;
    }
    writer
        .write_event(Event::End(BytesEnd::new(tag)))
        .map_err(|e| xml_err(e, format, path))
}

/// Render a structured [`ChannelResponse`] to canonical StationXML 1.2 `<Response>...</Response>` XML.
pub(crate) fn render_channel_response_xml(
    resp: &ChannelResponse,
    format: &'static str,
    path: &Path,
) -> Result<String, InventoryError> {
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    writer
        .write_event(Event::Start(BytesStart::new("Response")))
        .map_err(|e| xml_err(e, format, path))?;

    if let Some(sens) = &resp.sensitivity {
        writer
            .write_event(Event::Start(BytesStart::new("InstrumentSensitivity")))
            .map_err(|e| xml_err(e, format, path))?;
        write_text_elem(&mut writer, "Value", &sens.value.to_string(), format, path)?;
        write_text_elem(
            &mut writer,
            "Frequency",
            &sens.frequency.to_string(),
            format,
            path,
        )?;
        write_units(
            &mut writer,
            "InputUnits",
            &sens.input_units,
            sens.input_units_description.as_deref(),
            format,
            path,
        )?;
        write_units(
            &mut writer,
            "OutputUnits",
            &sens.output_units,
            sens.output_units_description.as_deref(),
            format,
            path,
        )?;
        writer
            .write_event(Event::End(BytesEnd::new("InstrumentSensitivity")))
            .map_err(|e| xml_err(e, format, path))?;
    }

    if let Some(poly) = &resp.polynomial {
        write_polynomial_body(&mut writer, "InstrumentPolynomial", poly, format, path)?;
    }

    for stage in &resp.stages {
        let mut stage_tag = BytesStart::new("Stage");
        let num_str = stage.number.to_string();
        stage_tag.push_attribute(("number", num_str.as_str()));
        writer
            .write_event(Event::Start(stage_tag))
            .map_err(|e| xml_err(e, format, path))?;

        if let Some(filter) = &stage.filter {
            match filter {
                ResponseFilter::PolesZeros {
                    input_units,
                    input_units_description,
                    output_units,
                    output_units_description,
                    pz_transfer_function_type,
                    normalization_factor,
                    normalization_frequency,
                    zeros,
                    poles,
                } => {
                    writer
                        .write_event(Event::Start(BytesStart::new("PolesZeros")))
                        .map_err(|e| xml_err(e, format, path))?;
                    write_units(
                        &mut writer,
                        "InputUnits",
                        input_units,
                        input_units_description.as_deref(),
                        format,
                        path,
                    )?;
                    write_units(
                        &mut writer,
                        "OutputUnits",
                        output_units,
                        output_units_description.as_deref(),
                        format,
                        path,
                    )?;
                    write_text_elem(
                        &mut writer,
                        "PzTransferFunctionType",
                        pz_transfer_function_type,
                        format,
                        path,
                    )?;
                    write_text_elem(
                        &mut writer,
                        "NormalizationFactor",
                        &normalization_factor.to_string(),
                        format,
                        path,
                    )?;
                    write_text_elem(
                        &mut writer,
                        "NormalizationFrequency",
                        &normalization_frequency.to_string(),
                        format,
                        path,
                    )?;
                    for (idx, z) in zeros.iter().enumerate() {
                        let mut z_tag = BytesStart::new("Zero");
                        let z_num = idx.to_string();
                        z_tag.push_attribute(("number", z_num.as_str()));
                        writer
                            .write_event(Event::Start(z_tag))
                            .map_err(|e| xml_err(e, format, path))?;
                        write_text_elem(&mut writer, "Real", &z.real.to_string(), format, path)?;
                        write_text_elem(
                            &mut writer,
                            "Imaginary",
                            &z.imaginary.to_string(),
                            format,
                            path,
                        )?;
                        writer
                            .write_event(Event::End(BytesEnd::new("Zero")))
                            .map_err(|e| xml_err(e, format, path))?;
                    }
                    for (idx, p) in poles.iter().enumerate() {
                        let mut p_tag = BytesStart::new("Pole");
                        let p_num = idx.to_string();
                        p_tag.push_attribute(("number", p_num.as_str()));
                        writer
                            .write_event(Event::Start(p_tag))
                            .map_err(|e| xml_err(e, format, path))?;
                        write_text_elem(&mut writer, "Real", &p.real.to_string(), format, path)?;
                        write_text_elem(
                            &mut writer,
                            "Imaginary",
                            &p.imaginary.to_string(),
                            format,
                            path,
                        )?;
                        writer
                            .write_event(Event::End(BytesEnd::new("Pole")))
                            .map_err(|e| xml_err(e, format, path))?;
                    }
                    writer
                        .write_event(Event::End(BytesEnd::new("PolesZeros")))
                        .map_err(|e| xml_err(e, format, path))?;
                }
                ResponseFilter::Coefficients {
                    input_units,
                    input_units_description,
                    output_units,
                    output_units_description,
                    cf_transfer_function_type,
                    numerators,
                    denominators,
                } => {
                    writer
                        .write_event(Event::Start(BytesStart::new("Coefficients")))
                        .map_err(|e| xml_err(e, format, path))?;
                    write_units(
                        &mut writer,
                        "InputUnits",
                        input_units,
                        input_units_description.as_deref(),
                        format,
                        path,
                    )?;
                    write_units(
                        &mut writer,
                        "OutputUnits",
                        output_units,
                        output_units_description.as_deref(),
                        format,
                        path,
                    )?;
                    write_text_elem(
                        &mut writer,
                        "CfTransferFunctionType",
                        cf_transfer_function_type,
                        format,
                        path,
                    )?;
                    for (idx, n) in numerators.iter().enumerate() {
                        let mut tag = BytesStart::new("Numerator");
                        let num = idx.to_string();
                        tag.push_attribute(("number", num.as_str()));
                        writer
                            .write_event(Event::Start(tag))
                            .map_err(|e| xml_err(e, format, path))?;
                        writer
                            .write_event(Event::Text(BytesText::new(&n.to_string())))
                            .map_err(|e| xml_err(e, format, path))?;
                        writer
                            .write_event(Event::End(BytesEnd::new("Numerator")))
                            .map_err(|e| xml_err(e, format, path))?;
                    }
                    for (idx, d) in denominators.iter().enumerate() {
                        let mut tag = BytesStart::new("Denominator");
                        let num = idx.to_string();
                        tag.push_attribute(("number", num.as_str()));
                        writer
                            .write_event(Event::Start(tag))
                            .map_err(|e| xml_err(e, format, path))?;
                        writer
                            .write_event(Event::Text(BytesText::new(&d.to_string())))
                            .map_err(|e| xml_err(e, format, path))?;
                        writer
                            .write_event(Event::End(BytesEnd::new("Denominator")))
                            .map_err(|e| xml_err(e, format, path))?;
                    }
                    writer
                        .write_event(Event::End(BytesEnd::new("Coefficients")))
                        .map_err(|e| xml_err(e, format, path))?;
                }
                ResponseFilter::Fir {
                    input_units,
                    input_units_description,
                    output_units,
                    output_units_description,
                    symmetry,
                    numerator_coefficients,
                } => {
                    writer
                        .write_event(Event::Start(BytesStart::new("FIR")))
                        .map_err(|e| xml_err(e, format, path))?;
                    write_units(
                        &mut writer,
                        "InputUnits",
                        input_units,
                        input_units_description.as_deref(),
                        format,
                        path,
                    )?;
                    write_units(
                        &mut writer,
                        "OutputUnits",
                        output_units,
                        output_units_description.as_deref(),
                        format,
                        path,
                    )?;
                    write_text_elem(&mut writer, "Symmetry", symmetry, format, path)?;
                    for (idx, c) in numerator_coefficients.iter().enumerate() {
                        let mut tag = BytesStart::new("NumeratorCoefficient");
                        let num = (idx + 1).to_string();
                        tag.push_attribute(("i", num.as_str()));
                        writer
                            .write_event(Event::Start(tag))
                            .map_err(|e| xml_err(e, format, path))?;
                        writer
                            .write_event(Event::Text(BytesText::new(&c.to_string())))
                            .map_err(|e| xml_err(e, format, path))?;
                        writer
                            .write_event(Event::End(BytesEnd::new("NumeratorCoefficient")))
                            .map_err(|e| xml_err(e, format, path))?;
                    }
                    writer
                        .write_event(Event::End(BytesEnd::new("FIR")))
                        .map_err(|e| xml_err(e, format, path))?;
                }
                ResponseFilter::ResponseList {
                    input_units,
                    input_units_description,
                    output_units,
                    output_units_description,
                    elements,
                } => {
                    writer
                        .write_event(Event::Start(BytesStart::new("ResponseList")))
                        .map_err(|e| xml_err(e, format, path))?;
                    write_units(
                        &mut writer,
                        "InputUnits",
                        input_units,
                        input_units_description.as_deref(),
                        format,
                        path,
                    )?;
                    write_units(
                        &mut writer,
                        "OutputUnits",
                        output_units,
                        output_units_description.as_deref(),
                        format,
                        path,
                    )?;
                    for el in elements {
                        writer
                            .write_event(Event::Start(BytesStart::new("ResponseListElement")))
                            .map_err(|e| xml_err(e, format, path))?;
                        write_text_elem(
                            &mut writer,
                            "Frequency",
                            &el.frequency.to_string(),
                            format,
                            path,
                        )?;
                        write_text_elem(
                            &mut writer,
                            "Amplitude",
                            &el.amplitude.to_string(),
                            format,
                            path,
                        )?;
                        write_text_elem(&mut writer, "Phase", &el.phase.to_string(), format, path)?;
                        writer
                            .write_event(Event::End(BytesEnd::new("ResponseListElement")))
                            .map_err(|e| xml_err(e, format, path))?;
                    }
                    writer
                        .write_event(Event::End(BytesEnd::new("ResponseList")))
                        .map_err(|e| xml_err(e, format, path))?;
                }
                ResponseFilter::Polynomial(poly) => {
                    write_polynomial_body(&mut writer, "Polynomial", poly, format, path)?;
                }
            }
        }

        if let Some(dec) = &stage.decimation {
            writer
                .write_event(Event::Start(BytesStart::new("Decimation")))
                .map_err(|e| xml_err(e, format, path))?;
            write_text_elem(
                &mut writer,
                "InputSampleRate",
                &dec.input_sample_rate.to_string(),
                format,
                path,
            )?;
            write_text_elem(&mut writer, "Factor", &dec.factor.to_string(), format, path)?;
            write_text_elem(&mut writer, "Offset", &dec.offset.to_string(), format, path)?;
            write_text_elem(&mut writer, "Delay", &dec.delay.to_string(), format, path)?;
            write_text_elem(
                &mut writer,
                "Correction",
                &dec.correction.to_string(),
                format,
                path,
            )?;
            writer
                .write_event(Event::End(BytesEnd::new("Decimation")))
                .map_err(|e| xml_err(e, format, path))?;
        }

        // StationXML 1.1/1.2 prohibits <StageGain> inside a <Polynomial> stage.
        let is_poly_stage = matches!(stage.filter, Some(ResponseFilter::Polynomial(_)));
        if !is_poly_stage && let Some(gain) = stage.stage_gain {
            writer
                .write_event(Event::Start(BytesStart::new("StageGain")))
                .map_err(|e| xml_err(e, format, path))?;
            write_text_elem(&mut writer, "Value", &gain.to_string(), format, path)?;
            write_text_elem(
                &mut writer,
                "Frequency",
                &stage.stage_gain_frequency.unwrap_or(0.0).to_string(),
                format,
                path,
            )?;
            writer
                .write_event(Event::End(BytesEnd::new("StageGain")))
                .map_err(|e| xml_err(e, format, path))?;
        }

        writer
            .write_event(Event::End(BytesEnd::new("Stage")))
            .map_err(|e| xml_err(e, format, path))?;
    }

    writer
        .write_event(Event::End(BytesEnd::new("Response")))
        .map_err(|e| xml_err(e, format, path))?;

    let bytes = writer.into_inner().into_inner();
    String::from_utf8(bytes).map_err(|e| xml_err(e, format, path))
}

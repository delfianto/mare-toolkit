//! Single-file AVIF/HEIF (ISO-BMFF) item container reader and writer.
//!
//! Reads and writes `application/vnd.mare.character+json` (`content_encoding = "zstd"`)
//! as a native HEIF `mime` item inside `.avif`, leaving image bytes untouched
//! (zero pixel re-encoding).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::CARD_MIME_TYPE;
use crate::error::MareError;
use crate::integrity::{canonical_bytes, sha256_prefixed};

const CARD_ITEM_NAME: &str = "mare:card";
const CARD_CONTENT_ENCODING: &str = "zstd";

/// Decoded item entry from an ISO-BMFF `meta` box.
#[derive(Debug, Clone)]
pub struct ContainerItem {
    pub id: u32,
    pub item_type: [u8; 4],
    pub protection_index: u16,
    pub name: String,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub data: Vec<u8>,
}

/// Extracted card JSON and items from a packed `.avif` file.
#[derive(Debug, Clone)]
pub struct UnpackedAvif {
    pub primary_item_id: u32,
    pub card_item_id: u32,
    pub card_json: Vec<u8>,
    pub items: Vec<ContainerItem>,
}

#[derive(Debug, Clone)]
struct RawBox {
    box_type: [u8; 4],
    payload: Vec<u8>,
}

#[derive(Debug, Clone)]
struct IrefEntry {
    ref_type: [u8; 4],
    from_id: u32,
    to_ids: Vec<u32>,
}

#[derive(Debug, Clone)]
struct IlocEntry {
    item_id: u32,
    construction_method: u16,
    data_ref_index: u16,
    extents: Vec<(u64, u64)>,
}

#[derive(Debug, Clone)]
struct ParsedMeta {
    primary_item_id: u32,
    items: Vec<ContainerItem>,
    irefs: Vec<IrefEntry>,
    extra_boxes: Vec<RawBox>,
}

fn read_u16(bytes: &[u8], off: usize) -> Result<u16, MareError> {
    let slice = bytes
        .get(off..off + 2)
        .ok_or_else(|| MareError::Container("unexpected EOF reading u16".into()))?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, MareError> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or_else(|| MareError::Container("unexpected EOF reading u32".into()))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_uint(bytes: &[u8], off: usize, size: usize) -> Result<u64, MareError> {
    if size == 0 {
        return Ok(0);
    }
    let slice = bytes
        .get(off..off + size)
        .ok_or_else(|| MareError::Container("unexpected EOF reading variable uint".into()))?;
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

fn read_cstr(bytes: &[u8], off: &mut usize) -> String {
    if *off >= bytes.len() {
        return String::new();
    }
    let rel = bytes[*off..].iter().position(|&b| b == 0);
    let end = match rel {
        Some(n) => *off + n,
        None => bytes.len(),
    };
    let s = String::from_utf8_lossy(&bytes[*off..end]).into_owned();
    *off = if rel.is_some() { end + 1 } else { bytes.len() };
    s
}

fn parse_boxes(data: &[u8]) -> Result<Vec<RawBox>, MareError> {
    let mut boxes = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        if off + 8 > data.len() {
            return Err(MareError::Container("truncated ISO-BMFF box header".into()));
        }
        let size32 = read_u32(data, off)?;
        let box_type: [u8; 4] = data[off + 4..off + 8]
            .try_into()
            .map_err(|_| MareError::Container("invalid box type".into()))?;
        let (header_len, total_len) = if size32 == 1 {
            if off + 16 > data.len() {
                return Err(MareError::Container(
                    "truncated largesize box header".into(),
                ));
            }
            let size64 = read_uint(data, off + 8, 8)? as usize;
            (16usize, size64)
        } else if size32 == 0 {
            (8usize, data.len() - off)
        } else {
            (8usize, size32 as usize)
        };
        if total_len < header_len || off + total_len > data.len() {
            return Err(MareError::Container(format!(
                "invalid size {total_len} for box '{}'",
                String::from_utf8_lossy(&box_type)
            )));
        }
        boxes.push(RawBox {
            box_type,
            payload: data[off + header_len..off + total_len].to_vec(),
        });
        off += total_len;
    }
    Ok(boxes)
}

fn parse_pitm(payload: &[u8]) -> Result<u32, MareError> {
    let version = *payload
        .first()
        .ok_or_else(|| MareError::Container("empty pitm box".into()))?;
    if version == 0 {
        Ok(u32::from(read_u16(payload, 4)?))
    } else {
        read_u32(payload, 4)
    }
}

fn parse_iinf(payload: &[u8]) -> Result<Vec<ContainerItem>, MareError> {
    let version = *payload
        .first()
        .ok_or_else(|| MareError::Container("empty iinf box".into()))?;
    let (count, start) = if version == 0 {
        (read_u16(payload, 4)? as usize, 6usize)
    } else {
        (read_u32(payload, 4)? as usize, 8usize)
    };
    let children = parse_boxes(&payload[start..])?;
    let mut items = Vec::with_capacity(count);
    for child in children {
        if &child.box_type != b"infe" {
            continue;
        }
        let inf = &child.payload;
        let v = *inf
            .first()
            .ok_or_else(|| MareError::Container("empty infe box".into()))?;
        if v < 2 {
            return Err(MareError::Container(format!(
                "unsupported infe version {v} (expected >= 2)"
            )));
        }
        let (id, mut off) = if v == 2 {
            (u32::from(read_u16(inf, 4)?), 6usize)
        } else {
            (read_u32(inf, 4)?, 8usize)
        };
        let protection_index = read_u16(inf, off)?;
        off += 2;
        let item_type: [u8; 4] = inf
            .get(off..off + 4)
            .ok_or_else(|| MareError::Container("truncated infe item_type".into()))?
            .try_into()
            .map_err(|_| MareError::Container("invalid infe item_type".into()))?;
        off += 4;
        let name = read_cstr(inf, &mut off);
        let (content_type, content_encoding) = if &item_type == b"mime" {
            let ct = read_cstr(inf, &mut off);
            let ce = if off < inf.len() {
                let s = read_cstr(inf, &mut off);
                (!s.is_empty()).then_some(s)
            } else {
                None
            };
            (Some(ct), ce)
        } else {
            (None, None)
        };
        items.push(ContainerItem {
            id,
            item_type,
            protection_index,
            name,
            content_type,
            content_encoding,
            data: Vec::new(),
        });
    }
    Ok(items)
}

fn parse_iref(payload: &[u8]) -> Result<Vec<IrefEntry>, MareError> {
    let version = *payload
        .first()
        .ok_or_else(|| MareError::Container("empty iref box".into()))?;
    let id_size = if version == 0 { 2usize } else { 4usize };
    let mut entries = Vec::new();
    for child in parse_boxes(&payload[4..])? {
        let p = &child.payload;
        let mut off = 0usize;
        let from_id = read_uint(p, off, id_size)? as u32;
        off += id_size;
        let ref_count = read_u16(p, off)? as usize;
        off += 2;
        let mut to_ids = Vec::with_capacity(ref_count);
        for _ in 0..ref_count {
            to_ids.push(read_uint(p, off, id_size)? as u32);
            off += id_size;
        }
        entries.push(IrefEntry {
            ref_type: child.box_type,
            from_id,
            to_ids,
        });
    }
    Ok(entries)
}

fn parse_iloc(payload: &[u8]) -> Result<Vec<IlocEntry>, MareError> {
    let version = *payload
        .first()
        .ok_or_else(|| MareError::Container("empty iloc box".into()))?;
    let mut off = 4usize;
    let sizes1 = *payload
        .get(off)
        .ok_or_else(|| MareError::Container("truncated iloc sizes".into()))?;
    let sizes2 = *payload
        .get(off + 1)
        .ok_or_else(|| MareError::Container("truncated iloc sizes".into()))?;
    off += 2;

    let offset_size = (sizes1 >> 4) as usize;
    let length_size = (sizes1 & 0x0f) as usize;
    let base_offset_size = (sizes2 >> 4) as usize;
    let index_size = if version >= 1 {
        (sizes2 & 0x0f) as usize
    } else {
        0usize
    };

    let item_count = if version < 2 {
        let c = read_u16(payload, off)? as usize;
        off += 2;
        c
    } else {
        let c = read_u32(payload, off)? as usize;
        off += 4;
        c
    };

    let mut entries = Vec::with_capacity(item_count);
    for _ in 0..item_count {
        let item_id = if version < 2 {
            let id = u32::from(read_u16(payload, off)?);
            off += 2;
            id
        } else {
            let id = read_u32(payload, off)?;
            off += 4;
            id
        };
        let construction_method = if version >= 1 {
            let m = read_u16(payload, off)? & 0x000f;
            off += 2;
            m
        } else {
            0
        };
        let data_ref_index = read_u16(payload, off)?;
        off += 2;
        let base_offset = read_uint(payload, off, base_offset_size)?;
        off += base_offset_size;
        let extent_count = read_u16(payload, off)? as usize;
        off += 2;
        let mut extents = Vec::with_capacity(extent_count);
        for _ in 0..extent_count {
            if version >= 1 && index_size > 0 {
                off += index_size;
            }
            let extent_offset = read_uint(payload, off, offset_size)?;
            off += offset_size;
            let extent_length = read_uint(payload, off, length_size)?;
            off += length_size;
            extents.push((base_offset + extent_offset, extent_length));
        }
        entries.push(IlocEntry {
            item_id,
            construction_method,
            data_ref_index,
            extents,
        });
    }
    Ok(entries)
}

fn parse_meta(file_bytes: &[u8], meta_payload: &[u8]) -> Result<ParsedMeta, MareError> {
    if meta_payload.len() < 4 {
        return Err(MareError::Container("truncated meta FullBox header".into()));
    }
    let children = parse_boxes(&meta_payload[4..])?;
    let mut primary_item_id = 1u32;
    let mut items = Vec::new();
    let mut irefs = Vec::new();
    let mut ilocs = Vec::new();
    let mut extra_boxes = Vec::new();
    let mut idat_bytes: Option<Vec<u8>> = None;

    for child in children {
        match &child.box_type {
            b"pitm" => primary_item_id = parse_pitm(&child.payload)?,
            b"iinf" => items = parse_iinf(&child.payload)?,
            b"iref" => irefs = parse_iref(&child.payload)?,
            b"iloc" => ilocs = parse_iloc(&child.payload)?,
            b"idat" => {
                idat_bytes = Some(child.payload.clone());
                extra_boxes.push(child);
            }
            _ => extra_boxes.push(child),
        }
    }

    let iloc_map: BTreeMap<u32, IlocEntry> = ilocs.into_iter().map(|e| (e.item_id, e)).collect();
    for item in &mut items {
        let Some(loc) = iloc_map.get(&item.id) else {
            continue;
        };
        if loc.data_ref_index != 0 {
            return Err(MareError::Container(format!(
                "item {} uses external data_reference_index {}",
                item.id, loc.data_ref_index
            )));
        }
        let source = match loc.construction_method {
            0 => file_bytes,
            1 => idat_bytes.as_deref().ok_or_else(|| {
                MareError::Container(format!(
                    "item {} uses idat construction without idat box",
                    item.id
                ))
            })?,
            m => {
                return Err(MareError::Container(format!(
                    "unsupported iloc construction_method {m} for item {}",
                    item.id
                )));
            }
        };
        let mut buf = Vec::new();
        for &(offset, length) in &loc.extents {
            let start = offset as usize;
            let end = start
                .checked_add(length as usize)
                .ok_or_else(|| MareError::Container("extent offset overflow".into()))?;
            let slice = source.get(start..end).ok_or_else(|| {
                MareError::Container(format!("item {} extent out of bounds", item.id))
            })?;
            buf.extend_from_slice(slice);
        }
        item.data = buf;
    }

    Ok(ParsedMeta {
        primary_item_id,
        items,
        irefs,
        extra_boxes,
    })
}

fn encode_box(box_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(box_type);
    out.extend_from_slice(payload);
    out
}

fn encode_pitm(primary_item_id: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(8);
    if primary_item_id <= u32::from(u16::MAX) {
        payload.extend_from_slice(&[0, 0, 0, 0]);
        payload.extend_from_slice(&(primary_item_id as u16).to_be_bytes());
    } else {
        payload.extend_from_slice(&[1, 0, 0, 0]);
        payload.extend_from_slice(&primary_item_id.to_be_bytes());
    }
    encode_box(b"pitm", &payload)
}

fn encode_iinf(items: &[ContainerItem]) -> Vec<u8> {
    let mut payload = Vec::new();
    let use_v1 = items.len() > u16::MAX as usize;
    if use_v1 {
        payload.extend_from_slice(&[1, 0, 0, 0]);
        payload.extend_from_slice(&(items.len() as u32).to_be_bytes());
    } else {
        payload.extend_from_slice(&[0, 0, 0, 0]);
        payload.extend_from_slice(&(items.len() as u16).to_be_bytes());
    }
    for item in items {
        let mut infe = Vec::new();
        if item.id <= u32::from(u16::MAX) {
            infe.extend_from_slice(&[2, 0, 0, 0]);
            infe.extend_from_slice(&(item.id as u16).to_be_bytes());
        } else {
            infe.extend_from_slice(&[3, 0, 0, 0]);
            infe.extend_from_slice(&item.id.to_be_bytes());
        }
        infe.extend_from_slice(&item.protection_index.to_be_bytes());
        infe.extend_from_slice(&item.item_type);
        infe.extend_from_slice(item.name.as_bytes());
        infe.push(0);
        if &item.item_type == b"mime" {
            infe.extend_from_slice(item.content_type.as_deref().unwrap_or_default().as_bytes());
            infe.push(0);
            if let Some(enc) = &item.content_encoding {
                infe.extend_from_slice(enc.as_bytes());
                infe.push(0);
            }
        }
        payload.extend_from_slice(&encode_box(b"infe", &infe));
    }
    encode_box(b"iinf", &payload)
}

fn encode_iref(irefs: &[IrefEntry]) -> Option<Vec<u8>> {
    if irefs.is_empty() {
        return None;
    }
    let use_v1 = irefs.iter().any(|r| {
        r.from_id > u32::from(u16::MAX) || r.to_ids.iter().any(|&t| t > u32::from(u16::MAX))
    });
    let mut payload = vec![u8::from(use_v1), 0, 0, 0];
    for r in irefs {
        let mut entry = Vec::new();
        if use_v1 {
            entry.extend_from_slice(&r.from_id.to_be_bytes());
            entry.extend_from_slice(&(r.to_ids.len() as u16).to_be_bytes());
            for &to in &r.to_ids {
                entry.extend_from_slice(&to.to_be_bytes());
            }
        } else {
            entry.extend_from_slice(&(r.from_id as u16).to_be_bytes());
            entry.extend_from_slice(&(r.to_ids.len() as u16).to_be_bytes());
            for &to in &r.to_ids {
                entry.extend_from_slice(&(to as u16).to_be_bytes());
            }
        }
        payload.extend_from_slice(&encode_box(&r.ref_type, &entry));
    }
    Some(encode_box(b"iref", &payload))
}

fn encode_iloc(
    items: &[ContainerItem],
    mdat_data_start: u64,
    offset_size: u8,
    length_size: u8,
) -> Vec<u8> {
    let use_v2 = items.iter().any(|i| i.id > u32::from(u16::MAX));
    let mut payload = vec![if use_v2 { 2 } else { 0 }, 0, 0, 0];
    payload.push((offset_size << 4) | (length_size & 0x0f));
    payload.push(0); // base_offset_size = 0, reserved/index_size = 0
    if use_v2 {
        payload.extend_from_slice(&(items.len() as u32).to_be_bytes());
    } else {
        payload.extend_from_slice(&(items.len() as u16).to_be_bytes());
    }

    let mut rel = 0u64;
    for item in items {
        if use_v2 {
            payload.extend_from_slice(&item.id.to_be_bytes());
            payload.extend_from_slice(&0u16.to_be_bytes()); // construction_method = 0 (file offset)
        } else {
            payload.extend_from_slice(&(item.id as u16).to_be_bytes());
        }
        payload.extend_from_slice(&0u16.to_be_bytes()); // data_reference_index = 0
        payload.extend_from_slice(&1u16.to_be_bytes()); // extent_count = 1
        let abs_offset = mdat_data_start + rel;
        let len = item.data.len() as u64;
        if offset_size == 8 {
            payload.extend_from_slice(&abs_offset.to_be_bytes());
        } else {
            payload.extend_from_slice(&(abs_offset as u32).to_be_bytes());
        }
        if length_size == 8 {
            payload.extend_from_slice(&len.to_be_bytes());
        } else {
            payload.extend_from_slice(&(len as u32).to_be_bytes());
        }
        rel += len;
    }
    encode_box(b"iloc", &payload)
}

fn encode_meta(
    meta: &ParsedMeta,
    mdat_data_start: u64,
    offset_size: u8,
    length_size: u8,
) -> Vec<u8> {
    let mut payload = vec![0, 0, 0, 0];
    let mut has_hdlr = false;
    for b in &meta.extra_boxes {
        if &b.box_type == b"hdlr" {
            payload.extend_from_slice(&encode_box(&b.box_type, &b.payload));
            has_hdlr = true;
            break;
        }
    }
    if !has_hdlr {
        let mut hdlr = vec![0u8; 4 + 4 + 4 + 12 + 1];
        hdlr[8..12].copy_from_slice(b"pict");
        payload.extend_from_slice(&encode_box(b"hdlr", &hdlr));
    }
    payload.extend_from_slice(&encode_pitm(meta.primary_item_id));
    payload.extend_from_slice(&encode_iinf(&meta.items));
    if let Some(iref) = encode_iref(&meta.irefs) {
        payload.extend_from_slice(&iref);
    }
    for b in &meta.extra_boxes {
        if &b.box_type != b"hdlr" {
            payload.extend_from_slice(&encode_box(&b.box_type, &b.payload));
        }
    }
    payload.extend_from_slice(&encode_iloc(
        &meta.items,
        mdat_data_start,
        offset_size,
        length_size,
    ));
    encode_box(b"meta", &payload)
}

/// Pack canonical JCS JSON (`zstd`-compressed) into an existing `.avif` file
/// without modifying or re-encoding any existing image/media items.
/// Replaces any previous MARE card item idempotently.
pub fn pack_card_into_avif(avif_bytes: &[u8], card_value: &Value) -> Result<Vec<u8>, MareError> {
    let jcs = canonical_bytes(card_value)?;
    let compressed = zstd::bulk::compress(&jcs, 19)
        .map_err(|e| MareError::Compression(format!("zstd compress failed: {e}")))?;

    let top_boxes = parse_boxes(avif_bytes)?;
    let mut pre_meta_boxes = Vec::new();
    let mut other_boxes = Vec::new();
    let mut meta_payload = None;

    for b in top_boxes {
        match &b.box_type {
            b"ftyp" => pre_meta_boxes.push(b),
            b"meta" if meta_payload.is_none() => meta_payload = Some(b.payload),
            b"mdat" => {}
            _ => other_boxes.push(b),
        }
    }

    if pre_meta_boxes.is_empty() {
        return Err(MareError::Container(
            "missing ftyp box (not an ISO-BMFF/AVIF file)".into(),
        ));
    }
    let meta_payload = meta_payload
        .ok_or_else(|| MareError::Container("missing meta box in AVIF container".into()))?;
    let mut meta = parse_meta(avif_bytes, &meta_payload)?;

    // Drop any prior MARE card item and its iref links so repacking is idempotent.
    let old_card_ids: Vec<u32> = meta
        .items
        .iter()
        .filter(|i| i.content_type.as_deref() == Some(CARD_MIME_TYPE))
        .map(|i| i.id)
        .collect();
    meta.items.retain(|i| !old_card_ids.contains(&i.id));
    meta.irefs.retain(|r| !old_card_ids.contains(&r.from_id));

    let next_id = meta.items.iter().map(|i| i.id).max().unwrap_or(0) + 1;
    meta.items.push(ContainerItem {
        id: next_id,
        item_type: *b"mime",
        protection_index: 0,
        name: CARD_ITEM_NAME.into(),
        content_type: Some(CARD_MIME_TYPE.into()),
        content_encoding: Some(CARD_CONTENT_ENCODING.into()),
        data: compressed,
    });
    meta.irefs.push(IrefEntry {
        ref_type: *b"cdsc",
        from_id: next_id,
        to_ids: vec![meta.primary_item_id],
    });

    // Drop idat from extra_boxes? Keep untouched; all rebuilt items live in mdat at method=0.
    meta.extra_boxes.retain(|b| &b.box_type != b"idat");

    let mut prefix = Vec::new();
    for b in &pre_meta_boxes {
        prefix.extend_from_slice(&encode_box(&b.box_type, &b.payload));
    }
    for b in &other_boxes {
        prefix.extend_from_slice(&encode_box(&b.box_type, &b.payload));
    }

    let mut mdat_payload = Vec::new();
    for item in &meta.items {
        mdat_payload.extend_from_slice(&item.data);
    }

    let offset_size = 4u8;
    let length_size = 4u8;
    let placeholder_meta = encode_meta(&meta, 0, offset_size, length_size);
    let mdat_data_start = (prefix.len() + placeholder_meta.len() + 8) as u64;
    if mdat_data_start + mdat_payload.len() as u64 > u64::from(u32::MAX) {
        return Err(MareError::Container(
            "AVIF output exceeds 4 GiB offset limit".into(),
        ));
    }
    let final_meta = encode_meta(&meta, mdat_data_start, offset_size, length_size);
    debug_assert_eq!(placeholder_meta.len(), final_meta.len());

    let mdat = encode_box(b"mdat", &mdat_payload);
    let mut out = Vec::with_capacity(prefix.len() + final_meta.len() + mdat.len());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&final_meta);
    out.extend_from_slice(&mdat);
    Ok(out)
}

/// Extract the embedded MARE card JSON and all container items from a `.avif` file.
pub fn unpack_avif(avif_bytes: &[u8]) -> Result<UnpackedAvif, MareError> {
    let top_boxes = parse_boxes(avif_bytes)?;
    let meta_payload = top_boxes
        .iter()
        .find(|b| &b.box_type == b"meta")
        .map(|b| &b.payload)
        .ok_or_else(|| MareError::Container("missing meta box in AVIF container".into()))?;
    let meta = parse_meta(avif_bytes, meta_payload)?;

    let card_item = meta
        .items
        .iter()
        .find(|i| i.content_type.as_deref() == Some(CARD_MIME_TYPE))
        .ok_or_else(|| {
            MareError::Container(format!(
                "AVIF does not contain a '{CARD_MIME_TYPE}' mime item"
            ))
        })?;

    let card_json = match card_item.content_encoding.as_deref() {
        Some("zstd") => zstd::stream::decode_all(card_item.data.as_slice())
            .map_err(|e| MareError::Compression(format!("zstd decompress failed: {e}")))?,
        None => card_item.data.clone(),
        Some(other) => {
            return Err(MareError::Compression(format!(
                "unsupported content_encoding '{other}'"
            )));
        }
    };

    Ok(UnpackedAvif {
        primary_item_id: meta.primary_item_id,
        card_item_id: card_item.id,
        card_json,
        items: meta.items,
    })
}

/// Verify any `assets[]` entries whose `path` is `#item=N` and carry a `hash`.
pub fn verify_asset_hashes(unpacked: &UnpackedAvif, card_value: &Value) -> Result<(), MareError> {
    let Some(assets) = card_value.get("assets").and_then(Value::as_array) else {
        return Ok(());
    };
    for asset in assets {
        let Some(path) = asset.get("path").and_then(Value::as_str) else {
            continue;
        };
        let Some(expected) = asset.get("hash").and_then(Value::as_str) else {
            continue;
        };
        let Some(id_str) = path.strip_prefix("#item=") else {
            continue;
        };
        let id: u32 = id_str
            .parse()
            .map_err(|_| MareError::Container(format!("invalid asset fragment '{path}'")))?;
        let item =
            unpacked.items.iter().find(|i| i.id == id).ok_or_else(|| {
                MareError::Container(format!("asset references missing item {id}"))
            })?;
        let actual = sha256_prefixed(&item.data);
        if actual != expected {
            return Err(MareError::Integrity(format!(
                "asset item {id} hash mismatch: expected {expected}, got {actual}"
            )));
        }
    }
    Ok(())
}

/// Build a minimal synthetic AVIF container for testing container round-trips.
#[cfg(test)]
pub fn build_synthetic_avif(avatar_bytes: &[u8]) -> Vec<u8> {
    let mut ftyp = Vec::new();
    ftyp.extend_from_slice(b"avif");
    ftyp.extend_from_slice(&0u32.to_be_bytes());
    ftyp.extend_from_slice(b"avifmif1miaf");
    let ftyp_box = encode_box(b"ftyp", &ftyp);

    let meta = ParsedMeta {
        primary_item_id: 1,
        items: vec![ContainerItem {
            id: 1,
            item_type: *b"av01",
            protection_index: 0,
            name: String::new(),
            content_type: None,
            content_encoding: None,
            data: avatar_bytes.to_vec(),
        }],
        irefs: Vec::new(),
        extra_boxes: Vec::new(),
    };
    let placeholder = encode_meta(&meta, 0, 4, 4);
    let mdat_start = (ftyp_box.len() + placeholder.len() + 8) as u64;
    let final_meta = encode_meta(&meta, mdat_start, 4, 4);
    let mdat = encode_box(b"mdat", avatar_bytes);
    [ftyp_box, final_meta, mdat].concat()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn packs_repacks_and_verifies_without_touching_avatar_bytes() {
        let fake_avatar = b"\x00\x01\x02fake-av1-frame-bytes\xff";
        let avif = build_synthetic_avif(fake_avatar);
        let avatar_hash = sha256_prefixed(fake_avatar);
        let card = json!({
            "spec": "mare",
            "name": "Elara",
            "assets": [{ "id": "avatar", "role": "avatar", "path": "#item=1", "mime": "image/avif", "hash": avatar_hash }]
        });

        let packed1 = pack_card_into_avif(&avif, &card).unwrap();
        let unpacked1 = unpack_avif(&packed1).unwrap();
        assert_eq!(unpacked1.items[0].data, fake_avatar);
        assert_eq!(unpacked1.items.len(), 2);
        let parsed: Value = serde_json::from_slice(&unpacked1.card_json).unwrap();
        assert_eq!(parsed, card);
        verify_asset_hashes(&unpacked1, &parsed).unwrap();

        // Repacking is idempotent: still 2 items, updated JSON, untouched avatar.
        let card2 = json!({ "spec": "mare", "name": "Elara v2" });
        let packed2 = pack_card_into_avif(&packed1, &card2).unwrap();
        let unpacked2 = unpack_avif(&packed2).unwrap();
        assert_eq!(unpacked2.items.len(), 2);
        assert_eq!(unpacked2.items[0].data, fake_avatar);
        assert_eq!(
            serde_json::from_slice::<Value>(&unpacked2.card_json).unwrap(),
            card2
        );
    }
}

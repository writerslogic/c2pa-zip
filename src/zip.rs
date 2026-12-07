//! ZIP transport primitives for C2PA manifest embedding.
//!
//! Parses, rebuilds, and edits ZIP archives at the byte level to insert, read,
//! and remove a stored (uncompressed) manifest entry. All parsing is bounds-
//! checked against untrusted input; ZIP64 archives are rejected (fail-closed)
//! rather than mis-parsed.

use crate::error::Error;

/// ZIP signatures (little-endian on disk).
const EOCD_SIG: u32 = 0x0605_4b50;
const CD_HEADER_SIG: u32 = 0x0201_4b50;
const LOCAL_HEADER_SIG: u32 = 0x0403_4b50;
const DATA_DESCRIPTOR_SIG: u32 = 0x0807_4b50;
/// Minimum end-of-central-directory record length (no comment).
const EOCD_MIN_LEN: usize = 22;
/// Fixed central-directory-header length (before variable name/extra/comment).
const CD_HEADER_FIXED_LEN: usize = 46;
/// Fixed local-file-header length (before variable name/extra).
const LOCAL_HEADER_FIXED_LEN: usize = 30;
/// Sentinel values indicating a ZIP64 field is in use.
const ZIP64_SENTINEL_U32: u32 = 0xFFFF_FFFF;
const ZIP64_SENTINEL_U16: u16 = 0xFFFF;

/// Spec-mandated location + filename of the manifest store in a ZIP container.
pub const ZIP_MANIFEST_PATH: &str = "META-INF/content_credential.c2pa";

fn read_u16(buf: &[u8], at: usize) -> Result<u16, Error> {
    buf.get(at..at + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or(Error::Truncated)
}

fn read_u32(buf: &[u8], at: usize) -> Result<u32, Error> {
    buf.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(Error::Truncated)
}

/// A parsed central-directory entry: its name, local-header offset, and the byte
/// range of its own central-directory header.
struct CdEntry {
    name: String,
    flags: u16,
    method: u16,
    crc32: u32,
    compressed_size: usize,
    uncompressed_size: usize,
    local_header_offset: usize,
    cd_header_offset: usize,
    cd_header_len: usize,
}

/// Parsed ZIP layout: entries (sorted by local-header offset) and the offsets of
/// the central directory and the end-of-central-directory record.
struct ZipLayout {
    entries: Vec<CdEntry>,
    cd_start: usize,
    /// Offset of the end-of-central-directory record (end of the CD headers).
    eocd_offset: usize,
}

/// Locate the EOCD by scanning backwards for its signature, tolerating a trailing
/// ZIP comment of up to 65535 bytes.
fn find_eocd(bytes: &[u8]) -> Result<usize, Error> {
    if bytes.len() < EOCD_MIN_LEN {
        return Err(Error::NoEocd);
    }
    let max_comment = 0xFFFF;
    let scan_start = bytes.len().saturating_sub(EOCD_MIN_LEN + max_comment);
    // Search from the latest possible EOCD position backwards.
    for pos in (scan_start..=bytes.len() - EOCD_MIN_LEN).rev() {
        if read_u32(bytes, pos)? == EOCD_SIG {
            // Validate the comment length matches the remaining bytes so we don't
            // latch onto a false signature inside compressed data.
            let comment_len = read_u16(bytes, pos + 20)? as usize;
            if pos + EOCD_MIN_LEN + comment_len == bytes.len() {
                return Ok(pos);
            }
        }
    }
    Err(Error::NoEocd)
}

fn parse_layout(bytes: &[u8]) -> Result<ZipLayout, Error> {
    let eocd = find_eocd(bytes)?;

    let total_entries = read_u16(bytes, eocd + 10)?;
    let cd_size = read_u32(bytes, eocd + 12)?;
    let cd_offset = read_u32(bytes, eocd + 16)?;
    let comment_len = read_u16(bytes, eocd + 20)? as usize;

    if total_entries == ZIP64_SENTINEL_U16
        || cd_size == ZIP64_SENTINEL_U32
        || cd_offset == ZIP64_SENTINEL_U32
    {
        return Err(Error::Zip64Unsupported);
    }

    let cd_start = cd_offset as usize;
    let cd_through_eocd_end = eocd
        .checked_add(EOCD_MIN_LEN)
        .and_then(|e| e.checked_add(comment_len))
        .ok_or(Error::Truncated)?;
    if cd_start > eocd || cd_through_eocd_end > bytes.len() {
        return Err(Error::BadOffset);
    }

    // Walk the central directory headers.
    let mut entries = Vec::with_capacity(total_entries as usize);
    let mut cursor = cd_start;
    for _ in 0..total_entries {
        if read_u32(bytes, cursor)? != CD_HEADER_SIG {
            return Err(Error::Truncated);
        }
        let name_len = read_u16(bytes, cursor + 28)? as usize;
        let extra_len = read_u16(bytes, cursor + 30)? as usize;
        let comment = read_u16(bytes, cursor + 32)? as usize;
        let local_off = read_u32(bytes, cursor + 42)?;
        let flags = read_u16(bytes, cursor + 8)?;
        let method = read_u16(bytes, cursor + 10)?;
        let crc32 = read_u32(bytes, cursor + 16)?;
        let compressed_size = read_u32(bytes, cursor + 20)?;
        let uncompressed_size = read_u32(bytes, cursor + 24)?;
        if local_off == ZIP64_SENTINEL_U32 {
            return Err(Error::Zip64Unsupported);
        }
        if compressed_size == ZIP64_SENTINEL_U32 || uncompressed_size == ZIP64_SENTINEL_U32 {
            return Err(Error::Zip64Unsupported);
        }
        let name_start = cursor
            .checked_add(CD_HEADER_FIXED_LEN)
            .ok_or(Error::Truncated)?;
        let name_end = name_start.checked_add(name_len).ok_or(Error::Truncated)?;
        let name_bytes = bytes.get(name_start..name_end).ok_or(Error::Truncated)?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| Error::NonUtf8Name)?
            .to_string();

        let local_off = local_off as usize;
        if local_off >= cd_start {
            return Err(Error::BadOffset);
        }
        let next = name_end
            .checked_add(extra_len)
            .and_then(|c| c.checked_add(comment))
            .ok_or(Error::Truncated)?;
        if next > eocd {
            return Err(Error::Truncated);
        }
        entries.push(CdEntry {
            name,
            flags,
            method,
            crc32,
            compressed_size: compressed_size as usize,
            uncompressed_size: uncompressed_size as usize,
            local_header_offset: local_off,
            cd_header_offset: cursor,
            cd_header_len: next - cursor,
        });

        cursor = next;
    }

    // Sort by local-header offset so each entry's byte range ends at the next
    // entry's local header (entries are stored contiguously before the CD).
    entries.sort_by_key(|e| e.local_header_offset);

    Ok(ZipLayout {
        entries,
        cd_start,
        eocd_offset: eocd,
    })
}

/// Append a stored (uncompressed) local file header for `name` to `out`.
/// Writes the fixed header and the filename; the caller appends the file data.
/// General purpose flag 0, method 0 (stored), zeroed mod time/date.
fn write_local_header(out: &mut Vec<u8>, name: &[u8], crc: u32, size: u32, name_len: u16) {
    out.extend_from_slice(&LOCAL_HEADER_SIG.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method = stored
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes()); // compressed
    out.extend_from_slice(&size.to_le_bytes()); // uncompressed
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name);
}

/// Append a central-directory header for `name` (a stored entry at
/// `local_off`) to `out`. Field order/magic mirror [`write_local_header`].
fn write_cd_header(
    out: &mut Vec<u8>,
    name: &[u8],
    crc: u32,
    size: u32,
    name_len: u16,
    local_off: u32,
) {
    out.extend_from_slice(&CD_HEADER_SIG.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method
    out.extend_from_slice(&0u16.to_le_bytes()); // time
    out.extend_from_slice(&0u16.to_le_bytes()); // date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes()); // compressed
    out.extend_from_slice(&size.to_le_bytes()); // uncompressed
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&local_off.to_le_bytes());
    out.extend_from_slice(name);
}

/// CRC-32 (IEEE, as used by ZIP) of a byte slice.
fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Insert a stored (uncompressed) ZIP entry `name` with `content`, returning the
/// new archive. The entry is appended after existing file data (before the
/// central directory), so existing entries keep their byte offsets; the central
/// directory and EOCD are rebuilt to include the new entry.
///
/// The caller is responsible for ensuring no entry named `name` already exists;
/// [`remove_zip_entry`] is used first when replacing.
pub(crate) fn insert_zip_entry(bytes: &[u8], name: &str, content: &[u8]) -> Result<Vec<u8>, Error> {
    let layout = parse_layout(bytes)?;
    let name_b = name.as_bytes();
    let name_len = u16::try_from(name_b.len()).map_err(|_| Error::Truncated)?;
    let size = u32::try_from(content.len()).map_err(|_| Error::Truncated)?;
    let crc = crc32(content);

    // File data of existing entries is unchanged; the new entry goes at cd_start.
    let manifest_local_offset =
        u32::try_from(layout.cd_start).map_err(|_| Error::Zip64Unsupported)?;
    let mut out = Vec::with_capacity(bytes.len() + content.len() + 128);
    out.extend_from_slice(&bytes[..layout.cd_start]);

    // Local file header for the stored entry, then its data.
    write_local_header(&mut out, name_b, crc, size, name_len);
    out.extend_from_slice(content);

    let new_cd_start = u32::try_from(out.len()).map_err(|_| Error::Zip64Unsupported)?;
    // Copy the original central directory headers verbatim (offsets still valid).
    out.extend_from_slice(&bytes[layout.cd_start..layout.eocd_offset]);

    // New central directory header for the inserted entry.
    write_cd_header(&mut out, name_b, crc, size, name_len, manifest_local_offset);

    let new_cd_size =
        u32::try_from(out.len() - new_cd_start as usize).map_err(|_| Error::Truncated)?;
    let total_entries =
        u16::try_from(layout.entries.len() + 1).map_err(|_| Error::Zip64Unsupported)?;

    // End of central directory record (no comment).
    out.extend_from_slice(&EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // this disk
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&total_entries.to_le_bytes()); // entries this disk
    out.extend_from_slice(&total_entries.to_le_bytes()); // total entries
    out.extend_from_slice(&new_cd_size.to_le_bytes());
    out.extend_from_slice(&new_cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}

/// Read the stored content of a named entry (e.g. the manifest) from a ZIP.
/// Returns `Ok(None)` if the entry is absent.
/// Byte range of entry `i`'s stored content, after its local header.
fn entry_content_range(
    bytes: &[u8],
    layout: &ZipLayout,
    i: usize,
) -> Result<std::ops::Range<usize>, Error> {
    let lh = layout.entries[i].local_header_offset;
    if read_u32(bytes, lh)? != LOCAL_HEADER_SIG {
        return Err(Error::Truncated);
    }
    let entry = &layout.entries[i];
    let local_flags = read_u16(bytes, lh + 6)?;
    if local_flags != entry.flags {
        return Err(Error::BadOffset);
    }
    let name_len = read_u16(bytes, lh + 26)? as usize;
    let extra_len = read_u16(bytes, lh + 28)? as usize;
    let start = lh
        .checked_add(LOCAL_HEADER_FIXED_LEN)
        .and_then(|c| c.checked_add(name_len))
        .and_then(|c| c.checked_add(extra_len))
        .ok_or(Error::Truncated)?;
    let end = start
        .checked_add(entry.compressed_size)
        .ok_or(Error::Truncated)?;
    if end > entry_boundary(layout, i) {
        return Err(Error::BadOffset);
    }
    if end > bytes.len() {
        return Err(Error::Truncated);
    }
    Ok(start..end)
}

fn entry_boundary(layout: &ZipLayout, i: usize) -> usize {
    layout
        .entries
        .get(i + 1)
        .map(|next| next.local_header_offset)
        .unwrap_or(layout.cd_start)
}

/// The member binding range: local header, name/extra fields, compressed file
/// data, and the data descriptor when general-purpose bit 3 is set.
fn entry_binding_range(
    bytes: &[u8],
    layout: &ZipLayout,
    i: usize,
) -> Result<std::ops::Range<usize>, Error> {
    let entry = &layout.entries[i];
    let content = entry_content_range(bytes, layout, i)?;
    let mut end = content.end;
    if entry.flags & 0x0008 != 0 {
        if read_u32(bytes, end).ok() == Some(DATA_DESCRIPTOR_SIG) {
            end = end.checked_add(4).ok_or(Error::Truncated)?;
        }
        let descriptor_end = end.checked_add(12).ok_or(Error::Truncated)?;
        if descriptor_end > entry_boundary(layout, i) {
            return Err(Error::MalformedDataDescriptor);
        }
        if read_u32(bytes, end)? != entry.crc32
            || read_u32(bytes, end + 4)? as usize != entry.compressed_size
            || read_u32(bytes, end + 8)? as usize != entry.uncompressed_size
        {
            return Err(Error::MalformedDataDescriptor);
        }
        end = descriptor_end;
    } else if read_u32(bytes, entry.local_header_offset + 14)? != entry.crc32
        || read_u32(bytes, entry.local_header_offset + 18)? as usize != entry.compressed_size
        || read_u32(bytes, entry.local_header_offset + 22)? as usize != entry.uncompressed_size
    {
        return Err(Error::BadOffset);
    }
    Ok(entry.local_header_offset..end)
}

/// Reads any entry's raw content without the manifest-specific
/// stored/unencrypted check [`read_manifest_entry`] applies -- used only by
/// tests to inspect ordinary (non-manifest) entries after a round trip.
#[cfg(test)]
pub(crate) fn read_zip_entry_content<'a>(
    bytes: &'a [u8],
    name: &str,
) -> Result<Option<&'a [u8]>, Error> {
    let layout = parse_layout(bytes)?;
    for (i, entry) in layout.entries.iter().enumerate() {
        if entry.name != name {
            continue;
        }
        let range = entry_content_range(bytes, &layout, i)?;
        return bytes.get(range).map(Some).ok_or(Error::Truncated);
    }
    Ok(None)
}

/// Overwrite the manifest entry's content in place, touching nothing else:
/// not its own size fields, not any other entry's bytes, not the central
/// directory or EOCD offsets. `new_content` must be exactly as long as the
/// placeholder [`insert_zip_entry`] (via `embed_manifest`) originally wrote.
///
/// This is the second half of the two-pass flow the `c2pa.hash.data`
/// assertion requires: reserve a placeholder of the real manifest's eventual
/// size, hash the archive via [`central_directory_ranges`], sign, then call
/// this to drop the signed bytes in without touching anything the hash
/// already covers. [`embed_manifest`]/[`insert_zip_entry`] cannot be reused
/// for the second pass because they always fully rebuild the central
/// directory and EOCD from scratch, recomputing the manifest entry's own
/// size fields and the EOCD's central-directory offset -- harmless when the
/// final manifest happens to be exactly the placeholder's length, but
/// silently invalidating the pass-1 hash otherwise, since only the 4-byte
/// CRC is excluded from what gets hashed.
pub(crate) fn fill_manifest(
    bytes: &[u8],
    name: &str,
    new_content: &[u8],
) -> Result<Vec<u8>, Error> {
    let layout = parse_layout(bytes)?;
    let i = layout
        .entries
        .iter()
        .position(|e| e.name == name)
        .ok_or(Error::Truncated)?;
    let entry = &layout.entries[i];
    if entry.method != 0 || entry.flags & 1 != 0 {
        return Err(Error::ManifestEntryNotStoredOrEncrypted);
    }
    let range = entry_content_range(bytes, &layout, i)?;
    if new_content.len() != range.len() {
        return Err(Error::Truncated);
    }

    let mut out = bytes.to_vec();
    out[range.clone()].copy_from_slice(new_content);
    let crc = crc32(new_content);
    let local_crc_at = entry.local_header_offset + 14;
    let cd_crc_at = entry.cd_header_offset + 16;
    out[local_crc_at..local_crc_at + 4].copy_from_slice(&crc.to_le_bytes());
    out[cd_crc_at..cd_crc_at + 4].copy_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// As [`read_zip_entry_content`], but additionally enforces the manifest
/// entry's own required shape: stored (compression method 0), unencrypted
/// (general-purpose flag bit 0 clear). The spec requires both of this
/// specific entry -- ordinary member entries are explicitly allowed to be
/// compressed or encrypted -- but nothing previously checked either one on
/// read, so a third-party-produced archive with a deflated or encrypted
/// entry at this path would be silently accepted and its raw
/// deflated/encrypted bytes handed back as "the manifest".
pub(crate) fn read_manifest_entry<'a>(
    bytes: &'a [u8],
    name: &str,
) -> Result<Option<&'a [u8]>, Error> {
    let layout = parse_layout(bytes)?;
    for (i, entry) in layout.entries.iter().enumerate() {
        if entry.name != name {
            continue;
        }
        if entry.method != 0 || entry.flags & 1 != 0 {
            return Err(Error::ManifestEntryNotStoredOrEncrypted);
        }
        let range = entry_content_range(bytes, &layout, i)?;
        return bytes.get(range).map(Some).ok_or(Error::Truncated);
    }
    Ok(None)
}

/// Raw view of one entry, for callers that decode its content themselves.
pub(crate) struct RawEntry<'a> {
    pub(crate) flags: u16,
    pub(crate) method: u16,
    pub(crate) uncompressed_size: usize,
    pub(crate) raw: &'a [u8],
}

/// A named entry's general-purpose flags, compression method, declared
/// uncompressed size and raw (still compressed) content, or `None` if absent.
pub(crate) fn entry_for_read<'a>(
    bytes: &'a [u8],
    name: &str,
) -> Result<Option<RawEntry<'a>>, Error> {
    let layout = parse_layout(bytes)?;
    for (i, entry) in layout.entries.iter().enumerate() {
        if entry.name == name {
            let range = entry_content_range(bytes, &layout, i)?;
            let raw = bytes.get(range).ok_or(Error::Truncated)?;
            return Ok(Some(RawEntry {
                flags: entry.flags,
                method: entry.method,
                uncompressed_size: entry.uncompressed_size,
                raw,
            }));
        }
    }
    Ok(None)
}

/// Every entry's name and complete member-binding range, in archive order.
pub(crate) fn member_ranges(bytes: &[u8]) -> Result<Vec<(String, std::ops::Range<usize>)>, Error> {
    let layout = parse_layout(bytes)?;
    (0..layout.entries.len())
        .map(|i| {
            validate_member_uri(&layout.entries[i].name)?;
            Ok((
                layout.entries[i].name.clone(),
                entry_binding_range(bytes, &layout, i)?,
            ))
        })
        .collect()
}

fn validate_member_uri(name: &str) -> Result<(), Error> {
    // C2PA 2.5: a collection `uri` shall not contain a query component.
    if name.contains('?')
        || name
            .split('/')
            .any(|segment| segment == "." || segment == "..")
    {
        return Err(Error::InvalidMemberPath(name.to_string()));
    }
    Ok(())
}

/// From the first central directory header to the end of the archive, which
/// covers every central directory header and the end-of-central-directory
/// record (including any trailing comment, which is part of that record).
pub(crate) fn central_directory_range(bytes: &[u8]) -> Result<std::ops::Range<usize>, Error> {
    let ranges = central_directory_ranges(bytes)?;
    if ranges.len() != 1 {
        return Err(Error::NonContiguousCentralDirectoryHash);
    }
    Ok(ranges[0].clone())
}

pub(crate) fn central_directory_ranges(bytes: &[u8]) -> Result<Vec<std::ops::Range<usize>>, Error> {
    let layout = parse_layout(bytes)?;
    if layout.cd_start > bytes.len() || layout.cd_start > layout.eocd_offset {
        return Err(Error::BadOffset);
    }
    let manifest = layout
        .entries
        .iter()
        .find(|entry| entry.name == ZIP_MANIFEST_PATH);
    if let Some(entry) = manifest {
        let crc_start = entry.cd_header_offset + 16;
        let crc_end = crc_start + 4;
        Ok(vec![layout.cd_start..crc_start, crc_end..bytes.len()])
    } else {
        Ok(std::iter::once(layout.cd_start..bytes.len()).collect())
    }
}

/// Remove the entry named `name`, rebuilding the archive (file data + central
/// directory + EOCD). Entries retain their relative order; their local-header
/// offsets are recomputed. Returns a byte-identical copy when `name` is absent.
pub(crate) fn remove_zip_entry(bytes: &[u8], name: &str) -> Result<Vec<u8>, Error> {
    let layout = parse_layout(bytes)?;
    if !layout.entries.iter().any(|e| e.name == name) {
        return Ok(bytes.to_vec());
    }

    let mut out = Vec::with_capacity(bytes.len());
    // Retained entries paired with their new local-header offsets, in offset order.
    let mut retained: Vec<(&CdEntry, u32)> = Vec::with_capacity(layout.entries.len());
    for (i, entry) in layout.entries.iter().enumerate() {
        let range = entry_binding_range(bytes, &layout, i)?;
        if entry.name == name {
            continue;
        }
        let data = bytes.get(range).ok_or(Error::Truncated)?;
        let new_off = u32::try_from(out.len()).map_err(|_| Error::Zip64Unsupported)?;
        out.extend_from_slice(data);
        retained.push((entry, new_off));
    }

    let new_cd_start = u32::try_from(out.len()).map_err(|_| Error::Zip64Unsupported)?;
    for (entry, new_off) in &retained {
        let hdr = bytes
            .get(entry.cd_header_offset..entry.cd_header_offset + entry.cd_header_len)
            .ok_or(Error::Truncated)?;
        let start = out.len();
        out.extend_from_slice(hdr);
        // Patch the local-header-offset field (CD header offset 42) to the new value.
        out[start + 42..start + 46].copy_from_slice(&new_off.to_le_bytes());
    }

    let cd_size = u32::try_from(out.len() - new_cd_start as usize).map_err(|_| Error::Truncated)?;
    let total_entries = u16::try_from(retained.len()).map_err(|_| Error::Zip64Unsupported)?;

    out.extend_from_slice(&EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // this disk
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&total_entries.to_le_bytes()); // entries this disk
    out.extend_from_slice(&total_entries.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&new_cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn crc32_for_tests(data: &[u8]) -> u32 {
        crc32(data)
    }

    /// Build a minimal, valid ZIP with stored (uncompressed) entries so the byte
    /// layout is deterministic and the parser can be checked against known ranges.
    pub(crate) fn build_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        let mut offsets = Vec::new();

        for (name, data) in files {
            let local_off = out.len() as u32;
            offsets.push(local_off);
            let name_b = name.as_bytes();
            write_local_header(
                &mut out,
                name_b,
                crc32(data),
                data.len() as u32,
                name_b.len() as u16,
            );
            out.extend_from_slice(data);
        }

        let cd_start = out.len() as u32;
        for (i, (name, data)) in files.iter().enumerate() {
            let name_b = name.as_bytes();
            write_cd_header(
                &mut cd,
                name_b,
                crc32(data),
                data.len() as u32,
                name_b.len() as u16,
                offsets[i],
            );
        }
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        out.extend_from_slice(&EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        out.extend_from_slice(&(files.len() as u16).to_le_bytes()); // entries this disk
        out.extend_from_slice(&(files.len() as u16).to_le_bytes()); // total entries
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out
    }

    #[test]
    fn parses_entries_in_offset_order() {
        let zip = build_zip(&[
            ("mimetype", b"application/epub+zip"),
            ("content.xml", b"<doc>hello</doc>"),
        ]);
        let layout = parse_layout(&zip).unwrap();
        assert_eq!(layout.entries.len(), 2);
        assert_eq!(layout.entries[0].name, "mimetype");
        assert_eq!(layout.entries[1].name, "content.xml");
    }

    #[test]
    fn tolerates_trailing_comment() {
        let mut zip = build_zip(&[("a.txt", b"AAAA")]);
        // Rewrite the EOCD comment length and append the comment bytes.
        let eocd = zip.len() - EOCD_MIN_LEN;
        let comment = b"a trailing zip comment";
        let clen = comment.len() as u16;
        zip[eocd + 20..eocd + 22].copy_from_slice(&clen.to_le_bytes());
        zip.extend_from_slice(comment);
        let layout = parse_layout(&zip).unwrap();
        assert_eq!(layout.entries.len(), 1);
    }

    #[test]
    fn insert_appends_and_keeps_existing_bytes_stable() {
        let zip = build_zip(&[("content.xml", b"<doc/>"), ("styles.xml", b"body{}")]);
        let cd_start = parse_layout(&zip).unwrap().cd_start;
        let out = insert_zip_entry(&zip, ZIP_MANIFEST_PATH, b"MANIFEST").unwrap();
        // Every byte before the original central directory is unchanged.
        assert_eq!(&out[..cd_start], &zip[..cd_start]);
        let content = read_zip_entry_content(&out, ZIP_MANIFEST_PATH)
            .unwrap()
            .unwrap();
        assert_eq!(content, b"MANIFEST");
    }

    #[test]
    fn insert_sets_valid_crc() {
        let zip = build_zip(&[("a.txt", b"AAAA")]);
        let out = insert_zip_entry(&zip, ZIP_MANIFEST_PATH, b"hello world").unwrap();
        let layout = parse_layout(&out).unwrap();
        let m = layout
            .entries
            .iter()
            .find(|e| e.name == ZIP_MANIFEST_PATH)
            .unwrap();
        let local_crc = read_u32(&out, m.local_header_offset + 14).unwrap();
        let cd_crc = read_u32(&out, m.cd_header_offset + 16).unwrap();
        assert_eq!(local_crc, crc32(b"hello world"));
        assert_eq!(cd_crc, crc32(b"hello world"));
    }

    #[test]
    fn read_absent_entry_is_none() {
        let zip = build_zip(&[("a.txt", b"AAAA")]);
        assert!(read_zip_entry_content(&zip, ZIP_MANIFEST_PATH)
            .unwrap()
            .is_none());
    }

    #[test]
    fn remove_absent_entry_is_byte_identical() {
        let zip = build_zip(&[("a.txt", b"AAAA")]);
        let out = remove_zip_entry(&zip, ZIP_MANIFEST_PATH).unwrap();
        assert_eq!(out, zip);
    }

    #[test]
    fn remove_middle_entry_rebuilds_valid_archive() {
        let zip = build_zip(&[("a.txt", b"AAAA"), ("b.txt", b"BBBB"), ("c.txt", b"CCCC")]);
        let out = remove_zip_entry(&zip, "b.txt").unwrap();
        let layout = parse_layout(&out).unwrap();
        assert_eq!(layout.entries.len(), 2);
        assert_eq!(
            read_zip_entry_content(&out, "a.txt").unwrap().unwrap(),
            b"AAAA"
        );
        assert_eq!(
            read_zip_entry_content(&out, "c.txt").unwrap().unwrap(),
            b"CCCC"
        );
        assert!(read_zip_entry_content(&out, "b.txt").unwrap().is_none());
    }

    #[test]
    fn streamed_entry_uses_central_size_and_includes_data_descriptor() {
        let name = "stream.txt";
        let data = b"streamed bytes";
        let mut zip = build_zip(&[(name, data.as_slice())]);
        let original = parse_layout(&zip).unwrap();
        let old_cd = original.cd_start;
        let crc = crc32(data);

        // Bit 3 means the local CRC and sizes are deferred to a descriptor.
        zip[6..8].copy_from_slice(&8u16.to_le_bytes());
        zip[14..26].fill(0);
        let mut descriptor = Vec::new();
        descriptor.extend_from_slice(&DATA_DESCRIPTOR_SIG.to_le_bytes());
        descriptor.extend_from_slice(&crc.to_le_bytes());
        descriptor.extend_from_slice(&(data.len() as u32).to_le_bytes());
        descriptor.extend_from_slice(&(data.len() as u32).to_le_bytes());
        zip.splice(old_cd..old_cd, descriptor);

        let new_cd = old_cd + 16;
        zip[new_cd + 8..new_cd + 10].copy_from_slice(&8u16.to_le_bytes());
        let eocd = zip.len() - EOCD_MIN_LEN;
        zip[eocd + 16..eocd + 20].copy_from_slice(&(new_cd as u32).to_le_bytes());

        let layout = parse_layout(&zip).unwrap();
        let content = entry_content_range(&zip, &layout, 0).unwrap();
        assert_eq!(&zip[content], data);
        let binding = entry_binding_range(&zip, &layout, 0).unwrap();
        assert!(zip[binding.clone()].starts_with(b"PK\x03\x04"));
        assert_eq!(binding.end, new_cd);
    }

    #[test]
    fn rejects_non_zip() {
        assert!(matches!(
            parse_layout(b"not a zip file at all"),
            Err(Error::NoEocd)
        ));
        assert!(matches!(parse_layout(&[]), Err(Error::NoEocd)));
    }

    #[test]
    fn rejects_zip64_sentinels() {
        let mut zip = build_zip(&[("a.txt", b"AAAA")]);
        let eocd = zip.len() - EOCD_MIN_LEN;
        // Set the CD offset field to the ZIP64 sentinel.
        zip[eocd + 16..eocd + 20].copy_from_slice(&ZIP64_SENTINEL_U32.to_le_bytes());
        assert!(matches!(parse_layout(&zip), Err(Error::Zip64Unsupported)));
    }

    #[test]
    fn rejects_truncation() {
        let zip = build_zip(&[("a.txt", b"AAAA")]);
        // Drop the last byte so the EOCD comment length no longer matches.
        let truncated = &zip[..zip.len() - 1];
        assert!(parse_layout(truncated).is_err());
    }

    #[test]
    fn rejects_out_of_range_cd_offset() {
        let mut zip = build_zip(&[("a.txt", b"AAAA")]);
        let eocd = zip.len() - EOCD_MIN_LEN;
        // Point the central directory past the EOCD record.
        let bad = (eocd + 1) as u32;
        zip[eocd + 16..eocd + 20].copy_from_slice(&bad.to_le_bytes());
        assert!(matches!(parse_layout(&zip), Err(Error::BadOffset)));
    }
}

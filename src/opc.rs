//! Open Packaging Conventions (OPC) content-type declaration.
//!
//! C2PA 2.5 ("Placement of the Manifest Store"): when the ZIP-based format is an
//! OPC package (Office Open XML, OpenXPS), the claim generator shall ensure
//! `[Content_Types].xml` declares the media type `application/c2pa` for the
//! manifest, either with a `Default` element for the `c2pa` extension or an
//! `Override` element for `/META-INF/content_credential.c2pa`, and shall do so
//! before computing the collection data hash.

use crate::error::Error;
use crate::inflate::inflate;
use crate::zip::{self, ZIP_MANIFEST_PATH};

/// Name of the OPC content types part.
pub(crate) const CONTENT_TYPES_PATH: &str = "[Content_Types].xml";
const C2PA_MEDIA_TYPE: &str = "application/c2pa";
const C2PA_EXTENSION: &str = "c2pa";
/// Upper bound on the decompressed size of `[Content_Types].xml` we will read.
const MAX_CONTENT_TYPES_LEN: usize = 4 * 1024 * 1024;

/// Attribute value of `name` within a start tag's text, if present.
fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = tag;
    while let Some(at) = rest.find(name) {
        let before_ok = rest[..at]
            .chars()
            .next_back()
            .is_none_or(|c| c.is_ascii_whitespace());
        let after = rest[at + name.len()..].trim_start();
        if before_ok {
            if let Some(after) = after.strip_prefix('=') {
                let after = after.trim_start();
                let quote = after.chars().next()?;
                if quote == '"' || quote == '\'' {
                    let body = &after[1..];
                    return body.find(quote).map(|end| &body[..end]);
                }
            }
        }
        rest = &rest[at + name.len()..];
    }
    None
}

/// Start tags (`<Name ...>` or `<Name .../>`) with the given local name.
fn tags<'a>(xml: &'a str, local: &str) -> Vec<&'a str> {
    let needle = format!("<{local}");
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(at) = rest.find(&needle) {
        let after = &rest[at + needle.len()..];
        let boundary = after
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_whitespace() || c == '>' || c == '/');
        match after.find('>') {
            Some(end) if boundary => {
                found.push(&after[..end]);
                rest = &after[end..];
            }
            _ => break,
        }
    }
    found
}

/// Add the C2PA media type declaration to a `[Content_Types].xml` document.
///
/// Returns `Ok(None)` when the part already declares `application/c2pa` for the
/// manifest, otherwise the edited document. A `Default` for the `c2pa`
/// extension is added unless the extension is already mapped to another type,
/// in which case an `Override` for the manifest part is added instead.
///
/// # Errors
///
/// [`Error::InvalidContentTypes`] if the document has no `Types` element, or
/// already overrides the manifest part with a different media type.
pub fn declare_c2pa_content_type(xml: &str) -> Result<Option<String>, Error> {
    let part_name = format!("/{ZIP_MANIFEST_PATH}");
    let mut default_conflict = false;
    for tag in tags(xml, "Default") {
        if attr(tag, "Extension").is_some_and(|e| e.eq_ignore_ascii_case(C2PA_EXTENSION)) {
            if attr(tag, "ContentType") == Some(C2PA_MEDIA_TYPE) {
                return Ok(None);
            }
            default_conflict = true;
        }
    }
    for tag in tags(xml, "Override") {
        if attr(tag, "PartName").is_some_and(|p| p.eq_ignore_ascii_case(&part_name)) {
            return if attr(tag, "ContentType") == Some(C2PA_MEDIA_TYPE) {
                Ok(None)
            } else {
                Err(Error::InvalidContentTypes)
            };
        }
    }

    let types_at = xml.find("<Types").ok_or(Error::InvalidContentTypes)?;
    let after_name = &xml[types_at + "<Types".len()..];
    if !after_name.starts_with(|c: char| c.is_ascii_whitespace() || c == '>') {
        return Err(Error::InvalidContentTypes);
    }
    let close = after_name.find('>').ok_or(Error::InvalidContentTypes)?;
    if after_name[..close].ends_with('/') {
        return Err(Error::InvalidContentTypes);
    }
    let insert_at = types_at + "<Types".len() + close + 1;
    let element = if default_conflict {
        format!("<Override PartName=\"{part_name}\" ContentType=\"{C2PA_MEDIA_TYPE}\"/>")
    } else {
        format!("<Default Extension=\"{C2PA_EXTENSION}\" ContentType=\"{C2PA_MEDIA_TYPE}\"/>")
    };
    let mut out = String::with_capacity(xml.len() + element.len());
    out.push_str(&xml[..insert_at]);
    out.push_str(&element);
    out.push_str(&xml[insert_at..]);
    Ok(Some(out))
}

/// Ensure an OPC package declares the C2PA media type, returning the archive to
/// embed into. An archive without `[Content_Types].xml` is returned unchanged.
///
/// The edited `[Content_Types].xml` is rewritten as a stored entry appended to
/// the archive; it must therefore happen before the collection data hash is
/// computed, which is why `embed_manifest` calls it.
pub(crate) fn ensure_content_type_declared(zip: &[u8]) -> Result<Vec<u8>, Error> {
    let Some(entry) = zip::entry_for_read(zip, CONTENT_TYPES_PATH)? else {
        return Ok(zip.to_vec());
    };
    let (flags, method, uncompressed, raw) = (
        entry.flags,
        entry.method,
        entry.uncompressed_size,
        entry.raw,
    );
    if flags & 1 != 0 {
        return Err(Error::InvalidContentTypes);
    }
    let limit = uncompressed.min(MAX_CONTENT_TYPES_LEN);
    let bytes = match method {
        0 => raw.to_vec(),
        8 => inflate(raw, limit)?,
        _ => return Err(Error::InvalidContentTypes),
    };
    if bytes.len() != uncompressed {
        return Err(Error::Truncated);
    }
    let xml = std::str::from_utf8(&bytes).map_err(|_| Error::InvalidContentTypes)?;
    match declare_c2pa_content_type(xml)? {
        None => Ok(zip.to_vec()),
        Some(edited) => {
            let base = zip::remove_zip_entry(zip, CONTENT_TYPES_PATH)?;
            zip::insert_zip_entry(&base, CONTENT_TYPES_PATH, edited.as_bytes())
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::zip::tests::build_zip;
    use crate::{
        central_directory_ranges, collection_members, embed_manifest, fill_manifest, read_manifest,
    };

    pub(crate) const PLAIN_TYPES: &str = "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/></Types>";
    /// `PLAIN_TYPES` as a raw DEFLATE stream.
    const PLAIN_TYPES_DEFLATED: &[u8] = &[
        0xb3, 0x09, 0xa9, 0x2c, 0x48, 0x2d, 0x56, 0xa8, 0xc8, 0xcd, 0xc9, 0x2b, 0xb6, 0x55, 0xca,
        0x28, 0x29, 0x29, 0xb0, 0xd2, 0xd7, 0x2f, 0x4e, 0xce, 0x48, 0xcd, 0x4d, 0x2c, 0xd6, 0xcb,
        0x2f, 0x48, 0xcd, 0x03, 0xca, 0xa4, 0xe5, 0x17, 0xe5, 0x26, 0x96, 0x00, 0xb9, 0x45, 0xe9,
        0xfa, 0x05, 0x89, 0xc9, 0xd9, 0x89, 0xe9, 0xa9, 0xfa, 0x46, 0x06, 0x06, 0x66, 0xfa, 0xc9,
        0xf9, 0x79, 0x25, 0xa9, 0x79, 0x25, 0xba, 0x25, 0x20, 0x33, 0x94, 0xec, 0x6c, 0x5c, 0x52,
        0xd3, 0x12, 0x4b, 0x73, 0x4a, 0x14, 0x5c, 0x2b, 0x80, 0xc2, 0xc5, 0x99, 0xf9, 0x79, 0xb6,
        0x4a, 0x45, 0xa9, 0x39, 0xc5, 0x4a, 0x0a, 0xce, 0x10, 0x85, 0x20, 0xbb, 0x6c, 0x95, 0x12,
        0x0b, 0x0a, 0x72, 0x32, 0x93, 0x13, 0x4b, 0x80, 0xf2, 0xfa, 0x65, 0x79, 0x29, 0x68, 0xb6,
        0xe8, 0x42, 0x6d, 0xd0, 0x03, 0xea, 0x04, 0xab, 0x29, 0xce, 0xc8, 0x2c, 0x28, 0xd6, 0x06,
        0x2a, 0x50, 0xd2, 0xc7, 0x6a, 0x03, 0x48, 0x06, 0xb7, 0x05, 0x50, 0x7d, 0xfa, 0x60, 0x6f,
        0xda, 0x01, 0x00,
    ];

    fn declared(xml: &str) -> bool {
        declare_c2pa_content_type(xml).unwrap().is_none()
    }

    #[test]
    fn adds_a_default_for_the_c2pa_extension_once() {
        let edited = declare_c2pa_content_type(PLAIN_TYPES).unwrap().unwrap();
        assert!(edited.contains("<Default Extension=\"c2pa\" ContentType=\"application/c2pa\"/>"));
        assert!(edited.starts_with("<Types xmlns="));
        assert!(declared(&edited), "second pass must be a no-op");
    }

    #[test]
    fn existing_declarations_are_recognised() {
        assert!(declared(
            "<Types><Default Extension='C2PA' ContentType='application/c2pa'/></Types>"
        ));
        assert!(declared(
            "<Types><Override PartName=\"/META-INF/content_credential.c2pa\" ContentType=\"application/c2pa\"/></Types>"
        ));
    }

    #[test]
    fn a_conflicting_default_gets_a_part_override() {
        let xml = "<Types><Default Extension=\"c2pa\" ContentType=\"text/plain\"/></Types>";
        let edited = declare_c2pa_content_type(xml).unwrap().unwrap();
        assert!(edited.contains(
            "<Override PartName=\"/META-INF/content_credential.c2pa\" ContentType=\"application/c2pa\"/>"
        ));
        assert!(declared(&edited));
    }

    #[test]
    fn a_conflicting_override_or_missing_types_element_is_an_error() {
        for xml in [
            "<Types><Override PartName=\"/META-INF/content_credential.c2pa\" ContentType=\"text/plain\"/></Types>",
            "<Other/>",
            "<Types/>",
            "<TypesX></TypesX>",
        ] {
            assert!(matches!(declare_c2pa_content_type(xml), Err(Error::InvalidContentTypes)), "{xml}");
        }
    }

    fn opc_zip(content_types: &str) -> Vec<u8> {
        build_zip(&[
            (CONTENT_TYPES_PATH, content_types.as_bytes()),
            ("word/document.xml", b"<doc/>"),
        ])
    }

    #[test]
    fn embedding_declares_the_type_before_the_hash_inputs_are_taken() {
        let out = embed_manifest(&opc_zip(PLAIN_TYPES), &[0u8; 32]).unwrap();
        let ct = crate::zip::read_zip_entry_content(&out, CONTENT_TYPES_PATH)
            .unwrap()
            .unwrap();
        assert!(declared(std::str::from_utf8(ct).unwrap()));
        assert_eq!(read_manifest(&out).unwrap().unwrap(), vec![0u8; 32]);

        // The second pass must not change anything the first-pass hash covered.
        let filled = fill_manifest(&out, &[7u8; 32]).unwrap();
        let before: Vec<_> = collection_members(&out)
            .unwrap()
            .into_iter()
            .map(|m| (m.name, out[m.content].to_vec()))
            .collect();
        let after: Vec<_> = collection_members(&filled)
            .unwrap()
            .into_iter()
            .map(|m| (m.name, filled[m.content].to_vec()))
            .collect();
        assert_eq!(before, after);
        assert!(before.iter().any(|(n, _)| n == CONTENT_TYPES_PATH));
        let cd = |z: &[u8]| {
            central_directory_ranges(z)
                .unwrap()
                .into_iter()
                .map(|r| z[r].len())
                .sum::<usize>()
        };
        assert_eq!(cd(&out), cd(&filled));
    }

    #[test]
    fn embedding_twice_is_idempotent_and_non_opc_zips_are_untouched() {
        let once = embed_manifest(&opc_zip(PLAIN_TYPES), &[1u8; 8]).unwrap();
        let twice = embed_manifest(&once, &[1u8; 8]).unwrap();
        assert_eq!(once, twice);

        let plain = build_zip(&[("mimetype", b"application/epub+zip")]);
        let out = embed_manifest(&plain, &[1u8; 8]).unwrap();
        assert!(crate::zip::read_zip_entry_content(&out, CONTENT_TYPES_PATH)
            .unwrap()
            .is_none());
    }

    /// A deflated `[Content_Types].xml`, as real DOCX files carry, is read and
    /// rewritten.
    #[test]
    fn a_deflated_content_types_part_is_edited() {
        let mut zip = build_zip(&[
            (CONTENT_TYPES_PATH, PLAIN_TYPES_DEFLATED),
            ("a.xml", b"<a/>"),
        ]);
        let crc = crate::zip::tests::crc32_for_tests(PLAIN_TYPES.as_bytes());
        let size = PLAIN_TYPES.len() as u32;
        let cd = u32::from_le_bytes(zip[zip.len() - 6..zip.len() - 2].try_into().unwrap()) as usize;
        // Local header (offset 0) and first central header: method, crc, uncompressed size.
        for (base, method, crc_at, size_at) in [(0usize, 8, 14, 22), (cd, 10, 16, 24)] {
            zip[base + method] = 8;
            zip[base + crc_at..base + crc_at + 4].copy_from_slice(&crc.to_le_bytes());
            zip[base + size_at..base + size_at + 4].copy_from_slice(&size.to_le_bytes());
        }
        let out = embed_manifest(&zip, &[0u8; 4]).unwrap();
        let ct = crate::zip::read_zip_entry_content(&out, CONTENT_TYPES_PATH)
            .unwrap()
            .unwrap();
        assert!(declared(std::str::from_utf8(ct).unwrap()));
        assert!(std::str::from_utf8(ct)
            .unwrap()
            .contains("Extension=\"rels\""));
    }

    #[test]
    fn an_uneditable_content_types_part_fails_closed() {
        let zip = opc_zip("<NotTypes/>");
        assert!(matches!(
            embed_manifest(&zip, &[0u8; 4]),
            Err(Error::InvalidContentTypes)
        ));
    }
}

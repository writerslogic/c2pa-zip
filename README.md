<!-- repo-header:start -->
<img src="https://github.com/writerslogic.png?size=160" alt="c2pa-zip logo" width="120" align="left">

<h1>c2pa-zip</h1>

<p><strong>Project documentation and resources for C2PA Zip.</strong></p>

<br clear="left">

[![CI](https://img.shields.io/github/actions/workflow/status/writerslogic/c2pa-zip/ci.yml?style=flat-square&labelColor=20232a&branch=main&label=CI)](https://github.com/writerslogic/c2pa-zip/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/writerslogic/c2pa-zip?style=flat-square&labelColor=20232a&label=OpenSSF)](https://securityscorecards.dev/viewer/?uri=github.com/writerslogic/c2pa-zip) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/14419/badge)](https://www.bestpractices.dev/projects/14419) [![License](https://img.shields.io/github/license/writerslogic/c2pa-zip?style=flat-square&labelColor=20232a&color=007ec6&label=license)](https://github.com/writerslogic/c2pa-zip/blob/main/LICENSE-APACHE) [![Code of Conduct](https://img.shields.io/badge/code%20of%20conduct-Contributor%20Covenant%202.1-6a4c93?style=flat-square&labelColor=20232a)](https://github.com/writerslogic/c2pa-zip/blob/main/CODE_OF_CONDUCT.md) [![C2PA](https://img.shields.io/badge/standard-C2PA%20related-6a4c93?style=flat-square&labelColor=20232a)](https://c2pa.org/) [![GitHub Sponsors](https://img.shields.io/badge/GitHub%20Sponsors-Sponsor-EA4AAA?style=flat-square&labelColor=20232a)](https://github.com/sponsors/dcondrey) <a href="https://crates.io/crates/c2pa-zip"><img src="https://img.shields.io/crates/v/c2pa-zip.svg?style=flat-square&labelColor=20232a&color=007ec6" alt="crates.io"></a> <a href="https://docs.rs/c2pa-zip"><img src="https://img.shields.io/docsrs/c2pa-zip?style=flat-square&labelColor=20232a&color=007ec6" alt="docs.rs"></a>
[![C2PA 2.5 | Compliant](https://img.shields.io/badge/C2PA_2.5-Compliant-2ea44f?style=flat-square)](https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html)
<!-- repo-header:end -->

## Overview

Implements the **ZIP embedding** method ([C2PA Technical Specification 2.5, "Embedding manifests into ZIP-based formats"](https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html#_embedding_manifests_into_zip_based_formats)). Many document formats are ZIP archives with a fixed internal layout — [EPUB](https://www.w3.org/TR/epub/), [Office Open XML](https://www.iso.org/standard/61796.html) (DOCX/XLSX/PPTX), [OpenDocument](https://www.iso.org/standard/66376.html) (ODT/ODS/ODP) and [OpenXPS](https://www.ecma-international.org/publications-and-standards/standards/ecma-376/) — and all embed a C2PA Manifest Store through this single transport.

The Manifest Store is stored as a dedicated ZIP entry at a fixed location:

| Property | Value |
|---|---|
| Path | `META-INF/content_credential.c2pa` |
| Compression | Stored (method `0`, uncompressed) |
| Encryption | None |
| General-purpose bit flag | `0` |

Embedding appends the manifest entry before the central directory, so existing entries keep their byte offsets; the central directory and end-of-central-directory record are then rebuilt. All parsing is bounds-checked against untrusted input, and ZIP64 archives are rejected (fail-closed) rather than mis-parsed.

Zero dependencies.

## Quick Start

```toml
[dependencies]
c2pa-zip = "0.2"
```

The same crate is published for JavaScript/WebAssembly and Python, built from this source:

```bash
npm install c2pa-zip   # wasm-bindgen build
pip install c2pa-zip   # PyO3 abi3 wheel, CPython 3.9+
```

### Embed a manifest

```rust
use c2pa_zip::embed_manifest;

let doc: &[u8] = /* .epub / .docx / .odt / .oxps bytes */;
let manifest: &[u8] = /* C2PA Manifest Store bytes */;

// Insert (or replace) the manifest entry; existing entries stay byte-stable.
let signed = embed_manifest(doc, manifest).unwrap();
```

### Read a manifest

```rust
use c2pa_zip::read_manifest;

// Some(bytes) when a manifest is present, None when the archive has none.
let manifest = read_manifest(&signed).unwrap();
```

### Remove a manifest

```rust
use c2pa_zip::remove_manifest;

let stripped = remove_manifest(&signed).unwrap();
```

### Verify structurally

```rust
use c2pa_zip::verify;

let report = verify(&signed).unwrap();
// report.has_manifest, report.manifest_len, report.is_valid_zip
```

### Build the collection hash

`collection_members` returns each member's local header, compressed content,
and data descriptor as one range. For `zip_central_directory_hash`, concatenate
the ordered slices returned by `central_directory_ranges`; when a manifest is
present they skip its four-byte central-directory CRC-32 so a two-pass signing
flow is reproducible.

## Design

- The Manifest Store is a single stored (uncompressed) ZIP entry at `META-INF/content_credential.c2pa`
- `embed_manifest` replaces any existing manifest entry, so the archive always carries at most one; when none is present the existing entries keep their exact byte offsets
- `remove_manifest` rebuilds the archive without the manifest entry, recomputing local-header offsets and the central directory
- `verify` reports transport-level structure only: whether the archive parses and whether a manifest is present
- ZIP64 archives (identified by sentinel values in the EOCD or central directory) are rejected; a trailing ZIP comment is tolerated when locating the EOCD

## Format notes

- **OPC packages (OOXML, OpenXPS).** C2PA 2.5 requires `[Content_Types].xml` to declare `application/c2pa` for the manifest. `embed_manifest` does this when the archive has a `[Content_Types].xml` (adding `<Default Extension="c2pa" ContentType="application/c2pa"/>`, or an `Override` for `/META-INF/content_credential.c2pa` when the `c2pa` extension is mapped to another type). The edited part is rewritten as a stored entry appended to the archive, so call `embed_manifest` before computing the collection data hash; `fill_manifest` does not change it. `remove_manifest` leaves the declaration in place. Reading a deflated `[Content_Types].xml` uses a small built-in, size-bounded inflater; the pure edit is also available as `declare_c2pa_content_type`.
- **EPUB and OOXML native signatures.** Their XML-DSig signatures do not cover the ZIP central directory, so per the specification native signing shall take place before the C2PA Manifest is introduced.
- **Collection member URIs.** Entry names are used as collection data hash `uri` values; names containing `.`/`..` segments or a `?` (query component) are rejected.
- **Tested formats.** Tests use synthetic EPUB-shaped and OPC-shaped archives. No real DOCX, XLSX, ODT or OXPS files are exercised, and OpenDocument and OpenXPS-specific handling is not implemented.

## Scope

This crate is the ZIP transport only: it reads, writes, and removes a C2PA Manifest Store stored as a ZIP entry. Manifest construction, signing, and hard/soft binding (the collection-data-hash) are out of scope; use the [c2pa SDK](https://crates.io/crates/c2pa) for those. `verify` performs structural checks (presence + parseability), **not** hard-binding validation.

## Related Crates

Part of a family of single-purpose crates, one per C2PA embedding method. Each
is standalone and independently versioned.

| Crate | Description |
|---|---|
| [c2pa-structured-text](https://crates.io/crates/c2pa-structured-text) | Structured text: ASCII-armoured manifest in a comment or front matter |
| [c2pa-unstructured-text](https://crates.io/crates/c2pa-unstructured-text) | Unstructured text: invisible Unicode variation-selector run |
| [c2pa-html](https://crates.io/crates/c2pa-html) | HTML: `script` and `link` elements in the document head |
| [c2pa-http](https://crates.io/crates/c2pa-http) | HTTP: the `c2pa-manifest` `Link` header, with a Tower middleware |
| [c2pa-text-binding](https://crates.io/crates/c2pa-text-binding) | Soft binding and content fingerprinting for text assets |
| [c2pa-vtt](https://crates.io/crates/c2pa-vtt) | WebVTT caption and subtitle embedding |
| [c2pa-warc](https://crates.io/crates/c2pa-warc) | WARC web archive embedding (ISO 28500) |
| [c2pa-fonts](https://crates.io/crates/c2pa-fonts) | OpenType/TrueType (SFNT) font embedding |
| [c2pa-ml](https://crates.io/crates/c2pa-ml) | ML model containers: GGUF, SafeTensors, ONNX |
| [c2pa](https://crates.io/crates/c2pa) | Official C2PA SDK |

## Security

Found a vulnerability? Please report it privately — see [SECURITY.md](./SECURITY.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.

Built by [WritersLogic](https://writerslogic.com)

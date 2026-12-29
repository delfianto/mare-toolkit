//! Core library for MARE (Modular Actor & Roleplay Entity) character cards.
//!
//! Planned modules (see `docs/` for the working draft):
//! - `model`: strongly-typed card representation
//! - `schema`: JSON Schema validation and semantic linting
//! - `container`: ISO-BMFF/HEIF `.avif` item reader/writer (`zstd`-compressed payload)
//! - `integrity`: RFC 8785 (JCS) canonicalization, SHA-256 hashing, optional Ed25519 signing
//! - `template`: sandboxed `mare-tmpl@1` variable renderer
//! - `compat`: TavernCard V1/V2/V3 import and downgrade export

/// Format discriminator written to the top-level `spec` field.
pub const SPEC_NAME: &str = "mare";

/// Current draft format version (SemVer).
pub const SPEC_VERSION: &str = "1.0.0-draft";

/// Media type of the embedded character JSON payload item inside a `.avif` card.
pub const CARD_MIME_TYPE: &str = "application/vnd.mare.character+json";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_constants_are_populated() {
        assert_eq!(SPEC_NAME, "mare");
        assert!(!SPEC_VERSION.is_empty());
        assert_eq!(CARD_MIME_TYPE, "application/vnd.mare.character+json");
    }
}

//! Core library for MARE (Modular Actor & Roleplay Entity) character cards.

pub mod compat;
pub mod container;
pub mod error;
pub mod integrity;
pub mod lint;
pub mod model;
pub mod schema;
pub mod taxonomy;
pub mod template;
pub mod yaml;

pub use error::MareError;
pub use model::MareCard;

/// Format discriminator written to the top-level `spec` field.
pub const SPEC_NAME: &str = "mare";

/// Current spec version (SemVer).
pub const SPEC_VERSION: &str = "1.0.0";

/// Media type of the embedded character JSON payload item inside a `.avif` card.
pub const CARD_MIME_TYPE: &str = "application/vnd.mare.character+json";

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::compat::{
        export_tavern_json, export_tavern_png, import_tavern_png, write_png_text_chunk,
    };
    use crate::integrity::{generate_keypair, sign_card, verify_hash, verify_signature};
    use crate::lint::lint_value;
    use crate::template::{RenderContext, render};

    fn minimal_png() -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        // Minimal empty IEND chunk
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(b"IEND");
        out.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
        out
    }

    #[test]
    fn round_trips_tavern_png_through_mare_lint_sign_and_export() {
        let raw_v2 = json!({
            "spec": "chara_card_v2",
            "spec_version": "2.0",
            "data": {
                "name": "Shy Cousin",
                "description": "Character Name: Elara Voss\nAge: 19\nSpecies: Human\nGender: Female\nLoves books.",
                "personality": "- Nervously Charming: Earnest.   - Daydreamer: Imaginative.",
                "first_mes": "{{char}} smiles nervously at {{user}}.",
                "alternate_greetings": [""],
                "mes_example": "<START>\n{{user}}: Hi\n{{char}}: Oh, hello!",
                "scenario": "Late night in the kitchen.",
                "tags": ["cousin", "english", "female", "human", "original character", "romance", "sexy", "shy"],
                "creator": "test-author",
                "character_book": {
                    "entries": [{ "keys": ["attic"], "content": "Elara's attic room.", "enabled": true }]
                }
            }
        });

        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&raw_v2).unwrap(),
        );
        let png = write_png_text_chunk(&minimal_png(), "chara", &encoded).unwrap();
        let imported = import_tavern_png(&png, Some("shy_cousin.png")).unwrap();
        let mut card = imported.card;

        assert_eq!(card.identity.display_name, "Elara Voss");
        assert_eq!(card.identity.reference_token, "Elara");
        assert_eq!(card.identity.aliases, vec!["Shy Cousin"]);
        assert_eq!(card.profile.personality.len(), 2);
        assert_eq!(card.dialogue_examples.len(), 1);
        assert_eq!(card.dialogue_examples[0].turns.len(), 2);

        // Freshly imported hash must verify immediately before signing too.
        let imported_value = serde_json::to_value(&card).unwrap();
        assert!(verify_hash(&imported_value).unwrap());

        // Sign and verify integrity + JSON Schema + semantic lint.
        let (sk, pk) = generate_keypair().unwrap();
        sign_card(&mut card, &sk).unwrap();
        let value = serde_json::to_value(&card).unwrap();
        assert!(verify_hash(&value).unwrap());
        assert!(verify_signature(&value, Some(&pk)).unwrap());

        let report = lint_value(&value);
        assert!(
            !report.has_errors(),
            "unexpected lint errors: {:?}",
            report.diagnostics
        );

        // Render mare-tmpl@1 greeting.
        let ctx = RenderContext::new(&card).with_user_name("Alex");
        let rendered = render(&card.scene.as_ref().unwrap().greetings[0].content, &ctx).unwrap();
        assert_eq!(rendered, "Elara smiles nervously at Alex.");

        // Downgrade export preserves clean reference_token as `name`.
        let downgraded = export_tavern_json(&card);
        assert_eq!(downgraded["data"]["name"], "Elara");
        let out_png = export_tavern_png(&card, &minimal_png()).unwrap();
        let reimported = import_tavern_png(&out_png, None).unwrap();
        assert_eq!(reimported.card.identity.reference_token, "Elara");
    }

    #[test]
    fn template_supports_if_for_pick_and_rejects_unknown_vars() {
        let imported = crate::compat::import_tavern_json(
            &json!({
                "name": "Elara",
                "first_mes": "Hello {user}!",
                "alternate_greetings": ["Rain taps the glass."]
            }),
            None,
        )
        .unwrap();
        let mut card = imported.card;
        card.identity.nickname = Some("Ellie".into());
        card.scene.as_mut().unwrap().greetings[1].tags = vec!["cozy".into()];
        let ctx = RenderContext::new(&card).with_user_name("Sam");

        assert_eq!(
            render("{if char.nickname}{char.nickname}{else}{char}{endif}", &ctx).unwrap(),
            "Ellie"
        );
        assert_eq!(
            render("{pick scene.greetings where tag=\"cozy\"}", &ctx).unwrap(),
            "Rain taps the glass."
        );
        assert!(render("{char.nonexistent}", &ctx).is_err());
    }

    #[test]
    fn extracts_plist_prose_age_pronouns_and_cleans_headline_names() {
        let plist = crate::compat::import_tavern_json(
            &json!({
                "spec": "chara_card_v2",
                "data": {
                    "name": "Mina",
                    "description": "[{{char}} name(Mina Eun-Hee);\n{{char}} sex(Female);\n{{char}} race(Human);\n{{char}} age(25);]",
                    "tags": ["any-pov", "sfw-nsfw", "multiple-greetings"]
                }
            }),
            None,
        )
        .unwrap()
        .card;
        assert_eq!(plist.identity.display_name, "Mina Eun-Hee");
        assert_eq!(plist.identity.reference_token, "Mina");
        assert_eq!(
            plist
                .attributes
                .as_ref()
                .unwrap()
                .age
                .as_ref()
                .unwrap()
                .value,
            Some(25)
        );
        assert_eq!(plist.taxonomy.as_ref().unwrap().tags, Vec::<String>::new());

        let teacher = crate::compat::import_tavern_json(
            &json!({
                "name": "Your Young Homeroom Teacher",
                "description": "She is a 24 year old woman. She watches the class closely."
            }),
            None,
        )
        .unwrap()
        .card;
        assert_eq!(teacher.identity.given_name, None);
        assert_eq!(teacher.identity.family_name, None);
        assert_eq!(teacher.identity.reference_token, "Young Homeroom Teacher");
        assert_eq!(
            teacher
                .attributes
                .as_ref()
                .unwrap()
                .age
                .as_ref()
                .unwrap()
                .value,
            Some(24)
        );

        let stepsis = crate::compat::import_tavern_json(
            &json!({
                "name": "Mina — Your Mean Headline That Should Not Be A Family Name",
                "description": "A teasing character."
            }),
            None,
        )
        .unwrap()
        .card;
        assert_eq!(stepsis.identity.reference_token, "Mina");
        assert_eq!(stepsis.identity.family_name, None);
    }
}

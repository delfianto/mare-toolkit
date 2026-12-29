//! Core library for MARE (Modular Actor & Roleplay Entity) character cards.

pub mod aicc;
pub mod bundle;
pub mod compat;
mod compat_parse;
pub mod compile;
pub mod container;
pub mod error;
pub mod inspect;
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

    #[test]
    fn parses_markdown_html_bio_multichar_wpp_spanish_and_aicc_bundle() {
        use sha2::{Digest, Sha256};
        use std::io::Write as _;

        // 1. Janitor-style HTML bio in personality + Markdown sections in description.
        let md_card = crate::compat::import_tavern_json(
            &json!({
                "name": "✦ Dr. Mei Carter - Overwatch",
                "description": "## Basic Details\n* Full Name: {{char}}\n* Age: 33 (Biological), 42 (Chronological)\n* Apparent Age: Late 20s\n* Gender: Female\n* Pronouns: She/Her\n* Occupation: Researcher\n## Appearance\n* Height: 157 cm (5'2\")\n* Hair: Black bob\n* Eyes: Brown\n* Scent: Rain\n* Clothing Style: Heavy parka\n## Backstory\nStudied climate science.\n## Speech & Mannerisms\nWarm and curious.\n## Usage Notes for Site\nPlay gently.\n![pic](https://example.invalid/x.png)",
                "personality": "<style>.x{color:red}</style><div style=\"padding:4px\"><p>Public <b>card</b> blurb &amp; intro.</p></div>",
                "metadata": { "tool": { "name": "TestExporter", "version": "1.0.0" } }
            }),
            Some("test.png"),
        )
        .unwrap();
        let c = &md_card.card;
        assert_eq!(c.identity.display_name, "Dr. Mei Carter");
        assert_eq!(c.identity.reference_token, "Mei");
        assert_eq!(
            c.taxonomy.as_ref().unwrap().franchise.as_deref(),
            Some("overwatch")
        );
        assert_eq!(
            c.attributes.as_ref().unwrap().age.as_ref().unwrap().value,
            Some(33)
        );
        assert_eq!(
            c.attributes
                .as_ref()
                .unwrap()
                .age
                .as_ref()
                .unwrap()
                .apparent
                .as_deref(),
            Some("Late 20s")
        );
        assert_eq!(c.appearance.as_ref().unwrap().height_cm, Some(157));
        assert_eq!(
            c.appearance.as_ref().unwrap().scent.as_deref(),
            Some("Rain")
        );
        assert_eq!(
            c.profile.backstory.as_deref(),
            Some("Studied climate science.")
        );
        assert_eq!(
            c.voice.as_ref().unwrap().style.as_deref(),
            Some("Warm and curious.")
        );
        assert_eq!(c.profile.personality_text, None);
        assert!(
            c.provenance
                .notes
                .as_deref()
                .unwrap()
                .contains("Public card blurb & intro.")
        );
        assert!(!c.provenance.notes.as_deref().unwrap().contains("<div"));
        assert!(
            c.provenance
                .notes
                .as_deref()
                .unwrap()
                .contains("Play gently.")
        );
        assert!(!c.profile.description.contains("example.invalid"));
        let val = serde_json::to_value(c).unwrap();
        assert!(
            !lint_value(&val).has_errors(),
            "{:?}",
            lint_value(&val).diagnostics
        );

        // 2. Multi-character bracket sheet -> cast[].
        let duo = crate::compat::import_tavern_json(
            &json!({
                "name": "Alice & Bob | Test Duo",
                "description": "[CORE RULES]\nStay grounded.\n\n[ALICE STONE — 26, F]\nAppearance: Tall, auburn hair.\nPersonality: Dry wit.\n\n[BOB CHEN — 28, M]\nAppearance: Broad shoulders.\nPersonality: Warm and steady."
            }),
            None,
        )
        .unwrap()
        .card;
        assert_eq!(duo.cast.len(), 2);
        assert_eq!(duo.cast[0].name, "ALICE STONE");
        assert_eq!(duo.cast[0].age.as_ref().unwrap().value, Some(26));
        assert_eq!(duo.cast[1].name, "BOB CHEN");
        assert_eq!(duo.attributes.as_ref().unwrap().age, None);
        assert_eq!(
            duo.prompt.as_ref().unwrap().system.as_deref(),
            Some("Stay grounded.")
        );

        // 3. Call/W++ syntax + AICC-flattened personality + depth_prompt.
        let call_card = crate::compat::import_tavern_json(
            &json!({
                "spec": "chara_card_v3",
                "data": {
                    "name": "Aria Vale",
                    "description": "Name (“Aria Vale”)\nAge (“22”)\nHeight (“5'8\\””)\nGender (“Female”)\nPersonality & Traits (“Kind” + “Curious”)\nGeneral Information (A wandering scholar.)",
                    "personality": "Earnest and bright.\n\nBehavior rules:\n- Never speak for {{user}}.\n- Keep boundaries clear.\n\nSpeech style:\nTone: Warm and lyrical.",
                    "extensions": { "depth_prompt": { "prompt": "Stay curious.", "depth": 3, "role": "system" } }
                }
            }),
            None,
        )
        .unwrap()
        .card;
        assert_eq!(
            call_card
                .attributes
                .as_ref()
                .unwrap()
                .age
                .as_ref()
                .unwrap()
                .value,
            Some(22)
        );
        assert_eq!(call_card.appearance.as_ref().unwrap().height_cm, Some(173));
        assert_eq!(call_card.profile.behavior_rules.len(), 2);
        assert_eq!(
            call_card.voice.as_ref().unwrap().style.as_deref(),
            Some("Tone: Warm and lyrical.")
        );
        assert_eq!(
            call_card
                .prompt
                .as_ref()
                .unwrap()
                .depth_prompt
                .as_ref()
                .unwrap()
                .depth,
            3
        );
        assert!(!lint_value(&serde_json::to_value(&call_card).unwrap()).has_errors());

        // 4. Native .aicc ZIP bundle import + SHA-256 verification.
        let aicc_json = serde_json::to_vec(&json!({
            "spec": "aicc_card",
            "spec_version": "1.0",
            "id": "00000000-0000-4000-8000-000000000001",
            "aicc_id": "00000000-0000-4000-8000-000000000002",
            "data": {
                "name": "Nora Finch",
                "general_description": "{{char}} is a 24-year-old archivist.",
                "appearance": "Short curls and round glasses. 165 cm tall.",
                "personality": {
                    "core": "Organized and wry.",
                    "behavior_rules": ["- Never rush {{user}}.", "- Prefer dry humor."],
                    "speech_style": { "tone": "Calm and crisp." }
                },
                "background_history": "Grew up inside coastal libraries.",
                "world_setting_context": "A rainy harbor archive.",
                "dialogue": { "greetings": ["Good evening, {{user}}."], "dialogue_examples": [] },
                "prompts": { "system_prompt": "", "post_history_instructions": "", "depth_prompt": { "text": "Stay calm.", "depth": 4, "role": "system" } },
                "world": { "worldbook_name": "Harbor", "worldbook_entries": [{ "id": 1, "keys": ["archive"], "content": "Old stone hall.", "enabled": true }] },
                "metadata": { "char_ui_name": "The Archivist", "creator": "synth", "notes": "Note.", "version": "1.0", "tags": ["Slice of Life", "Mystery"] },
                "generators": []
            }
        }))
        .unwrap();
        let aicc_hash = hex::encode(Sha256::digest(&aicc_json));
        let manifest = serde_json::to_vec(&json!({
            "aicc_bundle": 1,
            "kind": "card",
            "name": "Nora Finch",
            "app": { "name": "Test Forge", "version": "1.0" },
            "cards": [{ "slug": "nora", "name": "Nora Finch", "primary": true }],
            "integrity": { "alg": "sha256", "files": { "cards/nora/aicc.json": aicc_hash } }
        }))
        .unwrap();
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default();
            z.start_file("manifest.json", opts).unwrap();
            z.write_all(&manifest).unwrap();
            z.start_file("cards/nora/aicc.json", opts).unwrap();
            z.write_all(&aicc_json).unwrap();
            z.finish().unwrap();
        }
        let bundle =
            crate::aicc::import_aicc_bundle(&cursor.into_inner(), Some("nora.aicc"), false)
                .unwrap();
        let nc = &bundle.card;
        assert_eq!(nc.identity.display_name, "Nora Finch");
        assert_eq!(nc.identity.aliases, vec!["The Archivist"]);
        assert_eq!(
            nc.attributes.as_ref().unwrap().age.as_ref().unwrap().value,
            Some(24)
        );
        assert_eq!(nc.appearance.as_ref().unwrap().height_cm, Some(165));
        assert_eq!(nc.profile.behavior_rules.len(), 2);
        assert_eq!(nc.lore.as_ref().unwrap().entries.len(), 1);
        assert_eq!(
            nc.taxonomy.as_ref().unwrap().genres,
            vec!["slice-of-life", "mystery"]
        );
        assert!(!lint_value(&serde_json::to_value(nc).unwrap()).has_errors());
    }
}

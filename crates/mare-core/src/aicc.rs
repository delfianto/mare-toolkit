//! Native `.aicc` ZIP bundle (`aicc_card` 1.0) importer.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use chrono::Utc;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zip::ZipArchive;

use crate::compat_parse::{
    appearance_is_empty, clean_card_name, extract_prose_age, infer_gender_from_pronouns,
    parse_height_cm, parse_personality_field, rewrite_macros, split_name,
};
use crate::error::MareError;
use crate::integrity::stamp_hash;
use crate::model::{
    ActorKind, Age, Appearance, Asset, Attributes, BehaviorRule, Creator, DepthPrompt,
    DialogueExample, DialogueTurn, Gender, GenderValue, Greeting, Identity, InsertionPosition,
    Lore, LoreActivation, LoreEntry, LoreMatch, LorePlacement, MareCard, MessageRole, Profile,
    PromptConfig, Pronouns, Provenance, Scene, SecondaryLogic, TurnRole, Voice,
};
use crate::schema::CHARACTER_SCHEMA_URI;
use crate::taxonomy::route_legacy_tags;

/// Extracted binary asset from an `.aicc` bundle.
#[derive(Debug, Clone)]
pub struct ExtractedAsset {
    pub file_name: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// Result of importing an `.aicc` bundle into MARE 1.0.
#[derive(Debug, Clone)]
pub struct AiccImportResult {
    pub card: MareCard,
    pub assets: Vec<ExtractedAsset>,
    pub warnings: Vec<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn read_zip_entry(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    name: &str,
) -> Result<Vec<u8>, MareError> {
    let mut file = archive
        .by_name(name)
        .map_err(|e| MareError::Aicc(format!("missing archive entry '{name}': {e}")))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

fn parse_role(raw: Option<&str>) -> MessageRole {
    match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("user") => MessageRole::User,
        Some("assistant") => MessageRole::Assistant,
        _ => MessageRole::System,
    }
}

fn parse_behavior_rules(val: &Value) -> Vec<BehaviorRule> {
    match val {
        Value::String(s) => s
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| {
                let body = l
                    .strip_prefix("- ")
                    .or_else(|| l.strip_prefix("* "))
                    .or_else(|| l.strip_prefix("• "))
                    .unwrap_or(l)
                    .trim();
                BehaviorRule {
                    trigger: None,
                    rule: rewrite_macros(body),
                }
            })
            .collect(),
        Value::Array(items) => items
            .iter()
            .filter_map(|item| match item {
                Value::String(s) => Some(BehaviorRule {
                    trigger: None,
                    rule: rewrite_macros(s.trim()),
                }),
                Value::Object(obj) => {
                    let rule = obj
                        .get("rule")
                        .or_else(|| obj.get("response"))
                        .or_else(|| obj.get("text"))
                        .and_then(Value::as_str)?;
                    let trigger = obj.get("trigger").and_then(Value::as_str).map(String::from);
                    Some(BehaviorRule {
                        trigger,
                        rule: rewrite_macros(rule),
                    })
                }
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_speech_style(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => (!s.trim().is_empty()).then(|| rewrite_macros(s.trim())),
        Value::Object(obj) => {
            let mut parts = Vec::new();
            for (k, v) in obj {
                if let Some(s) = v.as_str()
                    && !s.trim().is_empty()
                {
                    parts.push(format!("{k}: {}", rewrite_macros(s.trim())));
                }
            }
            (!parts.is_empty()).then(|| parts.join("\n"))
        }
        _ => None,
    }
}

fn parse_aicc_greetings(dialogue: Option<&Value>) -> Vec<Greeting> {
    let Some(items) = dialogue
        .and_then(|d| d.get("greetings"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut greetings = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let (label, content) = match item {
            Value::String(s) => (
                Some(if i == 0 {
                    "Default".into()
                } else {
                    format!("Alternate {i}")
                }),
                s.as_str(),
            ),
            Value::Object(obj) => {
                let text = obj
                    .get("content")
                    .or_else(|| obj.get("text"))
                    .or_else(|| obj.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let lbl = obj
                    .get("label")
                    .or_else(|| obj.get("title"))
                    .or_else(|| obj.get("name"))
                    .and_then(Value::as_str)
                    .map(String::from);
                (lbl, text)
            }
            _ => continue,
        };
        if content.trim().is_empty() {
            continue;
        }
        greetings.push(Greeting {
            id: if i == 0 {
                "g_default".into()
            } else {
                format!("g_alt_{i}")
            },
            label,
            tags: Vec::new(),
            content: rewrite_macros(content),
            requires: BTreeMap::new(),
        });
    }
    greetings
}

fn parse_aicc_examples(dialogue: Option<&Value>) -> Vec<DialogueExample> {
    let Some(items) = dialogue
        .and_then(|d| d.get("dialogue_examples"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let mut turns = Vec::new();
        match item {
            Value::String(s) if !s.trim().is_empty() => {
                turns.push(DialogueTurn {
                    role: TurnRole::Actor,
                    name: Some("{char}".into()),
                    text: rewrite_macros(s.trim()),
                });
            }
            Value::Object(obj) => {
                if let Some(arr) = obj.get("turns").and_then(Value::as_array) {
                    for t in arr {
                        if let Some(text) = t.get("text").and_then(Value::as_str) {
                            let role = match t.get("role").and_then(Value::as_str) {
                                Some("user") => TurnRole::User,
                                Some("system") => TurnRole::System,
                                _ => TurnRole::Actor,
                            };
                            turns.push(DialogueTurn {
                                role,
                                name: t.get("name").and_then(Value::as_str).map(String::from),
                                text: rewrite_macros(text),
                            });
                        }
                    }
                } else {
                    for (role_key, role) in [
                        ("user", TurnRole::User),
                        ("char", TurnRole::Actor),
                        ("assistant", TurnRole::Actor),
                    ] {
                        if let Some(text) = obj.get(role_key).and_then(Value::as_str)
                            && !text.trim().is_empty()
                        {
                            turns.push(DialogueTurn {
                                role,
                                name: Some(
                                    if role == TurnRole::User {
                                        "{user}"
                                    } else {
                                        "{char}"
                                    }
                                    .into(),
                                ),
                                text: rewrite_macros(text.trim()),
                            });
                        }
                    }
                }
            }
            _ => continue,
        }
        if !turns.is_empty() {
            out.push(DialogueExample {
                id: format!("ex{}", i + 1),
                tags: Vec::new(),
                turns,
            });
        }
    }
    out
}

fn parse_aicc_lore(world: Option<&Value>) -> Option<Lore> {
    let entries_val = world?.get("worldbook_entries")?.as_array()?;
    if entries_val.is_empty() {
        return None;
    }
    let mut entries = Vec::with_capacity(entries_val.len());
    for (i, e) in entries_val.iter().enumerate() {
        let keys: Vec<String> = e
            .get("keys")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        let secondary_keys: Vec<String> = e
            .get("secondary_keys")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        let name = e
            .get("comment")
            .or_else(|| e.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(String::from)
            .unwrap_or_else(|| {
                keys.first()
                    .cloned()
                    .unwrap_or_else(|| format!("entry-{}", i + 1))
            });
        let id = e
            .get("id")
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => format!("le_{other}"),
            })
            .unwrap_or_else(|| format!("le_{}", i + 1));
        let position = match e.get("position").and_then(Value::as_str) {
            Some("before_char" | "before_character") => InsertionPosition::BeforeCharacter,
            Some("at_depth") => InsertionPosition::AtDepth,
            Some("before_examples") => InsertionPosition::BeforeExamples,
            _ => InsertionPosition::AfterCharacter,
        };
        entries.push(LoreEntry {
            id,
            name,
            content: rewrite_macros(e.get("content").and_then(Value::as_str).unwrap_or_default()),
            keys,
            secondary_keys,
            secondary_logic: Some(SecondaryLogic::AndAny),
            r#match: Some(LoreMatch {
                case_sensitive: e.get("case_sensitive").and_then(Value::as_bool),
                whole_words: None,
                regex: e.get("use_regex").and_then(Value::as_bool),
            }),
            activation: Some(LoreActivation {
                constant: e.get("constant").and_then(Value::as_bool),
                enabled: e.get("enabled").and_then(Value::as_bool),
                probability: None,
            }),
            placement: Some(LorePlacement {
                position,
                depth: e.get("depth").and_then(Value::as_u64).map(|v| v as u32),
                role: Some(MessageRole::System),
            }),
            priority: e
                .get("priority")
                .or_else(|| e.get("insertion_order"))
                .and_then(Value::as_i64)
                .map(|v| v as i32),
            vectorized: None,
            scan_depth: None,
            ignore_budget: None,
        });
    }
    Some(Lore {
        scan_depth_default: None,
        token_budget: None,
        recursion: None,
        entries,
    })
}

/// Import a native `.aicc` ZIP bundle (`aicc_card` 1.0) into a validated MARE 1.0 card.
pub fn import_aicc_bundle(
    zip_bytes: &[u8],
    source_label: Option<&str>,
    include_asset_refs: bool,
) -> Result<AiccImportResult, MareError> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| MareError::Aicc(format!("invalid ZIP container: {e}")))?;

    let manifest_bytes = read_zip_entry(&mut archive, "manifest.json")?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)?;

    // Verify SHA-256 digests listed in manifest.integrity.files.
    if let Some(files) = manifest
        .pointer("/integrity/files")
        .and_then(Value::as_object)
    {
        for (rel_path, expected_val) in files {
            if let Some(expected_hex) = expected_val.as_str() {
                let data = read_zip_entry(&mut archive, rel_path)?;
                let actual_hex = sha256_hex(&data);
                if !actual_hex.eq_ignore_ascii_case(expected_hex) {
                    return Err(MareError::Integrity(format!(
                        "AICC manifest hash mismatch for '{rel_path}': expected {expected_hex}, got {actual_hex}"
                    )));
                }
            }
        }
    }

    let cards_arr = manifest
        .get("cards")
        .and_then(Value::as_array)
        .ok_or_else(|| MareError::Aicc("manifest missing 'cards' array".into()))?;
    let primary = cards_arr
        .iter()
        .find(|c| c.get("primary").and_then(Value::as_bool) == Some(true))
        .or_else(|| cards_arr.first())
        .ok_or_else(|| MareError::Aicc("manifest contains no cards".into()))?;
    let slug = primary
        .get("slug")
        .and_then(Value::as_str)
        .ok_or_else(|| MareError::Aicc("primary card entry missing 'slug'".into()))?;

    let card_path = format!("cards/{slug}/aicc.json");
    let card_bytes = read_zip_entry(&mut archive, &card_path)?;
    let raw: Value = serde_json::from_slice(&card_bytes)?;
    if raw.get("spec").and_then(Value::as_str) != Some("aicc_card") {
        return Err(MareError::Aicc("expected spec 'aicc_card'".into()));
    }

    let data = raw
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(|| MareError::Aicc("aicc.json missing 'data' object".into()))?;

    let raw_name = data
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Unknown");
    let (display_name, franchise_from_name) = clean_card_name(raw_name);
    let (given_name, family_name, reference_token) = split_name(&display_name);

    let meta = data.get("metadata").and_then(Value::as_object);
    let mut aliases = Vec::new();
    if let Some(ui_name) = meta
        .and_then(|m| m.get("char_ui_name"))
        .and_then(Value::as_str)
        && !ui_name.trim().is_empty()
        && ui_name.trim().to_lowercase() != display_name.to_lowercase()
    {
        aliases.push(ui_name.trim().to_string());
    }

    let description = rewrite_macros(
        data.get("general_description")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    );
    let backstory = data
        .get("background_history")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(rewrite_macros);
    let scenario = data
        .get("world_setting_context")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(rewrite_macros);

    let mut appearance = Appearance::default();
    if let Some(app_str) = data
        .get("appearance")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        let cleaned = rewrite_macros(app_str);
        appearance.height_cm = parse_height_cm(&cleaned);
        appearance.summary = Some(cleaned);
    }

    let mut attrs = Attributes::default();
    let combined_prose = format!(
        "{}\n{}\n{}",
        description,
        backstory.as_deref().unwrap_or(""),
        scenario.as_deref().unwrap_or("")
    );
    if let Some(age_num) = extract_prose_age(&combined_prose) {
        attrs.age = Some(Age {
            value: Some(age_num),
            descriptor: None,
            apparent: None,
        });
    }
    if let Some(gender) = infer_gender_from_pronouns(&combined_prose) {
        attrs.gender = Some(Gender {
            value: gender,
            custom: None,
        });
    }

    let raw_tags: Vec<String> = meta
        .and_then(|m| m.get("tags"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    let mut routed = route_legacy_tags(&raw_tags, &attrs);
    if routed.taxonomy.franchise.is_none() {
        routed.taxonomy.franchise = franchise_from_name;
    }
    let attrs = routed.attributes;
    let pronouns = attrs.gender.as_ref().map(|g| match g.value {
        GenderValue::Female => Pronouns::she_her(),
        GenderValue::Male => Pronouns::he_him(),
        GenderValue::NonBinary | GenderValue::Other => Pronouns::they_them(),
    });

    let pers_obj = data.get("personality");
    let (personality, personality_text, mut behavior_rules, mut voice_style) =
        match pers_obj.and_then(|p| p.get("core")).and_then(Value::as_str) {
            Some(core) => parse_personality_field(core),
            None => (Vec::new(), None, Vec::new(), None),
        };
    if let Some(br_val) = pers_obj.and_then(|p| p.get("behavior_rules")) {
        behavior_rules.extend(parse_behavior_rules(br_val));
    }
    if let Some(ss_val) = pers_obj.and_then(|p| p.get("speech_style"))
        && let Some(ss) = parse_speech_style(ss_val)
    {
        voice_style = Some(match voice_style.take() {
            Some(prev) => format!("{prev}\n{ss}"),
            None => ss,
        });
    }

    let dialogue = data.get("dialogue");
    let greetings = parse_aicc_greetings(dialogue);
    let default_greeting = greetings.first().map(|g| g.id.clone());
    let dialogue_examples = parse_aicc_examples(dialogue);

    let prompts = data.get("prompts");
    let sys_prompt = prompts
        .and_then(|p| p.get("system_prompt"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(rewrite_macros);
    let phi_prompt = prompts
        .and_then(|p| p.get("post_history_instructions"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(rewrite_macros);
    let depth_prompt = prompts
        .and_then(|p| p.get("depth_prompt"))
        .and_then(Value::as_object)
        .and_then(|dp| {
            let text = dp
                .get("text")
                .or_else(|| dp.get("prompt"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())?;
            let depth = dp.get("depth").and_then(Value::as_u64).unwrap_or(4) as u32;
            let role = parse_role(dp.get("role").and_then(Value::as_str));
            Some(DepthPrompt {
                text: rewrite_macros(text),
                depth,
                role,
            })
        });

    let mut extracted_assets = Vec::new();
    let mut card_assets = Vec::new();
    let entry_names: Vec<String> = archive
        .file_names()
        .filter_map(|r| r.ok().map(|c| c.into_owned()))
        .collect();
    for name in entry_names {
        if name.starts_with("assets/") && !name.ends_with('/') {
            let bytes = read_zip_entry(&mut archive, &name)?;
            let ext = name
                .rsplit('.')
                .next()
                .unwrap_or("bin")
                .to_ascii_lowercase();
            let mime = match ext.as_str() {
                "webp" => "image/webp",
                "png" => "image/png",
                "jpg" | "jpeg" => "image/jpeg",
                "avif" => "image/avif",
                _ => "application/octet-stream",
            }
            .to_string();
            let file_name = name.rsplit('/').next().unwrap_or(&name).to_string();
            if include_asset_refs {
                card_assets.push(Asset {
                    id: format!("asset_{}", card_assets.len() + 1),
                    role: if name.contains("/icon/") {
                        "portrait".into()
                    } else {
                        "media".into()
                    },
                    path: file_name.clone(),
                    mime: mime.clone(),
                    width: None,
                    height: None,
                    bytes: Some(bytes.len() as u64),
                    hash: Some(format!("sha256:{}", sha256_hex(&bytes))),
                    derived_from: None,
                    expression: None,
                    set: None,
                });
            }
            extracted_assets.push(ExtractedAsset {
                file_name,
                mime,
                bytes,
            });
        }
    }

    let creator_name = meta
        .and_then(|m| m.get("creator"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("unknown")
        .to_string();
    let version = meta
        .and_then(|m| m.get("version"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(String::from);
    let notes = meta
        .and_then(|m| m.get("notes"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(String::from);
    let app_tool = manifest
        .get("app")
        .and_then(|a| {
            let n = a.get("name")?.as_str()?;
            let v = a.get("version").and_then(Value::as_str).unwrap_or("");
            Some(if v.is_empty() {
                n.to_string()
            } else {
                format!("{n} {v}")
            })
        })
        .unwrap_or_else(|| "aicc_card 1.0".into());

    let mut extensions = BTreeMap::new();
    extensions.insert(
        "com.aicharactercards.aicc".into(),
        json!({
            "aicc_id": raw.get("aicc_id"),
            "card_id": raw.get("id"),
            "slug": slug,
            "generators": data.get("generators").cloned().unwrap_or_else(|| json!([])),
        }),
    );

    let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let mut warnings = routed.warnings;
    if personality_text.is_some() && personality.is_empty() {
        warnings.push("stored AICC core personality in personality_text".into());
    }

    let mut card = MareCard {
        schema: Some(CHARACTER_SCHEMA_URI.into()),
        spec: crate::SPEC_NAME.into(),
        spec_version: "1.0.0".into(),
        id: Uuid::now_v7().to_string(),
        actor_kind: ActorKind::Character,
        revision: 1,
        created_at: now.clone(),
        updated_at: now,
        identity: Identity {
            display_name,
            reference_token,
            given_name,
            family_name,
            additional_names: Vec::new(),
            name_order: None,
            nickname: None,
            aliases,
            sort_key: None,
            pronouns,
        },
        attributes: Some(attrs),
        appearance: (!appearance_is_empty(&appearance)).then_some(appearance),
        profile: Profile {
            tagline: None,
            description,
            personality,
            personality_text,
            backstory,
            likes: Vec::new(),
            dislikes: Vec::new(),
            goals: Vec::new(),
            fears: Vec::new(),
            flaws: Vec::new(),
            quirks: Vec::new(),
            abilities: Vec::new(),
            behavior_rules,
        },
        voice: voice_style.map(|style| Voice {
            style: Some(style),
            quirks: Vec::new(),
            verbosity: None,
            accent: None,
            tts: None,
        }),
        cast: Vec::new(),
        scene: (scenario.is_some() || !greetings.is_empty()).then_some(Scene {
            scenario,
            greetings,
            default_greeting,
        }),
        dialogue_examples,
        prompt: (sys_prompt.is_some() || phi_prompt.is_some() || depth_prompt.is_some()).then_some(
            PromptConfig {
                system: sys_prompt,
                post_history: phi_prompt,
                depth_prompt,
                template_dialect: Some(crate::template::SUPPORTED_DIALECT.into()),
                wrap_user_as: None,
            },
        ),
        lore: parse_aicc_lore(data.get("world")),
        assets: card_assets,
        taxonomy: Some(routed.taxonomy),
        content_rating: routed.content_rating,
        provenance: Provenance {
            creator: Creator {
                name: creator_name,
                url: None,
                contact: None,
            },
            license: "LicenseRef-unknown".into(),
            license_url: None,
            source: source_label.map(|s| format!("imported:{s}")),
            authoring_tool: Some(format!("mare convert (from {app_tool})")),
            version,
            based_on: None,
            notes,
        },
        i18n: BTreeMap::new(),
        extensions,
        integrity: None,
    };

    stamp_hash(&mut card)?;
    Ok(AiccImportResult {
        card,
        assets: extracted_assets,
        warnings,
    })
}

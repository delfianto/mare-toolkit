//! TavernCard V1/V2/V3 PNG and JSON import and downgrade export.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use chrono::Utc;
use regex::Regex;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::compat_parse::{
    appearance_is_empty, clean_card_name, fold_quotes, html_to_plain_text, is_html_blob,
    parse_description, parse_personality_field, rewrite_macros, split_name,
};
use crate::error::MareError;
use crate::integrity::stamp_hash;
use crate::model::{
    ActorKind, Creator, DepthPrompt, DialogueExample, DialogueTurn, Greeting, InsertionPosition,
    Lore, LoreActivation, LoreEntry, LoreMatch, LorePlacement, MareCard, MessageRole, Profile,
    PromptConfig, Provenance, Scene, SecondaryLogic, TurnRole, Voice,
};
use crate::schema::CHARACTER_SCHEMA_URI;
use crate::taxonomy::route_legacy_tags;

const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Result of importing a TavernCard into MARE.
#[derive(Debug, Clone)]
pub struct ImportResult {
    pub card: MareCard,
    pub warnings: Vec<String>,
}

/// Extract `tEXt` chunks from raw PNG bytes.
pub fn read_png_text_chunks(png_bytes: &[u8]) -> Result<BTreeMap<String, String>, MareError> {
    if png_bytes.len() < 8 || &png_bytes[..8] != PNG_SIG {
        return Err(MareError::TavernCard("not a valid PNG file".into()));
    }
    let mut chunks = BTreeMap::new();
    let mut off = 8usize;
    while off + 8 <= png_bytes.len() {
        let len = u32::from_be_bytes([
            png_bytes[off],
            png_bytes[off + 1],
            png_bytes[off + 2],
            png_bytes[off + 3],
        ]) as usize;
        let chunk_type = &png_bytes[off + 4..off + 8];
        let start = off + 8;
        let end = start + len;
        if end + 4 > png_bytes.len() {
            return Err(MareError::TavernCard("truncated PNG chunk".into()));
        }
        if chunk_type == b"tEXt"
            && let Some(null_rel) = png_bytes[start..end].iter().position(|&b| b == 0)
        {
            let kw: String = png_bytes[start..start + null_rel]
                .iter()
                .map(|&b| char::from(b))
                .collect();
            let val: String = png_bytes[start + null_rel + 1..end]
                .iter()
                .map(|&b| char::from(b))
                .collect();
            chunks.insert(kw, val);
        } else if chunk_type == b"IEND" {
            break;
        }
        off = end + 4;
    }
    Ok(chunks)
}

/// Inject or replace a `tEXt` chunk (`chara`) right before `IEND` in PNG bytes.
pub fn write_png_text_chunk(
    png_bytes: &[u8],
    keyword: &str,
    value: &str,
) -> Result<Vec<u8>, MareError> {
    if png_bytes.len() < 8 || &png_bytes[..8] != PNG_SIG {
        return Err(MareError::TavernCard("not a valid PNG file".into()));
    }
    let mut out = Vec::with_capacity(png_bytes.len() + keyword.len() + value.len() + 16);
    out.extend_from_slice(PNG_SIG);

    let mut payload = Vec::with_capacity(keyword.len() + 1 + value.len());
    payload.extend_from_slice(keyword.as_bytes());
    payload.push(0);
    payload.extend_from_slice(value.as_bytes());

    let mut crc = crc32fast::Hasher::new();
    crc.update(b"tEXt");
    crc.update(&payload);
    let checksum = crc.finalize();

    let mut off = 8usize;
    let mut injected = false;
    while off + 8 <= png_bytes.len() {
        let len = u32::from_be_bytes([
            png_bytes[off],
            png_bytes[off + 1],
            png_bytes[off + 2],
            png_bytes[off + 3],
        ]) as usize;
        let chunk_type = &png_bytes[off + 4..off + 8];
        let end = off + 8 + len + 4;
        if end > png_bytes.len() {
            return Err(MareError::TavernCard("truncated PNG chunk".into()));
        }
        // Drop existing chunk with the same keyword so updates are idempotent.
        if chunk_type == b"tEXt"
            && let Some(null_rel) = png_bytes[off + 8..off + 8 + len]
                .iter()
                .position(|&b| b == 0)
            && &png_bytes[off + 8..off + 8 + null_rel] == keyword.as_bytes()
        {
            off = end;
            continue;
        }
        if chunk_type == b"IEND" && !injected {
            out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            out.extend_from_slice(b"tEXt");
            out.extend_from_slice(&payload);
            out.extend_from_slice(&checksum.to_be_bytes());
            injected = true;
        }
        out.extend_from_slice(&png_bytes[off..end]);
        off = end;
        if chunk_type == b"IEND" {
            break;
        }
    }
    if !injected {
        return Err(MareError::TavernCard("PNG missing IEND chunk".into()));
    }
    Ok(out)
}

fn parse_dialogue_examples(raw: &str) -> Vec<DialogueExample> {
    let cleaned = rewrite_macros(raw);
    let Ok(turn_re) = Regex::new(r"(?im)^\s*\{{0,2}\s*(user|char(?:acter)?)\s*\}{0,2}\s*:\s*(.*)$")
    else {
        return Vec::new();
    };
    let mut examples = Vec::new();
    for (idx, block) in cleaned
        .split("<START>")
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .enumerate()
    {
        let mut turns: Vec<DialogueTurn> = Vec::new();
        for line in block.lines() {
            if let Some(caps) = turn_re.captures(line) {
                let speaker = caps
                    .get(1)
                    .map(|m| m.as_str().to_lowercase())
                    .unwrap_or_default();
                let text = caps
                    .get(2)
                    .map(|m| m.as_str().trim().to_string())
                    .unwrap_or_default();
                let (role, name) = if speaker == "user" {
                    (TurnRole::User, "{user}")
                } else {
                    (TurnRole::Actor, "{char}")
                };
                turns.push(DialogueTurn {
                    role,
                    name: Some(name.into()),
                    text,
                });
            } else if let Some(last) = turns.last_mut()
                && !line.trim().is_empty()
            {
                if !last.text.is_empty() {
                    last.text.push('\n');
                }
                last.text.push_str(line.trim());
            }
        }
        if turns.is_empty() {
            turns.push(DialogueTurn {
                role: TurnRole::Actor,
                name: Some("{char}".into()),
                text: block.into(),
            });
        }
        examples.push(DialogueExample {
            id: format!("ex{}", idx + 1),
            tags: Vec::new(),
            turns,
        });
    }
    examples
}

fn parse_character_book(book: &Value) -> Option<Lore> {
    let entries_val = book.get("entries")?.as_array()?;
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
                regex: None,
            }),
            activation: Some(LoreActivation {
                constant: e.get("constant").and_then(Value::as_bool),
                enabled: e.get("enabled").and_then(Value::as_bool),
                probability: None,
            }),
            placement: Some(LorePlacement {
                position,
                depth: e.get("insertion_order").and_then(Value::as_u64).map(|_| 4),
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
        scan_depth_default: book
            .get("scan_depth")
            .and_then(Value::as_u64)
            .map(|v| v as u32),
        token_budget: book
            .get("token_budget")
            .and_then(Value::as_u64)
            .map(|v| v as u32),
        recursion: None,
        entries,
    })
}

fn str_field(obj: &Map<String, Value>, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .unwrap_or_default()
        .to_string()
}

/// Import a TavernCard V1/V2/V3 JSON payload into a validated MARE 1.0 card.
pub fn import_tavern_json(
    raw: &Value,
    source_label: Option<&str>,
) -> Result<ImportResult, MareError> {
    let data = raw
        .get("data")
        .and_then(Value::as_object)
        .or_else(|| raw.as_object())
        .ok_or_else(|| MareError::TavernCard("card JSON must be an object".into()))?;

    let raw_name = str_field(data, &["name", "char_name"]);
    let raw_desc = str_field(data, &["description", "char_persona"]);
    let raw_personality = str_field(data, &["personality"]);
    let raw_greeting = str_field(data, &["first_mes", "char_greeting"]);
    let raw_scenario = str_field(data, &["scenario", "world_scenario"]);
    let raw_examples = str_field(data, &["mes_example", "example_dialogue"]);
    let raw_system = str_field(data, &["system_prompt"]);
    let raw_post_history = str_field(data, &["post_history_instructions"]);
    let raw_creator = str_field(data, &["creator"]);
    let raw_notes = str_field(data, &["creator_notes"]);
    let raw_version = str_field(data, &["character_version"]);

    let (cleaned_raw_name, franchise_from_name) = clean_card_name(&raw_name);
    let mut extracted = parse_description(&raw_desc);
    let mut warnings = std::mem::take(&mut extracted.warnings);

    // Handle HTML storefront/bio pages stuffed into `personality` by Janitor-S V1 exports.
    let mut note_parts: Vec<String> = Vec::new();
    if !raw_notes.trim().is_empty() {
        note_parts.push(fold_quotes(raw_notes.trim()));
    }
    let (pers_facets, pers_text, pers_rules, pers_voice) = if raw_personality.trim().is_empty() {
        (Vec::new(), None, Vec::new(), None)
    } else if is_html_blob(&raw_personality) {
        let plain = html_to_plain_text(&raw_personality);
        if !plain.is_empty() {
            note_parts.push(plain);
            warnings.push(
                "moved HTML profile bio from legacy 'personality' to provenance.notes".into(),
            );
        }
        (Vec::new(), None, Vec::new(), None)
    } else {
        parse_personality_field(&raw_personality)
    };
    note_parts.extend(extracted.notes);

    let mut personality = pers_facets;
    if personality.is_empty() {
        personality = extracted.personality_facets;
    } else {
        personality.extend(extracted.personality_facets);
    }
    let personality_text = match (pers_text, extracted.personality_text) {
        (Some(a), Some(b)) => Some(format!("{a}\n\n{b}")),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    if personality_text.is_some() && personality.is_empty() {
        warnings.push("could not split personality into facets; stored in personality_text".into());
    }

    let mut behavior_rules = extracted.behavior_rules;
    behavior_rules.extend(pers_rules);

    let voice_style = match (extracted.voice_style, pers_voice) {
        (Some(a), Some(b)) => Some(format!("{a}\n{b}")),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    // Prefer extracted real name when not an ensemble card and not a `{char}` placeholder.
    let raw_is_headline =
        cleaned_raw_name.contains("?!") || cleaned_raw_name.split_whitespace().count() > 5;
    let display_name = if extracted.cast.len() >= 2 {
        if cleaned_raw_name.is_empty() {
            "Ensemble".into()
        } else {
            cleaned_raw_name.clone()
        }
    } else if raw_is_headline
        && let Some(extracted_name) = extracted.display_name_override.as_deref()
    {
        extracted_name.to_string()
    } else {
        extracted
            .display_name_override
            .as_deref()
            .unwrap_or(if cleaned_raw_name.is_empty() {
                "Unknown"
            } else {
                &cleaned_raw_name
            })
            .to_string()
    };
    let (given_name, family_name, reference_token) = split_name(&display_name);

    let mut aliases = extracted.aliases;
    if !cleaned_raw_name.is_empty()
        && cleaned_raw_name.to_lowercase() != display_name.to_lowercase()
        && !aliases
            .iter()
            .any(|a| a.to_lowercase() == cleaned_raw_name.to_lowercase())
    {
        aliases.push(cleaned_raw_name.clone());
    }

    // Do not misattribute one cast member's inferred attributes to an ensemble card.
    let mut base_attrs = extracted.attributes;
    let base_pronouns = if extracted.cast.len() >= 2 {
        base_attrs.age = None;
        base_attrs.gender = None;
        None
    } else {
        extracted.pronouns
    };

    let raw_tags: Vec<String> = data
        .get("tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    let mut routed = route_legacy_tags(&raw_tags, &base_attrs);
    warnings.extend(routed.warnings);
    if routed.taxonomy.franchise.is_none() {
        routed.taxonomy.franchise = franchise_from_name;
    }
    let attrs = routed.attributes;

    let pronouns = base_pronouns.or_else(|| {
        attrs.gender.as_ref().map(|g| match g.value {
            crate::model::GenderValue::Female => crate::model::Pronouns::she_her(),
            crate::model::GenderValue::Male => crate::model::Pronouns::he_him(),
            crate::model::GenderValue::NonBinary | crate::model::GenderValue::Other => {
                crate::model::Pronouns::they_them()
            }
        })
    });

    let mut greetings = Vec::new();
    if !raw_greeting.trim().is_empty() {
        greetings.push(Greeting {
            id: "g_default".into(),
            label: Some("Default".into()),
            tags: Vec::new(),
            content: rewrite_macros(&raw_greeting),
            requires: BTreeMap::new(),
        });
    }
    if let Some(alts) = data.get("alternate_greetings").and_then(Value::as_array) {
        for (i, alt) in alts.iter().filter_map(Value::as_str).enumerate() {
            if alt.trim().is_empty() {
                continue;
            }
            greetings.push(Greeting {
                id: format!("g_alt_{}", i + 1),
                label: Some(format!("Alternate {}", i + 1)),
                tags: Vec::new(),
                content: rewrite_macros(alt),
                requires: BTreeMap::new(),
            });
        }
    }
    let default_greeting = greetings.first().map(|g| g.id.clone());

    let mut depth_prompt = None;
    let mut extensions = BTreeMap::new();
    if let Some(exts) = data.get("extensions").and_then(Value::as_object) {
        for (k, v) in exts {
            if k == "depth_prompt"
                && let Some(dp) = v.as_object()
                && let Some(text) = dp
                    .get("prompt")
                    .or_else(|| dp.get("text"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
            {
                let depth = dp.get("depth").and_then(Value::as_u64).unwrap_or(4) as u32;
                let role = match dp
                    .get("role")
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase)
                    .as_deref()
                {
                    Some("user") => MessageRole::User,
                    Some("assistant") => MessageRole::Assistant,
                    _ => MessageRole::System,
                };
                depth_prompt = Some(DepthPrompt {
                    text: rewrite_macros(text),
                    depth,
                    role,
                });
                continue;
            }
            let key = if k.contains('.') {
                k.clone()
            } else {
                format!("com.sillytavern.{k}")
            };
            extensions.insert(key, v.clone());
        }
    }

    let scenario = match (
        (!raw_scenario.trim().is_empty()).then(|| rewrite_macros(&raw_scenario)),
        extracted.scenario,
    ) {
        (Some(a), Some(b)) if a.trim() != b.trim() => Some(format!("{a}\n\n{b}")),
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let system_prompt = match (
        (!raw_system.trim().is_empty()).then(|| rewrite_macros(&raw_system)),
        extracted.system_prompt,
    ) {
        (Some(a), Some(b)) => Some(format!("{a}\n\n{b}")),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let post_history =
        (!raw_post_history.trim().is_empty()).then(|| rewrite_macros(&raw_post_history));

    // Keep description concise (de-duplicated); fall back if extraction emptied everything.
    let final_description = if !extracted.residual_description.trim().is_empty() {
        extracted.residual_description
    } else if let Some(summary) = &extracted.appearance.summary {
        summary.lines().next().unwrap_or(summary).to_string()
    } else if !extracted.cast.is_empty() {
        let names = extracted
            .cast
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        format!("Ensemble card featuring {names}.")
    } else {
        display_name.clone()
    };

    let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let spec_hint = raw
        .get("spec")
        .and_then(Value::as_str)
        .unwrap_or("chara_card_v1");
    let tool_hint = raw
        .pointer("/metadata/tool")
        .and_then(Value::as_object)
        .and_then(|t| {
            let name = t.get("name")?.as_str()?;
            let ver = t.get("version").and_then(Value::as_str).unwrap_or("");
            Some(if ver.is_empty() {
                name.to_string()
            } else {
                format!("{name} {ver}")
            })
        });
    let authoring_tool = match tool_hint {
        Some(t) => format!("mare convert (from {spec_hint} via {t})"),
        None => format!("mare convert (from {spec_hint})"),
    };
    let notes = (!note_parts.is_empty()).then(|| note_parts.join("\n\n---\n\n"));

    let mut card = MareCard {
        schema: Some(CHARACTER_SCHEMA_URI.into()),
        spec: crate::SPEC_NAME.into(),
        spec_version: "1.0.0".into(),
        id: Uuid::now_v7().to_string(),
        actor_kind: ActorKind::Character,
        revision: 1,
        created_at: now.clone(),
        updated_at: now,
        identity: crate::model::Identity {
            display_name,
            reference_token,
            given_name,
            family_name,
            additional_names: Vec::new(),
            name_order: None,
            nickname: data
                .get("nickname")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(String::from),
            aliases,
            sort_key: None,
            pronouns,
        },
        attributes: Some(attrs),
        appearance: (!appearance_is_empty(&extracted.appearance)).then_some(extracted.appearance),
        profile: Profile {
            tagline: None,
            description: final_description,
            personality,
            personality_text,
            backstory: extracted.backstory,
            likes: extracted.likes,
            dislikes: extracted.dislikes,
            goals: extracted.goals,
            fears: extracted.fears,
            flaws: extracted.flaws,
            quirks: extracted.quirks,
            abilities: extracted.abilities,
            behavior_rules,
        },
        voice: (voice_style.is_some() || !extracted.voice_quirks.is_empty()).then_some(Voice {
            style: voice_style,
            quirks: extracted.voice_quirks,
            verbosity: None,
            accent: None,
            tts: None,
        }),
        cast: extracted.cast,
        scene: (scenario.is_some() || !greetings.is_empty()).then_some(Scene {
            scenario,
            greetings,
            default_greeting,
        }),
        dialogue_examples: parse_dialogue_examples(&raw_examples),
        prompt: (system_prompt.is_some() || post_history.is_some() || depth_prompt.is_some())
            .then_some(PromptConfig {
                system: system_prompt,
                post_history,
                depth_prompt,
                template_dialect: Some(crate::template::SUPPORTED_DIALECT.into()),
                wrap_user_as: None,
            }),
        lore: data.get("character_book").and_then(parse_character_book),
        assets: Vec::new(),
        taxonomy: Some(routed.taxonomy),
        content_rating: routed.content_rating,
        provenance: Provenance {
            creator: Creator {
                name: if raw_creator.trim().is_empty() {
                    "unknown".into()
                } else {
                    raw_creator.trim().into()
                },
                url: None,
                contact: None,
            },
            license: "LicenseRef-unknown".into(),
            license_url: None,
            source: source_label.map(|s| format!("imported:{s}")),
            authoring_tool: Some(authoring_tool),
            version: (!raw_version.trim().is_empty()).then(|| raw_version.trim().into()),
            based_on: None,
            notes,
        },
        i18n: BTreeMap::new(),
        extensions,
        integrity: None,
    };

    stamp_hash(&mut card)?;
    Ok(ImportResult { card, warnings })
}

/// Import a TavernCard PNG (`chara` or `ccv3` `tEXt` chunk) into MARE 1.0.
pub fn import_tavern_png(
    png_bytes: &[u8],
    source_label: Option<&str>,
) -> Result<ImportResult, MareError> {
    let chunks = read_png_text_chunks(png_bytes)?;
    let encoded = chunks
        .get("ccv3")
        .or_else(|| chunks.get("chara"))
        .ok_or_else(|| MareError::TavernCard("PNG has no 'chara' or 'ccv3' tEXt chunk".into()))?;
    let decoded = BASE64_STD
        .decode(encoded.trim())
        .map_err(|e| MareError::TavernCard(format!("invalid base64 card payload: {e}")))?;
    let raw: Value = serde_json::from_slice(&decoded)?;
    import_tavern_json(&raw, source_label)
}

fn revert_macros(input: &str) -> String {
    input
        .replace("{char.reference_token}", "{{char}}")
        .replace("{char.display_name}", "{{char}}")
        .replace("{char}", "{{char}}")
        .replace("{user.reference_token}", "{{user}}")
        .replace("{user.display_name}", "{{user}}")
        .replace("{user.pronoun.subject}", "{{sub}}")
        .replace("{user.pronoun.object}", "{{obj}}")
        .replace("{user.pronoun.possessive_det}", "{{poss}}")
        .replace("{user}", "{{user}}")
}

fn push_section(sections: &mut Vec<String>, heading: &str, body: String) {
    let trimmed = body.trim();
    if !trimmed.is_empty() {
        sections.push(format!("### {heading}\n{trimmed}"));
    }
}

fn build_tavern_description(card: &MareCard) -> String {
    let mut sections = Vec::new();
    let base = revert_macros(&card.profile.description);
    if !base.trim().is_empty() {
        sections.push(base.trim().to_string());
    }

    let mut details = Vec::new();
    if let Some(attrs) = &card.attributes {
        if let Some(age) = &attrs.age {
            match (&age.value, &age.descriptor) {
                (Some(v), Some(d)) if !d.is_empty() => details.push(format!("- Age: {d}")),
                (Some(v), _) => details.push(format!("- Age: {v}")),
                (None, Some(d)) if !d.is_empty() => details.push(format!("- Age: {d}")),
                _ => {}
            }
            if let Some(app) = &age.apparent {
                details.push(format!("- Apparent Age: {app}"));
            }
        }
        if let Some(sp) = &attrs.species {
            details.push(format!("- Species: {}", sp.value));
        }
        if let Some(g) = &attrs.gender {
            let label = g.custom.as_deref().unwrap_or(match g.value {
                crate::model::GenderValue::Female => "Female",
                crate::model::GenderValue::Male => "Male",
                crate::model::GenderValue::NonBinary => "Non-binary",
                crate::model::GenderValue::Other => "Other",
            });
            details.push(format!("- Gender: {label}"));
        }
        if !attrs.occupation.is_empty() {
            details.push(format!("- Occupation: {}", attrs.occupation.join(", ")));
        }
        if let Some(nat) = &attrs.nationality {
            details.push(format!("- Nationality: {nat}"));
        }
        if let Some(ori) = &attrs.orientation {
            details.push(format!("- Orientation: {ori}"));
        }
    }
    if !details.is_empty() {
        push_section(&mut sections, "Details", details.join("\n"));
    }

    if let Some(app) = &card.appearance {
        let mut lines = Vec::new();
        if let Some(s) = &app.summary {
            lines.push(revert_macros(s));
        }
        if let Some(cm) = app.height_cm {
            lines.push(format!("- Height: {cm} cm"));
        }
        if let Some(b) = &app.build {
            lines.push(format!("- Build: {b}"));
        }
        if let Some(h) = &app.hair {
            let parts: Vec<&str> = [h.color.as_deref(), h.length.as_deref(), h.style.as_deref()]
                .into_iter()
                .flatten()
                .collect();
            if !parts.is_empty() {
                lines.push(format!("- Hair: {}", parts.join(", ")));
            }
        }
        if let Some(e) = &app.eyes
            && let Some(c) = &e.color
        {
            lines.push(format!("- Eyes: {c}"));
        }
        if let Some(f) = &app.face {
            lines.push(format!("- Face: {f}"));
        }
        if let Some(sc) = &app.scent {
            lines.push(format!("- Scent: {sc}"));
        }
        if let Some(an) = &app.anatomy {
            lines.push(format!("- Anatomy: {an}"));
        }
        if let Some(w) = &app.wardrobe_default {
            lines.push(format!("- Attire: {}", revert_macros(w)));
        }
        if !lines.is_empty() {
            push_section(&mut sections, "Appearance", lines.join("\n"));
        }
    }

    if let Some(bs) = &card.profile.backstory {
        push_section(&mut sections, "Backstory", revert_macros(bs));
    }

    let mut extras = Vec::new();
    for (label, list) in [
        ("Likes", &card.profile.likes),
        ("Dislikes", &card.profile.dislikes),
        ("Goals", &card.profile.goals),
        ("Fears", &card.profile.fears),
        ("Flaws", &card.profile.flaws),
        ("Quirks", &card.profile.quirks),
        ("Abilities", &card.profile.abilities),
    ] {
        if !list.is_empty() {
            extras.push(format!("- {label}: {}", revert_macros(&list.join("; "))));
        }
    }
    if !extras.is_empty() {
        push_section(&mut sections, "Traits & Background", extras.join("\n"));
    }

    if let Some(voice) = &card.voice {
        let mut vlines = Vec::new();
        if let Some(s) = &voice.style {
            vlines.push(revert_macros(s));
        }
        if !voice.quirks.is_empty() {
            vlines.push(format!("- Quirks: {}", voice.quirks.join("; ")));
        }
        if !vlines.is_empty() {
            push_section(&mut sections, "Voice", vlines.join("\n"));
        }
    }

    if !card.cast.is_empty() {
        let mut clines = Vec::new();
        for member in &card.cast {
            let mut header = format!("**{}**", member.name);
            if let Some(age) = &member.age
                && let Some(v) = age.value
            {
                header.push_str(&format!(" ({v})"));
            }
            clines.push(header);
            if let Some(role) = &member.role {
                clines.push(format!("- Role: {role}"));
            }
            if let Some(app) = &member.appearance {
                clines.push(format!("- Appearance: {}", revert_macros(app)));
            }
            if let Some(pers) = &member.personality {
                clines.push(format!("- Personality: {}", revert_macros(pers)));
            }
            if let Some(bs) = &member.backstory {
                clines.push(format!("- Backstory: {}", revert_macros(bs)));
            }
        }
        push_section(&mut sections, "Cast", clines.join("\n"));
    }

    sections.join("\n\n")
}

fn build_tavern_data(card: &MareCard) -> Value {
    let mut pers_parts = Vec::new();
    if !card.profile.personality.is_empty() {
        pers_parts.push(
            card.profile
                .personality
                .iter()
                .map(|p| format!("- {}: {}", p.trait_name, p.detail))
                .collect::<Vec<_>>()
                .join("\n"),
        );
    } else if let Some(pt) = &card.profile.personality_text {
        pers_parts.push(pt.clone());
    }
    if !card.profile.behavior_rules.is_empty() {
        let lines = card
            .profile
            .behavior_rules
            .iter()
            .map(|r| match &r.trigger {
                Some(t) => format!("- Trigger: {t} -> Response: {}", r.rule),
                None => format!("- {}", r.rule),
            })
            .collect::<Vec<_>>()
            .join("\n");
        pers_parts.push(format!("Behavior rules:\n{lines}"));
    }
    let personality = pers_parts.join("\n\n");

    let (first_mes, alternate_greetings) = match &card.scene {
        Some(scene) if !scene.greetings.is_empty() => {
            let mut ordered: Vec<&Greeting> = scene.greetings.iter().collect();
            if let Some(default_id) = &scene.default_greeting
                && let Some(pos) = ordered.iter().position(|g| &g.id == default_id)
            {
                let first = ordered.remove(pos);
                ordered.insert(0, first);
            }
            let first = revert_macros(&ordered[0].content);
            let alts: Vec<String> = ordered[1..]
                .iter()
                .map(|g| revert_macros(&g.content))
                .collect();
            (first, alts)
        }
        _ => (String::new(), Vec::new()),
    };

    let mes_example = card
        .dialogue_examples
        .iter()
        .map(|ex| {
            let turns = ex
                .turns
                .iter()
                .map(|t| {
                    let prefix = match t.role {
                        TurnRole::User => "{{user}}",
                        TurnRole::Actor => "{{char}}",
                        TurnRole::System => "System",
                    };
                    format!("{prefix}: {}", revert_macros(&t.text))
                })
                .collect::<Vec<_>>()
                .join("\n");
            format!("<START>\n{turns}")
        })
        .collect::<Vec<_>>()
        .join("\n");

    let mut tags: Vec<String> = card
        .taxonomy
        .as_ref()
        .map(|t| {
            let mut out: Vec<String> = t
                .tags
                .iter()
                .chain(t.genres.iter())
                .chain(t.themes.iter())
                .cloned()
                .collect();
            if let Some(fr) = &t.franchise {
                out.push(fr.clone());
            }
            if let Some(lang) = &t.language {
                out.push(lang.clone());
            }
            out
        })
        .unwrap_or_default();
    if let Some(rating) = &card.content_rating {
        match rating.maturity {
            crate::model::Maturity::Mature => tags.push("mature".into()),
            crate::model::Maturity::Explicit => tags.push("nsfw".into()),
            _ => {}
        }
        for w in &rating.warnings {
            if !tags.contains(w) {
                tags.push(w.clone());
            }
        }
    }

    // Export extensions cleanly under SillyTavern's un-prefixed keys where applicable.
    let mut extensions = Map::new();
    for (k, v) in &card.extensions {
        let out_key = k.strip_prefix("com.sillytavern.").unwrap_or(k).to_string();
        extensions.insert(out_key, v.clone());
    }
    if let Some(dp) = card.prompt.as_ref().and_then(|p| p.depth_prompt.as_ref()) {
        let role = match dp.role {
            MessageRole::User => "user",
            MessageRole::Assistant => "assistant",
            MessageRole::System => "system",
        };
        extensions.insert(
            "depth_prompt".into(),
            json!({
                "prompt": revert_macros(&dp.text),
                "depth": dp.depth,
                "role": role,
            }),
        );
    }

    let mut data = json!({
        "name": card.identity.reference_token,
        "description": build_tavern_description(card),
        "personality": revert_macros(&personality),
        "scenario": card.scene.as_ref().and_then(|s| s.scenario.as_deref()).map(revert_macros).unwrap_or_default(),
        "first_mes": first_mes,
        "mes_example": mes_example,
        "creator_notes": card.provenance.notes.clone().unwrap_or_default(),
        "system_prompt": card.prompt.as_ref().and_then(|p| p.system.as_deref()).map(revert_macros).unwrap_or_default(),
        "post_history_instructions": card.prompt.as_ref().and_then(|p| p.post_history.as_deref()).map(revert_macros).unwrap_or_default(),
        "alternate_greetings": alternate_greetings,
        "tags": tags,
        "creator": card.provenance.creator.name,
        "character_version": card.provenance.version.clone().unwrap_or_default(),
        "extensions": extensions,
    });

    if let Some(lore) = &card.lore {
        let entries: Vec<Value> = lore
            .entries
            .iter()
            .map(|e| {
                json!({
                    "keys": e.keys,
                    "secondary_keys": e.secondary_keys,
                    "content": revert_macros(&e.content),
                    "enabled": e.activation.as_ref().and_then(|a| a.enabled).unwrap_or(true),
                    "constant": e.activation.as_ref().and_then(|a| a.constant).unwrap_or(false),
                    "insertion_order": e.priority.unwrap_or(100),
                    "comment": e.name,
                })
            })
            .collect();
        data["character_book"] = json!({
            "scan_depth": lore.scan_depth_default,
            "token_budget": lore.token_budget,
            "entries": entries,
        });
    }

    data
}

/// Export a MARE card down to a clean TavernCard V2 JSON document (`chara_card_v2`).
/// Uses `identity.reference_token` as `name` so the model never gets a title headline.
pub fn export_tavern_json(card: &MareCard) -> Value {
    json!({
        "spec": "chara_card_v2",
        "spec_version": "2.0",
        "data": build_tavern_data(card),
    })
}

/// Export a MARE card down to a SillyTavern Character Card V3 JSON document (`chara_card_v3`).
pub fn export_tavern_v3_json(card: &MareCard) -> Value {
    let mut data = build_tavern_data(card);
    if let Some(nick) = &card.identity.nickname {
        data["nickname"] = json!(nick);
    }
    data["group_only_greetings"] = json!([]);
    json!({
        "spec": "chara_card_v3",
        "spec_version": "3.0",
        "data": data,
    })
}

/// Export a MARE card into a TavernCard PNG embedding both `chara` (V2) and `ccv3` (V3) chunks.
pub fn export_tavern_png(card: &MareCard, png_bytes: &[u8]) -> Result<Vec<u8>, MareError> {
    let v2_encoded = BASE64_STD.encode(serde_json::to_vec(&export_tavern_json(card))?);
    let v3_encoded = BASE64_STD.encode(serde_json::to_vec(&export_tavern_v3_json(card))?);
    let with_v2 = write_png_text_chunk(png_bytes, "chara", &v2_encoded)?;
    write_png_text_chunk(&with_v2, "ccv3", &v3_encoded)
}

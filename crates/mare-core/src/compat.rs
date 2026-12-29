//! TavernCard V1/V2/V3 PNG and JSON import and downgrade export.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use chrono::Utc;
use regex::Regex;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::error::MareError;
use crate::integrity::stamp_hash;
use crate::model::{
    ActorKind, Age, Attributes, Creator, DialogueExample, DialogueTurn, Gender, GenderValue,
    Greeting, InsertionPosition, Lore, LoreActivation, LoreEntry, LoreMatch, LorePlacement,
    MareCard, MessageRole, PersonalityTrait, Profile, PromptConfig, Pronouns, Provenance, Scene,
    SecondaryLogic, Species, TurnRole,
};
use crate::schema::CHARACTER_SCHEMA_URI;
use crate::taxonomy::{route_legacy_tags, slugify};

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

/// Normalize curly/smart quotes and dashes commonly found in TavernCards.
pub fn fold_quotes(input: &str) -> String {
    input
        .replace(['\u{2018}', '\u{2019}'], "'")
        .replace(['\u{201C}', '\u{201D}'], "\"")
        .replace("\r\n", "\n")
        .replace('\r', "\n")
}

/// Reflow flattened bullet lists (`...   - Trait: detail   - Other: ...`).
pub fn reflow_bullets(input: &str) -> String {
    let Ok(re) = Regex::new(r"[ \t]{3,}-\s+") else {
        return input.to_string();
    };
    re.replace_all(input.trim(), "\n- ").into_owned()
}

/// Try to parse bulleted `Trait: detail` lines into structured personality facets.
fn parse_personality_facets(raw: &str) -> Option<Vec<PersonalityTrait>> {
    let cleaned = reflow_bullets(&fold_quotes(raw));
    let mut facets = Vec::new();
    for line in cleaned.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let body = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))?;
        let (trait_name, detail) = body.split_once(':')?;
        let trait_name = trait_name.trim().trim_matches('*').trim();
        let detail = detail.trim();
        if trait_name.is_empty() {
            return None;
        }
        facets.push(PersonalityTrait {
            trait_name: trait_name.into(),
            detail: detail.into(),
        });
    }
    (!facets.is_empty()).then_some(facets)
}

/// Rewrite legacy `{{char}}`/`{{user}}` macros to MARE single-brace syntax.
pub fn rewrite_macros(input: &str) -> String {
    let folded = fold_quotes(input);
    let Ok(re_char) = Regex::new(r"(?i)\{\{\s*char\s*\}\}") else {
        return folded;
    };
    let s = re_char.replace_all(&folded, "{char}");
    let Ok(re_user) = Regex::new(r"(?i)\{\{\s*user\s*\}\}") else {
        return s.into_owned();
    };
    re_user.replace_all(&s, "{user}").into_owned()
}

fn extract_labeled_value(prose: &str, labels: &[&str]) -> Option<String> {
    let pattern = format!(
        r"(?im)^\s*(?:[\p{{So}}\p{{Sk}}\-*•]\s*)*\**\s*(?:{})\s*\**\s*:\s*\**\s*(.+?)\s*$",
        labels.join("|")
    );
    let re = Regex::new(&pattern).ok()?;
    if let Some(caps) = re.captures(prose) {
        let val = caps.get(1)?.as_str().trim().trim_matches('*').trim();
        if !val.is_empty() && !val.to_lowercase().contains("{user}") {
            return Some(val.to_string());
        }
    }
    extract_plist_value(prose, labels)
}

fn extract_plist_value(prose: &str, labels: &[&str]) -> Option<String> {
    let pattern = format!(
        r"(?im)\{{char\}}\s*(?:{})\s*\(([^)\r\n]+)\)",
        labels.join("|")
    );
    let re = Regex::new(&pattern).ok()?;
    let caps = re.captures(prose)?;
    let val = caps.get(1)?.as_str().trim();
    if val.is_empty() || val.to_lowercase().contains("{user}") {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_prose_age(prose: &str) -> Option<u32> {
    let re = Regex::new(r"(?i)\b(\d{1,3})[\s-]+years?[\s-]+old\b").ok()?;
    for caps in re.captures_iter(prose) {
        let raw = caps.get(1)?.as_str();
        if let Ok(num) = raw.parse::<u32>()
            && num > 0
        {
            return Some(num);
        }
    }
    None
}

fn infer_gender_from_pronouns(prose: &str) -> Option<GenderValue> {
    let she_re = Regex::new(r"(?i)\b(?:she|her|hers|herself)\b").ok()?;
    let he_re = Regex::new(r"(?i)\b(?:he|him|his|himself)\b").ok()?;
    let she_count = she_re.find_iter(prose).count();
    let he_count = he_re.find_iter(prose).count();
    if she_count >= 2 && she_count >= he_count.saturating_mul(2) {
        Some(GenderValue::Female)
    } else if he_count >= 2 && he_count >= she_count.saturating_mul(2) {
        Some(GenderValue::Male)
    } else {
        None
    }
}

fn parse_gender_str(raw: &str) -> Gender {
    match raw.trim().to_lowercase().as_str() {
        "female" | "f" | "woman" | "girl" => Gender {
            value: GenderValue::Female,
            custom: None,
        },
        "male" | "m" | "man" | "boy" => Gender {
            value: GenderValue::Male,
            custom: None,
        },
        "non-binary" | "nonbinary" | "nb" => Gender {
            value: GenderValue::NonBinary,
            custom: None,
        },
        other => Gender {
            value: GenderValue::Other,
            custom: Some(other.into()),
        },
    }
}

fn split_name(raw: &str) -> (Option<String>, Option<String>, String) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, None, "Actor".into());
    }
    // Strip trailing marketplace headlines after separators like " — ", " - ", " | ", ": ".
    let mut head = trimmed;
    for sep in [" — ", " – ", " - ", " | ", ": "] {
        if let Some((left, _)) = head.split_once(sep) {
            head = left.trim();
        }
    }
    let lower = head.to_lowercase();
    let is_role_phrase = ["your ", "the ", "my ", "a ", "an "]
        .iter()
        .any(|prefix| lower.starts_with(prefix));
    if is_role_phrase {
        let token = head
            .split_once(' ')
            .map(|(_, rest)| rest.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(head)
            .to_string();
        return (None, None, token);
    }
    let parts: Vec<&str> = head.split_whitespace().collect();
    match parts.as_slice() {
        [] => (None, None, "Actor".into()),
        [first] => (Some((*first).into()), None, (*first).into()),
        [first, rest @ ..] if rest.len() <= 2 => {
            (Some((*first).into()), Some(rest.join(" ")), (*first).into())
        }
        _ => (None, None, head.into()),
    }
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

    let desc = rewrite_macros(&reflow_bullets(&raw_desc));
    let mut warnings = Vec::new();

    let real_name = extract_labeled_value(&desc, &["Character Name", "Name"]);
    let display_name = real_name
        .as_deref()
        .unwrap_or(if raw_name.trim().is_empty() {
            "Unknown"
        } else {
            raw_name.trim()
        })
        .to_string();
    let (given_name, family_name, reference_token) = split_name(&display_name);
    let mut aliases = Vec::new();
    if let Some(rn) = &real_name
        && !raw_name.trim().is_empty()
        && rn.to_lowercase() != raw_name.trim().to_lowercase()
    {
        aliases.push(raw_name.trim().into());
    }

    // Recover typed attributes from prose + optional bannered_mare extension.
    let mut attrs = Attributes::default();
    if let Some(age_str) = extract_labeled_value(&desc, &["Age"]) {
        if let Ok(num) = age_str
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u32>()
        {
            attrs.age = Some(Age {
                value: Some(num),
                descriptor: None,
            });
        } else {
            attrs.age = Some(Age {
                value: None,
                descriptor: Some(age_str),
            });
        }
    } else if let Some(num) = extract_prose_age(&desc) {
        attrs.age = Some(Age {
            value: Some(num),
            descriptor: None,
        });
    }
    if let Some(species_str) = extract_labeled_value(&desc, &["Species", "Race"]) {
        attrs.species = Some(Species {
            value: species_str.clone(),
            canonical: slugify(&species_str),
        });
    }
    if let Some(gender_str) = extract_labeled_value(&desc, &["Gender", "Sex"]) {
        attrs.gender = Some(parse_gender_str(&gender_str));
    }
    if let Some(nat) = extract_labeled_value(&desc, &["Nationality", "Ethnicity"]) {
        attrs.nationality = Some(nat);
    }

    let raw_tags: Vec<String> = data
        .get("tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    let routed = route_legacy_tags(&raw_tags, &attrs);
    warnings.extend(routed.warnings);
    let mut attrs = routed.attributes;
    if attrs.gender.is_none()
        && let Some(inferred) = infer_gender_from_pronouns(&desc)
    {
        attrs.gender = Some(Gender {
            value: inferred,
            custom: None,
        });
    }

    let pronouns = attrs.gender.as_ref().map(|g| match g.value {
        GenderValue::Female => Pronouns::she_her(),
        GenderValue::Male => Pronouns::he_him(),
        GenderValue::NonBinary | GenderValue::Other => Pronouns::they_them(),
    });

    let (personality, personality_text) = if raw_personality.trim().is_empty() {
        (Vec::new(), None)
    } else if let Some(facets) = parse_personality_facets(&raw_personality) {
        (facets, None)
    } else {
        warnings.push("could not split personality into facets; stored in personality_text".into());
        (
            Vec::new(),
            Some(rewrite_macros(&reflow_bullets(&raw_personality))),
        )
    };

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

    let mut extensions = BTreeMap::new();
    if let Some(exts) = data.get("extensions").and_then(Value::as_object) {
        for (k, v) in exts {
            let key = if k.contains('.') {
                k.clone()
            } else {
                format!("com.sillytavern.{k}")
            };
            extensions.insert(key, v.clone());
        }
    }

    let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let spec_hint = raw
        .get("spec")
        .and_then(Value::as_str)
        .unwrap_or("chara_card_v1");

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
        appearance: None,
        profile: Profile {
            tagline: None,
            description: desc,
            personality,
            personality_text,
            backstory: None,
        },
        voice: None,
        scene: (!raw_scenario.trim().is_empty() || !greetings.is_empty()).then_some(Scene {
            scenario: (!raw_scenario.trim().is_empty()).then(|| rewrite_macros(&raw_scenario)),
            greetings,
            default_greeting,
        }),
        dialogue_examples: parse_dialogue_examples(&raw_examples),
        prompt: (!raw_system.trim().is_empty() || !raw_post_history.trim().is_empty()).then_some(
            PromptConfig {
                system: (!raw_system.trim().is_empty()).then(|| rewrite_macros(&raw_system)),
                post_history: (!raw_post_history.trim().is_empty())
                    .then(|| rewrite_macros(&raw_post_history)),
                template_dialect: Some(crate::template::SUPPORTED_DIALECT.into()),
                wrap_user_as: None,
            },
        ),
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
            authoring_tool: Some(format!("mare convert (from {spec_hint})")),
            version: (!raw_version.trim().is_empty()).then(|| raw_version.trim().into()),
            based_on: None,
            notes: (!raw_notes.trim().is_empty()).then(|| fold_quotes(&raw_notes)),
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
        .replace("{char}", "{{char}}")
        .replace("{user.reference_token}", "{{user}}")
        .replace("{user}", "{{user}}")
}

/// Export a MARE card down to a clean TavernCard V2 JSON document.
/// Uses `identity.reference_token` as `name` so the model never gets a title headline.
pub fn export_tavern_json(card: &MareCard) -> Value {
    let personality = if !card.profile.personality.is_empty() {
        card.profile
            .personality
            .iter()
            .map(|p| format!("- {}: {}", p.trait_name, p.detail))
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        card.profile.personality_text.clone().unwrap_or_default()
    };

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

    let tags = card
        .taxonomy
        .as_ref()
        .map(|t| {
            t.tags
                .iter()
                .chain(t.genres.iter())
                .chain(t.themes.iter())
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let mut data = json!({
        "name": card.identity.reference_token,
        "description": revert_macros(&card.profile.description),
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
        "extensions": card.extensions,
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

    json!({
        "spec": "chara_card_v2",
        "spec_version": "2.0",
        "data": data,
    })
}

/// Export a MARE card into a TavernCard V2 PNG by embedding base64 JSON in `tEXt` (`chara`).
pub fn export_tavern_png(card: &MareCard, png_bytes: &[u8]) -> Result<Vec<u8>, MareError> {
    let payload = serde_json::to_vec(&export_tavern_json(card))?;
    let encoded = BASE64_STD.encode(payload);
    write_png_text_chunk(png_bytes, "chara", &encoded)
}

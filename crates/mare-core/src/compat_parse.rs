//! Multi-dialect structured field parsers for legacy TavernCard imports.
//!
//! Handles Markdown headings, bracket/ALLCAPS headers, XML block tags,
//! YAML-style section keys, emoji-prefixed labels, Spanish labels, PList/W++
//! call syntax, AICC-flattened `personality` blocks, JanitorAI HTML bios in
//! `personality`, and multi-character cast sheets.

use std::sync::LazyLock;

use regex::Regex;

use crate::model::{
    Age, Appearance, Attributes, BehaviorRule, CastMember, Eyes, Gender, GenderValue, Hair,
    PersonalityTrait, Pronouns, Species,
};
use crate::taxonomy::slugify;

static RE_HTML_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<(?:div|p|span|img|h[1-6]|br|hr|ul|ol|li|details|summary|table|tr|td|th|strong|em|b|i|a|section|style|script|mark)\b[^>]*>")
        .expect("valid html tag regex")
});
static RE_STYLE_SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<(?:style|script)\b[^>]*>.*?</(?:style|script)>")
        .expect("valid style/script regex")
});
static RE_HTML_BLOCK_BREAK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:<br\s*/?>|<hr\s*/?>|</(?:p|div|li|h[1-6]|details|summary|tr|section|ul|ol|table)>)")
        .expect("valid html block regex")
});
static RE_HTML_LI_OPEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)<li\b[^>]*>").expect("valid li regex"));
static RE_ANY_HTML_TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<[^>]+>").expect("valid any tag regex"));
static RE_NUMERIC_ENTITY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"&#(x?[0-9a-fA-F]+);").expect("valid numeric entity regex"));
static RE_MD_IMAGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"!\[[^\]]*\]\(https?://[^)\s]+\)").expect("valid md image regex"));
static RE_MULTI_BLANK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\n{3,}").expect("valid multi blank regex"));
static RE_MD_HEADING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(#{1,6})\s+(.+?)\s*$").expect("valid md heading regex"));
static RE_BRACKET_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[([^\[\]\n]{2,80})\]\s*$").expect("valid bracket regex"));
static RE_XML_OPEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^<([A-Za-z][A-Za-z0-9_-]{1,35})>\s*$").expect("valid xml open"));
static RE_XML_CLOSE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^</([A-Za-z][A-Za-z0-9_-]{1,35})>\s*$").expect("valid xml close")
});
static RE_HR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[-_=*]{3,}\s*$").expect("valid hr regex"));
static RE_HEIGHT_CM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(\d{2,3})\s*(?:cm|centimet(?:er|re)s?)\b").expect("valid height cm")
});
static RE_HEIGHT_M: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(\d(?:\.\d{1,2})?)\s*met(?:er|re)s?\b").expect("valid height m")
});
static RE_HEIGHT_FT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b([3-8])\s*(?:'|ft\.?|feet)\s*(\d{1,2})?\s*(?:"|''|in\.?|inch(?:es)?)?"#)
        .expect("valid height ft")
});
static RE_PROSE_AGE_NUM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(\d{1,3})[\s-]+(?:years?[\s-]+old|yo|y/o|años)\b").expect("valid prose age")
});
static RE_PROSE_AGE_INLINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bage\s+(\d{1,3})\b").expect("valid inline age"));
static RE_PROSE_AGE_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(eighteen|nineteen|twenty(?:[\s-](?:one|two|three|four|five|six|seven|eight|nine))?|thirty(?:[\s-](?:one|two|three|four|five|six|seven|eight|nine))?|forty(?:[\s-](?:one|two|three|four|five|six|seven|eight|nine))?|fifty)[\s-]+years?[\s-]+old\b",
    )
    .expect("valid word age")
});
static RE_CALL_ENTRY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)([A-Za-z][A-Za-z0-9 /&'_-]{0,30})\s*\(([^()]*)\)").expect("valid call entry")
});
static RE_PLIST_CHAR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\{char\}\s*([a-z][a-z0-9 _-]{0,24})\s*\(([^)\r\n]+)\)")
        .expect("valid plist char")
});
static RE_BRACKET_INLINE_PLIST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\[([^:\[\]\n]{1,40}):\s*([^\[\]\n]{10,})\]\s*$")
        .expect("valid bracket inline plist")
});
static RE_PRONOUN_SHE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:she|her|hers|herself)\b").expect("valid she"));
static RE_PRONOUN_HE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:he|him|his|himself)\b").expect("valid he"));
static RE_DUO_NAME_AGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(.+?)\s+[—–-]\s+(\d{1,3})(?:\s*,\s*([A-Za-z]+))?\s*$")
        .expect("valid duo name age")
});
static RE_NUMBERED_ALLCAPS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d+\.\s+[A-Z][A-Z0-9 ,&/'()_-]{4,}$").expect("valid numbered allcaps regex")
});
static RE_BARE_NUMBERED_HDR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d+\.\s+.{3,45}$").expect("valid bare numbered header"));
static RE_CALL_LINE_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z][A-Za-z0-9 /&'_-]{0,30})\s*\(").expect("valid call line start")
});
static RE_NUMBERED_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d+\\?\.\s+").expect("valid numbered prefix"));

/// Extracted structured data gathered across `description` and `personality`.
#[derive(Debug, Clone, Default)]
pub struct ExtractedCardData {
    pub display_name_override: Option<String>,
    pub aliases: Vec<String>,
    pub attributes: Attributes,
    pub pronouns: Option<Pronouns>,
    pub appearance: Appearance,
    pub personality_facets: Vec<PersonalityTrait>,
    pub personality_text: Option<String>,
    pub backstory: Option<String>,
    pub likes: Vec<String>,
    pub dislikes: Vec<String>,
    pub goals: Vec<String>,
    pub fears: Vec<String>,
    pub flaws: Vec<String>,
    pub quirks: Vec<String>,
    pub abilities: Vec<String>,
    pub behavior_rules: Vec<BehaviorRule>,
    pub voice_style: Option<String>,
    pub voice_quirks: Vec<String>,
    pub scenario: Option<String>,
    pub system_prompt: Option<String>,
    pub notes: Vec<String>,
    pub cast: Vec<CastMember>,
    pub residual_description: String,
    pub warnings: Vec<String>,
}

/// Normalize smart quotes, dashes, and line endings.
pub fn fold_quotes(input: &str) -> String {
    input
        .replace(['\u{2018}', '\u{2019}'], "'")
        .replace(['\u{201C}', '\u{201D}'], "\"")
        .replace("\r\n", "\n")
        .replace('\r', "\n")
}

/// Reflow flattened bullet lists (`...   - Trait: detail   - Other: ...`).
pub fn reflow_bullets(input: &str) -> String {
    static RE_FLAT_BULLET: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[ \t]{3,}-\s+").expect("valid flat bullet regex"));
    RE_FLAT_BULLET
        .replace_all(input.trim(), "\n- ")
        .into_owned()
}

/// Rewrite legacy `{{char}}`/`{{user}}` (and `{{sub}}`/`{{obj}}`/`{{poss}}`) macros.
pub fn rewrite_macros(input: &str) -> String {
    static RE_CHAR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\{\{\s*char\s*\}\}").expect("valid char macro"));
    static RE_USER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\{\{\s*user\s*\}\}").expect("valid user macro"));
    static RE_SUB: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\{\{\s*sub\s*\}\}").expect("valid sub macro"));
    static RE_OBJ: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\{\{\s*obj\s*\}\}").expect("valid obj macro"));
    static RE_POSS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\{\{\s*poss\s*\}\}").expect("valid poss macro"));
    let folded = fold_quotes(input);
    let s = RE_CHAR.replace_all(&folded, "{char}");
    let s = RE_USER.replace_all(&s, "{user}");
    let s = RE_SUB.replace_all(&s, "{user.pronoun.subject}");
    let s = RE_OBJ.replace_all(&s, "{user.pronoun.object}");
    RE_POSS
        .replace_all(&s, "{user.pronoun.possessive_det}")
        .into_owned()
}

/// Detect whether `raw` is an HTML storefront/bio page (e.g. site-exported `personality`).
pub fn is_html_blob(raw: &str) -> bool {
    let count = RE_HTML_TAG.find_iter(raw).count();
    if count >= 2 {
        return true;
    }
    count == 1
        && (raw.contains("style=")
            || raw.contains("src=")
            || raw.contains("href=")
            || raw.to_ascii_lowercase().contains("</p>")
            || raw.to_ascii_lowercase().contains("</div>"))
}

/// Convert an HTML bio page into clean, readable plain text.
pub fn html_to_plain_text(html: &str) -> String {
    let no_style = RE_STYLE_SCRIPT.replace_all(html, "");
    let with_bullets = RE_HTML_LI_OPEN.replace_all(&no_style, "\n- ");
    let with_breaks = RE_HTML_BLOCK_BREAK.replace_all(&with_bullets, "\n");
    let stripped = RE_ANY_HTML_TAG.replace_all(&with_breaks, "");
    let decoded = decode_html_entities(&stripped);
    let cleaned_lines: Vec<String> = decoded
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .lines()
        .map(str::trim)
        .collect::<Vec<_>>()
        .into_iter()
        .map(String::from)
        .collect();
    RE_MULTI_BLANK
        .replace_all(&cleaned_lines.join("\n"), "\n\n")
        .trim()
        .to_string()
}

fn decode_html_entities(input: &str) -> String {
    let basic = input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
        .replace("&mdash;", "—")
        .replace("&ndash;", "–")
        .replace("&hellip;", "…")
        .replace("&rsquo;", "'")
        .replace("&lsquo;", "'")
        .replace("&rdquo;", "\"")
        .replace("&ldquo;", "\"");
    RE_NUMERIC_ENTITY
        .replace_all(&basic, |caps: &regex::Captures<'_>| {
            let code = &caps[1];
            let parsed = if let Some(hex) = code.strip_prefix(['x', 'X']) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                code.parse::<u32>().ok()
            };
            parsed
                .and_then(char::from_u32)
                .map(|c| c.to_string())
                .unwrap_or_else(|| caps[0].to_string())
        })
        .into_owned()
}

/// Strip external markdown image links (`![alt](https://...)`) from text.
pub fn strip_md_images(input: &str) -> (String, usize) {
    let count = RE_MD_IMAGE.find_iter(input).count();
    if count == 0 {
        return (input.to_string(), 0);
    }
    let cleaned = RE_MD_IMAGE.replace_all(input, "");
    (clean_residual_text(&cleaned), count)
}

/// Clean decorative Unicode prefixes, trailing emojis, and known franchise suffixes from `name`.
pub fn clean_card_name(raw: &str) -> (String, Option<String>) {
    let mut s = raw.trim().to_string();
    // Strip leading ornamental glyphs followed by whitespace (preserves Latin accents).
    loop {
        let trimmed = s.trim_start();
        let Some(first) = trimmed.chars().next() else {
            break;
        };
        let is_ornament = !first.is_ascii_alphanumeric()
            && !(first.is_alphabetic() && first <= '\u{02FF}')
            && !matches!(first, '(' | '[' | '"' | '\'');
        if is_ornament {
            let rest = &trimmed[first.len_utf8()..];
            if rest.starts_with(char::is_whitespace) || !first.is_alphabetic() {
                s = rest.trim_start().to_string();
                continue;
            }
        }
        break;
    }

    // Strip trailing emojis/pictographs/symbols (keep normal punctuation like ?, !, ., )).
    while let Some(last) = s.chars().last() {
        let keep = last.is_ascii_alphanumeric()
            || (last.is_alphabetic() && last <= '\u{02FF}')
            || matches!(last, '?' | '!' | '.' | ')' | ']' | '"' | '\'');
        if keep {
            break;
        }
        s.pop();
    }
    let mut s = s.trim().to_string();

    // Detect known franchise suffixes like "Dr. Alice Carter - Overwatch".
    let mut franchise = None;
    for sep in [" - ", " | ", " — ", " – "] {
        if let Some((left, right)) = s.rsplit_once(sep)
            && let Some(slug) = slugify(right)
            && is_known_franchise_slug(&slug)
        {
            s = left.trim().to_string();
            franchise = Some(slug);
            break;
        }
    }
    // Prefer short trailing proper name in "Long Headline | Name" titles (e.g. "... | Kana").
    if let Some((left, right)) = s.rsplit_once(" | ") {
        let lw = left.split_whitespace().count();
        let rw = right.split_whitespace().count();
        let right_clean = right.trim();
        let looks_like_name = (1..=2).contains(&rw)
            && right_clean.chars().next().is_some_and(|c| c.is_uppercase())
            && !right_clean.contains(['?', '!', ',', '.', ':']);
        if lw >= 4 && looks_like_name {
            s = right_clean.to_string();
        }
    }
    (s, franchise)
}

fn is_known_franchise_slug(slug: &str) -> bool {
    matches!(
        slug,
        "overwatch"
            | "genshin-impact"
            | "honkai-star-rail"
            | "elder-scrolls"
            | "skyrim"
            | "atlas-shrugged"
    )
}

/// Split a cleaned display name into `(given_name, family_name, reference_token)`.
pub fn split_name(raw: &str) -> (Option<String>, Option<String>, String) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, None, "Actor".into());
    }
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
    // Keep ensemble names intact (e.g. "Alice & Bob").
    if head.contains('&') {
        return (None, None, head.into());
    }
    let parts: Vec<&str> = head.split_whitespace().collect();
    // Keep article-prefixed titles together (e.g. "La Signora", "El Capitan").
    let is_leading_article = parts.first().is_some_and(|p| {
        matches!(
            p.to_lowercase().as_str(),
            "la" | "el" | "le" | "les" | "los" | "las"
        )
    });
    if is_leading_article {
        return (None, None, head.into());
    }
    let is_honorific = parts.first().is_some_and(|p| {
        matches!(
            p.to_lowercase().as_str(),
            "dr." | "mr." | "ms." | "mrs." | "prof." | "princess" | "lady" | "lord"
        )
    });
    match parts.as_slice() {
        [] => (None, None, "Actor".into()),
        [first] => (Some((*first).into()), None, (*first).into()),
        [_, given, rest @ ..] if is_honorific && rest.len() <= 2 => {
            let clean_ref = given.split('-').next().unwrap_or(given).to_string();
            (
                Some((*given).into()),
                (!rest.is_empty()).then(|| rest.join(" ")),
                clean_ref,
            )
        }
        [first, rest @ ..] if rest.len() <= 2 => {
            (Some((*first).into()), Some(rest.join(" ")), (*first).into())
        }
        _ => (None, None, head.into()),
    }
}

/// Parse an age value such as `"25"`, `"18+"`, `"18 años"`, `"29. Spouse."`, `"33 (Biological)"`, or `"Over 500 years old"`.
pub fn parse_age_value(raw: &str) -> Option<Age> {
    let trimmed = raw.trim().trim_matches('*').trim();
    if trimmed.is_empty() || is_macro_placeholder(trimmed) {
        return None;
    }
    let digits: String = trimmed.chars().take_while(char::is_ascii_digit).collect();
    if !digits.is_empty()
        && let Ok(num) = digits.parse::<u32>()
        && num > 0
        && num <= 10_000
    {
        let rest = trimmed[digits.len()..].trim();
        let descriptor = if rest.is_empty()
            || matches!(
                rest.to_lowercase().as_str(),
                "years old" | "year old" | "yo" | "y/o" | "años" | "anos"
            ) {
            None
        } else {
            Some(trimmed.to_string())
        };
        return Some(Age {
            value: Some(num),
            descriptor,
            apparent: None,
        });
    }
    Some(Age {
        value: None,
        descriptor: Some(trimmed.to_string()),
        apparent: None,
    })
}

/// Extract numeric or spelled-out age from narrative prose.
pub fn extract_prose_age(prose: &str) -> Option<u32> {
    if let Some(caps) = RE_PROSE_AGE_NUM.captures(prose)
        && let Ok(num) = caps[1].parse::<u32>()
        && (1..=10_000).contains(&num)
    {
        return Some(num);
    }
    if let Some(caps) = RE_PROSE_AGE_WORD.captures(prose)
        && let Some(num) = word_to_age(&caps[1])
    {
        return Some(num);
    }
    if let Some(caps) = RE_PROSE_AGE_INLINE.captures(prose)
        && let Ok(num) = caps[1].parse::<u32>()
        && (1..=200).contains(&num)
    {
        return Some(num);
    }
    None
}

fn word_to_age(raw: &str) -> Option<u32> {
    let norm = raw.to_ascii_lowercase().replace(' ', "-");
    let parts: Vec<&str> = norm.split('-').collect();
    let base = match *parts.first()? {
        "eighteen" => return Some(18),
        "nineteen" => return Some(19),
        "twenty" => 20,
        "thirty" => 30,
        "forty" => 40,
        "fifty" => 50,
        _ => return None,
    };
    let ones = match parts.get(1).copied() {
        None => 0,
        Some("one") => 1,
        Some("two") => 2,
        Some("three") => 3,
        Some("four") => 4,
        Some("five") => 5,
        Some("six") => 6,
        Some("seven") => 7,
        Some("eight") => 8,
        Some("nine") => 9,
        _ => return None,
    };
    Some(base + ones)
}

/// Parse heights like `"157 cm (5'2\")"`, `"200 cm / 2 metres"`, `"6'3 feet"`, `"5'8\""` into cm.
pub fn parse_height_cm(raw: &str) -> Option<u32> {
    if let Some(caps) = RE_HEIGHT_CM.captures(raw)
        && let Ok(cm) = caps[1].parse::<u32>()
        && (50..=350).contains(&cm)
    {
        return Some(cm);
    }
    if let Some(caps) = RE_HEIGHT_M.captures(raw)
        && let Ok(m) = caps[1].parse::<f64>()
    {
        let cm = (m * 100.0).round() as u32;
        if (50..=350).contains(&cm) {
            return Some(cm);
        }
    }
    if let Some(caps) = RE_HEIGHT_FT.captures(raw)
        && let Ok(ft) = caps[1].parse::<f64>()
    {
        let inches = caps
            .get(2)
            .and_then(|m| m.as_str().parse::<f64>().ok())
            .unwrap_or(0.0);
        let cm = (ft * 30.48 + inches * 2.54).round() as u32;
        if (50..=350).contains(&cm) {
            return Some(cm);
        }
    }
    None
}

/// Parse a gender string into a typed `Gender`.
pub fn parse_gender_str(raw: &str) -> Gender {
    let norm = raw.trim().trim_matches('*').to_lowercase();
    match norm.as_str() {
        "female" | "f" | "woman" | "girl" | "mujer" => Gender {
            value: GenderValue::Female,
            custom: None,
        },
        "male" | "m" | "man" | "boy" | "hombre" => Gender {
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

/// Parse explicit pronoun strings like `"She / Her"`, `"he/him"`, `"they/them"`.
pub fn parse_pronouns_str(raw: &str) -> Option<Pronouns> {
    let norm: String = raw
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphabetic() || *c == '/')
        .collect();
    if norm.contains("she/her") {
        Some(Pronouns::she_her())
    } else if norm.contains("he/him") {
        Some(Pronouns::he_him())
    } else if norm.contains("they/them") {
        Some(Pronouns::they_them())
    } else {
        None
    }
}

/// Infer binary gender from dominant third-person pronoun counts in prose.
pub fn infer_gender_from_pronouns(prose: &str) -> Option<GenderValue> {
    let she_count = RE_PRONOUN_SHE.find_iter(prose).count();
    let he_count = RE_PRONOUN_HE.find_iter(prose).count();
    if she_count >= 2 && she_count >= he_count.saturating_mul(2) {
        Some(GenderValue::Female)
    } else if he_count >= 2 && he_count >= she_count.saturating_mul(2) {
        Some(GenderValue::Male)
    } else {
        None
    }
}

fn is_reserved_name(s: &str) -> bool {
    matches!(
        s.trim().to_lowercase().as_str(),
        "system"
            | "user"
            | "assistant"
            | "ai"
            | "language"
            | "pov"
            | "style"
            | "rules"
            | "format"
            | "core"
            | "setting"
            | "notes"
            | "ooc"
            | "status"
            | "none"
            | "n/a"
    )
}

fn clean_name_candidate(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('*').trim();
    // Trim comma-appended bios like "Mei Takahashi, 24-year-old junior...".
    if let Some((left, right)) = trimmed.split_once(',') {
        let lw = left.split_whitespace().count();
        if (1..=3).contains(&lw) && right.trim().len() >= 4 {
            return left.trim().to_string();
        }
    }
    trimmed.to_string()
}

fn is_macro_placeholder(s: &str) -> bool {
    let lower = s.to_lowercase();
    lower.contains("{char}") || lower.contains("{user}") || lower.contains("{{")
}

/// Split inline or bulleted lists (`a; b; c`, `"a" + "b"`, `a, b, c`) cleanly.
pub fn split_list_items(raw: &str) -> Vec<String> {
    let cleaned = raw.trim();
    if cleaned.is_empty() {
        return Vec::new();
    }
    let sep_lines: Vec<String> = cleaned
        .lines()
        .filter_map(|line| {
            let t = line.trim();
            if t.is_empty() {
                return None;
            }
            let item = strip_bullet(t).unwrap_or(t).trim().trim_matches('"').trim();
            (!item.is_empty()).then(|| item.to_string())
        })
        .collect();
    if sep_lines.len() > 1 {
        return sep_lines;
    }
    let single = sep_lines.first().map(String::as_str).unwrap_or(cleaned);
    if single.contains(';') {
        return single
            .split(';')
            .map(|s| s.trim().trim_matches('"').trim())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
    }
    if single.contains("\" + \"") || single.contains(" + ") {
        return single
            .split('+')
            .map(|s| s.trim().trim_matches('"').trim())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
    }
    if single.contains(',') {
        let parts: Vec<&str> = single.split(',').map(str::trim).collect();
        let avg_len = parts.iter().map(|p| p.len()).sum::<usize>() / parts.len().max(1);
        if parts.len() >= 2 && avg_len <= 60 {
            return parts
                .into_iter()
                .map(|s| s.trim_matches('"').trim())
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
        }
    }
    vec![single.trim_matches('"').trim().to_string()]
}

fn strip_bullet(line: &str) -> Option<&str> {
    let t = line.trim_start();
    for prefix in ["- ", "* ", "• ", "+ ", "▸ ", "▪ ", "> "] {
        if let Some(rest) = t.strip_prefix(prefix) {
            return Some(rest);
        }
    }
    None
}

/// Strip leading bullets, emojis, and bold markers from a `Key: Value` line.
pub fn parse_kv_line(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with("http://") || t.starts_with("https://") {
        return None;
    }
    let after_bullet = strip_bullet(t).unwrap_or(t).trim_start();
    // Skip leading emoji / symbol prefixes.
    let mut s = after_bullet;
    while let Some(c) = s.chars().next() {
        if c.is_ascii_alphanumeric() || matches!(c, '*' | '_' | '{') {
            break;
        }
        if c.is_alphabetic() && c <= '\u{02FF}' {
            break;
        }
        s = &s[c.len_utf8()..];
    }
    let s = s.trim_start();
    let (raw_key, raw_val) = s.split_once(':')?;
    // Reject URLs or macro colons (`foo://bar`).
    if raw_val.starts_with("//") {
        return None;
    }
    let key = raw_key
        .trim()
        .trim_matches('*')
        .trim_matches('_')
        .trim()
        .to_string();
    if key.is_empty() || key.len() > 42 || key.split_whitespace().count() > 5 {
        return None;
    }
    if !key.chars().any(|c| c.is_alphabetic()) {
        return None;
    }
    // Reject prose sentence clauses that accidentally contain a colon.
    let first_word = key.split_whitespace().next()?.to_lowercase();
    if matches!(
        first_word.as_str(),
        "when" | "if" | "she" | "he" | "they" | "the" | "you" | "her" | "his" | "note"
    ) && key.split_whitespace().count() >= 3
    {
        return None;
    }
    let val = raw_val.trim().trim_matches('*').trim().to_string();
    Some((key, val))
}

fn norm_key(raw: &str) -> String {
    let lower = raw.to_lowercase();
    let no_num = RE_NUMBERED_PREFIX.replace(&lower, "");
    no_num
        .chars()
        .filter(|c| c.is_alphanumeric() || c.is_whitespace() || matches!(*c, '_' | '/' | '-' | '&'))
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parse AICC-flattened or bulleted `personality` text.
pub fn parse_personality_field(
    raw: &str,
) -> (
    Vec<PersonalityTrait>,
    Option<String>,
    Vec<BehaviorRule>,
    Option<String>,
) {
    let cleaned = reflow_bullets(&rewrite_macros(raw));
    if cleaned.trim().is_empty() {
        return (Vec::new(), None, Vec::new(), None);
    }
    // First try pure bulleted `Trait: detail` facets.
    if let Some(facets) = parse_bullet_facets(&cleaned) {
        return (facets, None, Vec::new(), None);
    }

    // Otherwise check for AICC-style `Behavior rules:` / `Speech style:` / `Tone:` sections.
    let mut core_lines = Vec::new();
    let mut rules = Vec::new();
    let mut voice_parts = Vec::new();
    let mut mode = 0u8; // 0 = core, 1 = behavior rules, 2 = speech/voice

    for line in cleaned.lines() {
        let t = line.trim();
        if let Some((k, v)) = parse_kv_line(t) {
            let kn = norm_key(&k);
            if matches!(
                kn.as_str(),
                "behavior rules" | "behaviour rules" | "behavioral rules"
            ) {
                mode = 1;
                if !v.is_empty() {
                    rules.push(BehaviorRule {
                        trigger: None,
                        rule: v,
                    });
                }
                continue;
            }
            if matches!(
                kn.as_str(),
                "speech style" | "voice" | "tone" | "talking style"
            ) {
                mode = 2;
                if !v.is_empty() {
                    voice_parts.push(if kn == "tone" {
                        format!("Tone: {v}")
                    } else {
                        v
                    });
                }
                continue;
            }
        }
        match mode {
            1 => {
                if !t.is_empty() {
                    let body = strip_bullet(t).unwrap_or(t).trim();
                    if !body.is_empty() {
                        rules.push(BehaviorRule {
                            trigger: None,
                            rule: body.to_string(),
                        });
                    }
                }
            }
            2 => {
                if !t.is_empty() {
                    voice_parts.push(strip_bullet(t).unwrap_or(t).trim().to_string());
                }
            }
            _ => core_lines.push(line),
        }
    }

    let core = clean_residual_text(&core_lines.join("\n"));
    let voice = (!voice_parts.is_empty()).then(|| voice_parts.join("\n"));
    let core_opt = (!core.is_empty()).then_some(core);
    (Vec::new(), core_opt, rules, voice)
}

fn parse_bullet_facets(cleaned: &str) -> Option<Vec<PersonalityTrait>> {
    let mut facets = Vec::new();
    for line in cleaned.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let body = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
            .or_else(|| trimmed.strip_prefix("• "))?;
        let (trait_name, detail) = body.split_once(':')?;
        let trait_name = trait_name.trim().trim_matches('*').trim();
        let detail = detail.trim();
        if trait_name.is_empty() || trait_name.len() > 40 {
            return None;
        }
        facets.push(PersonalityTrait {
            trait_name: trait_name.into(),
            detail: detail.into(),
        });
    }
    (!facets.is_empty()).then_some(facets)
}

/// Analyze and de-duplicate a TavernCard `description` field across all known dialects.
pub fn parse_description(raw_desc: &str) -> ExtractedCardData {
    let mut out = ExtractedCardData::default();
    let (no_imgs, img_count) = strip_md_images(&reflow_bullets(&rewrite_macros(raw_desc)));
    if img_count > 0 {
        out.warnings.push(format!(
            "stripped {img_count} embedded markdown image link(s) from description"
        ));
    }

    let text = no_imgs.trim();
    if text.is_empty() {
        return out;
    }

    // 1. Classic PList: `[{{char}} name(...); {{char}} age(...);]`
    if text.contains("{char}")
        && text.contains('(')
        && text.contains(';')
        && RE_PLIST_CHAR.find_iter(text).count() >= 3
    {
        parse_plist_description(text, &mut out);
        finalize_inferences(&no_imgs, &mut out);
        return out;
    }

    // 2. Inline bracket PList header on line 1: `[Name: age 19, ...]`
    if let Some((first_line, rest)) = text.split_once('\n')
        && let Some(caps) = RE_BRACKET_INLINE_PLIST.captures(first_line.trim())
        && !is_reserved_name(&caps[1])
    {
        let cand_name = caps[1].trim();
        if !is_macro_placeholder(cand_name) && cand_name.split_whitespace().count() <= 4 {
            out.display_name_override = Some(cand_name.to_string());
        }
        let body = caps[2].trim();
        if let Some(age) = extract_prose_age(body) {
            out.attributes.age = Some(Age {
                value: Some(age),
                descriptor: None,
                apparent: None,
            });
        }
        out.residual_description = clean_residual_text(&format!("{body}\n\n{rest}"));
        finalize_inferences(&no_imgs, &mut out);
        return out;
    }

    // 3. Call / W++ syntax: `Key("value" + "value")` or `[{Char("...") Age("24") ...}]`
    if RE_CALL_ENTRY.find_iter(text).count() >= 4
        && (text.trim_start().starts_with("[{")
            || text.lines().take(5).all(|l| {
                let t = l.trim();
                t.is_empty() || (t.contains('(') && t.ends_with(')'))
            }))
    {
        parse_call_syntax(text, &mut out);
        finalize_inferences(&no_imgs, &mut out);
        return out;
    }

    // 4. Multi-character cast detection (repeated `---` + `Name:`/`Character:` or `[NAME — 26, F]`).
    if try_parse_multi_char(text, &mut out) {
        return out;
    }

    // 5. General section-based + standalone KV de-duplicating extractor.
    parse_sections_and_kvs(text, &mut out);
    // Recover character name from a single `# Name` or `[First Last]` heading if still missing.
    if out.display_name_override.is_none()
        && let Some(cand) = extract_heading_character_name(text)
    {
        out.display_name_override = Some(cand);
    }
    finalize_inferences(&no_imgs, &mut out);
    out
}

fn extract_heading_character_name(text: &str) -> Option<String> {
    for line in text.lines() {
        let t = line.trim();
        if let Some(caps) = RE_MD_HEADING.captures(t)
            && &caps[1] == "#"
        {
            let h = caps[2].trim();
            if (1..=3).contains(&h.split_whitespace().count())
                && !is_reserved_name(h)
                && !is_macro_placeholder(h)
                && classify_section(h) == SectionKind::Residual
            {
                return Some(h.to_string());
            }
        }
        if let Some(caps) = RE_BRACKET_HEADER.captures(t) {
            let h = caps[1].trim();
            if (1..=3).contains(&h.split_whitespace().count())
                && h.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && !h.contains(':')
                && !h
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_whitespace())
                && !is_reserved_name(h)
                && classify_section(h) == SectionKind::Residual
            {
                return Some(h.to_string());
            }
        }
    }
    None
}

fn finalize_inferences(source_text: &str, out: &mut ExtractedCardData) {
    if out.attributes.age.is_none()
        && let Some(num) = extract_prose_age(source_text)
    {
        out.attributes.age = Some(Age {
            value: Some(num),
            descriptor: None,
            apparent: None,
        });
    }
    if out.attributes.gender.is_none()
        && let Some(g) = infer_gender_from_pronouns(source_text)
    {
        out.attributes.gender = Some(Gender {
            value: g,
            custom: None,
        });
    }
    if out.pronouns.is_none()
        && let Some(g) = &out.attributes.gender
    {
        out.pronouns = Some(match g.value {
            GenderValue::Female => Pronouns::she_her(),
            GenderValue::Male => Pronouns::he_him(),
            GenderValue::NonBinary | GenderValue::Other => Pronouns::they_them(),
        });
    }
}

fn parse_plist_description(text: &str, out: &mut ExtractedCardData) {
    let mut residual = Vec::new();
    for caps in RE_PLIST_CHAR.captures_iter(text) {
        let key = norm_key(&caps[1]);
        let val = caps[2].trim();
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "name" | "full name" if !is_macro_placeholder(val) => {
                out.display_name_override = Some(val.to_string());
            }
            "sex" | "gender" => out.attributes.gender = Some(parse_gender_str(val)),
            "race" | "species" => {
                out.attributes.species = Some(Species {
                    value: val.into(),
                    canonical: slugify(val),
                });
            }
            "age" => out.attributes.age = parse_age_value(val),
            "occupation" | "job" | "role" => {
                out.attributes.occupation.extend(split_list_items(val))
            }
            "personality" | "traits" => {
                out.personality_text = Some(val.to_string());
            }
            "appearance" | "body" => {
                if let Some(cm) = parse_height_cm(val) {
                    out.appearance.height_cm.get_or_insert(cm);
                }
                out.appearance.summary = Some(val.to_string());
            }
            "clothing" | "attire" => out.appearance.wardrobe_default = Some(val.to_string()),
            "skills" | "abilities" => out.abilities.extend(split_list_items(val)),
            "loves" | "likes" => out.likes.extend(split_list_items(val)),
            "hates" | "dislikes" => out.dislikes.extend(split_list_items(val)),
            "backstory" | "history" => out.backstory = Some(val.to_string()),
            "goals" | "goal" => out.goals.extend(split_list_items(val)),
            "speaking style" | "speech style" | "speech" | "voice" => {
                out.voice_style = Some(val.to_string());
            }
            "quirks" => out.quirks.extend(split_list_items(val)),
            _ => residual.push(format!("{}: {val}", caps[1].trim())),
        }
    }
    out.residual_description = residual.join("\n");
}

fn extract_top_level_call_entries(input: &str) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    let mut buf = String::new();
    let mut cur_key: Option<String> = None;
    let mut depth = 0i32;

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if cur_key.is_none() {
            if line.is_empty() {
                continue;
            }
            if let Some(caps) = RE_CALL_LINE_START.captures(line) {
                let key = caps[1].trim().to_string();
                let open_pos = caps[0].len();
                cur_key = Some(key);
                depth = 1;
                buf.clear();
                for ch in line[open_pos..].chars() {
                    if ch == '(' {
                        depth += 1;
                        buf.push(ch);
                    } else if ch == ')' {
                        depth -= 1;
                        if depth == 0 {
                            if let Some(k) = cur_key.take() {
                                entries.push((k, buf.trim().to_string()));
                            }
                            buf.clear();
                            break;
                        }
                        buf.push(ch);
                    } else {
                        buf.push(ch);
                    }
                }
            }
        } else {
            if !buf.is_empty() {
                buf.push('\n');
            }
            for ch in raw_line.chars() {
                if ch == '(' {
                    depth += 1;
                    buf.push(ch);
                } else if ch == ')' {
                    depth -= 1;
                    if depth == 0 {
                        if let Some(k) = cur_key.take() {
                            entries.push((k, buf.trim().to_string()));
                        }
                        buf.clear();
                        break;
                    }
                    buf.push(ch);
                } else {
                    buf.push(ch);
                }
            }
        }
    }
    entries
}

fn parse_call_syntax(text: &str, out: &mut ExtractedCardData) {
    let inner = text
        .trim()
        .strip_prefix("[{")
        .unwrap_or(text.trim())
        .strip_suffix("}]")
        .unwrap_or(text.trim());
    let mut residual = Vec::new();
    for (raw_key, raw_val) in extract_top_level_call_entries(inner) {
        let key = norm_key(&raw_key);
        let raw_val = raw_val.trim();
        if raw_val.is_empty() {
            continue;
        }
        let cleaned = raw_val
            .split(['+', ','])
            .map(|p| p.trim().trim_matches('"').trim())
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>();
        let joined = raw_val.trim_matches('"').trim();
        match key.as_str() {
            "name" | "char" if !is_macro_placeholder(joined) && !is_reserved_name(joined) => {
                out.display_name_override = Some(clean_name_candidate(joined));
            }
            "gender" | "sex" => out.attributes.gender = Some(parse_gender_str(joined)),
            "species" | "race" => {
                out.attributes.species = Some(Species {
                    value: joined.into(),
                    canonical: slugify(joined),
                });
            }
            "sexuality" | "orientation" => out.attributes.orientation = Some(joined.into()),
            "occupation" | "role" => out
                .attributes
                .occupation
                .extend(cleaned.into_iter().map(String::from)),
            "age" => out.attributes.age = parse_age_value(joined),
            "height" => out.appearance.height_cm = parse_height_cm(joined),
            "personality" | "personality & traits" | "traits" => {
                out.personality_text = Some(split_list_items(raw_val).join(", "));
            }
            "appearance" | "features" => {
                out.appearance.summary = Some(match out.appearance.summary.take() {
                    Some(prev) => format!("{prev}\n{joined}"),
                    None => joined.to_string(),
                });
            }
            "clothing" | "clothing & accessories" | "attire" => {
                out.appearance.wardrobe_default = Some(joined.to_string());
            }
            "general information" | "past events" | "backstory" | "history" => {
                out.backstory = Some(match out.backstory.take() {
                    Some(prev) => format!("{prev}\n\n{joined}"),
                    None => joined.to_string(),
                });
            }
            "control/commands" | "commands" | "rules" => {
                out.system_prompt = Some(joined.to_string());
            }
            _ => residual.push(format!("{raw_key}: {joined}")),
        }
    }
    out.residual_description = residual.join("\n\n");
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SectionKind {
    Residual,
    Identity,
    Appearance,
    Clothing,
    Personality,
    Traits,
    Backstory,
    Speech,
    Behavior,
    Scenario,
    Rules,
    UsageNotes,
    Likes,
    Dislikes,
    Fears,
    Flaws,
    Quirks,
    Goals,
    Abilities,
}

fn classify_section(header: &str) -> SectionKind {
    let h = norm_key(header);
    // Multi-word and localized synonyms.
    if h.contains("usage notes") || h.contains("creator note") {
        return SectionKind::UsageNotes;
    }
    if h.contains("rule")
        || h.contains("directive")
        || h.contains("system")
        || h.contains("progression")
        || h.contains("header & environment")
        || h.contains("language & format")
        || h.contains("anti-godmodding")
        || h.contains("command")
        || h.contains("consistency")
    {
        return SectionKind::Rules;
    }
    if h.contains("behavioral") || h.contains("behavioural") || h.contains("behavior") {
        return SectionKind::Behavior;
    }
    if h.contains("speech") || h.contains("voice") || h.contains("talking style") || h == "voz" {
        return SectionKind::Speech;
    }
    if h.contains("clothing")
        || h.contains("attire")
        || h.contains("wardrobe")
        || h.contains("wearing")
    {
        return SectionKind::Clothing;
    }
    if h.contains("appearance") || h.contains("apariencia") || h.contains("physical") {
        return SectionKind::Appearance;
    }
    if h.contains("backstory")
        || h.contains("history")
        || h.contains("lore")
        || h == "background"
        || h.contains("background & relationship")
    {
        return SectionKind::Backstory;
    }
    if h.contains("core identity")
        || h.contains("basic details")
        || h == "identity"
        || h.ends_with("identity")
        || h.contains("definicion del personaje")
        || h.contains("definición del personaje")
    {
        return SectionKind::Identity;
    }
    if h == "traits" || h == "expanded traits" || h.contains("expanded traits") {
        return SectionKind::Traits;
    }
    if h.contains("personality")
        || h.contains("personalidad")
        || h.contains("psychology")
        || h.contains("psyche")
    {
        return SectionKind::Personality;
    }
    if h.contains("abilities") || h.contains("skills") || h.contains("competencies") {
        return SectionKind::Abilities;
    }
    if h == "fears" {
        return SectionKind::Fears;
    }
    if h == "flaws" {
        return SectionKind::Flaws;
    }
    if h == "quirks" {
        return SectionKind::Quirks;
    }
    if h == "goals" {
        return SectionKind::Goals;
    }
    if h == "likes" || h == "loves" {
        return SectionKind::Likes;
    }
    if h == "dislikes" || h == "hates" {
        return SectionKind::Dislikes;
    }
    if h == "scenario" || h.contains("current setting") || h.contains("contexto inicial") {
        return SectionKind::Scenario;
    }
    SectionKind::Residual
}

fn is_allcaps_header(line: &str) -> bool {
    let t = line.trim();
    if t.len() < 3 || t.len() > 40 || t.contains(':') {
        return false;
    }
    let words: Vec<&str> = t.split_whitespace().collect();
    if words.len() > 4 {
        return false;
    }
    t.chars().any(|c| c.is_ascii_uppercase())
        && t.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_whitespace() || matches!(c, '&' | '-' | '/'))
}

struct Section {
    header: Option<String>,
    kind: SectionKind,
    lines: Vec<String>,
}

fn split_sections(text: &str) -> Vec<Section> {
    let mut sections: Vec<Section> = Vec::new();
    let mut current = Section {
        header: None,
        kind: SectionKind::Residual,
        lines: Vec::new(),
    };

    for line in text.lines() {
        let t = line.trim();
        if let Some(caps) = RE_MD_HEADING.captures(t) {
            let hdr = caps[2].trim().to_string();
            let kind = classify_section(&hdr);
            if !current.lines.is_empty() || current.header.is_some() {
                sections.push(current);
            }
            current = Section {
                header: Some(t.to_string()),
                kind,
                lines: Vec::new(),
            };
            continue;
        }
        if let Some(caps) = RE_BRACKET_HEADER.captures(t) {
            let hdr = caps[1].trim().to_string();
            let kind = classify_section(&hdr);
            if !current.lines.is_empty() || current.header.is_some() {
                sections.push(current);
            }
            current = Section {
                header: Some(t.to_string()),
                kind,
                lines: Vec::new(),
            };
            continue;
        }
        if let Some(caps) = RE_XML_OPEN.captures(t) {
            let hdr = caps[1].replace('_', " ");
            let kind = classify_section(&hdr);
            if !current.lines.is_empty() || current.header.is_some() {
                sections.push(current);
            }
            current = Section {
                header: Some(t.to_string()),
                kind,
                lines: Vec::new(),
            };
            continue;
        }
        if RE_XML_CLOSE.is_match(t) {
            if !current.lines.is_empty() || current.header.is_some() {
                sections.push(current);
            }
            current = Section {
                header: None,
                kind: SectionKind::Residual,
                lines: Vec::new(),
            };
            continue;
        }
        if is_allcaps_header(t) && classify_section(t) != SectionKind::Residual {
            if !current.lines.is_empty() || current.header.is_some() {
                sections.push(current);
            }
            current = Section {
                header: Some(t.to_string()),
                kind: classify_section(t),
                lines: Vec::new(),
            };
            continue;
        }
        if RE_NUMBERED_ALLCAPS.is_match(t) {
            if !current.lines.is_empty() || current.header.is_some() {
                sections.push(current);
            }
            current = Section {
                header: Some(t.to_string()),
                kind: classify_section(t),
                lines: Vec::new(),
            };
            continue;
        }
        // YAML-style standalone section key ending in `:`.
        if let Some((k, v)) = parse_kv_line(t)
            && v.is_empty()
            && classify_section(&k) != SectionKind::Residual
        {
            if !current.lines.is_empty() || current.header.is_some() {
                sections.push(current);
            }
            current = Section {
                header: Some(t.to_string()),
                kind: classify_section(&k),
                lines: Vec::new(),
            };
            continue;
        }
        current.lines.push(line.to_string());
    }
    if !current.lines.is_empty() || current.header.is_some() {
        sections.push(current);
    }
    sections
}

fn try_parse_multi_char(text: &str, out: &mut ExtractedCardData) -> bool {
    // Pattern A: `[NAME — 26, F]` or `[NAME]` blocks with character fields.
    let sections = split_sections(text);
    let mut cast = Vec::new();
    let mut kept_indices = Vec::new();

    for (idx, sec) in sections.iter().enumerate() {
        let Some(hdr) = &sec.header else {
            kept_indices.push(idx);
            continue;
        };
        if let Some(caps) = RE_BRACKET_HEADER.captures(hdr.trim()) {
            let label = caps[1].trim();
            if sec.kind == SectionKind::Residual && looks_like_character_section(label, &sec.lines)
            {
                cast.push(build_cast_member_from_section(label, &sec.lines));
                continue;
            }
        }
        kept_indices.push(idx);
    }

    if cast.len() >= 2 {
        out.cast = cast;
        let mut residual_parts = Vec::new();
        for idx in kept_indices {
            let sec = &sections[idx];
            match sec.kind {
                SectionKind::Rules => append_opt(&mut out.system_prompt, &sec.lines.join("\n")),
                _ => {
                    if let Some(h) = &sec.header {
                        residual_parts.push(h.clone());
                    }
                    residual_parts.push(sec.lines.join("\n"));
                }
            }
        }
        out.residual_description = clean_residual_text(&residual_parts.join("\n\n"));
        return true;
    }

    // Pattern B: Repeated `- Name:` / `Character:` blocks (≥2 distinct named blocks with age/appearance/personality).
    let mut blocks: Vec<(String, Vec<String>)> = Vec::new();
    let mut preamble: Vec<String> = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_lines: Vec<String> = Vec::new();

    for line in text.lines() {
        let t = line.trim();
        if RE_HR.is_match(t) {
            if let Some(n) = cur_name.take() {
                blocks.push((n, std::mem::take(&mut cur_lines)));
            }
            continue;
        }
        if let Some((k, v)) = parse_kv_line(t) {
            let kn = norm_key(&k);
            if matches!(kn.as_str(), "name" | "character" | "character name")
                && !v.is_empty()
                && !is_macro_placeholder(&v)
            {
                if let Some(n) = cur_name.take() {
                    blocks.push((n, std::mem::take(&mut cur_lines)));
                }
                cur_name = Some(v);
                continue;
            }
        }
        if cur_name.is_some() {
            cur_lines.push(line.to_string());
        } else {
            preamble.push(line.to_string());
        }
    }
    if let Some(n) = cur_name.take() {
        blocks.push((n, cur_lines));
    }

    let valid_blocks: Vec<&(String, Vec<String>)> = blocks
        .iter()
        .filter(|(_, lines)| {
            let kv_hits = lines
                .iter()
                .filter_map(|l| parse_kv_line(l))
                .filter(|(k, _)| {
                    matches!(
                        norm_key(k).as_str(),
                        "age" | "role" | "appearance" | "personality" | "backstory" | "background"
                    )
                })
                .count();
            kv_hits >= 2
        })
        .collect();
    if valid_blocks.len() >= 2 {
        out.cast = valid_blocks
            .into_iter()
            .map(|(n, lines)| build_cast_member_from_section(n, lines))
            .collect();
        out.residual_description = clean_residual_text(&preamble.join("\n"));
        return true;
    }

    false
}

fn looks_like_character_section(label: &str, lines: &[String]) -> bool {
    let l = label.to_lowercase();
    if l.contains("rule")
        || l.contains("setting")
        || l.contains("house")
        || l.contains("role")
        || l.contains("dynamic")
        || l.contains("header")
        || l.contains("format")
        || l.contains("thought")
        || l.contains("duo")
        || l.contains("agency")
        || l.contains("how far")
    {
        return false;
    }
    let char_keys = lines
        .iter()
        .filter_map(|line| parse_kv_line(line))
        .filter(|(k, _)| {
            matches!(
                norm_key(k).as_str(),
                "age" | "appearance" | "personality" | "hair" | "eyes" | "body" | "speech" | "tell"
            )
        })
        .count();
    char_keys >= 2
}

fn build_cast_member_from_section(label: &str, lines: &[String]) -> CastMember {
    let mut member = CastMember::default();
    if let Some(caps) = RE_DUO_NAME_AGE.captures(label.trim()) {
        member.name = caps[1].trim().to_string();
        if let Ok(age_num) = caps[2].parse::<u32>() {
            member.age = Some(Age {
                value: Some(age_num),
                descriptor: None,
                apparent: None,
            });
        }
        if let Some(g) = caps.get(3) {
            member.gender = Some(parse_gender_str(g.as_str()));
        }
    } else {
        member.name = label.trim().to_string();
    }

    let mut appearance_parts = Vec::new();
    let mut personality_parts = Vec::new();
    let mut notes_parts = Vec::new();
    let mut cur_list_mode = 0u8; // 1 = likes, 2 = dislikes

    for line in lines {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((k, v)) = parse_kv_line(t) {
            cur_list_mode = 0;
            match norm_key(&k).as_str() {
                "age" => member.age = parse_age_value(&v),
                "role" | "occupation" => member.role = (!v.is_empty()).then_some(v),
                "gender" | "sex" => member.gender = Some(parse_gender_str(&v)),
                "species" | "race" => {
                    member.species = Some(Species {
                        value: v.clone(),
                        canonical: slugify(&v),
                    });
                }
                "appearance" | "hair" | "eyes" | "face" | "body" | "style" | "clothing"
                | "attire" => {
                    if !v.is_empty() {
                        appearance_parts.push(if norm_key(&k) == "appearance" {
                            v
                        } else {
                            format!("{k}: {v}")
                        });
                    }
                }
                "personality" | "hidden side" | "behavior" => {
                    if !v.is_empty() {
                        personality_parts.push(v);
                    }
                }
                "backstory" | "background" => append_opt(&mut member.backstory, &v),
                "speech" | "speech style" | "voice" => append_opt(&mut member.voice, &v),
                "likes" => {
                    cur_list_mode = 1;
                    member.likes.extend(split_list_items(&v));
                }
                "dislikes" => {
                    cur_list_mode = 2;
                    member.dislikes.extend(split_list_items(&v));
                }
                "likes and dislikes" => {}
                _ => {
                    if !v.is_empty() {
                        notes_parts.push(format!("{k}: {v}"));
                    }
                }
            }
            continue;
        }
        match cur_list_mode {
            1 => member.likes.extend(split_list_items(t)),
            2 => member.dislikes.extend(split_list_items(t)),
            _ => notes_parts.push(t.to_string()),
        }
    }

    if !appearance_parts.is_empty() {
        member.appearance = Some(appearance_parts.join("\n"));
    }
    if !personality_parts.is_empty() {
        member.personality = Some(personality_parts.join("\n"));
    }
    if !notes_parts.is_empty() {
        member.notes = Some(notes_parts.join("\n"));
    }
    member
}

fn parse_sections_and_kvs(text: &str, out: &mut ExtractedCardData) {
    let sections = split_sections(text);
    let mut residual = Vec::new();
    let mut pending_trigger: Option<String> = None;

    for sec in sections {
        match sec.kind {
            SectionKind::UsageNotes => {
                let body = sec.lines.join("\n").trim().to_string();
                if !body.is_empty() {
                    out.notes.push(body);
                }
            }
            SectionKind::Rules => {
                let body = sec.lines.join("\n").trim().to_string();
                if !body.is_empty() {
                    append_opt(&mut out.system_prompt, &body);
                }
            }
            SectionKind::Scenario => {
                let body = sec.lines.join("\n").trim().to_string();
                if !body.is_empty() {
                    append_opt(&mut out.scenario, &body);
                }
            }
            SectionKind::Backstory => {
                let body = sec.lines.join("\n").trim().to_string();
                if !body.is_empty() {
                    append_opt(&mut out.backstory, &body);
                }
            }
            SectionKind::Clothing => {
                let body = sec.lines.join("\n").trim().to_string();
                if !body.is_empty() {
                    append_opt(&mut out.appearance.wardrobe_default, &body);
                }
            }
            SectionKind::Speech => {
                let body = sec.lines.join("\n").trim().to_string();
                if !body.is_empty() {
                    append_opt(&mut out.voice_style, &body);
                }
            }
            SectionKind::Behavior => {
                consume_behavior_lines(&sec.lines, out, &mut pending_trigger);
            }
            SectionKind::Likes => {
                out.likes.extend(split_list_items(&sec.lines.join("\n")));
            }
            SectionKind::Dislikes => {
                out.dislikes.extend(split_list_items(&sec.lines.join("\n")));
            }
            SectionKind::Fears => {
                out.fears.extend(split_list_items(&sec.lines.join("\n")));
            }
            SectionKind::Flaws => {
                out.flaws.extend(split_list_items(&sec.lines.join("\n")));
            }
            SectionKind::Quirks => {
                out.quirks.extend(split_list_items(&sec.lines.join("\n")));
            }
            SectionKind::Goals => {
                out.goals.extend(split_list_items(&sec.lines.join("\n")));
            }
            SectionKind::Abilities => {
                out.abilities
                    .extend(split_list_items(&sec.lines.join("\n")));
            }
            SectionKind::Identity => {
                consume_kv_block(
                    &sec.lines,
                    out,
                    SectionKind::Identity,
                    &mut residual,
                    &mut pending_trigger,
                );
            }
            SectionKind::Appearance => {
                consume_kv_block(
                    &sec.lines,
                    out,
                    SectionKind::Appearance,
                    &mut residual,
                    &mut pending_trigger,
                );
            }
            SectionKind::Personality | SectionKind::Traits => {
                consume_kv_block(
                    &sec.lines,
                    out,
                    sec.kind,
                    &mut residual,
                    &mut pending_trigger,
                );
            }
            SectionKind::Residual => {
                let mut kept = Vec::new();
                consume_kv_block(
                    &sec.lines,
                    out,
                    SectionKind::Residual,
                    &mut kept,
                    &mut pending_trigger,
                );
                let kept_text = clean_residual_text(&kept.join("\n"));
                if !kept_text.is_empty() {
                    if let Some(h) = sec.header {
                        residual.push(h);
                    }
                    residual.push(kept_text);
                }
            }
        }
    }

    out.residual_description = clean_residual_text(&residual.join("\n\n"));
}

fn consume_behavior_lines(
    lines: &[String],
    out: &mut ExtractedCardData,
    pending_trigger: &mut Option<String>,
) {
    for line in lines {
        let t = line.trim();
        if t.is_empty() || RE_HR.is_match(t) {
            continue;
        }
        if let Some((k, v)) = parse_kv_line(t) {
            let kn = norm_key(&k);
            if kn == "trigger" && !v.is_empty() {
                *pending_trigger = Some(v);
                continue;
            }
            if kn == "response" && !v.is_empty() {
                out.behavior_rules.push(BehaviorRule {
                    trigger: pending_trigger.take(),
                    rule: v,
                });
                continue;
            }
            if !v.is_empty() {
                out.behavior_rules.push(BehaviorRule {
                    trigger: Some(k),
                    rule: v,
                });
                continue;
            }
        }
        let body = strip_bullet(t).unwrap_or(t).trim();
        if !body.is_empty() {
            out.behavior_rules.push(BehaviorRule {
                trigger: None,
                rule: body.to_string(),
            });
        }
    }
}

fn consume_kv_block(
    lines: &[String],
    out: &mut ExtractedCardData,
    context: SectionKind,
    residual: &mut Vec<String>,
    pending_trigger: &mut Option<String>,
) {
    let mut unkeyed = Vec::new();
    for line in lines {
        let t = line.trim();
        if t.is_empty() {
            if context == SectionKind::Residual {
                residual.push(String::new());
            }
            continue;
        }
        if RE_HR.is_match(t) {
            continue;
        }
        if let Some((k, v)) = parse_kv_line(t) {
            if !v.is_empty() && apply_kv(&k, &v, out, pending_trigger) {
                continue;
            }
            if v.is_empty() && norm_key(&k) == "likes-dislikes" {
                continue;
            }
        }
        if context == SectionKind::Residual {
            residual.push(line.to_string());
        } else {
            unkeyed.push(line.to_string());
        }
    }

    let body = clean_residual_text(&unkeyed.join("\n"));
    if body.is_empty() {
        return;
    }
    match context {
        SectionKind::Appearance => {
            if let Some(cm) = parse_height_cm(&body) {
                out.appearance.height_cm.get_or_insert(cm);
            }
            append_opt(&mut out.appearance.summary, &body);
        }
        SectionKind::Personality | SectionKind::Traits => {
            if let Some(facets) = parse_bullet_facets(&body) {
                out.personality_facets.extend(facets);
            } else {
                append_opt(&mut out.personality_text, &body);
            }
        }
        SectionKind::Identity => {
            residual.push(body);
        }
        _ => {}
    }
}

fn apply_kv(
    raw_key: &str,
    val: &str,
    out: &mut ExtractedCardData,
    pending_trigger: &mut Option<String>,
) -> bool {
    let kn = norm_key(raw_key);
    match kn.as_str() {
        "name" | "character name" | "character" | "full name" | "nombre" => {
            let cleaned = clean_name_candidate(val);
            if !is_macro_placeholder(&cleaned) && !is_reserved_name(&cleaned) {
                if out.display_name_override.is_none() {
                    out.display_name_override = Some(cleaned);
                }
                return true;
            }
            // Drop placeholder `Name: {char}` or `Name: SYSTEM` lines cleanly.
            true
        }
        "birth name" => {
            if !is_macro_placeholder(val) {
                out.aliases.push(val.to_string());
            }
            true
        }
        "titles" | "alias" | "aliases" => {
            for part in val.split(['/', ';']) {
                let p = part.trim();
                if !p.is_empty() && !is_macro_placeholder(p) {
                    out.aliases.push(p.to_string());
                }
            }
            true
        }
        "age" | "edad" => {
            if out.attributes.age.is_none() {
                out.attributes.age = parse_age_value(val);
            }
            true
        }
        "apparent age" => {
            out.attributes.age.get_or_insert_with(Age::default).apparent = Some(val.to_string());
            true
        }
        "gender" | "sex" => {
            if out.attributes.gender.is_none() {
                out.attributes.gender = Some(parse_gender_str(val));
            }
            true
        }
        "pronouns" => {
            out.pronouns = parse_pronouns_str(val);
            true
        }
        "species" | "race" | "race/species" => {
            if out.attributes.species.is_none() {
                out.attributes.species = Some(Species {
                    value: val.into(),
                    canonical: slugify(val),
                });
            }
            true
        }
        "nationality" | "ethnicity" | "nationality/ethnicity" => {
            out.attributes.nationality.get_or_insert_with(|| val.into());
            true
        }
        "occupation" | "ocupacion" | "ocupación" | "job" | "role" => {
            out.attributes.occupation.extend(split_list_items(val));
            true
        }
        "orientation" | "sexuality" => {
            out.attributes.orientation.get_or_insert_with(|| val.into());
            true
        }
        "height" => {
            out.appearance.height_cm = parse_height_cm(val);
            true
        }
        "build" | "body" | "body type" | "build_and_face" => {
            append_opt(&mut out.appearance.build, val);
            true
        }
        "hair" => {
            out.appearance.hair = Some(Hair {
                color: None,
                length: None,
                style: Some(val.into()),
            });
            true
        }
        "eyes" => {
            out.appearance.eyes = Some(Eyes {
                color: Some(val.into()),
            });
            true
        }
        "face" => {
            append_opt(&mut out.appearance.face, val);
            true
        }
        "scent" => {
            append_opt(&mut out.appearance.scent, val);
            true
        }
        "anatomy" | "breasts" | "ass" | "genitalia" => {
            let line = if kn == "anatomy" {
                val.to_string()
            } else {
                format!("{raw_key}: {val}")
            };
            append_opt(&mut out.appearance.anatomy, &line);
            true
        }
        "attire" | "clothing" | "clothing style" | "currently wearing" | "wardrobe" => {
            append_opt(&mut out.appearance.wardrobe_default, val);
            true
        }
        "appearance" | "apariencia" | "physical description" | "appearance details" => {
            if let Some(cm) = parse_height_cm(val) {
                out.appearance.height_cm.get_or_insert(cm);
            }
            append_opt(&mut out.appearance.summary, val);
            true
        }
        "likes" => {
            out.likes.extend(split_list_items(val));
            true
        }
        "dislikes" => {
            out.dislikes.extend(split_list_items(val));
            true
        }
        "fears" | "deep fears" => {
            out.fears.extend(split_list_items(val));
            true
        }
        "flaws" | "unglamorous_flaw" => {
            out.flaws.extend(split_list_items(val));
            true
        }
        "quirks" => {
            out.quirks.extend(split_list_items(val));
            true
        }
        "goals" | "goal" | "goal of her own" => {
            out.goals.extend(split_list_items(val));
            true
        }
        "abilities" | "skills" => {
            out.abilities.extend(split_list_items(val));
            true
        }
        "personality" | "core personality" | "personality traits" | "core traits" | "traits"
        | "demeanor" | "baseline demeanor" => {
            out.personality_facets.push(PersonalityTrait {
                trait_name: raw_key.to_string(),
                detail: val.to_string(),
            });
            true
        }
        "backstory" | "background" | "history" => {
            append_opt(&mut out.backstory, val);
            true
        }
        "voice"
        | "speech"
        | "speech style"
        | "talking style"
        | "voz"
        | "cadence"
        | "general speaking style/tone" => {
            append_opt(&mut out.voice_style, val);
            true
        }
        "trigger" => {
            *pending_trigger = Some(val.to_string());
            true
        }
        "response" => {
            out.behavior_rules.push(BehaviorRule {
                trigger: pending_trigger.take(),
                rule: val.to_string(),
            });
            true
        }
        "current setting" | "contexto inicial" | "scenario" | "situation" => {
            append_opt(&mut out.scenario, val);
            true
        }
        "roleplay rules" | "character consistency" | "directives" => {
            append_opt(&mut out.system_prompt, val);
            true
        }
        "archetype" => {
            out.personality_facets.push(PersonalityTrait {
                trait_name: "Archetype".into(),
                detail: val.to_string(),
            });
            true
        }
        _ => false,
    }
}

fn append_opt(target: &mut Option<String>, addition: &str) {
    let trimmed = addition.trim();
    if trimmed.is_empty() {
        return;
    }
    match target {
        Some(existing) if !existing.is_empty() => {
            existing.push('\n');
            existing.push_str(trimmed);
        }
        _ => *target = Some(trimmed.to_string()),
    }
}

/// Remove trailing line whitespace and collapse runs of 3+ blank lines.
pub fn clean_residual_text(input: &str) -> String {
    let joined = input
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n");
    let collapsed = RE_MULTI_BLANK.replace_all(&joined, "\n\n");
    let stripped = collapsed
        .trim_matches(|c: char| c.is_whitespace() || c == '-')
        .trim();
    // Drop a lone leftover numbered heading (e.g. "1. Definición del Personaje").
    if !stripped.contains('\n') && RE_BARE_NUMBERED_HDR.is_match(stripped) {
        return String::new();
    }
    stripped.to_string()
}

/// Return true if `Appearance` has at least one populated field.
pub fn appearance_is_empty(a: &Appearance) -> bool {
    a.summary.is_none()
        && a.height_cm.is_none()
        && a.build.is_none()
        && a.hair.is_none()
        && a.eyes.is_none()
        && a.face.is_none()
        && a.scent.is_none()
        && a.anatomy.is_none()
        && a.distinguishing_marks.is_empty()
        && a.wardrobe_default.is_none()
        && a.expression_set.is_none()
}

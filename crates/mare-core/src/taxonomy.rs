//! Tag slug normalization, synonym canonicalization, and facet routing.

use std::collections::HashSet;

use unicode_normalization::UnicodeNormalization;

use crate::model::{
    Age, Attributes, ContentRating, Gender, GenderValue, Maturity, Species, Taxonomy,
};

/// Result of routing legacy flat TavernCard tags into typed MARE facets.
#[derive(Debug, Clone, Default)]
pub struct RoutedTags {
    pub taxonomy: Taxonomy,
    pub content_rating: Option<ContentRating>,
    pub attributes: Attributes,
    pub warnings: Vec<String>,
}

/// Normalize one raw tag string to a lowercase ASCII kebab-case slug
/// matching `docs/01-data-model.md` §10.
pub fn slugify(raw: &str) -> Option<String> {
    let nfc: String = raw.nfc().collect();
    let trimmed = nfc.trim().to_lowercase();
    if trimmed.is_empty() {
        return None;
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut prev_dash = true;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if (ch.is_whitespace() || matches!(ch, '_' | '/' | '-')) && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        return None;
    }
    if out.len() > 40 {
        out.truncate(40);
        while out.ends_with('-') {
            out.pop();
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Map known tag synonyms to one canonical slug.
pub fn canonicalize_synonym(slug: &str) -> &str {
    match slug {
        "original-character" => "oc",
        "non-con" => "noncon",
        "sol" => "slice-of-life",
        "can-be-wholesome" => "wholesome",
        "can-be-sexy" => "sexy",
        "skyrim" => "elder-scrolls",
        _ => slug,
    }
}

fn push_unique(target: &mut Vec<String>, seen: &mut HashSet<String>, value: String) {
    if seen.insert(value.clone()) {
        target.push(value);
    }
}

fn route_language(slug: &str) -> Option<&'static str> {
    match slug {
        "english" | "en" => Some("en"),
        "japanese" | "ja" => Some("ja"),
        "korean" | "ko" => Some("ko"),
        "chinese" | "zh" => Some("zh"),
        "spanish" | "es" => Some("es"),
        "french" | "fr" => Some("fr"),
        "german" | "de" => Some("de"),
        "portuguese" | "pt" => Some("pt"),
        _ => None,
    }
}

fn route_genre(slug: &str) -> bool {
    matches!(
        slug,
        "romance"
            | "slice-of-life"
            | "fantasy"
            | "urban-fantasy"
            | "dark-fantasy"
            | "reverse-isekai"
            | "isekai"
            | "sci-fi"
            | "horror"
            | "mystery"
            | "drama"
            | "comedy"
            | "adventure"
            | "action"
            | "angst"
    )
}

fn route_theme(slug: &str) -> bool {
    matches!(
        slug,
        "slow-burn" | "enemies-to-lovers" | "friends-to-lovers" | "wholesome" | "power-imbalance"
    )
}

fn route_maturity(slug: &str) -> Option<Maturity> {
    match slug {
        "sfw" => Some(Maturity::Everyone),
        "mature" | "adult" | "18" | "sexy" | "spicy" | "sfw-nsfw" => Some(Maturity::Mature),
        "nsfw" | "explicit" | "smut" | "erotica" => Some(Maturity::Explicit),
        _ => None,
    }
}

fn route_franchise(slug: &str) -> bool {
    matches!(
        slug,
        "elder-scrolls" | "overwatch" | "genshin-impact" | "honkai-star-rail" | "atlas-shrugged"
    )
}

fn route_warning(slug: &str) -> Option<&'static str> {
    match slug {
        "noncon" | "dubcon" => Some(if slug == "noncon" { "noncon" } else { "dubcon" }),
        "stepcest" | "incest" | "incest-roleplay" => Some("incest-roleplay"),
        "humiliation" => Some("humiliation"),
        "violence" | "gore" => Some("violence"),
        _ => None,
    }
}

fn route_species(slug: &str) -> Option<&'static str> {
    match slug {
        "human" => Some("Human"),
        "elf" => Some("Elf"),
        "half-elf" => Some("Half-Elf"),
        "orc" => Some("Orc"),
        "khajiit" => Some("Khajiit"),
        "demon" => Some("Demon"),
        "vampire" => Some("Vampire"),
        "angel" => Some("Angel"),
        "dragon" => Some("Dragon"),
        "furry" | "anthro" => Some("Anthro"),
        _ => None,
    }
}

fn route_gender(slug: &str) -> Option<GenderValue> {
    match slug {
        "female" | "woman" | "girl" => Some(GenderValue::Female),
        "male" | "man" | "boy" => Some(GenderValue::Male),
        "non-binary" | "nonbinary" | "nb" => Some(GenderValue::NonBinary),
        _ => None,
    }
}

fn is_meta_noise(slug: &str) -> bool {
    matches!(
        slug,
        "roleplay"
            | "rp"
            | "scenario"
            | "malepov"
            | "male-pov"
            | "femalepov"
            | "female-pov"
            | "fempov"
            | "anypov"
            | "any-pov"
            | "pov"
            | "multiple-greetings"
            | "multiple-scenarios"
            | "sillytavern"
            | "janitorai"
            | "chub"
            | "aicc"
            | "card-forge"
    )
}

fn is_relationship(slug: &str) -> bool {
    matches!(
        slug,
        "cousin"
            | "sister"
            | "older-sister"
            | "younger-sister"
            | "stepsister"
            | "brother"
            | "older-brother"
            | "younger-brother"
            | "stepbrother"
            | "roommate"
            | "roommates"
            | "friend"
            | "best-friend"
            | "rival"
            | "mentor"
            | "spouse"
            | "neighbor"
    )
}

fn raise_maturity(rating: &mut Option<ContentRating>, level: Maturity) {
    match rating {
        Some(existing) if existing.maturity >= level => {}
        Some(existing) => {
            existing.maturity = level;
            if level >= Maturity::Mature {
                existing.min_age_years.get_or_insert(18);
            }
        }
        None => {
            *rating = Some(ContentRating {
                maturity: level,
                warnings: Vec::new(),
                is_fictional: Some(true),
                min_age_years: (level >= Maturity::Mature).then_some(18),
            });
        }
    }
}

/// Split comma/semicolon-separated legacy tags, normalize slugs, and route
/// each tag into its structured MARE facet.
pub fn route_legacy_tags(raw_tags: &[String], existing_attrs: &Attributes) -> RoutedTags {
    let mut routed = RoutedTags {
        attributes: existing_attrs.clone(),
        ..Default::default()
    };
    let mut seen_tags = HashSet::new();
    let mut seen_genres = HashSet::new();
    let mut seen_themes = HashSet::new();
    let mut seen_warnings = HashSet::new();

    for raw in raw_tags {
        for part in raw.split([',', ';']) {
            let Some(raw_slug) = slugify(part) else {
                continue;
            };
            let slug = canonicalize_synonym(&raw_slug);
            route_single_tag(
                slug,
                &mut routed,
                &mut seen_tags,
                &mut seen_genres,
                &mut seen_themes,
                &mut seen_warnings,
            );
        }
    }

    routed
}

fn route_single_tag(
    slug: &str,
    routed: &mut RoutedTags,
    seen_tags: &mut HashSet<String>,
    seen_genres: &mut HashSet<String>,
    seen_themes: &mut HashSet<String>,
    seen_warnings: &mut HashSet<String>,
) {
    if is_meta_noise(slug) {
        return;
    }
    if let Some(lang) = route_language(slug) {
        routed.taxonomy.language.get_or_insert_with(|| lang.into());
        return;
    }
    if let Some(level) = route_maturity(slug) {
        raise_maturity(&mut routed.content_rating, level);
        return;
    }
    if let Some(warning) = route_warning(slug) {
        raise_maturity(&mut routed.content_rating, Maturity::Mature);
        if let Some(rating) = &mut routed.content_rating {
            push_unique(&mut rating.warnings, seen_warnings, warning.into());
        }
        return;
    }
    if route_franchise(slug) {
        routed.taxonomy.franchise.get_or_insert_with(|| slug.into());
        return;
    }
    if route_genre(slug) {
        push_unique(&mut routed.taxonomy.genres, seen_genres, slug.into());
        return;
    }
    if route_theme(slug) {
        push_unique(&mut routed.taxonomy.themes, seen_themes, slug.into());
        return;
    }
    if let Some(gender) = route_gender(slug) {
        if routed.attributes.gender.is_none() {
            routed.attributes.gender = Some(Gender {
                value: gender,
                custom: None,
            });
        }
        return;
    }
    if let Some(species_label) = route_species(slug) {
        if routed.attributes.species.is_none() {
            routed.attributes.species = Some(Species {
                value: species_label.into(),
                canonical: Some(slug.into()),
            });
        }
        return;
    }
    if slug == "young" || slug == "teenager" {
        if routed.attributes.age.is_none() {
            routed.attributes.age = Some(Age {
                value: None,
                descriptor: Some(slug.into()),
                apparent: None,
            });
        }
        return;
    }
    if is_relationship(slug) {
        if let Some(current) = &routed.attributes.relationship_to_user {
            if current != slug {
                routed.warnings.push(format!(
                    "conflicting relationship tags: '{current}' vs '{slug}'"
                ));
            }
        } else {
            routed.attributes.relationship_to_user = Some(slug.into());
        }
        return;
    }
    push_unique(&mut routed.taxonomy.tags, seen_tags, slug.into());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugifies_and_dedupes_unicode_tags() {
        assert_eq!(
            slugify(" Slice of Life / Cozy "),
            Some("slice-of-life-cozy".into())
        );
        assert_eq!(slugify("!!!"), None);
    }

    #[test]
    fn routes_shy_cousin_tag_bag() {
        let raw = [
            "can be wholesome",
            "can be wholesome, can be sexy",
            "cousin",
            "cute",
            "english",
            "female",
            "human",
            "love",
            "oc",
            "original character",
            "roleplay",
            "romance",
            "sexy",
            "shy",
            "sister",
            "wholesome",
            "young",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();

        let routed = route_legacy_tags(&raw, &Attributes::default());
        assert_eq!(routed.taxonomy.language.as_deref(), Some("en"));
        assert_eq!(routed.taxonomy.genres, vec!["romance"]);
        assert_eq!(
            routed.content_rating.as_ref().map(|r| r.maturity),
            Some(Maturity::Mature)
        );
        assert_eq!(
            routed.attributes.gender.as_ref().map(|g| g.value),
            Some(GenderValue::Female)
        );
        assert_eq!(
            routed
                .attributes
                .species
                .as_ref()
                .and_then(|s| s.canonical.as_deref()),
            Some("human")
        );
        assert_eq!(
            routed.attributes.relationship_to_user.as_deref(),
            Some("cousin")
        );
        assert_eq!(routed.taxonomy.themes, vec!["wholesome"]);
        assert_eq!(routed.taxonomy.tags, vec!["cute", "love", "oc", "shy"]);
        assert!(
            routed
                .warnings
                .iter()
                .any(|w| w.contains("cousin") && w.contains("sister"))
        );
    }
}

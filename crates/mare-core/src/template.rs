//! Sandboxed `mare-tmpl@1` template renderer.

use std::collections::BTreeMap;

use crate::error::MareError;
use crate::model::{MareCard, Pronouns};

/// Supported template dialect identifier.
pub const SUPPORTED_DIALECT: &str = "mare-tmpl@1";

/// Host-supplied runtime variables for `mare-tmpl@1`.
#[derive(Debug, Clone, Default)]
pub struct HostVars {
    pub date: String,
    pub time: String,
    pub datetime: String,
    pub weekday: String,
}

/// Complete rendering context for a card template.
#[derive(Debug, Clone)]
pub struct RenderContext<'a> {
    pub card: &'a MareCard,
    pub user: Option<&'a MareCard>,
    pub user_fallback_name: &'a str,
    pub host: HostVars,
    pub seed: u64,
}

impl<'a> RenderContext<'a> {
    pub fn new(card: &'a MareCard) -> Self {
        Self {
            card,
            user: None,
            user_fallback_name: "User",
            host: HostVars::default(),
            seed: 0,
        }
    }

    pub fn with_user_name(mut self, name: &'a str) -> Self {
        self.user_fallback_name = name;
        self
    }

    pub fn with_user_card(mut self, user: &'a MareCard) -> Self {
        self.user = Some(user);
        self
    }

    pub fn with_host(mut self, host: HostVars) -> Self {
        self.host = host;
        self
    }

    pub fn with_seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }
}

/// Validate that the card's declared `template_dialect` (if any) is supported.
pub fn check_dialect(card: &MareCard) -> Result<(), MareError> {
    if let Some(dialect) = card
        .prompt
        .as_ref()
        .and_then(|p| p.template_dialect.as_deref())
        && dialect != SUPPORTED_DIALECT
    {
        return Err(MareError::Template(format!(
            "unsupported template_dialect '{dialect}' (expected '{SUPPORTED_DIALECT}')"
        )));
    }
    Ok(())
}

/// Render a `mare-tmpl@1` template string against the frozen variable namespace.
pub fn render(template: &str, ctx: &RenderContext<'_>) -> Result<String, MareError> {
    check_dialect(ctx.card)?;
    let locals = BTreeMap::new();
    render_slice(template, ctx, &locals)
}

fn render_slice(
    input: &str,
    ctx: &RenderContext<'_>,
    locals: &BTreeMap<String, String>,
) -> Result<String, MareError> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(pos) = rest.find(['{', '}']) {
        out.push_str(&rest[..pos]);
        let ch = rest.as_bytes()[pos];
        let after = &rest[pos + 1..];

        if ch == b'}' {
            if let Some(stripped) = after.strip_prefix('}') {
                out.push('}');
                rest = stripped;
                continue;
            }
            return Err(MareError::Template("unmatched '}' in template".into()));
        }

        if let Some(stripped) = after.strip_prefix('{') {
            out.push('{');
            rest = stripped;
            continue;
        }

        let Some(end) = after.find('}') else {
            return Err(MareError::Template("unclosed '{' in template".into()));
        };
        let expr = after[..end].trim();
        let tail = &after[end + 1..];

        if let Some(cond) = expr.strip_prefix("if ") {
            let (then_body, else_body, next) = split_if_block(tail)?;
            let chosen = if eval_truthy(cond.trim(), ctx, locals)? {
                then_body
            } else {
                else_body
            };
            out.push_str(&render_slice(chosen, ctx, locals)?);
            rest = next;
        } else if let Some(loop_spec) = expr.strip_prefix("for ") {
            let (body, next) = split_for_block(tail)?;
            out.push_str(&render_for(loop_spec.trim(), body, ctx, locals)?);
            rest = next;
        } else if let Some(pick_spec) = expr.strip_prefix("pick ") {
            out.push_str(&render_pick(pick_spec.trim(), ctx)?);
            rest = tail;
        } else {
            out.push_str(&render_expr(expr, ctx, locals)?);
            rest = tail;
        }
    }

    out.push_str(rest);
    Ok(out)
}

fn split_if_block(input: &str) -> Result<(&str, &str, &str), MareError> {
    let mut depth = 1usize;
    let mut else_pos = None;
    let mut cursor = 0usize;

    while let Some(rel) = input[cursor..].find('{') {
        let start = cursor + rel;
        if input[start..].starts_with("{{") {
            cursor = start + 2;
            continue;
        }
        let Some(end_rel) = input[start + 1..].find('}') else {
            break;
        };
        let end = start + 1 + end_rel;
        let tag = input[start + 1..end].trim();
        if tag.starts_with("if ") {
            depth += 1;
        } else if tag == "else" && depth == 1 {
            else_pos = Some((start, end + 1));
        } else if tag == "endif" {
            depth -= 1;
            if depth == 0 {
                let (then_part, else_part) = match else_pos {
                    Some((es, ee)) => (&input[..es], &input[ee..start]),
                    None => (&input[..start], ""),
                };
                return Ok((then_part, else_part, &input[end + 1..]));
            }
        }
        cursor = end + 1;
    }

    Err(MareError::Template("unclosed {if ...} block".into()))
}

fn split_for_block(input: &str) -> Result<(&str, &str), MareError> {
    let mut depth = 1usize;
    let mut cursor = 0usize;

    while let Some(rel) = input[cursor..].find('{') {
        let start = cursor + rel;
        if input[start..].starts_with("{{") {
            cursor = start + 2;
            continue;
        }
        let Some(end_rel) = input[start + 1..].find('}') else {
            break;
        };
        let end = start + 1 + end_rel;
        let tag = input[start + 1..end].trim();
        if tag.starts_with("for ") {
            depth += 1;
        } else if tag == "endfor" {
            depth -= 1;
            if depth == 0 {
                return Ok((&input[..start], &input[end + 1..]));
            }
        }
        cursor = end + 1;
    }

    Err(MareError::Template("unclosed {for ...} block".into()))
}

fn render_for(
    spec: &str,
    body: &str,
    ctx: &RenderContext<'_>,
    locals: &BTreeMap<String, String>,
) -> Result<String, MareError> {
    let Some((var, list_name)) = spec.split_once(" in ") else {
        return Err(MareError::Template(format!(
            "invalid for clause '{spec}' (expected 'var in list')"
        )));
    };
    let var = var.trim();
    let items = resolve_list(list_name.trim(), ctx)?;
    let mut out = String::new();
    for item in items {
        let mut child = locals.clone();
        child.insert(var.into(), item);
        out.push_str(&render_slice(body, ctx, &child)?);
    }
    Ok(out)
}

fn render_pick(spec: &str, ctx: &RenderContext<'_>) -> Result<String, MareError> {
    let Some((target, rest)) = spec.split_once(" where ") else {
        return Err(MareError::Template(format!(
            "invalid pick clause '{spec}' (expected 'scene.greetings where tag=\"...\"')"
        )));
    };
    if target.trim() != "scene.greetings" {
        return Err(MareError::Template(format!(
            "unsupported pick target '{}'",
            target.trim()
        )));
    }
    let tag = rest
        .trim()
        .strip_prefix("tag=")
        .map(|s| s.trim_matches('"').trim_matches('\''))
        .ok_or_else(|| MareError::Template(format!("unsupported pick filter '{rest}'")))?;

    let matches: Vec<&str> = ctx
        .card
        .scene
        .as_ref()
        .map(|s| {
            s.greetings
                .iter()
                .filter(|g| g.tags.iter().any(|t| t == tag))
                .map(|g| g.content.as_str())
                .collect()
        })
        .unwrap_or_default();

    if matches.is_empty() {
        return Err(MareError::Template(format!(
            "no greeting matched tag '{tag}'"
        )));
    }
    let idx = (mix_seed(ctx.seed) as usize) % matches.len();
    render_slice(matches[idx], ctx, &BTreeMap::new())
}

fn mix_seed(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn eval_truthy(
    name: &str,
    ctx: &RenderContext<'_>,
    locals: &BTreeMap<String, String>,
) -> Result<bool, MareError> {
    let val = resolve_var(name, ctx, locals)?;
    Ok(val.is_some_and(|s| !s.is_empty()))
}

fn render_expr(
    expr: &str,
    ctx: &RenderContext<'_>,
    locals: &BTreeMap<String, String>,
) -> Result<String, MareError> {
    let mut parts = expr.split('|');
    let var_name = parts.next().unwrap_or_default().trim();
    let mut value = resolve_var(var_name, ctx, locals)?.unwrap_or_default();
    for raw_filter in parts {
        value = apply_filter(value, raw_filter.trim())?;
    }
    Ok(value)
}

fn apply_filter(value: String, filter: &str) -> Result<String, MareError> {
    if filter == "capitalize" {
        let mut chars = value.chars();
        return Ok(match chars.next() {
            Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
            None => String::new(),
        });
    }
    if filter == "upper" {
        return Ok(value.to_uppercase());
    }
    if filter == "lower" {
        return Ok(value.to_lowercase());
    }
    if filter == "trim" {
        return Ok(value.trim().to_string());
    }
    if let Some(fallback) = filter.strip_prefix("default:") {
        let clean = fallback.trim().trim_matches('"').trim_matches('\'');
        return Ok(if value.is_empty() {
            clean.to_string()
        } else {
            value
        });
    }
    Err(MareError::Template(format!("unknown filter '{filter}'")))
}

fn resolve_list(name: &str, ctx: &RenderContext<'_>) -> Result<Vec<String>, MareError> {
    match name {
        "voice.quirks" => Ok(ctx
            .card
            .voice
            .as_ref()
            .map(|v| v.quirks.clone())
            .unwrap_or_default()),
        "attributes.occupation" => Ok(ctx
            .card
            .attributes
            .as_ref()
            .map(|a| a.occupation.clone())
            .unwrap_or_default()),
        "appearance.distinguishing_marks" => Ok(ctx
            .card
            .appearance
            .as_ref()
            .map(|a| a.distinguishing_marks.clone())
            .unwrap_or_default()),
        "taxonomy.tags" => Ok(ctx
            .card
            .taxonomy
            .as_ref()
            .map(|t| t.tags.clone())
            .unwrap_or_default()),
        _ => Err(MareError::Template(format!(
            "unknown list variable '{name}'"
        ))),
    }
}

fn resolve_pronoun(pronouns: Option<&Pronouns>, slot: &str) -> Result<Option<String>, MareError> {
    let val = match slot {
        "subject" => pronouns.and_then(|p| p.subject.clone()),
        "object" => pronouns.and_then(|p| p.object.clone()),
        "possessive_det" => pronouns.and_then(|p| p.possessive_det.clone()),
        "possessive" => pronouns.and_then(|p| p.possessive.clone()),
        "reflexive" => pronouns.and_then(|p| p.reflexive.clone()),
        _ => {
            return Err(MareError::Template(format!(
                "unknown pronoun field '{slot}'"
            )));
        }
    };
    Ok(val)
}

fn resolve_var(
    name: &str,
    ctx: &RenderContext<'_>,
    locals: &BTreeMap<String, String>,
) -> Result<Option<String>, MareError> {
    if let Some(val) = locals.get(name) {
        return Ok(Some(val.clone()));
    }

    let c = ctx.card;
    let id = &c.identity;
    let attrs = c.attributes.as_ref();

    let resolved = match name {
        "char" | "char.reference_token" => Some(id.reference_token.clone()),
        "char.id" => Some(c.id.clone()),
        "char.display_name" => Some(id.display_name.clone()),
        "char.given_name" => id.given_name.clone(),
        "char.family_name" => id.family_name.clone(),
        "char.nickname" => id.nickname.clone(),
        "char.attributes.age.value" => attrs
            .and_then(|a| a.age.as_ref())
            .and_then(|a| a.value)
            .map(|v| v.to_string()),
        "char.attributes.species.value" => attrs
            .and_then(|a| a.species.as_ref())
            .map(|s| s.value.clone()),
        "char.attributes.gender.value" => attrs.and_then(|a| a.gender.as_ref()).map(|g| {
            serde_json::to_value(g.value)
                .ok()
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_default()
        }),
        "user" | "user.reference_token" => Some(
            ctx.user
                .map(|u| u.identity.reference_token.clone())
                .unwrap_or_else(|| ctx.user_fallback_name.into()),
        ),
        "user.display_name" => Some(
            ctx.user
                .map(|u| u.identity.display_name.clone())
                .unwrap_or_else(|| ctx.user_fallback_name.into()),
        ),
        "scene.scenario" => c.scene.as_ref().and_then(|s| s.scenario.clone()),
        "sys.date" => Some(ctx.host.date.clone()),
        "sys.time" => Some(ctx.host.time.clone()),
        "sys.datetime" => Some(ctx.host.datetime.clone()),
        "sys.weekday" => Some(ctx.host.weekday.clone()),
        _ if name.starts_with("char.pronoun.") => {
            resolve_pronoun(id.pronouns.as_ref(), &name["char.pronoun.".len()..])?
        }
        _ if name.starts_with("user.pronoun.") => resolve_pronoun(
            ctx.user.and_then(|u| u.identity.pronouns.as_ref()),
            &name["user.pronoun.".len()..],
        )?,
        _ => {
            return Err(MareError::Template(format!("unknown variable '{name}'")));
        }
    };
    Ok(resolved)
}

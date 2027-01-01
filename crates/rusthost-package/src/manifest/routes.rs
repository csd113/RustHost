//! Paths of application routes, and which route answers a request.

use std::{cmp::Ordering, fmt, str::FromStr};

/// Core answers these itself.
const RESERVED: [&str; 2] = ["/health", "/ready"];

/// Methods a route can list. Core answers `HEAD` from the `GET` route, and
/// `OPTIONS` itself.
pub const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    /// `{name}`: exactly one segment.
    One(String),
    /// `{name...}`: one or more segments up to the end.
    Rest(String),
}

impl Segment {
    /// The lowest is the most specific.
    const fn rank(&self) -> u8 {
        match self {
            Self::Literal(_) => 0,
            Self::One(_) => 1,
            Self::Rest(_) => 2,
        }
    }
}

/// A path such as `/api/jobs/{id}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePath {
    text: String,
    segments: Vec<Segment>,
}

impl RoutePath {
    /// The parameters, if the path matches.
    fn matches(&self, path: &[String]) -> Option<Vec<(String, String)>> {
        let mut params = Vec::new();
        let mut rest = path;
        for segment in &self.segments {
            let (first, others) = rest.split_first()?;
            match segment {
                Segment::Literal(text) if text == first => {}
                Segment::Literal(_) => return None,
                Segment::One(name) => params.push((name.clone(), first.clone())),
                Segment::Rest(name) => {
                    params.push((name.clone(), rest.join("/")));
                    return Some(params);
                }
            }
            rest = others;
        }
        rest.is_empty().then_some(params)
    }

    /// Which of two paths that match the same request goes first.
    fn precedence(&self, other: &Self) -> Ordering {
        let ranks = |path: &Self| path.segments.iter().map(Segment::rank).collect::<Vec<_>>();
        ranks(self).cmp(&ranks(other))
    }

    /// Whether both match some request, and neither is more specific.
    fn is_ambiguous_with(&self, other: &Self) -> bool {
        self.segments.len() == other.segments.len()
            && self
                .segments
                .iter()
                .zip(&other.segments)
                .all(|pair| match pair {
                    (Segment::Literal(one), Segment::Literal(two)) => one == two,
                    (one, two) => one.rank() == two.rank(),
                })
    }
}

impl fmt::Display for RoutePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl FromStr for RoutePath {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if RESERVED.contains(&text) {
            return Err(format!("{text} is reserved for RustHost"));
        }
        let path = text
            .strip_prefix('/')
            .ok_or_else(|| "must start with /".to_owned())?;
        let mut segments: Vec<Segment> = Vec::new();
        if path.is_empty() {
            return Ok(Self {
                text: text.to_owned(),
                segments,
            });
        }
        let mut names: Vec<&str> = Vec::new();
        for part in path.split('/') {
            if matches!(segments.last(), Some(Segment::Rest(_))) {
                return Err("only the last segment can be {name...}".to_owned());
            }
            let parameter = part
                .strip_prefix('{')
                .and_then(|inner| inner.strip_suffix('}'));
            let Some(inner) = parameter else {
                segments.push(Segment::Literal(literal(part)?));
                continue;
            };
            let (name, is_rest) = inner
                .strip_suffix("...")
                .map_or((inner, false), |name| (name, true));
            if !is_name(name) {
                return Err(format!(
                    "{part} is not a parameter; use lowercase a-z, 0-9, hyphens and underscores"
                ));
            }
            if names.contains(&name) {
                return Err(format!("the parameter {name} is there twice"));
            }
            names.push(name);
            segments.push(if is_rest {
                Segment::Rest(name.to_owned())
            } else {
                Segment::One(name.to_owned())
            });
        }
        Ok(Self {
            text: text.to_owned(),
            segments,
        })
    }
}

fn literal(part: &str) -> Result<String, String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "-._~!$&'()*+,;=:@".contains(c);
    if matches!(part, "" | "." | "..") {
        return Err("empty, '.' and '..' segments are not allowed".to_owned());
    }
    if !part.chars().all(allowed) {
        return Err(format!(
            "'{part}' may contain only letters, digits and -._~!$&'()*+,;=:@"
        ));
    }
    Ok(part.to_owned())
}

/// A name of a route, a task or a parameter.
pub(super) fn is_name(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub name: String,
    pub path: RoutePath,
    pub methods: Vec<String>,
    /// In bytes. The operator's limit applies as well.
    pub max_body: u64,
    /// Whether pages of other sites may send state-changing requests to it.
    pub cross_origin: bool,
}

impl Route {
    pub(super) fn is_ambiguous_with(&self, other: &Self) -> bool {
        self.path.is_ambiguous_with(&other.path)
            && self
                .methods
                .iter()
                .any(|method| other.methods.contains(method))
    }

    fn accepts(&self, method: &str) -> bool {
        let method = if method == "HEAD" { "GET" } else { method };
        self.methods.iter().any(|own| own == method)
    }
}

/// What the routes say about a request.
#[derive(Debug, PartialEq, Eq)]
pub enum RouteMatch<'a> {
    Found {
        route: &'a Route,
        params: Vec<(String, String)>,
    },
    /// Routes match the path, but none of them this method.
    OtherMethods(Vec<&'a str>),
    None,
}

/// Find the most specific route.
#[must_use]
pub fn find_route<'a>(routes: &'a [Route], method: &str, path: &[String]) -> RouteMatch<'a> {
    if path.iter().any(String::is_empty) {
        return RouteMatch::None;
    }
    let mut others = Vec::new();
    let mut found: Option<(&Route, Vec<(String, String)>)> = None;
    for route in routes {
        let Some(params) = route.path.matches(path) else {
            continue;
        };
        if !route.accepts(method) {
            others.extend(route.methods.iter().map(String::as_str));
        } else if found
            .as_ref()
            .is_none_or(|(best, _)| route.path.precedence(&best.path) == Ordering::Less)
        {
            found = Some((route, params));
        }
    }
    others.sort_unstable();
    others.dedup();
    match found {
        Some((route, params)) => RouteMatch::Found { route, params },
        None if others.is_empty() => RouteMatch::None,
        None => RouteMatch::OtherMethods(others),
    }
}

/// The decoded segments of a request path, or nothing if no route can match
/// it. Decoding after splitting keeps an encoded slash inside its segment.
#[must_use]
pub fn path_segments(path: &str) -> Option<Vec<String>> {
    let path = path.strip_prefix('/')?;
    if path.is_empty() {
        return Some(Vec::new());
    }
    path.split('/').map(decode).collect()
}

fn decode(segment: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(segment.len());
    let mut rest = segment.bytes();
    while let Some(byte) = rest.next() {
        if byte == b'%' {
            let digit = |byte: u8| char::from(byte).to_digit(16);
            let value = digit(rest.next()?)?
                .checked_mul(16)?
                .checked_add(digit(rest.next()?)?)?;
            bytes.push(u8::try_from(value).ok()?);
        } else {
            bytes.push(byte);
        }
    }
    String::from_utf8(bytes)
        .ok()
        .filter(|text| !text.contains(char::is_control) && !matches!(text.as_str(), "." | ".."))
}

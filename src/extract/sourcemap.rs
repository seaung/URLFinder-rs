//! Source map parsing (`//# sourceMappingURL`): the `sources` list and the
//! embedded `sourcesContent`, which is the original, un-minified source of a
//! bundle - the best place to find API paths and secrets.

use base64::Engine as _;
use serde::Deserialize;

use crate::urlx;

/// A parsed source map (plain or index map).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceMap {
    pub source_root: String,
    /// `sources` in map order (`None` for null entries).
    pub sources: Vec<Option<String>>,
    /// `sourcesContent` aligned with `sources`; missing entries are `None`.
    pub contents: Vec<Option<String>>,
}

#[derive(Deserialize)]
struct RawMap {
    #[serde(default, rename = "sourceRoot")]
    source_root: Option<String>,
    #[serde(default)]
    sources: Option<Vec<Option<String>>>,
    #[serde(default, rename = "sourcesContent")]
    sources_content: Option<Vec<Option<String>>>,
    /// Index maps (`{"sections": [{"map": {...}}]}`).
    #[serde(default)]
    sections: Option<Vec<Section>>,
}

#[derive(Deserialize)]
struct Section {
    #[serde(default)]
    map: Option<Box<RawMap>>,
}

impl SourceMap {
    /// Parse a `.map` document. Returns `None` when there is no `sources` list.
    pub fn parse(text: &str) -> Option<SourceMap> {
        let raw: RawMap = serde_json::from_str(text).ok()?;
        let mut map = SourceMap::default();
        merge(&raw, &mut map, 0);
        // A JSON document without a `sources` list is not a source map.
        (!map.is_empty()).then_some(map)
    }

    /// Parse a `data:application/json[;base64],...` map as written in a
    /// `sourceMappingURL` comment.
    pub fn parse_data_url(url: &str) -> Option<SourceMap> {
        let rest = url.strip_prefix("data:")?;
        let (meta, payload) = rest.split_once(',')?;
        if meta.split(';').any(|p| p.eq_ignore_ascii_case("base64")) {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(payload)
                .ok()?;
            SourceMap::parse(&String::from_utf8(bytes).ok()?)
        } else {
            SourceMap::parse(&urlx::percent_decode(payload))
        }
    }

    pub fn len(&self) -> usize {
        self.sources.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    pub fn content(&self, i: usize) -> Option<&str> {
        self.contents
            .get(i)
            .and_then(|c| c.as_deref())
            .filter(|c| !c.is_empty())
    }

    /// Original source of an embedded document (for logging).
    pub fn source_name(&self, i: usize) -> &str {
        self.sources.get(i).and_then(|s| s.as_deref()).unwrap_or("")
    }

    /// `sources[i]` as a reference relative to the map file: `sourceRoot` is
    /// applied and bundler schemes are mapped to site paths
    /// (`webpack://app/src/a.js` -> `/src/a.js`, `ng:///app/a.ts` -> `/app/a.ts`).
    pub fn source_reference(&self, i: usize) -> Option<String> {
        let s = self.sources.get(i)?.as_deref()?;
        let mut r = s.to_string();
        if !self.source_root.is_empty()
            && !s.starts_with('/')
            && urlx::reference_scheme(s).is_none()
        {
            r = format!("{}/{}", self.source_root.trim_end_matches('/'), s);
        }
        match urlx::reference_scheme(&r) {
            None => Some(r),
            Some(scheme) if urlx::is_http_scheme(scheme) => Some(r),
            Some(scheme) => {
                if scheme.eq_ignore_ascii_case("file") {
                    return None;
                }
                let rest = &r[scheme.len() + 3..];
                let path = match rest.strip_prefix('/') {
                    Some(p) => p,
                    // `webpack://<namespace>/src/a.js`: the first segment is the project name.
                    None => rest.split_once('/').map_or(rest, |(_, p)| p),
                };
                let path = path.trim_start_matches('/');
                (!path.is_empty()).then(|| format!("/{path}"))
            }
        }
    }
}

fn merge(raw: &RawMap, map: &mut SourceMap, depth: u8) {
    if depth > 4 {
        return;
    }
    if let Some(sections) = &raw.sections {
        for section in sections {
            if let Some(inner) = &section.map {
                merge(inner, map, depth + 1);
            }
        }
        return;
    }
    let base = map.sources.len();
    if map.source_root.is_empty() {
        map.source_root = raw.source_root.clone().unwrap_or_default();
    }
    if let Some(sources) = &raw.sources {
        map.sources.extend(sources.iter().cloned());
    }
    if let Some(contents) = &raw.sources_content {
        map.contents.resize(base, None);
        map.contents.extend(contents.iter().cloned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAP: &str = r#"{"version":3,"sourceRoot":"","sources":["webpack://app/src/api/user.js","../src/App.vue",null],
        "sourcesContent":["fetch(\"/api/user\")\n","export default {}\n"],"mappings":"AAAA"}"#;

    #[test]
    fn parses_sources_and_contents() {
        let m = SourceMap::parse(MAP).unwrap();
        assert_eq!(m.len(), 3);
        assert_eq!(m.source_reference(0).as_deref(), Some("/src/api/user.js"));
        assert_eq!(m.source_reference(1).as_deref(), Some("../src/App.vue"));
        assert_eq!(m.source_reference(2), None);
        assert_eq!(m.content(0), Some("fetch(\"/api/user\")\n"));
        assert_eq!(m.content(2), None);
    }

    #[test]
    fn source_root_and_ng_scheme() {
        let m = SourceMap::parse(
            r#"{"version":3,"sourceRoot":"/static/src/","sources":["a.ts"],"sourcesContent":[]}"#,
        )
        .unwrap();
        assert_eq!(m.source_reference(0).as_deref(), Some("/static/src/a.ts"));
        let m = SourceMap::parse(r#"{"version":3,"sources":["ng:///app/a.ts","file:///C:/x.ts","https://cdn.io/lib.js"],"mappings":""}"#).unwrap();
        assert_eq!(m.source_reference(0).as_deref(), Some("/app/a.ts"));
        assert_eq!(m.source_reference(1), None);
        assert_eq!(
            m.source_reference(2).as_deref(),
            Some("https://cdn.io/lib.js")
        );
    }

    #[test]
    fn index_maps_and_non_maps() {
        let index = r#"{"version":3,"sections":[{"map":{"version":3,"sources":["a.js"],"sourcesContent":["x"]}},{"map":{"version":3,"sources":["b.js"]}}]}"#;
        let m = SourceMap::parse(index).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(m.content(0), Some("x"));
        assert_eq!(m.content(1), None);
        assert!(SourceMap::parse("<html>not json</html>").is_none());
        assert!(SourceMap::parse(r#"{"version":3,"mappings":"AAAA"}"#).is_none());
    }

    #[test]
    fn inline_data_urls() {
        // base64 of {"version":3,"sources":["s.js"],"sourcesContent":["// secret"]}
        let m = SourceMap::parse_data_url(
            "data:application/json;base64,eyJ2ZXJzaW9uIjozLCJzb3VyY2VzIjpbInMuanMiXSwic291cmNlc0NvbnRlbnQiOlsiLy8gc2VjcmV0Il19",
        )
        .unwrap();
        assert_eq!(m.source_reference(0).as_deref(), Some("s.js"));
        assert_eq!(m.content(0), Some("// secret"));
        let m = SourceMap::parse_data_url(
            "data:application/json,%7B%22version%22%3A3%2C%22sources%22%3A%5B%22p.js%22%5D%7D",
        )
        .unwrap();
        assert_eq!(m.source_reference(0).as_deref(), Some("p.js"));
        assert!(SourceMap::parse_data_url("https://x/app.js.map").is_none());
        assert!(SourceMap::parse_data_url("data:application/json;base64,%%%").is_none());
    }
}

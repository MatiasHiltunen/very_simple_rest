use std::collections::BTreeMap;
use std::sync::OnceLock;

use actix_web::HttpRequest;
use actix_web::http::header::{AcceptLanguage, Header, Preference, Quality};

use super::email::escape_html;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum PageLanguage {
    #[default]
    English,
    Finnish,
}

fn finnish() -> &'static BTreeMap<String, String> {
    static MESSAGES: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    MESSAGES.get_or_init(|| {
        serde_json::from_str(include_str!("page_locales/fi.json"))
            .expect("valid Finnish auth page messages")
    })
}

impl PageLanguage {
    fn from_code(code: &str) -> Option<Self> {
        let primary = code.split('-').next()?;
        if primary.eq_ignore_ascii_case("fi") {
            Some(Self::Finnish)
        } else if primary.eq_ignore_ascii_case("en") {
            Some(Self::English)
        } else {
            None
        }
    }

    pub(super) fn from_request(req: &HttpRequest) -> Self {
        if let Some(language) = req
            .cookie_0_18("vsr_ui_lang")
            .and_then(|cookie| Self::from_code(cookie.value()))
        {
            return language;
        }
        let Ok(AcceptLanguage(mut preferences)) = AcceptLanguage::parse(req) else {
            return Self::default();
        };
        preferences.sort_by(|a, b| b.quality.cmp(&a.quality));
        preferences
            .into_iter()
            .filter(|preference| preference.quality > Quality::ZERO)
            .find_map(|preference| match preference.item {
                Preference::Specific(tag) => Self::from_code(tag.primary_language()),
                Preference::Any => None,
            })
            .unwrap_or_default()
    }

    pub(super) fn code(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::Finnish => "fi",
        }
    }

    pub(super) fn text(self, source: &str) -> &str {
        match self {
            Self::English => source,
            Self::Finnish => finnish().get(source).map(String::as_str).unwrap_or(source),
        }
    }

    // The message markers appear only in the built-in HTML templates.
    pub(super) fn html(self, mut template: &str) -> String {
        let mut html = String::with_capacity(template.len());
        while let Some((before, after)) = template.split_once("{{{") {
            let Some((message, rest)) = after.split_once("}}}") else {
                break;
            };
            html.push_str(before);
            html.push_str(&escape_html(self.text(message)));
            template = rest;
        }
        html.push_str(template);
        html
    }

    pub(super) fn script(self, script: &str) -> String {
        let catalog = match self {
            Self::English => "{}",
            Self::Finnish => include_str!("page_locales/fi.json"),
        };
        format!(
            "const pageLanguage = {:?};\nconst messages = {catalog};\n{}\n{script}",
            self.code(),
            include_str!("page_locales/messages.js")
        )
    }
}

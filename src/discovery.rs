use std::collections::BTreeSet;
use std::env;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StoreKind {
    Ollama,
    HfCache,
    LmStudio,
}

impl StoreKind {
    pub fn as_str(self) -> &'static str {
        match self {
            StoreKind::Ollama => "ollama",
            StoreKind::HfCache => "hf-cache",
            StoreKind::LmStudio => "lmstudio",
        }
    }
}

pub fn user_home_dir() -> Option<PathBuf> {
    if let Ok(h) = env::var("USERPROFILE") {
        if !h.trim().is_empty() {
            return Some(PathBuf::from(h));
        }
    }
    if let Ok(h) = env::var("HOME") {
        if !h.trim().is_empty() {
            return Some(PathBuf::from(h));
        }
    }
    None
}

fn push_if_dir(out: &mut Vec<PathBuf>, seen: &mut BTreeSet<PathBuf>, candidate: PathBuf) {
    if candidate.is_dir() && seen.insert(candidate.clone()) {
        out.push(candidate);
    }
}

pub fn discover_store_paths_with(
    stores: &[StoreKind],
    home: Option<&Path>,
    ollama_models_env: Option<&str>,
    hf_hub_cache_env: Option<&str>,
    hf_home_env: Option<&str>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for store in stores {
        match store {
            StoreKind::Ollama => {
                if let Some(ov) = ollama_models_env.filter(|s| !s.trim().is_empty()) {
                    push_if_dir(&mut out, &mut seen, PathBuf::from(ov));
                } else if let Some(h) = home {
                    push_if_dir(&mut out, &mut seen, h.join(".ollama").join("models"));
                }
            }
            StoreKind::HfCache => {
                if let Some(hub) = hf_hub_cache_env.filter(|s| !s.trim().is_empty()) {
                    push_if_dir(&mut out, &mut seen, PathBuf::from(hub));
                } else if let Some(hf_home) = hf_home_env.filter(|s| !s.trim().is_empty()) {
                    push_if_dir(&mut out, &mut seen, PathBuf::from(hf_home).join("hub"));
                } else if let Some(h) = home {
                    push_if_dir(
                        &mut out,
                        &mut seen,
                        h.join(".cache").join("huggingface").join("hub"),
                    );
                }
            }
            StoreKind::LmStudio => {
                if let Some(h) = home {
                    push_if_dir(&mut out, &mut seen, h.join(".lmstudio").join("models"));
                    push_if_dir(
                        &mut out,
                        &mut seen,
                        h.join(".cache").join("lm-studio").join("models"),
                    );
                }
            }
        }
    }

    out
}

pub fn discover_store_paths(stores: &[StoreKind]) -> Vec<PathBuf> {
    let home = user_home_dir();
    let ollama_env = env::var("OLLAMA_MODELS").ok();
    let hf_hub_env = env::var("HF_HUB_CACHE").ok();
    let hf_home_env = env::var("HF_HOME").ok();
    discover_store_paths_with(
        stores,
        home.as_deref(),
        ollama_env.as_deref(),
        hf_hub_env.as_deref(),
        hf_home_env.as_deref(),
    )
}

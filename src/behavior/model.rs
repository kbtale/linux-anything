use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
};

pub const OBSERVERS: &[&str] = &[
    "process",
    "preferences",
    "filesystem",
    "service",
    "ipc",
    "http",
    "credentials",
    "library",
    "desktop",
    "audio",
    "midi",
    "video",
    "graphics",
    "multimedia",
    "enterprise",
    "hardware",
];
pub const STREAM: u64 = 1024 * 1024;
pub const MAX: u64 = 32 * 1024 * 1024;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const INHERITED: [&str; 8] = [
    "PATH",
    "SystemRoot",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "LANG",
    "LC_ALL",
    "TZ",
];
pub type Map = BTreeMap<String, String>;

pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn hash<T: Serialize>(item: &T) -> Result<String> {
    Ok(digest(&serde_json::to_vec(item)?))
}
pub fn clean_path(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    if let Some(s) = path.to_str() {
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path
}
pub fn file_hash(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut sha = Sha256::new();
    std::io::copy(&mut file, &mut sha)?;
    Ok(format!("{:x}", sha.finalize()))
}
pub fn encode(b: &[u8]) -> String {
    STANDARD.encode(b)
}
pub fn decode(s: &str) -> Result<Vec<u8>> {
    let bytes = STANDARD.decode(s)?;
    ensure!(bytes.len() as u64 <= STREAM, "stream exceeds 1 MiB");
    Ok(bytes)
}
pub fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut buf = vec![];
    let f = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    ensure!(f.metadata()?.is_file(), "expected a regular file");
    f.take(limit + 1).read_to_end(&mut buf)?;
    ensure!(
        buf.len() as u64 <= limit,
        "{} exceeds {} bytes",
        path.display(),
        limit
    );
    Ok(buf)
}
pub fn id(s: &str) -> Result<()> {
    ensure!(
        !s.is_empty()
            && s.len() <= 100
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            && !s.ends_with('.'),
        "invalid identifier {s:?}"
    );
    Ok(())
}
pub fn safe_path(s: &str) -> Result<()> {
    ensure!(
        s.len() <= 1024
            && s.split('/').all(|part| {
                let name = part.split('.').next().unwrap().to_ascii_uppercase();
                !part.is_empty()
                    && !part.ends_with(['.', ' '])
                    && !part.contains(['\\', ':', '\0'])
                    && !matches!(name.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                    && !(name.len() == 4
                        && (name.starts_with("COM") || name.starts_with("LPT"))
                        && name.as_bytes()[3].is_ascii_digit())
            }),
        "invalid relative path {s:?}"
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    profiles: BTreeMap<String, Profile>,
    desktop: Option<super::desktop::fidelity::Contract>,
}

pub(crate) fn desktop_contract() -> Result<Option<super::desktop::fidelity::Contract>> {
    Ok(toml::from_str::<Config>(&fs::read_to_string("linux-anything.toml")?)?.desktop)
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<super::discovery::Options>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub video_devices: BTreeMap<String, super::video::Device>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub audio_routes: BTreeMap<String, super::audio::Route>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library: Option<PathBuf>,
    pub tool: String,
    pub program: String,
    pub script: Option<PathBuf>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Map,
    #[serde(default)]
    pub preference: Option<String>,
    #[serde(default = "default_key")]
    pub key: String,
    #[serde(default = "timeout")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub track: Vec<PathBuf>,
}
fn timeout() -> u64 {
    10000
}
fn default_key() -> String {
    "theme".into()
}
impl Profile {
    pub fn load(name: &str) -> Result<Self> {
        let mut config: Config = toml::from_str(&fs::read_to_string("linux-anything.toml")?)?;
        let p = config
            .profiles
            .remove(name)
            .with_context(|| format!("unknown profile {name}"))?;
        ensure!((1..=300000).contains(&p.timeout_ms), "invalid timeout_ms");
        id(&p.tool)?;
        id(&p.key)?;
        Ok(p)
    }
    pub fn executable(&self) -> Result<PathBuf> {
        let p = Path::new(&self.program);
        let candidates = if p.components().count() > 1 {
            vec![p.to_owned()]
        } else {
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
                .filter(|p| p.is_absolute())
                .flat_map(|d| {
                    let mut v = vec![d.join(p)];
                    if cfg!(windows) && p.extension().is_none() {
                        v.push(d.join(p).with_extension("exe"))
                    }
                    if p == Path::new("python") && !cfg!(windows) {
                        v.insert(0, d.join("python3"))
                    }
                    v
                })
                .collect()
        };
        let program = candidates
            .into_iter()
            .find(|p| p.is_file())
            .with_context(|| format!("program not found: {}", self.program))?;
        Ok(clean_path(program.canonicalize()?))
    }
    pub fn identity(&self, cases: &[Case]) -> Result<String> {
        let mut hashes = vec![file_hash(&self.executable()?)?];
        for file in self.script.iter().chain(&self.track).chain(&self.library) {
            hashes.push(file_hash(file)?)
        }
        if cases.iter().any(|c| c.observes("video")) {
            hashes.extend(super::video::fingerprints()?);
        }
        let environment =
            INHERITED.map(|key| std::env::var_os(key).map(|s| digest(s.as_encoded_bytes())));
        if cases.iter().any(|case| case.observes("desktop")) {
            return hash(&(
                self,
                hashes,
                environment,
                super::desktop_environment(),
                desktop_contract()?,
            ));
        }
        if let Some(contract) = desktop_contract()? {
            return hash(&(self, hashes, environment, contract));
        }
        hash(&(self, hashes, environment))
    }
    pub fn backend(&self) -> Result<&str> {
        let mut backend = self
            .preference
            .as_deref()
            .context("preferences requires a storage backend")?;
        if backend == "native" {
            backend = match std::env::consts::OS {
                "windows" => "registry",
                "macos" => "plist",
                _ => "text",
            }
        }
        ensure!(
            matches!(backend, "text" | "plist") || (cfg!(windows) && backend == "registry"),
            "preference observer unavailable: {backend}"
        );
        Ok(backend)
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub id: String,
    pub capability: String,
    #[serde(default = "fresh")]
    pub fixture: String,
    #[serde(default = "required")]
    pub required: bool,
    pub observers: Vec<String>,
    #[serde(default)]
    pub files: Map,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub binary_files: Map,
    pub steps: Vec<Step>,
}
fn fresh() -> String {
    "fresh-profile".into()
}
fn required() -> bool {
    true
}
#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Step {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effects: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video: Option<super::video::Video>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphics: Option<super::graphics::Contract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multimedia: Option<super::multimedia::Contract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enterprise: Option<super::enterprise::Contract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware: Option<super::hw_obs::Contract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio: Option<super::audio::Audio>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub midi: Option<super::audio::Midi>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<super::desktop::Action>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requests: Vec<super::service::Request>,
    pub run: Vec<String>,
    #[serde(default)]
    pub stdin: String,
    pub expect_exit: Option<i32>,
    pub expect_stdout: Option<String>,
    pub expect_stderr: Option<String>,
    pub expect_preference: Option<String>,
    #[serde(default)]
    pub compare: Compare,
}
#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Copy, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Compare {
    #[default]
    Exact,
    TextWithOptionalFinalNewline,
}
impl Compare {
    pub fn normalize<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        match self {
            Self::Exact => b,
            Self::TextWithOptionalFinalNewline => b
                .strip_suffix(b"\r\n")
                .or_else(|| b.strip_suffix(b"\n"))
                .unwrap_or(b),
        }
    }
}
impl Case {
    pub fn observes(&self, k: &str) -> bool {
        self.observers.iter().any(|s| s == k)
    }
    pub fn matches(&self, scope: Option<&str>) -> bool {
        scope.is_none_or(|s| s == self.id || s == self.capability)
    }
    pub fn check(&self) -> Result<()> {
        id(&self.id)?;
        id(&self.capability)?;
        ensure!(
            self.fixture == "fresh-profile",
            "unsupported fixture {}",
            self.fixture
        );
        ensure!(self.observes("process"), "process observation required");
        let mut names = BTreeSet::new();
        for observer in &self.observers {
            ensure!(
                names.insert(observer) && OBSERVERS.contains(&observer.as_str()),
                "unknown or duplicate observer {observer}"
            );
        }
        ensure!(
            (1..=256).contains(&self.steps.len()),
            "expected 1..256 steps"
        );
        for path in self.files.keys() {
            safe_path(path)?
        }
        for (path, encoded) in &self.binary_files {
            safe_path(path)?;
            ensure!(
                !self.files.contains_key(path),
                "duplicate fixture path {path}"
            );
            decode(encoded).with_context(|| format!("invalid binary fixture {path}"))?;
        }
        super::service::check(self)?;
        super::desktop::check(self)?;
        super::audio::check(self)?;
        super::video::check(self)?;
        super::graphics::check(self)?;
        super::multimedia::check(self)?;
        super::enterprise::check(self)?;
        super::hw_obs::check(self)?;
        for s in &self.steps {
            super::discovery::check(&s.effects)?;
            id(s.run.first().context("empty run")?)?;
            ensure!(
                self.observes("preferences") || s.expect_preference.is_none(),
                "missing preferences observer"
            );
        }
        Ok(())
    }
}
pub fn inventory() -> Result<Vec<Case>> {
    let mut map = BTreeMap::new();
    for entry in fs::read_dir("scenarios").context("read local scenarios/")? {
        let p = entry?.path();
        if p.extension().is_none_or(|ext| ext != "toml") {
            continue;
        }
        let c: Case = toml::from_str(std::str::from_utf8(&read(&p, STREAM)?)?)
            .with_context(|| format!("parse {}", p.display()))?;
        c.check().with_context(|| format!("check {}", c.id))?;
        if map.insert(c.id.clone(), c).is_some() {
            bail!("duplicate case ID")
        }
    }
    Ok(map.into_values().collect())
}
pub fn cases(scope: Option<&str>) -> Result<Vec<Case>> {
    let selected: Vec<_> = inventory()?
        .into_iter()
        .filter(|c| c.matches(scope))
        .collect();
    ensure!(!selected.is_empty(), "no scenarios in scope");
    Ok(selected)
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Preference {
    pub backend: String,
    pub key: String,
    pub raw: Option<String>,
    pub value: Option<String>,
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub observer_errors: Map,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<super::discovery::Trace>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub video: Vec<super::video::Take>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphics: Option<super::graphics::Capture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multimedia: Option<super::multimedia::Capture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enterprise: Option<super::enterprise::Capture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware: Option<super::hw_obs::Capture>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media_repeats: Vec<super::audio::Repeat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio: Option<super::audio::Recording>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub midi: Option<super::audio::Sequence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub desktop: Vec<super::desktop::Frame>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub responses: Vec<super::service::Response>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<super::metrics::Sample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<String>,
    pub step: usize,
    pub exit: i32,
    pub stdout: String,
    pub stderr: String,
    pub filesystem: Option<Map>,
    pub preference: Option<Preference>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rendering: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) parity: Option<super::parity::Stamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) desktop_contract: Option<super::desktop::fidelity::Contract>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub task_inputs: Map,
    pub schema_version: u32,
    pub runner: String,
    pub os: String,
    pub arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_arch: Option<String>,
    pub id: String,
    pub profile: String,
    pub identity: String,
    pub baseline: Option<String>,
    pub baseline_digest: Option<String>,
    pub scope: Option<String>,
    pub cases: Vec<Case>,
    pub observations: BTreeMap<String, Vec<Observation>>,
    pub repetitions: u8,
}

use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::ExitCode,
};

trait Preferences {
    fn get(&self) -> io::Result<String>;
    fn set(&self, value: &str) -> io::Result<()>;
}

struct FileStore(PathBuf);
impl Preferences for FileStore {
    fn get(&self) -> io::Result<String> {
        fs::read_to_string(&self.0)
    }
    fn set(&self, value: &str) -> io::Result<()> {
        if let Some(parent) = self.0.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&self.0, value)
    }
}
fn location() -> Option<PathBuf> {
    if let Some(path) = env::var_os("LA_PREFERENCE") {
        return Some(path.into());
    }
    let base = env::var_os("XDG_CONFIG_HOME")
        .filter(|p| Path::new(p).is_absolute())
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|p| PathBuf::from(p).join(".config")))?;
    Some(base.join("linux-anything/preference"))
}
fn main() -> ExitCode {
    let Some(path) = location() else {
        return ExitCode::from(2);
    };
    let store = FileStore(path);
    let args: Vec<_> = env::args().skip(1).collect();
    let result = match args.as_slice() {
        [verb, key] if verb == "set" => store.set(key),
        [verb] if verb == "get" => store.get().map(|v| println!("{v}")),
        _ => return ExitCode::from(2),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            eprint!("unset");
            ExitCode::from(4)
        }
        Err(e) => {
            eprint!("{e}");
            ExitCode::from(1)
        }
    }
}
#[test]
fn round_trip() -> io::Result<()> {
    let dir = env::temp_dir().join(format!("la-preference-check-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let file = dir.join("theme");
    FileStore(file.clone()).set("東京")?;
    let value = FileStore(file.clone()).get()?;
    fs::remove_file(file)?;
    fs::remove_dir(dir)?;
    assert_eq!(value, "東京");
    Ok(())
}

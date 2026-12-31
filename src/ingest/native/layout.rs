use super::{BTreeMap, BTreeSet, Result, ensure, read_str_ref, safe_rel_path};

type Row = BTreeMap<String, String>;

fn directory<'a>(mut key: &'a str, dirs: &'a BTreeMap<String, Row>) -> Result<String> {
    let mut parts = Vec::new();
    let mut seen = BTreeSet::new();
    while let Some(row) = dirs.get(key) {
        ensure!(
            seen.insert(key) && seen.len() <= 128,
            "invalid MSI directory chain"
        );
        if let Some(name) = row.get("DefaultDir") {
            let target = name.split(':').next().unwrap_or_default();
            let long = target.rsplit('|').next().unwrap_or_default();
            if !matches!(long, "." | "" | "SourceDir") {
                parts.push(safe_rel_path(long)?);
            }
        }
        let Some(parent) = row.get("Directory_Parent") else {
            break;
        };
        key = parent;
    }
    parts.reverse();
    Ok(parts.join("/"))
}

pub(super) fn files(
    tables: &BTreeMap<String, Vec<u8>>,
    columns: &BTreeMap<String, Vec<(String, usize)>>,
    refs: usize,
    pool: &[String],
) -> Result<BTreeMap<String, String>> {
    let rows = |table: &str, wanted: &[&str]| -> Result<BTreeMap<String, Row>> {
        let mut result = BTreeMap::new();
        let (Some(data), Some(cols)) = (tables.get(table), columns.get(table)) else {
            return Ok(result);
        };
        let stride: usize = cols.iter().map(|c| c.1).sum();
        ensure!(
            stride > 0 && data.len().is_multiple_of(stride),
            "invalid MSI {table} table size"
        );
        let count = data.len() / stride;
        let mut offset = 0;
        let mut fields = Vec::new();
        for (name, width) in cols {
            if *width == refs && wanted.contains(&name.as_str()) {
                fields.push((name, offset));
            }
            offset += count * width;
        }
        for i in 0..count {
            let mut row = Row::new();
            for &(name, base) in &fields {
                if let Some(value) = read_str_ref(data, base + i * refs, refs, pool)
                    && !value.is_empty()
                {
                    row.insert(name.clone(), value);
                }
            }
            if let Some(key) = row.remove(table) {
                result.insert(key, row);
            }
        }
        Ok(result)
    };
    let dirs = rows(
        "Directory",
        &["Directory", "Directory_Parent", "DefaultDir"],
    )?;
    let components = rows("Component", &["Component", "Directory_"])?;
    let mut output = BTreeMap::new();
    for (id, row) in rows("File", &["File", "FileName", "Component_"])? {
        let Some(name) = row.get("FileName") else {
            continue;
        };
        let name = safe_rel_path(name.rsplit('|').next().unwrap_or_default())?;
        let dir = row
            .get("Component_")
            .and_then(|c| components.get(c))
            .and_then(|c| c.get("Directory_"))
            .map_or(Ok(String::new()), |key| directory(key, &dirs))?;
        output.insert(
            id,
            if dir.is_empty() {
                name
            } else {
                format!("{dir}/{name}")
            },
        );
    }
    Ok(output)
}

#[test]
fn target_paths_use_long_names_and_reject_cycles() {
    let mut dirs = BTreeMap::from([
        (
            "R".into(),
            Row::from([("DefaultDir".into(), "SourceDir".into())]),
        ),
        (
            "A".into(),
            Row::from([
                ("Directory_Parent".into(), "R".into()),
                ("DefaultDir".into(), "PROG~1|Program Files:src".into()),
            ]),
        ),
        (
            "B".into(),
            Row::from([
                ("Directory_Parent".into(), "A".into()),
                ("DefaultDir".into(), "bin".into()),
            ]),
        ),
    ]);
    assert_eq!(directory("B", &dirs).unwrap(), "Program Files/bin");
    dirs.get_mut("A")
        .unwrap()
        .insert("Directory_Parent".into(), "B".into());
    assert!(directory("B", &dirs).is_err());
}

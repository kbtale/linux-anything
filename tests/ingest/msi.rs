use super::{build_cab, build_minimal_pe_with_import, build_msi_with_cab, cli, digest, fs};

fn shared_cab() -> Vec<u8> {
    let mut cab = build_cab(&[
        ("one", b"shared"),
        ("two", b""),
        ("tri", b""),
        ("end", b"tail"),
    ]);
    let index = u32::from_le_bytes(cab[16..20].try_into().unwrap()) as usize;
    for alias in [index + 20, index + 40] {
        cab.copy_within(index..index + 8, alias);
    }
    cab
}

fn installer(cab: &[u8]) -> Vec<u8> {
    build_msi_with_cab(
        cab,
        &[
            ("one", "a.bin"),
            ("two", "b.bin"),
            ("tri", "c.bin"),
            ("end", "z.bin"),
        ],
    )
}

#[test]
fn shared_ranges_preserve_every_name_digest_and_following_member() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("app.msi"), installer(&shared_cab())).unwrap();
    let report = cli(
        root,
        &["ingest", "app.msi", "--unpack", "out", "--max-bytes", "22"],
        0,
    );
    let entries = report["provenance"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 4);
    for (entry, (id, file)) in
        entries
            .iter()
            .zip([("one", "a"), ("two", "b"), ("tri", "c"), ("end", "z")])
    {
        let expected: &[u8] = if id == "end" { b"tail" } else { b"shared" };
        assert_eq!(entry["origin"], format!("app.msi!payload.cab!{id}"));
        assert_eq!(entry["path"], format!("extracted/{file}.bin"));
        assert_eq!(entry["sha256"], digest(expected));
        assert_eq!(
            fs::read(root.join("out").join(entry["path"].as_str().unwrap())).unwrap(),
            expected
        );
    }
    assert_eq!(
        cli(root, &["ingest", "--verify", "out"], 0)["files_verified"],
        4
    );
}

#[test]
fn aliases_consume_logical_byte_and_file_budgets() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("app.msi"), installer(&shared_cab())).unwrap();
    for (flag, value) in [("--max-files", "2"), ("--max-bytes", "16")] {
        cli(
            root,
            &["ingest", "app.msi", "--unpack", "out", flag, value],
            2,
        );
        assert!(!root.join("out/extracted").exists());
    }
    let scan = cli(root, &["ingest", "app.msi", "--max-bytes", "16"], 0);
    let cab = &scan["artifacts"][0]["msi"]["embedded_cabs"][0];
    assert_eq!(cab["files"], serde_json::json!(["a.bin", "b.bin", "z.bin"]));
    assert_eq!(scan["opaque"][0]["kind"], "msi-cab-oversized");
}

#[test]
fn partial_and_nested_ranges_stay_opaque() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for (offset, size) in [(1u32, 6u32), (0, 4), (2, 2)] {
        let mut cab = shared_cab();
        let entry = u32::from_le_bytes(cab[16..20].try_into().unwrap()) as usize + 20;
        cab[entry..entry + 4].copy_from_slice(&size.to_le_bytes());
        cab[entry + 4..entry + 8].copy_from_slice(&offset.to_le_bytes());
        fs::write(root.join("app.msi"), installer(&cab)).unwrap();
        let report = cli(root, &["ingest", "app.msi"], 0);
        assert!(
            report["opaque"][0]["reason"]
                .as_str()
                .unwrap()
                .contains("overlapping CAB members")
        );
    }
}

fn burn(msi: &[u8], signed: bool) -> Vec<u8> {
    let ux = build_cab(&[("0", b"bootstrapper")]);
    let payload = build_cab(&[("a0", b"extra"), ("a1", msi)]);
    let mut pe = build_minimal_pe_with_import("kernel32.dll", "ExitProcess");
    pe[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
    pe[0x96..0x98].copy_from_slice(&0x22u16.to_le_bytes());
    let section = 0x80 + 24 + 0xf0 + 40;
    pe[section..section + 8].copy_from_slice(b".wixburn");
    let offset = pe.len();
    for (pos, value) in [(8, 48u32), (12, 0x2000), (16, 512), (20, offset as u32)] {
        pe[section + pos..section + pos + 4].copy_from_slice(&value.to_le_bytes());
    }
    pe.resize(offset + 512, 0);
    let stub = pe.len() as u32;
    pe.extend_from_slice(&ux);
    let signature = if signed {
        let pos = pe.len() as u32;
        pe.extend_from_slice(&[0; 128]);
        pos
    } else {
        0
    };
    for (pos, value) in [
        (0, 0x00f1_4300),
        (4, 2),
        (24, stub),
        (32, signature),
        (36, if signed { 128 } else { 0 }),
        (40, 1),
        (44, 2),
        (48, ux.len() as u32),
        (52, payload.len() as u32),
    ] {
        pe[offset + pos..offset + pos + 4].copy_from_slice(&value.to_le_bytes());
    }
    pe.extend_from_slice(&payload);
    pe
}

#[test]
fn burn_ignores_unrelated_compound_documents_and_rejects_invalid_extents() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut setup = burn(&installer(&shared_cab()), true);
    fs::write(root.join("document.exe"), &setup).unwrap();
    let scan = cli(root, &["ingest", "document.exe"], 0);
    assert!(scan["artifacts"][0]["msi"].is_null());
    assert!(scan["artifacts"][0]["pe"].is_object());
    let header = setup
        .windows(4)
        .position(|b| b == [0, 0x43, 0xf1, 0])
        .unwrap();
    for (pos, value) in [(32, 1u32), (44, u32::MAX), (52, 1)] {
        let range = header + pos..header + pos + 4;
        let original = setup[range.clone()].to_vec();
        setup[range.clone()].copy_from_slice(&value.to_le_bytes());
        fs::write(root.join("bad.exe"), &setup).unwrap();
        cli(root, &["ingest", "bad.exe", "--unpack", "out"], 2);
        assert!(!root.join("out/containers").exists());
        setup[range].copy_from_slice(&original);
    }
}

#[test]
fn burn_uses_declared_payload_extent_and_retains_nested_provenance() {
    let mut msi = installer(&shared_cab());
    let sector = u32::from_le_bytes(msi[48..52].try_into().unwrap()) as usize;
    let clsid = ((sector + 1) << u16::from_le_bytes(msi[30..32].try_into().unwrap())) + 80;
    msi[clsid..clsid + 16].copy_from_slice(&[
        0x84, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
    ]);
    for signed in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let setup = burn(&msi, signed);
        fs::write(root.join("setup.exe"), &setup).unwrap();
        let report = cli(root, &["ingest", "setup.exe", "--unpack", "out"], 0);
        assert_eq!(report["artifacts"][0]["kind"], "wix-burn");
        assert_eq!(report["provenance"]["source_sha256"], digest(&setup));
        assert_eq!(
            fs::read(root.join("out/containers/installer.msi")).unwrap(),
            msi
        );
        let entry = &report["provenance"]["entries"][2];
        assert_eq!(
            entry["origin"],
            "setup.exe!attached-1.cab!a1!payload.cab!two"
        );
        assert_eq!(
            cli(root, &["ingest", "--verify", "out"], 0)["files_verified"],
            5
        );
        cli(
            root,
            &[
                "ingest",
                "setup.exe",
                "--unpack",
                "limited",
                "--max-files",
                "5",
            ],
            2,
        );
        let limit = (msi.len() + 5 + 21).to_string();
        cli(
            root,
            &[
                "ingest",
                "setup.exe",
                "--unpack",
                "limited",
                "--max-bytes",
                &limit,
            ],
            2,
        );
        fs::write(root.join("short.exe"), &setup[..setup.len() - 1]).unwrap();
        cli(root, &["ingest", "short.exe"], 2);
    }
}

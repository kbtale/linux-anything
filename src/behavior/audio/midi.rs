use super::*;
use std::collections::BTreeMap;

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Midi {
    pub input: String,
    pub output: String,
    pub tolerance_us: u32,
    pub reason: String,
    #[serde(default = "control")]
    pub control: u8,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Sequence {
    raw: String,
    format: u16,
    ticks_per_quarter: u16,
    pub events: Vec<Event>,
    held_notes: usize,
    unmatched_offs: usize,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub time_us: u64,
    message: Vec<u8>,
    duration_us: Option<u64>,
}

fn control() -> u8 {
    33
}

pub fn fixture(control: u8) -> Vec<u8> {
    let track = [
        0, 0xff, 0x51, 3, 7, 0xa1, 0x20, 0, 0xb1, 1, 17, 0, 0x91, 60, 64, 120, 0xb1, 1, control,
        120, 0xff, 0x51, 3, 6, 0x1a, 0x80, 120, 0x81, 60, 0, 0, 0xb1, 1, 0, 0, 0xff, 0x2f, 0,
    ];
    let mut data = b"MThd\0\0\0\x06\0\0\0\x01\x01\xe0MTrk".to_vec();
    data.extend((track.len() as u32).to_be_bytes());
    data.extend(track);
    data
}

fn take<'a>(data: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    data.split_off(..len).context("truncated MIDI")
}

fn vlq(data: &mut &[u8]) -> Result<u32> {
    let mut n = 0;
    for _ in 0..4 {
        let b = take(data, 1)?[0];
        n = (n << 7) | u32::from(b & 127);
        if b < 128 {
            return Ok(n);
        }
    }
    bail!("invalid MIDI variable length")
}

enum Change {
    Tempo(u32),
    Message(Vec<u8>),
}

fn track(mut data: &[u8], changes: &mut Vec<(u64, Change)>) -> Result<()> {
    let mut tick = 0u64;
    let mut status = 0;
    loop {
        tick += u64::from(vlq(&mut data)?);
        if *data.first().context("missing MIDI status")? >= 128 {
            status = take(&mut data, 1)?[0];
        }
        let change = match status {
            0xff => {
                status = 0;
                let kind = take(&mut data, 1)?[0];
                let len = vlq(&mut data)?;
                let v = take(&mut data, len as usize)?;
                match kind {
                    0x2f => {
                        ensure!(v.is_empty() && data.is_empty(), "bad MIDI end of track");
                        return Ok(());
                    }
                    0x51 => {
                        ensure!(v.len() == 3 && v != [0; 3], "invalid MIDI tempo");
                        Change::Tempo(u32::from_be_bytes([0, v[0], v[1], v[2]]))
                    }
                    0x20 | 0x21 => bail!("MIDI port and channel prefixes unsupported"),
                    _ => continue,
                }
            }
            0x80..=0xef => {
                let size = if matches!(status >> 4, 12 | 13) { 1 } else { 2 };
                let bytes = take(&mut data, size)?;
                ensure!(bytes.iter().all(|b| *b < 128), "bad MIDI data byte");
                let mut msg = vec![status];
                msg.extend(bytes);
                if status >> 4 == 9 && msg[2] == 0 {
                    msg[0] -= 16;
                }
                Change::Message(msg)
            }
            _ => bail!("unsupported MIDI status {status:#x}"),
        };
        ensure!(changes.len() < 4096, "too many MIDI events");
        changes.push((tick, change));
    }
}

pub fn parse(bytes: &[u8]) -> Result<Sequence> {
    let mut data = bytes;
    ensure!(take(&mut data, 8)? == b"MThd\0\0\0\x06", "bad MIDI header");
    let mut word = || -> Result<u16> { Ok(u16::from_be_bytes(take(&mut data, 2)?.try_into()?)) };
    let (format, count, ppq) = (word()?, word()?, word()?);
    ensure!(
        (format == 0 && count == 1 || format == 1 && (1..=64).contains(&count))
            && (1..32768).contains(&ppq),
        "expected MIDI format 0/1 with PPQ timing"
    );
    let mut changes = vec![];
    for _ in 0..count {
        ensure!(take(&mut data, 4)? == b"MTrk", "missing MIDI track");
        let len = u32::from_be_bytes(take(&mut data, 4)?.try_into()?);
        track(take(&mut data, len as usize)?, &mut changes)?;
    }
    ensure!(data.is_empty(), "extra bytes after MIDI tracks");
    changes.sort_by_key(|c| c.0);
    let (mut prev, mut time, mut tempo) = (0, 0u128, 500000u32);
    let mut held = BTreeMap::new();
    let mut events: Vec<Event> = vec![];
    let mut unmatched_offs = 0;
    for (tick, change) in changes {
        time += u128::from(tick - prev) * u128::from(tempo);
        prev = tick;
        let time_us = (time / u128::from(ppq)).try_into()?;
        match change {
            Change::Tempo(v) => tempo = v,
            Change::Message(message) => {
                let note = (message[0] & 15, message[1]);
                match message[0] >> 4 {
                    9 => held
                        .entry(note)
                        .or_insert_with(std::collections::VecDeque::new)
                        .push_back(events.len()),
                    8 => {
                        if let Some(i) = held.get_mut(&note).and_then(|q| q.pop_front()) {
                            events[i].duration_us = Some(time_us - events[i].time_us);
                        } else {
                            unmatched_offs += 1
                        }
                    }
                    _ => {}
                }
                events.push(Event {
                    time_us,
                    message,
                    duration_us: None,
                });
            }
        }
    }
    Ok(Sequence {
        raw: encode(bytes),
        format,
        ticks_per_quarter: ppq,
        events,
        held_notes: held.values().map(|q| q.len()).sum(),
        unmatched_offs,
    })
}

pub fn validate(seq: &Sequence) -> Result<()> {
    ensure!(
        parse(&decode(&seq.raw)?)? == *seq,
        "inconsistent MIDI evidence"
    );
    Ok(())
}

pub fn compare(
    spec: &Midi,
    a: &Sequence,
    b: &Sequence,
    add: &mut impl FnMut(&str, String, String),
) {
    if a.events.len() != b.events.len() {
        add(
            "midi/count",
            a.events.len().to_string(),
            b.events.len().to_string(),
        )
    }
    if b.held_notes != 0 || b.unmatched_offs != 0 {
        add(
            "midi/notes",
            "all released".into(),
            format!(
                "{} held, {} unmatched releases",
                b.held_notes, b.unmatched_offs
            ),
        );
    }
    for (i, (x, y)) in a.events.iter().zip(&b.events).enumerate() {
        let limit = u64::from(spec.tolerance_us);
        let field = if x.message != y.message {
            "message"
        } else if x.time_us.abs_diff(y.time_us) > limit {
            "time_us"
        } else if match (x.duration_us, y.duration_us) {
            (Some(t), Some(u)) => t.abs_diff(u) > limit,
            (x, y) => x != y,
        } {
            "duration_us"
        } else {
            continue;
        };
        add(
            &format!("midi/{}/{field}", i + 1),
            format!("{x:?}"),
            format!("{y:?}"),
        );
        break;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tempo_map_across_tracks_and_evidence_integrity() {
        let mut file = fixture(33);
        file[9] = 1;
        file[11] = 2;
        let events = [0, 0x93, 51, 50, 0x83, 0x60, 0x83, 51, 0, 0, 0xff, 0x2f, 0];
        file.extend(b"MTrk");
        file.extend((events.len() as u32).to_be_bytes());
        file.extend(events);
        let mut seq = parse(&file).unwrap();
        assert_eq!(seq.events[2].duration_us, Some(450000));
        validate(&seq).unwrap();
        seq.events[2].duration_us = Some(400000);
        assert!(validate(&seq).is_err());
        file[9] = 0;
        assert!(parse(&file).is_err());
    }

    #[test]
    fn tempo_and_running_status() {
        let mut data = fixture(33);
        let parsed = parse(&data).unwrap();
        assert_eq!(parsed.events[1].duration_us, Some(350000));
        for i in 0..data.len() {
            assert!(parse(&data[..i]).is_err())
        }
        data.truncate(22);
        let track = [0, 0x90, 61, 20, 0x83, 0x60, 61, 0, 0, 0xff, 0x2f, 0];
        data[21] = track.len() as u8;
        data.extend(track);
        let events = parse(&data).unwrap().events;
        assert_eq!(events[0].duration_us, Some(500000));
        assert_eq!(events[1].message, [0x80, 61, 0]);
    }
}

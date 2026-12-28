use super::*;

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Wave {
    raw: String,
    pub format: String,
    pub sample_rate: u32,
    pub channels: Vec<String>,
    pub frames: usize,
    pub peak: u16,
    pub pcm_sha256: String,
}

pub fn signal(spec: &Audio) -> Vec<i16> {
    let mut state = spec
        .input
        .bytes()
        .fold(0x9e3779b9u32 ^ spec.seed, |v, b| {
            v.wrapping_mul(16777619) ^ u32::from(b)
        })
        .max(1);
    let mut pcm = Vec::with_capacity(spec.frames * spec.channels);
    for frame in 0..spec.frames {
        for ch in 0..spec.channels {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let value = if frame % 2400 == 0 {
                4096
            } else if frame % 2400 == 1 {
                2600 + 2 * (frame / 2400) as i16
            } else {
                256 + ((state >> 22) as i16) * 2
            };
            let negative = if frame % 2400 == 0 {
                ch == 1
            } else {
                state & 1 == 1
            };
            pcm.push(if negative { -value } else { value });
        }
    }
    pcm
}

pub fn write(spec: &Audio, samples: &[i16]) -> Vec<u8> {
    let len = samples.len() as u32 * 2;
    let channels = spec.channels as u16;
    let mut out = b"RIFF".to_vec();
    out.extend((36 + len).to_le_bytes());
    out.extend(b"WAVEfmt \x10\0\0\0\x01\0");
    out.extend(channels.to_le_bytes());
    out.extend(spec.sample_rate.to_le_bytes());
    out.extend((spec.sample_rate * u32::from(channels) * 2).to_le_bytes());
    out.extend((channels * 2).to_le_bytes());
    out.extend(16u16.to_le_bytes());
    out.extend(b"data");
    out.extend(len.to_le_bytes());
    out.extend(samples.iter().flat_map(|x| x.to_le_bytes()));
    out
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}

pub(crate) fn parse(bytes: &[u8]) -> Result<(u32, usize, &[u8])> {
    ensure!(
        bytes.len() >= 12
            && &bytes[..4] == b"RIFF"
            && &bytes[8..12] == b"WAVE"
            && word(&bytes[4..]) as usize == bytes.len() - 8,
        "invalid WAV container or truncated RIFF"
    );
    let mut chunks = &bytes[12..];
    let mut info = None;
    let mut data = None;
    while !chunks.is_empty() {
        ensure!(chunks.len() >= 8, "short WAV chunk header");
        let len = word(&chunks[4..]) as usize;
        ensure!(
            len <= chunks.len() - 8 && len + len % 2 <= chunks.len() - 8,
            "truncated WAV chunk"
        );
        let v = &chunks[8..8 + len];
        match &chunks[..4] {
            b"fmt " => {
                ensure!(
                    info.is_none()
                        && (len == 16 || len == 18 && v[16..] == [0, 0])
                        && v[..2] == [1, 0]
                        && v[14..16] == [16, 0],
                    "expected one PCM16 WAV format"
                );
                let channels = u16::from_le_bytes([v[2], v[3]]);
                let rate = word(&v[4..]);
                ensure!(
                    (1..=2).contains(&channels)
                        && (8000..=192000).contains(&rate)
                        && v[12..14] == (channels * 2).to_le_bytes()
                        && word(&v[8..]) == rate * u32::from(channels) * 2,
                    "invalid WAV sample rate, layout or alignment"
                );
                info = Some((rate, channels as usize));
            }
            b"data" => ensure!(data.replace(v).is_none(), "duplicate WAV data"),
            _ => {}
        }
        chunks = &chunks[8 + len + len % 2..];
    }
    let (rate, channels) = info.context("missing WAV format")?;
    let pcm = data.context("missing WAV data")?;
    ensure!(pcm.len() % (channels * 2) == 0, "partial WAV frame");
    Ok((rate, channels, pcm))
}

fn samples(bytes: &[u8]) -> impl Iterator<Item = i16> + '_ {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|s| i16::from_le_bytes([s[0], s[1]]))
}

impl Wave {
    pub fn new(bytes: &[u8]) -> Result<Self> {
        let (sample_rate, n, pcm) = parse(bytes)?;
        Ok(Self {
            raw: encode(bytes),
            format: "WAVE/PCM_S16LE".into(),
            sample_rate,
            channels: if n == 2 {
                vec!["FL".into(), "FR".into()]
            } else {
                vec!["mono".into()]
            },
            frames: pcm.len() / (n * 2),
            peak: samples(pcm).map(i16::unsigned_abs).max().unwrap_or(0),
            pcm_sha256: digest(pcm),
        })
    }

    pub fn validate(&self) -> Result<Vec<i16>> {
        let bytes = decode(&self.raw)?;
        ensure!(*self == Self::new(&bytes)?, "inconsistent WAV evidence");
        Ok(samples(parse(&bytes)?.2).collect())
    }
}

pub fn difference(a: &[i16], b: &[i16], channels: usize, limit: u16) -> Option<String> {
    if a.len() != b.len() {
        return Some(format!("{} samples, expected {}", b.len(), a.len()));
    }
    let index = a.iter().zip(b).position(|(x, y)| x.abs_diff(*y) > limit)?;
    if channels == 2
        && a.as_chunks::<2>()
            .0
            .iter()
            .zip(b.as_chunks::<2>().0.iter())
            .all(|(x, y)| x[0].abs_diff(y[1]) <= limit && x[1].abs_diff(y[0]) <= limit)
    {
        return Some("swapped channels".into());
    }
    let kind = if b[index] == 0 && a[index] != 0 {
        "dropout"
    } else {
        "discontinuity"
    };
    Some(format!(
        "{kind} at frame {}, channel {}: expected {}, observed {}",
        index / channels,
        index % channels + 1,
        a[index],
        b[index]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_chunks() {
        let mut wav=b"RIFF\x28\0\0\0WAVEfmt \x10\0\0\0\x01\0\x02\0\x80\xbb\0\0\0\xee\x02\0\x04\0\x10\0data\x04\0\0\0\xff\x7f\0\x80".to_vec();
        assert_eq!(
            Wave::new(&wav).unwrap().validate().unwrap(),
            [32767, -32768]
        );
        for n in 0..wav.len() {
            assert!(Wave::new(&wav[..n]).is_err())
        }
        wav[40] = 255;
        assert!(Wave::new(&wav).is_err());
    }
}

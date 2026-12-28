use super::*;

pub const WIDTH: usize = 80;
pub const HEIGHT: usize = 48;
pub const FRAME: usize = WIDTH * HEIGHT * 3;
pub const FRAMES: usize = 50;
pub const STEP: i64 = 40000;
pub const RATE: usize = 48000;
pub const MARKERS: [usize; 3] = [2, 25, 47];

pub fn frame(n: usize, seed: u8, render: Render) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME);
    for y in 0..HEIGHT {
        for col in 0..WIDTH {
            let x = if render == Render::Mirror {
                WIDTH - col - 1
            } else {
                col
            };
            let rgb = if y < 8 && x < 48 {
                [if (n >> (x / 8)) & 1 == 1 { 240 } else { 16 }; 3]
            } else if y < 12 && x >= 64 {
                [if MARKERS.contains(&n) { 255 } else { 0 }; 3]
            } else if (x + WIDTH - (n + usize::from(seed)) % WIDTH) % WIDTH < 7
                && (16..34).contains(&y)
            {
                [254, 201, 11]
            } else {
                [
                    (x * 3) as u8,
                    (y * 5) as u8,
                    ((n * 5) as u8).wrapping_add(seed),
                ]
            };
            out.extend(rgb);
        }
    }
    out
}

pub fn audio(clicks: &[usize]) -> Vec<u8> {
    let mut out = vec![0u8; RATE * 2 * 4];
    for &sample in clicks {
        for (i, v) in [16000i16, -8000, 4000, -2000, 1000, -500]
            .into_iter()
            .enumerate()
        {
            let pos = (sample + i) * 4;
            if let Some(pair) = out.get_mut(pos..pos + 4) {
                pair[..2].copy_from_slice(&v.to_le_bytes());
                pair[2..].copy_from_slice(&(-v / 2).to_le_bytes());
            }
        }
    }
    out
}

fn pixel(img: &[u8], x: usize, render: Render) -> u8 {
    let col = if render == Render::Mirror {
        WIDTH - x - 1
    } else {
        x
    };
    img[(4 * WIDTH + col) * 3]
}

pub fn number(img: &[u8], render: Render) -> usize {
    (0..6)
        .map(|i| usize::from(pixel(img, i * 8 + 4, render) > 127) << i)
        .sum()
}

pub fn flash(img: &[u8], render: Render) -> bool {
    pixel(img, 72, render) > 127
}

pub fn clicks(pcm: &[u8]) -> Vec<usize> {
    pcm.as_chunks::<4>()
        .0
        .iter()
        .enumerate()
        .filter_map(|(n, pair)| (i16::from_le_bytes([pair[0], pair[1]]) > 12000).then_some(n))
        .collect()
}

pub fn error(a: &[u8], b: &[u8]) -> u8 {
    a.iter()
        .zip(b)
        .map(|(x, y)| x.abs_diff(*y))
        .max()
        .unwrap_or(0)
}

pub fn sample_error(a: &[u8], b: &[u8]) -> u16 {
    a.as_chunks::<2>()
        .0
        .iter()
        .zip(b.as_chunks::<2>().0)
        .map(|(x, y)| i16::from_le_bytes(*x).abs_diff(i16::from_le_bytes(*y)))
        .max()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counters_and_flashes_survive_mirroring() {
        for render in [Render::Mirror, Render::Identity] {
            for i in 0..FRAMES {
                let img = frame(i, 139, render);
                assert_eq!(number(&img, render), i);
                assert_eq!(flash(&img, render), MARKERS.contains(&i));
            }
        }
        assert_eq!(clicks(&audio(&[3840, 48000, 90240])), [3840, 48000, 90240]);
    }
}

use super::super::model::decode;
#[cfg(any(windows, target_os = "macos", test))]
use super::super::model::encode;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
pub struct Region {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    #[serde(default)]
    pub channel_tolerance: u8,
    #[serde(default)]
    pub max_changed_pixels: usize,
}

impl Region {
    fn pixels(&self) -> usize {
        usize::from(self.width) * usize::from(self.height)
    }

    pub fn check(&self) -> Result<()> {
        ensure!(
            (1..=262144).contains(&self.pixels())
                && self.max_changed_pixels < self.pixels()
                && self.channel_tolerance < 255
                && self.x.checked_add(self.width).is_some()
                && self.y.checked_add(self.height).is_some(),
            "invalid visual region or tolerance"
        );
        Ok(())
    }

    pub fn rgb(&self, raw: &str) -> Result<Vec<u8>> {
        self.check()?;
        let bytes = decode(raw)?;
        ensure!(
            bytes.len() == self.pixels() * 3,
            "invalid RGB evidence length"
        );
        Ok(bytes)
    }

    pub fn difference(&self, left: &str, right: &str) -> Result<Option<(String, String)>> {
        let a = self.rgb(left)?;
        let b = self.rgb(right)?;
        let mut changed = 0;
        let mut peak = 0;
        for (p, q) in a.as_chunks::<3>().0.iter().zip(b.as_chunks::<3>().0) {
            let delta = p.iter().zip(q).map(|(x, y)| x.abs_diff(*y)).max().unwrap();
            peak = peak.max(delta);
            changed += usize::from(delta > self.channel_tolerance);
        }
        Ok((changed > self.max_changed_pixels).then(|| {
            (
                format!(
                    "at most {} pixels beyond RGB tolerance {}",
                    self.max_changed_pixels, self.channel_tolerance
                ),
                format!(
                    "{changed} of {} pixels changed, peak channel delta {peak}",
                    self.pixels()
                ),
            )
        }))
    }

    #[cfg(any(windows, target_os = "macos", test))]
    pub fn crop_bgra(
        &self,
        data: &[u8],
        stride: usize,
        width: usize,
        height: usize,
    ) -> Result<String> {
        self.check()?;
        let (x, y, w, h) = (
            self.x as usize,
            self.y as usize,
            self.width as usize,
            self.height as usize,
        );
        ensure!(
            x + w <= width
                && y + h <= height
                && width.checked_mul(4).is_some_and(|n| n <= stride)
                && height.checked_mul(stride).is_some_and(|n| n <= data.len()),
            "visual region outside window"
        );
        let mut pixels = Vec::with_capacity(self.pixels() * 3);
        for row in y..y + h {
            for px in data[row * stride + x * 4..row * stride + (x + w) * 4]
                .as_chunks::<4>()
                .0
            {
                pixels.extend([px[2], px[1], px[0]]);
            }
        }
        Ok(encode(&pixels))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crop_and_compare_with_both_limits() {
        let r = Region {
            x: 1,
            y: 0,
            width: 2,
            height: 1,
            channel_tolerance: 3,
            max_changed_pixels: 1,
        };
        let a = r
            .crop_bgra(&[0, 0, 0, 0, 3, 2, 1, 0, 9, 8, 7, 0, 0, 0, 0, 0], 16, 3, 1)
            .unwrap();
        assert_eq!(r.rgb(&a).unwrap(), [1, 2, 3, 7, 8, 9]);
        assert!(
            r.difference(&a, &encode(&[4, 2, 3, 7, 8, 200]))
                .unwrap()
                .is_none()
        );
        assert!(
            r.difference(&a, &encode(&[5, 2, 3, 7, 8, 200]))
                .unwrap()
                .is_some()
        );
        assert!(r.rgb("AQID").is_err());
        assert!(r.crop_bgra(&[0; 16], 16, 2, 1).is_err());
        assert!(
            Region {
                max_changed_pixels: 2,
                ..r
            }
            .check()
            .is_err()
        );
    }
}

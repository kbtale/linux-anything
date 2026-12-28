use super::*;
use std::{
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub fn program(name: &str) -> Result<PathBuf> {
    let executable = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let path = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|p| p.is_absolute())
        .map(|p| p.join(&executable))
        .find(|p| p.is_file())
        .with_context(|| format!("video observer requires {name} in PATH"))?
        .canonicalize()?;
    Ok(clean_path(path))
}

pub fn fingerprints() -> Result<[String; 2]> {
    Ok([
        file_hash(&program("ffmpeg")?)?,
        file_hash(&program("ffprobe")?)?,
    ])
}

fn run(dir: &Path, tool: &str, args: &[&str]) -> Result<Vec<u8>> {
    let stdout = dir.join("stdout");
    let stderr = dir.join("stderr");
    let mut child = Command::new(program(tool)?)
        .current_dir(dir)
        .env_remove("FFREPORT")
        .env_remove("FFMPEG_DATADIR")
        .args(["-v", "error", "-max_alloc", "67108864"])
        .args(args)
        .stdin(Stdio::null())
        .stdout(fs::File::create(&stdout)?)
        .stderr(fs::File::create(&stderr)?)
        .spawn()
        .with_context(|| format!("launch {tool}"))?;
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None)
                if start.elapsed() < Duration::from_secs(15)
                    && [&stdout, &stderr]
                        .iter()
                        .all(|p| fs::metadata(p).is_ok_and(|v| v.len() <= STREAM)) =>
            {
                std::thread::sleep(Duration::from_millis(8))
            }
            result => {
                let _ = child.kill();
                let _ = child.wait();
                result?;
                bail!("{tool} timed out or exceeded output limit")
            }
        }
    };
    let diagnostic = read(&stderr, STREAM)?;
    ensure!(
        status.success() && diagnostic.is_empty(),
        "{tool} {status}: {}",
        String::from_utf8_lossy(&diagnostic[..diagnostic.len().min(600)])
    );
    read(&stdout, STREAM)
}

pub fn version(dir: &Path) -> Result<String> {
    let raw = run(dir, "ffmpeg", &["-version"])?;
    Ok(std::str::from_utf8(&raw)?
        .lines()
        .next()
        .context("no ffmpeg version")?
        .into())
}

pub fn fixture(spec: &Video, work: &Path) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let frames: Vec<u8> = (0..FRAMES)
        .flat_map(|n| frame(n, spec.seed, Render::Identity))
        .collect();
    fs::write(dir.join("source.rgb"), frames)?;
    fs::write(
        dir.join("clicks.pcm"),
        audio(&MARKERS.map(|n| n * RATE / 25)),
    )?;
    run(
        dir,
        "ffmpeg",
        &[
            "-nostdin",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "rgb24",
            "-s",
            "80x48",
            "-r",
            "25",
            "-i",
            "source.rgb",
            "-f",
            "s16le",
            "-ar",
            "48000",
            "-ac",
            "2",
            "-i",
            "clicks.pcm",
            "-map",
            "0:v",
            "-map",
            "1:a",
            "-vf",
            "format=bgr0",
            "-c:v",
            "ffv1",
            "-level",
            "3",
            "-g",
            "5",
            "-threads",
            "1",
            "-color_range",
            "pc",
            "-colorspace",
            "rgb",
            "-af",
            "asetnsamples=n=1920:p=0",
            "-c:a",
            "pcm_s16le",
            "clip.mkv",
        ],
    )?;
    let bytes = read(&dir.join("clip.mkv"), STREAM)?;
    fs::File::create_new(work.join(&spec.input))?.write_all(&bytes)?;
    Ok(())
}

#[derive(Deserialize)]
struct Probe {
    streams: Vec<Info>,
    frames: Vec<Stamp>,
    format: Format,
}

#[derive(Deserialize)]
struct Format {
    duration: String,
}

#[derive(Deserialize)]
struct Stamp {
    media_type: String,
    pts: i64,
    nb_samples: Option<usize>,
    width: Option<usize>,
    height: Option<usize>,
}

#[derive(Deserialize)]
struct Info {
    codec_name: String,
    codec_type: String,
    time_base: String,
    width: Option<usize>,
    height: Option<usize>,
    pix_fmt: Option<String>,
    color_space: Option<String>,
    color_range: Option<String>,
    color_transfer: Option<String>,
    color_primaries: Option<String>,
    sample_fmt: Option<String>,
    sample_rate: Option<String>,
    channels: Option<usize>,
}

fn probe(dir: &Path) -> Result<Vec<u8>> {
    let raw = run(
        dir,
        "ffprobe",
        &[
            "-protocol_whitelist",
            "file",
            "-codec_whitelist",
            "ffv1,h264,pcm_s16le",
            "-f",
            "matroska",
            "-show_entries",
            "stream=codec_name,codec_type,width,height,pix_fmt,color_range,color_space,color_transfer,color_primaries,channels,sample_rate,sample_fmt,time_base:frame=media_type,pts,nb_samples,width,height:format=duration",
            "-of",
            "json",
            "clip.mkv",
        ],
    )?;
    Ok(raw)
}

pub fn metadata(raw: &[u8], live: bool) -> Result<Stream> {
    let p: Probe = serde_json::from_slice(raw).context("invalid video probe output")?;
    ensure!(
        p.streams.len() == if live { 1 } else { 2 }
            && p.streams.iter().all(|s| s.time_base == "1/1000"),
        "expected millisecond Matroska with one video stream and the declared audio"
    );
    let v = &p.streams[0];
    ensure!(
        v.codec_type == "video" && matches!(v.codec_name.as_str(), "ffv1" | "h264"),
        "expected FFV1 or H.264 video first"
    );
    let width = v.width.context("missing width")?;
    let height = v.height.context("missing height")?;
    ensure!(
        (1..=320).contains(&width) && (1..=240).contains(&height),
        "unsupported frame dimensions"
    );
    if !live {
        let a = &p.streams[1];
        ensure!(
            a.codec_type == "audio"
                && a.codec_name == "pcm_s16le"
                && a.sample_rate.as_deref() == Some("48000")
                && a.channels == Some(2)
                && a.sample_fmt.as_deref() == Some("s16"),
            "expected second stream to be stereo 48 kHz PCM16"
        );
    }
    let mut pts_us = vec![];
    let mut blocks = vec![];
    for f in p.frames {
        ensure!(
            (-10000..=10000).contains(&f.pts),
            "presentation timestamp out of bounds"
        );
        match f.media_type.as_str() {
            "video" => {
                ensure!(
                    f.width == Some(width) && f.height == Some(height),
                    "video dimensions changed"
                );
                pts_us.push(f.pts * 1000);
            }
            "audio" if !live => blocks.push(Block {
                pts_us: f.pts * 1000,
                samples: f.nb_samples.context("missing audio sample count")?,
            }),
            _ => bail!("unexpected frame type"),
        }
    }
    let duration = p.format.duration.parse::<f64>()?;
    ensure!(duration > 0.0 && duration <= 10.0, "invalid video duration");
    Ok(Stream {
        width,
        height,
        codec: v.codec_name.clone(),
        pixel_format: v.pix_fmt.clone().context("missing pixel format")?,
        color_space: v.color_space.clone(),
        color_range: v.color_range.clone(),
        primaries: v.color_primaries.clone(),
        transfer: v.color_transfer.clone(),
        duration_us: (duration * 1000000.0).round() as i64,
        pts_us,
        blocks,
    })
}

pub fn decode_clip(dir: &Path, live: bool) -> Result<Clip> {
    let raw = probe(dir)?;
    let stream = metadata(&raw, live)?;
    stream.check(live)?;
    let mut args = vec![
        "-nostdin",
        "-xerror",
        "-err_detect",
        "explode",
        "-protocol_whitelist",
        "file",
        "-codec_whitelist",
        "ffv1,h264,pcm_s16le",
        "-threads",
        "1",
        "-f",
        "matroska",
        "-i",
        "clip.mkv",
        "-map",
        "0:v:0",
        "-fps_mode",
        "passthrough",
        "-pix_fmt",
        "rgb24",
        "-threads",
        "1",
        "-f",
        "rawvideo",
        "-fs",
        "1048576",
        "decoded.rgb",
    ];
    if !live {
        args.extend([
            "-map",
            "0:a:0",
            "-f",
            "s16le",
            "-fs",
            "1048576",
            "decoded.pcm",
        ])
    }
    run(dir, "ffmpeg", &args)?;
    let rgb = read(&dir.join("decoded.rgb"), STREAM)?;
    let pcm = if live {
        vec![]
    } else {
        read(&dir.join("decoded.pcm"), STREAM)?
    };
    let clip = Clip {
        probe: encode(&raw),
        stream,
        rgb: encode(&rgb),
        pcm: encode(&pcm),
        decoded_sha256: hash(&(digest(&rgb), digest(&pcm)))?,
    };
    clip.verify(live)?;
    Ok(clip)
}

pub fn capture(device: &Device) -> Result<Clip> {
    let dir = tempfile::tempdir()?;
    let source = match device.driver.as_str() {
        "dshow" => format!("video={}", device.source),
        "gdigrab" => format!("title={}", device.source),
        "avfoundation" => format!("{}:none", device.source),
        _ => device.source.clone(),
    };
    let mut args = vec!["-nostdin", "-f", &device.driver];
    match device.driver.as_str() {
        "x11grab" => args.extend([
            "-video_size",
            "80x48",
            "-draw_mouse",
            "0",
            "-framerate",
            "25",
        ]),
        "gdigrab" => args.extend(["-draw_mouse", "0", "-framerate", "25"]),
        "avfoundation" => args.extend(["-framerate", "30"]),
        _ => {}
    }
    args.extend([
        "-i",
        &source,
        "-an",
        "-frames:v",
        "10",
        "-vf",
        "scale=80:48:flags=neighbor,format=bgr0",
        "-enc_time_base:v",
        "1:1000",
        "-fps_mode",
        "passthrough",
        "-c:v",
        "ffv1",
        "-threads",
        "1",
        "-fs",
        "1048576",
        "clip.mkv",
    ]);
    run(dir.path(), "ffmpeg", &args)?;
    decode_clip(dir.path(), true)
}

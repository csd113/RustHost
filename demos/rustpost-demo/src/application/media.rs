//! Narrower than the plugins' public schemas. Only the requested web formats
//! and selected playback metadata may become part of a post.

use super::{Error, Form, Problem, internal, jobs};
use crate::bindings::rusthost::app::http::Upload;
use serde::{Deserialize, Serialize};
use std::num::{NonZeroU32, NonZeroU64};

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Image,
    Video,
}

impl Kind {
    pub fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "image" => Ok(Self::Image),
            "video" => Ok(Self::Video),
            _ => Err(internal()),
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Video => "video",
        }
    }

    pub const fn mime(self) -> &'static str {
        match self {
            Self::Image => "image/webp",
            Self::Video => "video/webm",
        }
    }

    pub const fn operation(self) -> (&'static str, &'static str) {
        match self {
            Self::Image => ("rusthost-image.convert", "{}"),
            Self::Video => ("rusthost-transcode.video", r#"{"profile":"webm-vp9"}"#),
        }
    }

    pub fn upload(self, form: &Form) -> Result<&Upload, Problem> {
        let [file] = form.files.as_slice() else {
            return Err(Problem(422, "Choose one attachment."));
        };
        if file.field != "source" || file.file_name.is_empty() || file.size == 0 {
            return Err(Problem(422, "Choose a nonempty attachment."));
        }
        // Only the actual converter can validate the contents.
        let limit = match (self, file.media_type.as_str()) {
            (Self::Image, "image/jpeg" | "image/png" | "image/gif") => 64,
            (Self::Video, "video/mp4" | "video/webm") => 128,
            _ => return Err(Problem(415, "Choose a JPEG, PNG, GIF, MP4 or WebM file.")),
        };
        if file.size > limit * 1024 * 1024 {
            return Err(Problem(
                413,
                "Use an image up to 64 MiB or a video up to 128 MiB.",
            ));
        }
        Ok(file)
    }

    pub fn details(self, output: &jobs::Output, result: &str) -> Option<Details> {
        if output.media_type != self.mime() || output.size == 0 {
            return None;
        }
        match self {
            Self::Image if output.slot == "image" => {
                let image: Image = serde_json::from_str(result).ok()?;
                if image.format != "webp"
                    || image.exif_retained
                    || !image.lossless
                    || image.bytes != output.size
                    || (image.frames.get() == 1
                        && (image.duration_ms != 0 || image.play_count != 1))
                {
                    return None;
                }
                Some(Details::Image {
                    width: image.width,
                    height: image.height,
                    bytes: image.bytes,
                    frames: image.frames,
                    duration_ms: image.duration_ms,
                    play_count: image.play_count,
                })
            }
            Self::Video if output.slot == "media" => {
                let movie: Movie = serde_json::from_str(result).ok()?;
                let video = movie.video;
                if movie.container != "webm"
                    || movie.bytes != output.size
                    || video.codec != "vp9"
                    || video.rotation != 0
                    || video.track > 1
                    || video.width != video.display_width
                    || video.height != video.display_height
                    || movie.audio.as_ref().is_some_and(|audio| {
                        audio.codec != "opus"
                            || audio.track > 1
                            || audio.track == video.track
                            || audio.sample_rate != 48_000
                            || !(1..=2).contains(&audio.channels)
                    })
                {
                    return None;
                }
                Some(Details::Video {
                    width: video.display_width,
                    height: video.display_height,
                    bytes: movie.bytes,
                    frames: video.frames,
                    duration_us: movie.duration_us,
                    audio: movie.audio.is_some(),
                })
            }
            _ => None,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub(super) enum Details {
    Image {
        width: NonZeroU32,
        height: NonZeroU32,
        bytes: u64,
        frames: NonZeroU32,
        duration_ms: u64,
        play_count: u16,
    },
    Video {
        width: NonZeroU32,
        height: NonZeroU32,
        bytes: u64,
        frames: NonZeroU32,
        duration_us: Option<NonZeroU64>,
        audio: bool,
    },
}

#[derive(Deserialize)]
struct Image {
    format: String,
    lossless: bool,
    exif_retained: bool,
    bytes: u64,
    width: NonZeroU32,
    height: NonZeroU32,
    frames: NonZeroU32,
    duration_ms: u64,
    play_count: u16,
}

#[derive(Deserialize)]
struct Movie {
    container: String,
    bytes: u64,
    duration_us: Option<NonZeroU64>,
    video: Video,
    audio: Option<Audio>,
}

#[derive(Deserialize)]
struct Video {
    track: u8,
    codec: String,
    width: NonZeroU32,
    height: NonZeroU32,
    display_width: NonZeroU32,
    display_height: NonZeroU32,
    rotation: u16,
    frames: NonZeroU32,
}

#[derive(Deserialize)]
struct Audio {
    track: u8,
    codec: String,
    sample_rate: u32,
    channels: u8,
}

pub(super) fn explain(code: &str) -> Problem {
    match code {
        "not-approved" | "not-installed" | "disabled" | "incompatible" | "unavailable"
        | "unknown-operation" => Problem(
            503,
            "This converter is unavailable. Ask the operator to enable and approve it, or remove the attachment to post just the text.",
        ),
        "unsupported-input" | "invalid-arguments" => Problem(
            422,
            "The converter couldn’t read this file. Try a different image or a finalized MP4 or WebM video.",
        ),
        "queue-full" => Problem(
            429,
            "The conversion queue is full. Try again in a few minutes.",
        ),
        "limit-exceeded" => Problem(
            413,
            "This file exceeds a storage or processing limit. Try a smaller file.",
        ),
        "timed-out" => Problem(504, "Conversion took too long. Try a smaller file."),
        "host-restarted" => Problem(
            503,
            "The server restarted during conversion. Attach the file again.",
        ),
        "plugin-crashed" => Problem(503, "The converter stopped unexpectedly. Try again later."),
        "not-found" => Problem(
            404,
            "The conversion is no longer available. Attach the file again.",
        ),
        _ => Problem(500, "Conversion failed. Check the file and try again."),
    }
}

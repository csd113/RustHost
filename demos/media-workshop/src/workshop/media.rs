//! The plugin-specific contract stays in this application.

use super::{Content, Form, Problem, Response, header, jobs, json, response};
use serde::Deserialize;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Image,
    Video,
}

impl Kind {
    pub fn parse(kind: &str) -> Option<Self> {
        match kind {
            "image" => Some(Self::Image),
            "video" => Some(Self::Video),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Video => "video",
        }
    }

    pub const fn operation(self) -> &'static str {
        match self {
            Self::Image => "rusthost-image.convert",
            Self::Video => "rusthost-transcode.video",
        }
    }

    pub fn validate(self, form: &Form) -> Result<&'static str, Problem> {
        let [file] = form.files.as_slice() else {
            return Err(Problem::Request(400, "Choose one file."));
        };
        if file.field != "source" || file.size == 0 || file.file_name.is_empty() {
            return Err(Problem::Request(422, "Choose a nonempty file."));
        }
        // The MIME declaration is only a filter. The installed plugin checks
        // the bytes and RustHost enforces the operator's own lower limits.
        let (accepted, mib) = match self {
            Self::Image => (
                matches!(file.media_type.as_str(), "image/png" | "image/jpeg"),
                64_u64,
            ),
            Self::Video => (
                matches!(file.media_type.as_str(), "video/mp4" | "video/webm"),
                128,
            ),
        };
        if !accepted {
            return Err(Problem::Request(
                415,
                "Choose a supported file for this converter.",
            ));
        }
        if file.size > mib * 1024 * 1024 {
            return Err(Problem::Request(
                413,
                "The file exceeds this converter’s upload limit.",
            ));
        }
        let mut options = form.fields.iter().filter(|item| item.name != "_token");
        match (self, options.next(), options.next()) {
            (_, None, None) => Ok("{}"),
            (Self::Image, Some(item), None) if item.name == "lossy" && item.value == "yes" => {
                Ok(r#"{"format":"webp","lossless":false,"quality":85}"#)
            }
            _ => Err(Problem::Request(400, "Unknown conversion option.")),
        }
    }

    const fn media_type(self) -> &'static str {
        match self {
            Self::Image => "image/webp",
            Self::Video => "video/webm",
        }
    }

    pub fn serve(self, id: i64, file: String, download: bool) -> Response {
        let mut answer = response(200, self.media_type(), Content::File(file));
        if download {
            let extension = match self {
                Self::Image => "webp",
                Self::Video => "webm",
            };
            answer.headers.push(header(
                "content-disposition",
                &format!("attachment; filename=\"conversion-{id}.{extension}\""),
            ));
        }
        answer
    }

    // RustHost has already checked the plugin schema. Enforce the narrower
    // contract of the selected operation before keeping a downloadable file.
    pub fn details(self, output: &jobs::Output, result: &str) -> Option<String> {
        if output.media_type != self.media_type() || output.size == 0 {
            return None;
        }
        let details = match self {
            Self::Image => {
                let image: Image = serde_json::from_str(result).ok()?;
                if output.slot != "image"
                    || image.format != "webp"
                    || image.exif_retained
                    || image.bytes != output.size
                    || image.frames != 1
                {
                    return None;
                }
                json!({ "bytes": image.bytes, "width": image.width, "height": image.height,
                    "lossless": image.lossless, "alpha": image.alpha })
            }
            Self::Video => {
                let media: Media = serde_json::from_str(result).ok()?;
                if output.slot != "media"
                    || media.container != "webm"
                    || media.bytes != output.size
                    || media.video.codec != "vp9"
                    || media.audio.as_ref().is_some_and(|a| a.codec != "opus")
                {
                    return None;
                }
                json!({ "bytes": media.bytes, "width": media.video.display_width,
                    "height": media.video.display_height, "frames": media.video.frames,
                    "duration_us": media.duration_us, "codec": media.video.codec,
                    "audio": media.audio.map(|a| a.codec) })
            }
        };
        Some(details.to_string())
    }
}

#[derive(Deserialize)]
struct Image {
    format: String,
    bytes: u64,
    width: u32,
    height: u32,
    frames: u64,
    alpha: bool,
    lossless: bool,
    exif_retained: bool,
}

#[derive(Deserialize)]
struct Media {
    container: String,
    bytes: u64,
    duration_us: Option<u64>,
    video: Video,
    audio: Option<Audio>,
}

#[derive(Deserialize)]
struct Video {
    codec: String,
    display_width: u32,
    display_height: u32,
    frames: u64,
}

#[derive(Deserialize)]
struct Audio {
    codec: String,
}

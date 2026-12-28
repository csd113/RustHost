# Image and video together

Run [Media Workshop's manifest](../media-workshop/app/app.toml) directly from a folder. Both operations run through one RustHost instance. Each has its own progress, cancel button and result.

1. [Build the shared guest](../README.md#build-a-media-folder) with `MODE=combined`. The application ID is `media-workshop`.
2. [Prepare a fresh host](../README.md#prepare-a-clean-host) and [install both native plugins](../README.md#install-a-native-plugin) separately. Both use the `^0.1` range. Image is required. Transcode is optional for an image-only gallery.
3. [Approve the unpacked site](../README.md#approve-an-unpacked-site) with both `rusthost-image.convert` and `rusthost-transcode.video` for this trial. Start it and create an account.
4. [Make the samples](../README.md#make-sample-files). Start the MP4, then drop the PNG while the video runs. For a longer overlap, use a larger synthetic PNG and select **Lossy WebP**. Check that the correct preview and download appear beneath each control. Try cancelling just one while the other completes.

If Transcode is absent or declined, Image, history and earlier downloads still work. Restore Transcode and review permissions to grant video. If Image is disabled, the whole site returns 503 until restored. [Progress and privacy](../README.md#progress-and-privacy) explains how files stay private and how to handle errors. To install the same app on a clean host, [make the portable package](../media-workshop/README.md).

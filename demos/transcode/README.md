# Video to WebM

Make a playable WebM in the browser. The [manifest](app.toml) for `video-demo` requests only `rusthost-transcode.video` from Transcode `^0.1`. Image is unnecessary.

1. [Build the shared guest](../README.md#build-a-media-folder) with `MODE=transcode`.
2. [Prepare a fresh host](../README.md#prepare-a-clean-host), [install and enable Transcode](../README.md#install-a-native-plugin) with `ID=rusthost-transcode`, then [approve the unpacked site](../README.md#approve-an-unpacked-site) before starting. Check the single operation and plugin state if approval fails.
3. Sign in and drop the [test MP4](../README.md#make-sample-files) on **Drag video here**. Try **Choose video → Convert to WebM** too. Watch the measured encoding progress, play to the end, seek in both directions and choose **Download WebM**.
4. The test clip should show 640 × 360, VP9, four seconds and **No audio**. A supported source with a soundtrack produces Opus audio. Try dropping the downloaded WebM back onto the page.

The page accepts MP4 and WebM up to 128 MiB. The plugin checks tracks, timestamps, dimensions and duration. Some browser recordings have unsupported timing. Try the fixed-rate sample if a recording fails. The operator's **Job timeout** limits execution time, separately from **Media duration**. Try **Cancel** on a running job. [Progress and privacy](../README.md#progress-and-privacy) covers failures, private inputs and account-only playback.

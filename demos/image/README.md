# Image to WebP

Turn a JPEG or PNG into a private WebP. The [manifest](app.toml) for `image-demo` requests only `rusthost-image.convert` from Image `^0.1`. Transcode is unnecessary.

1. [Build the shared guest](../README.md#build-a-media-folder) with `MODE=image`. Check the ID and the single operation.
2. [Prepare a fresh host](../README.md#prepare-a-clean-host), [install and enable Image](../README.md#install-a-native-plugin) with `ID=rusthost-image`, then [approve the unpacked site](../README.md#approve-an-unpacked-site) before starting. If approval fails, check Image's version and state.
3. Create a disposable account. [Make a test PNG](../README.md#make-sample-files) and drop it on **Drag image here**. Also try **Choose image → Convert to WebP**.
4. The default is lossless. Expect a preview at the original dimensions, input and output sizes, and **Download WebP**. The optional lossy choice uses quality 85. Neither option requests EXIF retention.

The page accepts one file up to 64 MiB. Image can impose lower limits or reject malformed bytes. Try **Cancel** during a larger job. [Progress and privacy](../README.md#progress-and-privacy) explains recovery, private original uploads and owner-only results.

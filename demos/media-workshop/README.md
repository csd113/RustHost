# Media Workshop

Convert images and video, compare input and output sizes and return to a private gallery. Each account sees its own conversions. The [combined demo](../combined/README.md) runs the same application from a folder. These instructions install a compiled, portable `.rha`.

| Dependency | Operation | Effect if missing |
| --- | --- | --- |
| Image `^0.1`, required | `rusthost-image.convert` | Blocks installation. If disabled later, the whole application, including public files, returns 503. |
| Transcode `^0.1`, optional | `rusthost-transcode.video` | New video conversions are unavailable. Image, history and existing downloads keep working. |

## Build the package

Developers start with [Build a media folder](../README.md#build-a-media-folder), using `MODE=combined`. The component implements the [standard app-with-tasks interface](../../wit/app.wit). Check that the [manifest](app/app.toml) names `media-workshop` and requests only the two operations above.

```sh
"$engine" --data-dir "$DEMO/tools" package build "$DEMO/app" --out "$DEMO/dist"
archive="$DEMO/dist/media-workshop-0.1.0.rha"
"$engine" --data-dir "$DEMO/tools" package inspect "$archive"
"$engine" --data-dir "$DEMO/tools" package validate "$archive"
shasum -a 256 "$archive"
unzip -Z1 "$archive"
```

The archive contains the manifest, compiled handler, three public files, SQLite baseline, settings schema and `package.sums`. Repeat the build to a different output folder to compare the bytes. Give the operator the archive and a way to verify its origin. The archive SHA-256 covers the entire ZIP. The package digest shown at review identifies the contents.

## Install in the browser

The operator needs a RustHost engine for this computer, the finished `.rha` and separate compatible `.rhp` files for this platform. The operator needs no compiler, checkout, media tool or application server.

1. [Prepare a clean host](../README.md#prepare-a-clean-host) with an empty site. Leave the package outside `data/site/`. Start the engine in that directory.

   ```sh
   "$engine" --data-dir data --headless
   ```

2. Sign in to [administration](http://127.0.0.1:31156/). The initial loopback username and password are both `admin`. Change them before further use. An empty site may show **No content available** while administration works.
3. Under **Application packages**, drop the archive or choose it. Verify its digest, ID, database migration, sessions, files, tasks and dependencies. A missing Image blocks approval. Choose **Not now** to leave the package waiting.
4. Follow the [native package checks](../README.md#install-a-native-plugin). Under **Plugins → Install from a file**, choose each verified local `.rhp`. Review permissions. For a trusted unsigned development build, confirm the unsigned warning in this disposable instance, clear **Enable new plugins after installation**, install and turn on the switch separately.
5. Select **Review package** or choose the archive again if the review expired. Grant Transcode for video and choose **Approve and install**. Adding a plugin later never grants the application access by itself. Use **Review permissions** to grant the operation.
6. Open [Media Workshop](http://127.0.0.1:31155/), create a synthetic account and try the [sample files](../README.md#make-sample-files). Start the video first, then the image. Play and seek the WebM, inspect the WebP and download each result. Sign out, sign back in and look under **Previous conversions**. A different account should see none of them.

For a command-line installation, [install the native plugins](../README.md#install-a-native-plugin) first. Instead of uploading the application, run the following from the host directory with `archive` set to its absolute path on this computer. Add `--without rusthost-transcode` to the install command if you are declining video.

```sh
"$engine" --data-dir data app install "$archive"
"$engine" --data-dir data app status
```

## Settings, jobs and recovery

- Under **Application settings and limits**, turn off **Allow new accounts** once your accounts exist. This [setting](app/schemas/settings.json) survives restart and package updates.
- Under **Plugins**, expand either plugin and open **Settings and limits**. Image's width setting can reject a small file even when its byte count fits. Transcode's **Limits → Job timeout** applies to the next job. Restore settings after testing. Use [Cancel or Refresh status](../README.md#progress-and-privacy) without resubmitting.
- Disabling a plugin shows the affected application and operation. Cancel to leave things as they are. To recover, enable the compatible plugin and check the site status. Review permissions if the grant was missing, and reload the application if requested. Administration remains on its separate port.
- For an update, choose **Update** and a newer package with the same application ID. Review changed requirements and the private data summary before approving. The filename cannot change the ID. Confirm your account, gallery, downloads and settings afterward. See [package operation and recovery](../../docs/operations.md#packages).

## What stays private

The [guest](src/workshop/) uses RustHost's session, password, database, file and job APIs. The [application tables](app/migrations/0001_init.sql) link accounts to uploads, work and saved output. Each read checks ownership, including byte-range playback. A completion task records the result even if the browser leaves. Periodic cleanup reconciles unfinished submissions. A cancelled or failed job has no partial download.

Keep `data/app-data/media-workshop/`, `data/plugins/` and `data/runtime/` private. The app keeps names, sizes, metadata, outcomes and successful files after the host retires a job. It releases original uploads after processing. Results count toward the file budget. This demo has no per-item deletion control. Use disposable data and avoid personal files.

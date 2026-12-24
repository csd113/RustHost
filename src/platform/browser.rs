//! Opening URLs in the operating system default browser.

/// Open `url` in the system default browser.
pub fn open_browser(url: &str) {
    let result = {
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open").arg(url).spawn()
        }
        // `explorer.exe <url>` is unreliable — on some Windows configurations it
        // opens File Explorer instead of the default browser.  `cmd /c start`
        // delegates to the Windows shell association table, which always picks the
        // correct handler.  The empty-string third argument is required to prevent
        // `start` from treating the URL (which may contain special chars) as the
        // window title.
        #[cfg(target_os = "windows")]
        {
            std::process::Command::new("cmd")
                .args(["/c", "start", "", url])
                .spawn()
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            std::process::Command::new("xdg-open").arg(url).spawn()
        }
    };

    match result {
        Ok(mut child) => {
            // Reap the short-lived launcher so Unix does not accumulate a
            // zombie; the browser process itself outlives it.
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
        Err(e) => log::warn!("Could not open browser at {url}: {e}"),
    }
}

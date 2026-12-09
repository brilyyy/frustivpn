//! Native prompts: osascript on macOS, zenity (or kdialog) elsewhere.

use std::process::Command;

/// Asks for a line of text. `None` when the user cancels or no dialog tool exists.
pub fn prompt(text: &str, hidden: bool) -> Option<String> {
    let out = if cfg!(target_os = "macos") {
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!(
            "text returned of (display dialog \"{}\" default answer \"\" {}with title \"frustivpn\")",
            esc(text),
            if hidden { "with hidden answer " } else { "" }
        );
        Command::new("osascript")
            .args(["-e", &script])
            .output()
            .ok()?
    } else {
        let mut z = Command::new("zenity");
        z.args(["--entry", "--title=frustivpn", "--text", text]);
        if hidden {
            z.arg("--hide-text");
        }
        match z.output() {
            Ok(o) => o,
            Err(_) => Command::new("kdialog")
                .arg(if hidden { "--password" } else { "--inputbox" })
                .arg(text)
                .output()
                .ok()?,
        }
    };
    out.status.success().then(|| {
        String::from_utf8_lossy(&out.stdout)
            .trim_end_matches('\n')
            .to_owned()
    })
}

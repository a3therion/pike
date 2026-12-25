//! `pike up` and `pike down`: run a tunnel command in the background, starting at
//! login. systemd or launchd supervises the ordinary command; there is no daemon.
use anyhow::{bail, ensure, Context, Result};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// Proxy and CA settings a service manager would not inherit from the shell.
const ENVIRONMENT: [&str; 10] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];
const MACOS: bool = cfg!(target_os = "macos");

struct Service {
    name: String,
    /// Program and arguments, all absolute.
    command: Vec<String>,
    directory: String,
    environment: Vec<(String, String)>,
    log: String,
}

fn check_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 63
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "service names use up to 63 letters, digits and hyphens"
    );
    Ok(())
}

/// systemd's quoting: `%` starts a specifier, and `$` a variable in ExecStart.
fn systemd_quote(value: &str, command: bool) -> String {
    let value = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    let value = if command {
        value.replace('$', "$$")
    } else {
        value
    };
    format!("\"{value}\"")
}

fn systemd_unit(service: &Service) -> String {
    let command: Vec<_> = service
        .command
        .iter()
        .map(|part| systemd_quote(part, true))
        .collect();
    let environment: Vec<_> = service
        .environment
        .iter()
        .map(|(key, value)| systemd_quote(&format!("{key}={value}"), false))
        .collect();
    format!(
        "[Unit]\nDescription=Pike tunnel {}\nStartLimitIntervalSec=0\n\n[Service]\nWorkingDirectory={}\nEnvironment={}\nExecStart={}\nRestart=always\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n",
        service.name,
        service.directory.replace('%', "%%"),
        environment.join(" "),
        command.join(" "),
    )
}

fn xml(value: &str) -> String {
    let value = value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!("<string>{value}</string>")
}

fn launchd_plist(service: &Service) -> String {
    let command: String = service.command.iter().map(|part| xml(part)).collect();
    let environment: Vec<_> = service
        .environment
        .iter()
        .map(|(key, value)| format!("<key>{key}</key>{}", xml(value)))
        .collect();
    let environment = environment.concat();
    let log = xml(&service.log);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key>{}\n<key>ProgramArguments</key><array>{command}</array>\n<key>WorkingDirectory</key>{}\n<key>EnvironmentVariables</key><dict>{environment}</dict>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n<key>StandardOutPath</key>{log}\n<key>StandardErrorPath</key>{log}\n</dict></plist>\n",
        xml(&label(&service.name)),
        xml(&service.directory),
    )
}

fn label(name: &str) -> String {
    if MACOS {
        format!("life.pike.{name}")
    } else {
        format!("pike-{name}.service")
    }
}

fn units() -> Result<PathBuf> {
    if MACOS {
        Ok(dirs::home_dir()
            .context("no home directory")?
            .join("Library/LaunchAgents"))
    } else if cfg!(target_os = "linux") {
        Ok(dirs::config_dir()
            .context("no config directory")?
            .join("systemd/user"))
    } else {
        bail!("background tunnels need systemd (Linux) or launchd (macOS)")
    }
}

fn unit_path(name: &str) -> Result<PathBuf> {
    let file = label(name);
    Ok(units()?.join(if MACOS { format!("{file}.plist") } else { file }))
}

fn manager(args: &[&str]) -> Result<String> {
    let mut command = if MACOS {
        Command::new("launchctl")
    } else {
        let mut command = Command::new("systemctl");
        command.arg("--user");
        command
    };
    let output = command
        .args(args)
        .output()
        .context("cannot run the service manager")?;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_owned();
    if !output.status.success() {
        bail!("{} {}", text(&output.stdout), text(&output.stderr));
    }
    Ok(text(&output.stdout))
}

fn launchd_domain() -> Result<String> {
    let output = Command::new("id").arg("-u").output()?;
    Ok(format!(
        "gui/{}",
        String::from_utf8_lossy(&output.stdout).trim()
    ))
}

/// Install or replace a service. `arguments` is an already validated tunnel command.
pub fn up(name: &str, config: &Path, arguments: &[String]) -> Result<()> {
    check_name(name)?;
    let path = unit_path(name)?;
    let text = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .context("paths must be valid UTF-8")
    };
    let config = std::path::absolute(config)?;
    let logs = config.parent().unwrap_or(Path::new("/")).join("logs");
    let mut command = vec![
        text(&std::env::current_exe()?)?,
        "--config".into(),
        text(&config)?,
    ];
    command.extend_from_slice(arguments);
    let service = Service {
        name: name.into(),
        command,
        directory: text(&std::env::current_dir()?)?,
        environment: ENVIRONMENT
            .iter()
            .filter_map(|key| Some(((*key).to_owned(), std::env::var(key).ok()?)))
            .collect(),
        log: text(&logs.join(format!("{name}.log")))?,
    };
    ensure!(
        !service
            .command
            .iter()
            .chain([&service.directory])
            .chain(service.environment.iter().map(|(_, value)| value))
            .any(|value| value.contains(['\n', '\r', '\0'])),
        "service settings cannot contain line breaks"
    );
    std::fs::create_dir_all(units()?)?;
    let unit = if MACOS {
        crate::network::keys::private_dir(&logs)?;
        launchd_plist(&service)
    } else {
        systemd_unit(&service)
    };
    // Owner-only: a proxy URL in the environment may carry a password.
    let _ = std::fs::remove_file(&path);
    crate::network::keys::create_private(&path, &unit)?;
    if MACOS {
        let domain = launchd_domain()?;
        let _ = manager(&["bootout", &format!("{domain}/{}", label(name))]);
        manager(&["bootstrap", &domain, &text(&path)?])?;
        println!("Started {name}. Logs: {}", service.log);
    } else {
        manager(&["daemon-reload"])?;
        manager(&["enable", &label(name)])?;
        manager(&["restart", &label(name)])?;
        println!(
            "Started {name}. Logs: journalctl --user -u {} -f",
            label(name)
        );
        println!("It starts when you log in. To keep it running while logged out: loginctl enable-linger");
    }
    println!("Stop and remove it: pike down {name}");
    Ok(())
}

pub fn down(name: &str) -> Result<()> {
    check_name(name)?;
    let path = unit_path(name)?;
    ensure!(
        path.exists(),
        "no background tunnel named {name}; see pike services"
    );
    if MACOS {
        // Already stopped is fine; the file decides whether it exists.
        let _ = manager(&["bootout", &format!("{}/{}", launchd_domain()?, label(name))]);
        std::fs::remove_file(&path)?;
    } else {
        manager(&["disable", "--now", &label(name)])?;
        std::fs::remove_file(&path)?;
        manager(&["daemon-reload"])?;
    }
    println!("Stopped and removed {name}.");
    Ok(())
}

pub fn list() -> Result<()> {
    let (prefix, suffix) = if MACOS {
        ("life.pike.", ".plist")
    } else {
        ("pike-", ".service")
    };
    let mut names: Vec<String> = std::fs::read_dir(units()?)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let file = entry.ok()?.file_name().into_string().ok()?;
            Some(file.strip_prefix(prefix)?.strip_suffix(suffix)?.to_owned())
        })
        .collect();
    names.sort();
    if names.is_empty() {
        println!("No background tunnels. Start one with: pike up http 3000 --subdomain my-app");
    }
    for name in names {
        let running = if MACOS {
            manager(&["print", &format!("{}/{}", launchd_domain()?, label(&name))])
                .is_ok_and(|state| state.contains("state = running"))
        } else {
            manager(&["is-active", &label(&name)]).is_ok()
        };
        println!("{name}\t{}", if running { "running" } else { "stopped" });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> Service {
        Service {
            name: "app".into(),
            command: [
                "/opt/my pike/pike",
                "http",
                "3000",
                "--subdomain",
                "a$b%c\"d\\e&",
            ]
            .map(str::to_owned)
            .to_vec(),
            directory: "/home/me".into(),
            environment: vec![("HTTPS_PROXY".into(), "http://u:p%40$@proxy:3128".into())],
            log: "/home/me/.pike/logs/app.log".into(),
        }
    }

    #[test]
    fn systemd_unit_escapes_arguments_and_environment() {
        let unit = systemd_unit(&service());
        assert!(unit.contains(
            r#"ExecStart="/opt/my pike/pike" "http" "3000" "--subdomain" "a$$b%%c\"d\\e&""#
        ));
        assert!(unit.contains(r#"Environment="HTTPS_PROXY=http://u:p%%40$@proxy:3128""#));
    }

    #[test]
    fn launchd_plist_escapes_xml() {
        let plist = launchd_plist(&service());
        assert!(plist.contains("<string>a$b%c\"d\\e&amp;</string>"));
        assert!(plist.contains("<key>HTTPS_PROXY</key><string>http://u:p%40$@proxy:3128</string>"));
    }

    #[test]
    fn names_cannot_escape_the_unit_directory() {
        for bad in ["", "../x", "a/b", "a b", "a.b"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        assert!(check_name("my-app-2").is_ok());
    }
}

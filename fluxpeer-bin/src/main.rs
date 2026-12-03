//! The unified `fluxpeer` binary (wg-style): one executable with subcommands for
//! every open-source role — coordination/control plane, relay, mesh node, and
//! management — so a self-host deploys ONE binary. Each subcommand dispatches to
//! the role's library (`fluxpeer_{control_server,relay_server,node,cli}`); the
//! standalone `control-server` / `relay-server` / `fp-node` / `fp` bins remain as
//! thin wrappers over the same libs.

mod uninstall;
mod update;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(name = "fluxpeer", version, about = "fluxpeer — self-hosted mesh VPN, one binary")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the coordination/control-server (env: FLUXPEER_CONTROL_ADDR, DATABASE_URL).
    Control,
    /// Run a relay-server (env: FLUXPEER_RELAY_ADDR + optional _STUN/_ANYTLS/_BOND/_NODE_ID).
    Relay {
        #[command(subcommand)]
        cmd: Option<RelayCmd>,
    },
    /// Run or key a mesh node.
    Node {
        #[command(subcommand)]
        cmd: NodeCmd,
    },
    /// Manage networks / devices / invites / relays (the `fp` CLI; pass its args here).
    Ctl {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run the daemon: bring up EVERY network this device has joined + a local
    /// control API (127.0.0.1) the desktop GUI drives (status/join/connect).
    Up {
        /// Config directory (default: /etc/fluxpeer).
        #[arg(long)]
        config_dir: Option<String>,
        /// Control-API bind address (default: 127.0.0.1:41999).
        #[arg(long)]
        addr: Option<String>,
    },
    /// List the networks this device has joined (from the config dir) + up/down.
    Networks {
        #[arg(long)]
        config_dir: Option<String>,
    },
    /// Route this device's internet traffic through an EXIT PEER (full-tunnel).
    /// `auto` picks an approved exit in pubkey order with an endpoint or relay
    /// path; `off` returns to split-tunnel (the default); a 64-char hex
    /// pubkey pins that exit (must exist and be an approved exit).
    UseExit {
        /// `auto`, `off`, or a peer pubkey (64 hex chars).
        mode: String,
        /// Apply to one interface only (default: every joined network).
        #[arg(long)]
        iface: Option<String>,
        /// Config directory (default: /etc/fluxpeer).
        #[arg(long)]
        config_dir: Option<String>,
    },
    /// Keep internet traffic blocked if a full-tunnel exit fails (Linux only).
    KillSwitch {
        #[arg(value_parser = ["on", "off"])]
        mode: String,
        #[arg(long)]
        iface: Option<String>,
        #[arg(long)]
        config_dir: Option<String>,
    },
    /// Show live status of a running node (fluxpeer's `wg show`): per-peer
    /// transport, endpoint, latest handshake, transfer (rx/tx), rtt.
    #[command(visible_alias = "status")]
    Show {
        /// Interface name (e.g. fp0); omit to auto-detect the running node.
        iface: Option<String>,
        /// Emit raw JSON instead of the human-readable table.
        #[arg(long)]
        json: bool,
    },
    /// Join a mesh from an invite token (`fp://join/…` from admin-lite): keygen +
    /// enroll + write config + bring the tunnel up. One command to onboard a node.
    Join {
        /// The `fp://join/<base64>` token (or bare base64) from the admin UI.
        token: String,
        /// Device label shown in the admin UI (default: this host's name).
        #[arg(long)]
        name: Option<String>,
        /// Where to write the node config (default: /etc/fluxpeer/node.json).
        #[arg(long)]
        out: Option<String>,
        /// Write the config but don't bring the tunnel up.
        #[arg(long)]
        no_run: bool,
    },
    /// Check for updates or self-update the `fluxpeer` binary from GitHub Releases.
    Update {
        /// Only check whether a newer version is available without installing.
        #[arg(long)]
        check: bool,
        /// Release channel (`beta` or `stable`; defaults to current binary's channel).
        #[arg(long)]
        channel: Option<String>,
        /// Reinstall even if already on the latest version.
        #[arg(long)]
        force: bool,
        /// Override release manifest URL (default: GitHub meta/releases.json).
        #[arg(long)]
        manifest_url: Option<String>,
    },
    /// Stop any managed service and uninstall the `fluxpeer` binary.
    Uninstall {
        /// Also remove config directory (/etc/fluxpeer) and local cache.
        #[arg(long)]
        purge: bool,
        /// Show what would be removed without making changes.
        #[arg(long)]
        dry_run: bool,
        /// Config directory to remove when `--purge` is set (default: /etc/fluxpeer).
        #[arg(long)]
        config_dir: Option<String>,
    },
    /// Hidden firewall backend self-test hook for task/e2e validation.
    #[command(hide = true)]
    FwSelftest {
        #[command(subcommand)]
        cmd: FwSelftestCmd,
    },
    /// Hidden DNS backend self-test hook for task/e2e validation.
    #[command(hide = true)]
    DnsSelftest {
        #[command(subcommand)]
        cmd: DnsSelftestCmd,
    },
}

#[derive(Subcommand)]
enum RelayCmd {
    /// Print the relay's hex public key, creating its persisted identity if absent.
    PublicKey {
        /// Override FLUXPEER_RELAY_KEY_FILE and the default state directory.
        #[arg(long)]
        key_file: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
enum NodeCmd {
    /// Manage one enrolled membership without administrator credentials.
    Member {
        #[arg(value_parser = ["join", "status", "up", "down", "leave"])] action: String,
        #[arg(long)] iface: Option<String>,
        #[arg(long)] token: Option<String>,
        #[arg(long)] name: Option<String>,
        #[arg(long)] config_dir: Option<String>,
    },
    /// Register a pending route using this membership's device token.
    Advertise {
        prefix: String,
        #[arg(long)] iface: String,
        #[arg(long)] config_dir: Option<String>,
    },
    /// Withdraw a pending route (approved routes require administrator removal).
    Unadvertise {
        prefix: String,
        #[arg(long)] iface: String,
        #[arg(long)] config_dir: Option<String>,
    },
    /// Fetch this membership's authoritative route approval state.
    Routes {
        #[arg(long)] iface: String,
        #[arg(long)] config_dir: Option<String>,
    },
    /// Bring up the tunnels from a config file (needs root for the TUN device).
    Run { config: String },
    /// Print a fresh hex keypair.
    Keygen,
    /// Set exit-node mode in all configs under a config directory.
    SetExit {
        state: ExitState,
        #[arg(long)]
        config_dir: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ExitState {
    On,
    Off,
    Follow,
    Veto,
}

impl ExitState {
    fn enabled(self) -> bool {
        matches!(self, Self::On)
    }
}

#[derive(Subcommand)]
enum FwSelftestCmd {
    Detect,
    Up {
        #[arg(long)]
        phys: String,
        #[arg(long)]
        tun: String,
        #[arg(long)]
        overlay_cidr: String,
    },
    Down {
        #[arg(long)]
        phys: String,
        #[arg(long)]
        tun: String,
    },
    Killswitch {
        #[command(subcommand)]
        cmd: KillswitchCmd,
    },
}

#[derive(Subcommand)]
enum KillswitchCmd {
    On {
        #[arg(long)]
        phys: String,
        #[arg(long)]
        tun: String,
    },
    Off {
        #[arg(long)]
        phys: String,
        #[arg(long)]
        tun: String,
    },
}

#[derive(Subcommand)]
enum DnsSelftestCmd {
    Detect,
    Set { dns: String },
    Clear,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // ANSI colour only when stderr is a real terminal — when the daemon redirects a
    // node's stderr to `<iface>.log`, the file (and the GUI diagnostics tail) stays
    // free of `\x1b[..m` escape noise.
    use std::io::IsTerminal;
    tracing_subscriber::fmt()
        .with_ansi(std::io::stderr().is_terminal())
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    match Cli::parse().cmd {
        Cmd::Control => fluxpeer_control_server::serve_from_env()
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?,
        Cmd::Relay { cmd: Some(RelayCmd::PublicKey { key_file }) } => {
            let path = fluxpeer_relay_server::auth::identity_path(key_file);
            let key = tokio::task::spawn_blocking(move || fluxpeer_relay_server::auth::load_identity(&path)).await??;
            let public = fluxpeer_relay_server::auth::ServerAuth::new(key).public_key();
            use std::io::Write;
            let mut output = std::io::stdout().lock();
            for byte in public { write!(output, "{byte:02x}")?; }
            writeln!(output)?;
        }
        Cmd::Relay { cmd: None } => fluxpeer_relay_server::serve_from_env()
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?,
        Cmd::Node { cmd } => match cmd {
            NodeCmd::Member { action, iface, token, name, config_dir } => {
                let result = fluxpeer_node::membership::command(
                    &config_dir.unwrap_or_else(fluxpeer_node::config_dir), &action,
                    iface.as_deref(), token.as_deref(), name).await?;
                println!("{result}");
            }
            NodeCmd::Advertise { prefix, iface, config_dir } => {
                let result = fluxpeer_node::member_routes::advertise(&config_dir.unwrap_or_else(fluxpeer_node::config_dir), &iface, &prefix).await?;
                println!("{result}");
            }
            NodeCmd::Unadvertise { prefix, iface, config_dir } => {
                let result = fluxpeer_node::member_routes::unadvertise(&config_dir.unwrap_or_else(fluxpeer_node::config_dir), &iface, &prefix).await?;
                println!("{result}");
            }
            NodeCmd::Routes { iface, config_dir } => {
                let result = fluxpeer_node::member_routes::list(&config_dir.unwrap_or_else(fluxpeer_node::config_dir), &iface).await?;
                println!("{result}");
            }
            NodeCmd::Run { config } => fluxpeer_node::run(&config).await?,
            NodeCmd::Keygen => fluxpeer_node::keygen()?,
            NodeCmd::SetExit { state, config_dir } => {
                let updated = if matches!(state, ExitState::Veto) {
                    fluxpeer_node::veto_exit(&config_dir)?
                } else {
                    fluxpeer_node::set_exit(&config_dir, state.enabled())?
                };
                println!(
                    "exit_node={} updated {updated} config(s)",
                    match state { ExitState::On => "on", ExitState::Veto => "veto", _ => "follow" }
                );
            }
        },
        Cmd::Ctl { args } => {
            let cli = fluxpeer_cli::Cli::parse_from(std::iter::once("fluxpeer-ctl".to_string()).chain(args));
            fluxpeer_cli::run(cli).await?;
        }
        Cmd::Join {
            token,
            name,
            out,
            no_run,
        } => fluxpeer_node::join(&token, name, out, no_run).await?,
        Cmd::Show { iface, json } => {
            fluxpeer_node::show(iface, json).await?;
            if !json {
                update::maybe_print_update_hint().await;
            }
        }
        Cmd::Up { config_dir, addr } => {
            fluxpeer_node::daemon(config_dir.unwrap_or_else(fluxpeer_node::config_dir), addr).await?
        }
        Cmd::Networks { config_dir } => {
            fluxpeer_node::list_networks(&config_dir.unwrap_or_else(fluxpeer_node::config_dir))?;
            update::maybe_print_update_hint().await;
        }
        Cmd::Update {
            check,
            channel,
            force,
            manifest_url,
        } => update::run_update(check, channel, force, manifest_url).await?,
        Cmd::Uninstall {
            purge,
            dry_run,
            config_dir,
        } => uninstall::run_uninstall(purge, dry_run, config_dir)?,
        Cmd::UseExit {
            mode,
            iface,
            config_dir,
        } => {
            let dir = config_dir.unwrap_or_else(fluxpeer_node::config_dir);
            let updated = fluxpeer_node::set_use_exit(&dir, iface.as_deref(), &mode)?;
            println!("use_exit={mode} updated {updated} config(s); restart the tunnel to apply");
        }
        Cmd::KillSwitch { mode, iface, config_dir } => {
            let dir = config_dir.unwrap_or_else(fluxpeer_node::config_dir);
            let updated = fluxpeer_node::set_kill_switch(&dir, iface.as_deref(), mode == "on")?;
            println!("kill_switch={mode} updated {updated} config(s); restart the tunnel to apply (use-exit must be enabled)");
        }
        Cmd::FwSelftest { cmd } => match cmd {
            FwSelftestCmd::Detect => fluxpeer_node::fw_selftest("detect", "", "", "")?,
            FwSelftestCmd::Up { phys, tun, overlay_cidr } => fluxpeer_node::fw_selftest("up", &phys, &tun, &overlay_cidr)?,
            FwSelftestCmd::Down { phys, tun } => fluxpeer_node::fw_selftest("down", &phys, &tun, "")?,
            FwSelftestCmd::Killswitch { cmd } => match cmd {
                KillswitchCmd::On { phys, tun } => fluxpeer_node::fw_selftest("killswitch-on", &phys, &tun, "")?,
                KillswitchCmd::Off { phys, tun } => fluxpeer_node::fw_selftest("killswitch-off", &phys, &tun, "")?,
            },
        },
        Cmd::DnsSelftest { cmd } => match cmd {
            DnsSelftestCmd::Detect => fluxpeer_node::dns_selftest("detect", None)?,
            DnsSelftestCmd::Set { dns } => fluxpeer_node::dns_selftest("set", Some(&dns))?,
            DnsSelftestCmd::Clear => fluxpeer_node::dns_selftest("clear", None)?,
        },
    }
    Ok(())
}

use clap::{Parser, Subcommand};
use yuan_xmpp_client::{gui, state::ClientVault, tui};

#[derive(Debug, Parser)]
#[command(
    name = "yuan-xmpp-client",
    version,
    about = "Pure-Rust Zero-Trust XMPP Client (3-pane ratatui TUI, localhost Desktop Web GUI, and CLI)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Launch interactive 3-pane ratatui terminal UI
    Tui,
    /// Launch embedded localhost Desktop Web GUI (zero external CDN)
    Gui {
        #[arg(long, default_value = "127.0.0.1:8088")]
        bind: String,
    },
    /// Show client build and zero-trust capabilities as JSON
    Info,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Tui => {
            tui::run_interactive_tui(ClientVault::demo_enterprise_state())?;
        }
        Commands::Gui { bind } => {
            gui::run_gui_server(&bind, ClientVault::demo_enterprise_state()).await?;
        }
        Commands::Info => {
            let info = serde_json::json!({
                "name": "yuan-xmpp-client",
                "version": env!("CARGO_PKG_VERSION"),
                "pure_rust": true,
                "openssl_dependency": false,
                "zero_trust_stack": ["hufu", "daguanjiu", "heichiyuan"],
                "modes": ["tui", "gui", "cli"]
            });
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
    }
    Ok(())
}

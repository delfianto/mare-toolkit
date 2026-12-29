use std::process::ExitCode;

fn print_help() {
    println!(
        "\
mare {} (spec {} {})

CLI for linting, converting, and packing MARE character cards.

Usage:
  mare --version
  mare --help

Commands (planned):
  lint     Validate and lint a .mare.json or .avif card
  pack     Embed canonical JSON and assets into a single .avif card
  unpack   Extract JSON and assets from a .avif card
  convert  Convert between TavernCard V1/V2/V3 and MARE",
        env!("CARGO_PKG_VERSION"),
        mare_core::SPEC_NAME,
        mare_core::SPEC_VERSION,
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h" | "--help") => {
            print_help();
            ExitCode::SUCCESS
        }
        Some("-V" | "--version") => {
            println!(
                "mare {} (spec {} {})",
                env!("CARGO_PKG_VERSION"),
                mare_core::SPEC_NAME,
                mare_core::SPEC_VERSION,
            );
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("error: unknown argument '{other}'\nRun 'mare --help' for usage.");
            ExitCode::FAILURE
        }
    }
}

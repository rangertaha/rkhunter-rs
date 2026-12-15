use std::io::{self, IsTerminal};

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let tty = io::stdout().is_terminal();
    let code = rkhunter_rs::cli::run(&argv, &mut io::stdout().lock(), &mut io::stderr(), tty);
    std::process::exit(code);
}

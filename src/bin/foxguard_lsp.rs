//! Standalone entry point for the foxguard language server. `foxguard lsp`
//! runs the same server; this binary exists for editors that want a single
//! executable name.

fn main() {
    std::process::exit(foxguard::lsp::run_stdio());
}

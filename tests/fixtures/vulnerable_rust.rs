use std::process::Command;
fn vulnerable(input: &str) {
    Command::new("sh").arg("-c").arg(input);
}

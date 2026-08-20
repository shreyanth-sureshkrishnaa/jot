use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

const ENV_STATE_VAR: &str = "JOT_ACTIVE_STATE";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return ExitCode::FAILURE;
    }

    match args[1].as_str() {
        "start" => {
            if args.len() < 3 {
                eprintln!("Error: Specify a session topic. Example: jot start \"Port Scan\"");
                return ExitCode::FAILURE;
            }
            let topic = args[2..].join(" ");
            if let Err(e) = start_session(&topic) {
                eprintln!("Error starting session: {}", e);
                return ExitCode::FAILURE;
            }
        }
        "note" => {
            if args.len() < 3 {
                eprintln!("Error: Provide note content. Example: jot note \"Vulnerability found\"");
                return ExitCode::FAILURE;
            }
            let content = args[2..].join(" ");
            if let Err(e) = log_entry("note", &content, "0") {
                eprintln!("Error saving note: {}", e);
                return ExitCode::FAILURE;
            }
        }
        "record-cmd" => {
            if args.len() < 4 {
                return ExitCode::FAILURE;
            }
            let cmd = &args[2];
            let code = &args[3];
            if let Err(e) = log_entry("command", cmd, code) {
                eprintln!("Error recording command: {}", e);
                return ExitCode::FAILURE;
            }
        }
        "stop" => {
            if let Err(e) = stop_session() {
                eprintln!("Error stopping session: {}", e);
                return ExitCode::FAILURE;
            }
        }
        _ => {
            print_usage();
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}

fn print_usage() {
    println!("Jot: High-Performance Terminal Session Journaler");
    println!("Usage:");
    println!("  jot start <topic>  - Launch an annotated recording session");
    println!("  jot note <message> - Add a text annotation to the active log");
    println!("  jot stop           - Terminate session and generate Markdown report");
}

fn get_timestamp() -> String {
    let now = SystemTime::now();
    if let Ok(duration) = now.duration_since(UNIX_EPOCH) {
        let secs = duration.as_secs();
        let hour = (secs % 86400) / 3600;
        let min = (secs % 3600) / 60;
        let sec = secs % 60;
        return format!("{:02}:{:02}:{:02}", hour, min, sec);
    }
    "00:00:00".to_string()
}

fn get_date() -> String {
    let now = SystemTime::now();
    if let Ok(duration) = now.duration_since(UNIX_EPOCH) {
        let days_since_epoch = duration.as_secs() / 86400;
        return format!("Epoch Day {}", days_since_epoch);
    }
    "Unknown Date".to_string()
}

fn start_session(topic: &str) -> io::Result<()> {
    let current_shell = env::var("SHELL").unwrap_or_else(|_| "/bin/bash".to_string());
    let timestamp_id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut state_dir = env::temp_dir();
    state_dir.push(format!("jot_{}", timestamp_id));
    fs::create_dir_all(&state_dir)?;

    let log_file_path = state_dir.join("session.log");
    let terminal_out_path = state_dir.join("terminal.out");

    let mut log_file = File::create(&log_file_path)?;
    writeln!(
        log_file,
        "META|{}|{}|{}|{}",
        timestamp_id,
        topic,
        current_shell,
        get_timestamp()
    )?;

    let rc_file_path = state_dir.join("shell_rc");
    let mut rc = File::create(&rc_file_path)?;

    if current_shell.contains("zsh") {
        writeln!(rc, "[[ -f ~/.zshrc ]] && source ~/.zshrc")?;
    } else if current_shell.contains("bash") {
        writeln!(rc, "[[ -f ~/.bashrc ]] && source ~/.bashrc")?;
    }

    writeln!(rc, "export JOT_LOG_FILE=\"{}\"", log_file_path.display())?;
    writeln!(rc, "export {}=\"{}\"", ENV_STATE_VAR, state_dir.display())?;
    writeln!(rc, "note() {{ {} note \"$*\"; }}", env::current_exe()?.display())?;

    if current_shell.contains("zsh") {
        writeln!(rc, "_jot_preexec() {{ JOT_CMD=\"$1\"; }}")?;
        writeln!(rc, "_jot_precmd() {{ local code=$?; if [ -n \"$JOT_CMD\" ] && [ \"$JOT_CMD\" != \"exit\" ]; then {} record-cmd \"$JOT_CMD\" \"$code\"; fi; JOT_CMD=\"\"; }}", env::current_exe()?.display())?;
        writeln!(rc, "autoload -Uz add-zsh-hook\nadd-zsh-hook preexec _jot_preexec\nadd-zsh-hook precmd _jot_precmd")?;
    } else {
        writeln!(rc, "_jot_hook() {{ local code=$?; if [ -n \"$JOT_CMD\" ] && [ \"$JOT_CMD\" != \"exit\" ]; then {} record-cmd \"$JOT_CMD\" \"$code\"; fi; JOT_CMD=\"\"; }}", env::current_exe()?.display())?;
        writeln!(rc, "trap 'JOT_CMD=\"$BASH_COMMAND\"' DEBUG")?;
        writeln!(rc, "PROMPT_COMMAND=\"_jot_hook\"")?;
    }

    writeln!(rc, "clear")?;
    writeln!(rc, "[JOT] Interactive session logging started: {}", topic.to_uppercase())?;
    writeln!(rc, "[JOT] Type 'note <text>' to annotate. Run 'exit' or 'jot stop' to complete report.\n")?;

    let mut script_cmd = Command::new("script");
    
    #[cfg(target_os = "macos")]
    script_cmd.arg("-q").arg(&terminal_out_path).arg(&current_shell);
    
    #[cfg(not(target_os = "macos"))]
    script_cmd.arg("-q").arg("-f").arg(&terminal_out_path).arg("-c").arg(&current_shell);

    if current_shell.contains("bash") {
        script_cmd.env("BASH_ENV", &rc_file_path);
        script_cmd.arg("--rcfile").arg(&rc_file_path);
    } else if current_shell.contains("zsh") {
        script_cmd.env("ZDOTDIR", &state_dir);
        let zshrc_target = state_dir.join(".zshrc");
        fs::copy(&rc_file_path, zshrc_target)?;
    }

    let _ = script_cmd.status();
    let _ = stop_session_internal(&state_dir);
    Ok(())
}

fn log_entry(entry_type: &str, content: &str, code: &str) -> io::Result<()> {
    let log_path_str = env::var("JOT_LOG_FILE").map_err(|_| io::Error::new(io::ErrorKind::NotFound, "No active session"))?;
    let mut file = OpenOptions::new().append(true).open(log_path_str)?;
    
    let clean_content = content.replace('|', "\\|").replace('\n', "\\n");
    writeln!(file, "{}|{}|{}|{}", entry_type, get_timestamp(), code, clean_content)?;
    Ok(())
}

fn stop_session() -> io::Result<()> {
    let state_dir_str = env::var(ENV_STATE_VAR).map_err(|_| io::Error::new(io::ErrorKind::NotFound, "No active context found"))?;
    stop_session_internal(&PathBuf::from(state_dir_str))
}

fn stop_session_internal(state_dir: &Path) -> io::Result<()> {
    let log_file_path = state_dir.join("session.log");
    let terminal_out_path = state_dir.join("terminal.out");
    if !log_file_path.exists() { return Ok(()); }

    let mut log_content = String::new();
    File::open(&log_file_path)?.read_to_string(&mut log_content)?;

    let mut raw_output = String::new();
    if terminal_out_path.exists() {
        let _ = File::open(&terminal_out_path)?.read_to_string(&mut raw_output);
    }
    let clean_terminal_text = clean_ansi_escapes(&raw_output);

    let mut lines = log_content.lines();
    let header = match lines.next() {
        Some(h) => h,
        None => return Ok(()),
    };

    let header_parts: Vec<&str> = header.split('|').collect();
    if header_parts[0] != "META" { return Ok(()); }

    let session_id = header_parts[1];
    let topic = header_parts[2];
    let shell = header_parts[3];
    let start_time = header_parts[4];

    let safe_topic = topic.to_lowercase().replace(' ', "_");
    let report_filename = format!("report_{}_{}.md", safe_topic, session_id);
    let mut report = File::create(&report_filename)?;

    writeln!(report, "# Session Report: {}", topic)?;
    writeln!(report, "Session ID: {}\n", session_id)?;
    writeln!(report, "## Metadata")?;
    writeln!(report, "- Shell: {}", shell)?;
    writeln!(report, "- Started: {}", start_time)?;
    writeln!(report, "- Ended: {}\n", get_timestamp())?;
    writeln!(report, "## Timeline Logs\n")?;

    for line in lines {
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() < 4 { continue; }
        
        let entry_type = parts[0];
        let ts = parts[1];
        let code = parts[2];
        let content = parts[3].replace("\\n", "\n").replace("\\|", "|");

        if entry_type == "note" {
            writeln!(report, "### Note [{}]", ts)?;
            writeln!(report, "{}\n", content)?;
        } else if entry_type == "command" {
            writeln!(report, "### Command [{}]", ts)?;
            writeln!(report, "Command: `{}`", content)?;
            writeln!(report, "Exit Code: `{}`\n", code)?;
            
            if let Some(extracted_out) = extract_command_output(&clean_terminal_text, &content) {
                if !extracted_out.trim().is_empty() {
                    writeln!(report, "```text")?;
                    writeln!(report, "{}", extracted_out.trim())?;
                    writeln!(report, "```\n")?;
                }
            }
        }
    }

    println!("[JOT] Report compiled successfully: {}", report_filename);
    let _ = fs::remove_dir_all(state_dir);
    Ok(())
}

fn clean_ansi_escapes(input: &str) -> String {
    let mut result = String::new();
    let mut in_seq = false;
    
    for c in input.chars() {
        if c == '\x1b' { in_seq = true; continue; }
        if in_seq {
            if c == 'm' || c == 'K' || c == 'H' || c == 'J' || c == 'G' || c == '?' { in_seq = false; }
            continue;
        }
        if c == '\r' { continue; }
        result.push(c);
    }
    result
}

fn extract_command_output(full_log: &str, command: &str) -> Option<String> {
    if let Some(start_idx) = full_log.find(command) {
        let remaining = &full_log[start_idx + command.len()..];
        let mut output_lines = Vec::new();
        for line in remaining.lines() {
            if line.contains("[JOT]") || line.contains("report_") { break; }
            output_lines.push(line);
        }
        return Some(output_lines.join("\n"));
    }
    None
}
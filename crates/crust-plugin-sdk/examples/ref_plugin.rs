use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use crust_plugin_sdk::{PluginContext, PluginHooks, PluginRuntime, log_structured};

struct RefPluginHooks {
    shutdown_delay_ms: u64,
}

impl PluginHooks for RefPluginHooks {
    fn on_reload(&mut self, ctx: &PluginContext) -> Result<(), String> {
        if let Some(reload_log) = ctx
            .config()
            .as_value()
            .get("reload_log")
            .and_then(|v| v.as_str())
            && let Ok(mut file) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(reload_log)
        {
            let tag = ctx
                .config()
                .as_value()
                .get("reload_tag")
                .and_then(|v| v.as_str())
                .unwrap_or("default");
            let _ = writeln!(file, "{}:{}:{tag}", ctx.plugin_name(), std::process::id());
        }
        Ok(())
    }

    fn on_shutdown(&mut self) {
        if self.shutdown_delay_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(self.shutdown_delay_ms));
        }
    }
}

fn infer_plugin_name() -> Option<String> {
    if let Ok(name) = std::env::var("CRUSTCOMP_PLUGIN_NAME")
        && !name.is_empty()
    {
        return Some(name);
    }
    if let Some(arg) = std::env::args().nth(1)
        && !arg.is_empty()
    {
        return Some(arg);
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
}

fn run() -> Result<(), String> {
    let plugin_name =
        infer_plugin_name().ok_or_else(|| "cannot determine plugin name".to_string())?;
    let ctx = PluginContext::load(&plugin_name).map_err(|e| e.to_string())?;

    if let Some(marker) = ctx
        .config()
        .as_value()
        .get("crash_once_marker")
        .and_then(|v| v.as_str())
    {
        let marker_path = Path::new(marker);
        if marker_path.exists() {
            let _ = fs::remove_file(marker_path);
            log_structured("ERROR", &plugin_name, "simulated crash marker triggered");
            std::process::exit(1);
        }
    }

    if let Some(startup_log) = ctx
        .config()
        .as_value()
        .get("startup_log")
        .and_then(|v| v.as_str())
        && let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(startup_log)
    {
        let _ = writeln!(file, "{plugin_name}");
    }

    let shutdown_delay_ms = ctx
        .config()
        .as_value()
        .get("shutdown_delay_ms")
        .and_then(|v| v.as_integer())
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(0);

    let mut runtime =
        PluginRuntime::with_hooks(ctx, Box::new(RefPluginHooks { shutdown_delay_ms }))
            .map_err(|e| e.to_string())?;
    runtime.run().map_err(|e| e.to_string())?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

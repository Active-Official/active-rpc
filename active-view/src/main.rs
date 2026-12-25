//! `active-view`: render one Active source as the human, agent or machine view.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use active_core::secret::SecretProfile;
use active_core::{
    parse_text_recovering_with_file, Budget, BudgetProfileName, CapabilitySet, Diagnostic, Engine,
    ParseOptions, Severity, Style,
};
use active_view::{render_view, View, ViewBytes, ViewError, ViewMetadata, ViewOptions};

const STRICT_VIEW_BYTES: u64 = 16 * 1024 * 1024;
const INTERACTIVE_VIEW_BYTES: u64 = 64 * 1024 * 1024;
const TRUSTED_VIEW_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum MaxField {
    Nodes,
    Depth,
    ArrayLen,
    Keys,
    WallMs,
    ValueSize,
    TotalValueSize,
}

impl MaxField {
    fn flag(self) -> &'static str {
        match self {
            MaxField::Nodes => "--max-nodes",
            MaxField::Depth => "--max-depth",
            MaxField::ArrayLen => "--max-array-len",
            MaxField::Keys => "--max-keys",
            MaxField::WallMs => "--max-wall-ms",
            MaxField::ValueSize => "--max-value-size",
            MaxField::TotalValueSize => "--max-total-value-size",
        }
    }
}

#[derive(Default)]
struct Args {
    view: Option<String>,
    input: Option<String>,
    extra: Vec<String>,
    style: Option<Style>,
    style_seen: bool,
    profile: Option<String>,
    profile_seen: bool,
    budget_profile: Option<BudgetProfileName>,
    budget_profile_seen: bool,
    out: Option<String>,
    out_seen: bool,
    expect_hash: Option<String>,
    expect_hash_seen: bool,
    payload: bool,
    hash: bool,
    pure: bool,
    check: bool,
    env: Vec<(String, String)>,
    maxes: Vec<(MaxField, u64)>,
    max_order: Vec<MaxField>,
}

enum ParseFailure {
    Usage(String),
}

fn usage(reason: impl Into<String>) -> ParseFailure {
    ParseFailure::Usage(reason.into())
}

fn parse_args(raw: &[String]) -> Result<Args, ParseFailure> {
    let mut args = Args::default();
    let mut index = 0;
    let mut seen_bool: HashMap<&'static str, ()> = HashMap::new();
    while index < raw.len() {
        let token = &raw[index];
        if let Some(rest) = token.strip_prefix("--") {
            let (name, inline) = match rest.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (rest, None),
            };
            let flag = format!("--{name}");
            match name {
                "style" => {
                    if args.style_seen {
                        return Err(usage(format!("repeated {flag} flag")));
                    }
                    args.style_seen = true;
                    let value = take_value(raw, &mut index, &flag, inline)?;
                    args.style = Some(match value.as_str() {
                        "brace" => Style::Brace,
                        "indent" => Style::Indent,
                        "preserve" => Style::Preserve,
                        _ => {
                            return Err(usage(
                                "invalid --style value (expected brace|indent|preserve)",
                            ))
                        }
                    });
                }
                "profile" => {
                    if args.profile_seen {
                        return Err(usage(format!("repeated {flag} flag")));
                    }
                    args.profile_seen = true;
                    let value = take_value(raw, &mut index, &flag, inline)?;
                    if value.is_empty() {
                        return Err(usage("--profile requires a non-empty value"));
                    }
                    args.profile = Some(value);
                }
                "budget-profile" => {
                    if args.budget_profile_seen {
                        return Err(usage(format!("repeated {flag} flag")));
                    }
                    args.budget_profile_seen = true;
                    let value = take_value(raw, &mut index, &flag, inline)?;
                    args.budget_profile = Some(match value.as_str() {
                        "strict" => BudgetProfileName::Strict,
                        "interactive" => BudgetProfileName::Interactive,
                        "trusted" => BudgetProfileName::Trusted,
                        _ => return Err(usage(
                            "invalid --budget-profile value (expected strict|interactive|trusted)",
                        )),
                    });
                }
                "out" => {
                    if args.out_seen {
                        return Err(usage(format!("repeated {flag} flag")));
                    }
                    args.out_seen = true;
                    let value = take_value(raw, &mut index, &flag, inline)?;
                    if value.is_empty() {
                        return Err(usage("--out requires a non-empty value"));
                    }
                    args.out = Some(value);
                }
                "expect-hash" => {
                    if args.expect_hash_seen {
                        return Err(usage(format!("repeated {flag} flag")));
                    }
                    args.expect_hash_seen = true;
                    let value = take_value(raw, &mut index, &flag, inline)?;
                    if !valid_sha256(&value) {
                        return Err(usage(
                            "malformed --expect-hash value (expected sha256:<64 lowercase hex>)",
                        ));
                    }
                    args.expect_hash = Some(value);
                }
                "env" => {
                    let value = take_value(raw, &mut index, &flag, inline)?;
                    let Some((key, value)) = value.split_once('=') else {
                        return Err(usage("malformed --env pair (expected KEY=VALUE)"));
                    };
                    if key.is_empty() {
                        return Err(usage("malformed --env pair (expected KEY=VALUE)"));
                    }
                    let key = key.to_ascii_uppercase();
                    if args.env.iter().any(|(existing, _)| existing == &key) {
                        return Err(usage("duplicate --env key"));
                    }
                    args.env.push((key, value.to_string()));
                }
                "payload" | "hash" | "pure" | "check" => {
                    if inline.is_some() {
                        return Err(usage(format!("{flag} takes no value")));
                    }
                    let key: &'static str = match name {
                        "payload" => "payload",
                        "hash" => "hash",
                        "pure" => "pure",
                        "check" => "check",
                        _ => unreachable!(),
                    };
                    if seen_bool.insert(key, ()).is_some() {
                        return Err(usage(format!("repeated {flag} flag")));
                    }
                    match name {
                        "payload" => args.payload = true,
                        "hash" => args.hash = true,
                        "pure" => args.pure = true,
                        "check" => args.check = true,
                        _ => unreachable!(),
                    }
                }
                _ if name.starts_with("max-") => {
                    let field = match name {
                        "max-nodes" => MaxField::Nodes,
                        "max-depth" => MaxField::Depth,
                        "max-array-len" => MaxField::ArrayLen,
                        "max-keys" => MaxField::Keys,
                        "max-wall-ms" => MaxField::WallMs,
                        "max-value-size" => MaxField::ValueSize,
                        "max-total-value-size" => MaxField::TotalValueSize,
                        _ => return Err(usage("unknown flag")),
                    };
                    if args.maxes.iter().any(|(seen, _)| *seen == field) {
                        return Err(usage(format!("repeated {flag} flag")));
                    }
                    let value = take_value(raw, &mut index, &flag, inline)?;
                    let parsed = parse_u64(&value).ok_or_else(|| {
                        usage(format!(
                            "invalid {flag} value (expected an unsigned 64-bit integer)"
                        ))
                    })?;
                    args.maxes.push((field, parsed));
                    args.max_order.push(field);
                }
                _ => return Err(usage("unknown flag")),
            }
        } else if token.starts_with('-') {
            return Err(usage("unknown flag"));
        } else {
            match (&args.view, &args.input) {
                (None, _) => args.view = Some(token.clone()),
                (Some(_), None) => args.input = Some(token.clone()),
                _ => args.extra.push(token.clone()),
            }
        }
        index += 1;
    }
    Ok(args)
}

fn take_value(
    raw: &[String],
    index: &mut usize,
    flag: &str,
    inline: Option<String>,
) -> Result<String, ParseFailure> {
    if let Some(value) = inline {
        return Ok(value);
    }
    *index += 1;
    raw.get(*index)
        .cloned()
        .ok_or_else(|| usage(format!("{flag} requires a value")))
}

fn parse_u64(value: &str) -> Option<u64> {
    if value.is_empty() || value.starts_with('-') {
        return None;
    }
    value.parse::<u64>().ok()
}

fn valid_sha256(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn validate_positional(args: &Args) -> Result<(View, String), ParseFailure> {
    let Some(view_name) = &args.view else {
        return Err(usage("missing view name (expected human|agent|machine)"));
    };
    let view = match view_name.as_str() {
        "human" => View::Human,
        "agent" => View::Agent,
        "machine" => View::Machine,
        _ => return Err(usage("unknown view name (expected human|agent|machine)")),
    };
    let Some(input) = &args.input else {
        return Err(usage("missing input path"));
    };
    if !args.extra.is_empty() {
        return Err(usage("unexpected extra positional argument"));
    }
    Ok((view, input.clone()))
}

fn validate_combinations(args: &Args, view: View) -> Result<(), ParseFailure> {
    if args.check {
        for (present, flag) in [
            (args.out_seen, "--out"),
            (args.payload, "--payload"),
            (args.hash, "--hash"),
            (args.expect_hash_seen, "--expect-hash"),
        ] {
            if present {
                return Err(usage(format!("--check cannot be used with {flag}")));
            }
        }
    }
    if args.payload && args.hash {
        return Err(usage("--payload and --hash cannot be used together"));
    }
    if !args.env.is_empty() && args.pure {
        return Err(usage("--env and --pure cannot be used together"));
    }
    let disallowed: &[(&str, bool)] = match view {
        View::Human => &[
            ("--payload", args.payload),
            ("--hash", args.hash),
            ("--expect-hash", args.expect_hash_seen),
            ("--env", !args.env.is_empty()),
            ("--pure", args.pure),
            ("--profile", args.profile_seen),
        ],
        View::Agent => &[("--style", args.style_seen), ("--check", args.check)],
        View::Machine => &[
            ("--style", args.style_seen),
            ("--check", args.check),
            ("--payload", args.payload),
            ("--hash", args.hash),
        ],
    };
    for (flag, present) in disallowed {
        if *present {
            return Err(usage(format!(
                "{flag} is not allowed for the {} view",
                view.as_str()
            )));
        }
    }
    if view == View::Human {
        if let Some(field) = args.max_order.first() {
            return Err(usage(format!(
                "{} is not allowed for the human view",
                field.flag()
            )));
        }
    }
    Ok(())
}

fn view_ceiling(profile: Option<BudgetProfileName>) -> u64 {
    match profile {
        Some(BudgetProfileName::Strict) | None => STRICT_VIEW_BYTES,
        Some(BudgetProfileName::Interactive) => INTERACTIVE_VIEW_BYTES,
        Some(BudgetProfileName::Trusted) => TRUSTED_VIEW_BYTES,
    }
}

fn resolved_budget(profile: Option<BudgetProfileName>, maxes: &[(MaxField, u64)]) -> Budget {
    let mut budget = match profile {
        Some(BudgetProfileName::Strict) => Budget::strict(),
        Some(BudgetProfileName::Interactive) => Budget::interactive(),
        Some(BudgetProfileName::Trusted) => Budget::trusted(),
        None => Budget::default(),
    };
    if profile.is_none() {
        for (field, value) in maxes {
            let capped = if *value == 0 { i64::MAX as u64 } else { *value };
            match field {
                MaxField::Nodes => budget.max_nodes = capped,
                MaxField::Depth => budget.max_depth = capped,
                MaxField::ArrayLen => budget.max_array_len = capped,
                MaxField::Keys => budget.max_keys = capped,
                MaxField::WallMs => budget.max_wall_ms = capped,
                MaxField::ValueSize => budget.max_value_size = capped,
                MaxField::TotalValueSize => budget.max_total_value_size = capped,
            }
        }
    }
    budget
}

fn report_diagnostic(diagnostic: &Diagnostic, redactor: &SecretProfile) -> String {
    let message = redactor
        .redact_authored_text(&diagnostic.message)
        .unwrap_or_else(|| diagnostic.message.clone());
    let file = diagnostic.file.as_ref().map(|file| {
        redactor
            .redact_authored_text(file)
            .unwrap_or_else(|| file.clone())
    });
    let severity = match diagnostic.severity {
        Severity::Error => "Error",
        Severity::Warning => "Warning",
        Severity::Info => "Info",
        Severity::Hint => "Hint",
    };
    match (&file, &diagnostic.span) {
        (Some(file), Some(span)) => format!(
            "{file}:{}:{}: [{severity}] {}: {message}\n",
            span.line, span.column, diagnostic.code
        ),
        (_, Some(span)) => format!(
            "{}:{}: [{severity}] {}: {message}\n",
            span.line, span.column, diagnostic.code
        ),
        _ => format!("[{severity}] {}: {message}\n", diagnostic.code),
    }
}

fn has_error(diagnostics: &[Diagnostic]) -> bool {
    diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == Severity::Error)
}

fn eval_line(error: &active_core::EvalError) -> String {
    format!("Error: {}: {error}", error.code())
}

fn write_stdout(stdout: &mut dyn Write, bytes: &[u8]) {
    let _ = stdout.write_all(bytes);
    let _ = stdout.flush();
}

fn emit_usage(stderr: &mut dyn Write, reason: &str) -> i32 {
    let _ = writeln!(stderr, "error: {reason}");
    2
}

fn emit_terminal(stderr: &mut dyn Write, message: &str) -> i32 {
    let _ = writeln!(stderr, "{message}");
    1
}

#[cfg(windows)]
#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}

#[cfg(windows)]
#[repr(C)]
struct ByHandleFileInformation {
    attributes: u32,
    creation: FileTime,
    last_access: FileTime,
    last_write: FileTime,
    volume_serial: u32,
    size_high: u32,
    size_low: u32,
    links: u32,
    index_high: u32,
    index_low: u32,
}

#[cfg(windows)]
fn hardlink_count(path: &Path) -> std::io::Result<u32> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut std::ffi::c_void,
            disposition: u32,
            flags: u32,
            template: isize,
        ) -> isize;
        fn GetFileInformationByHandle(handle: isize, info: *mut ByHandleFileInformation) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }
    const GENERIC_READ: u32 = 0x8000_0000;
    const SHARE_ALL: u32 = 0x7;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a live NUL-terminated UTF-16 path; the handle is
    // closed on every path after the information call; `info` is a valid
    // out pointer for the duration of the call.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            SHARE_ALL,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            0,
        )
    };
    if handle == -1 {
        return Err(std::io::Error::last_os_error());
    }
    let mut info: ByHandleFileInformation = unsafe { std::mem::zeroed() };
    let status = unsafe { GetFileInformationByHandle(handle, &mut info) };
    unsafe {
        CloseHandle(handle);
    }
    if status == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(info.links)
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => std::path::absolute(a).ok() == std::path::absolute(b).ok(),
    }
}

fn atomic_write(path: &Path, bytes: &[u8], input: &Path, includes: &[PathBuf]) -> Result<(), ()> {
    use std::fs;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(()),
    }
    if let Ok(_meta) = fs::symlink_metadata(path) {
        if same_path(path, input) || includes.iter().any(|include| same_path(path, include)) {
            return Err(());
        }
        #[cfg(windows)]
        {
            // The one authorised active-view FFI block (WIN32 file identity):
            // refuse a hardlinked target we cannot publish over safely.
            if hardlink_count(path).map(|links| links > 1).unwrap_or(true) {
                return Err(());
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if _meta.nlink() > 1 {
                return Err(());
            }
        }
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("view");
    use std::sync::atomic::{AtomicU64, Ordering};
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut opened = None;
    for _ in 0..64 {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".{file_name}.active-view-{}-{counter}",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                opened = Some((candidate, file));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(()),
        }
    }
    let Some((temp, mut file)) = opened else {
        return Err(());
    };
    let write = (|| -> std::io::Result<()> {
        use std::io::Write as _;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if write.is_err() {
        let _ = fs::remove_file(&temp);
        return Err(());
    }
    Ok(())
}

fn include_paths(module: &active_core::Module, input: &Path) -> Vec<PathBuf> {
    let base = input.parent().unwrap_or_else(|| Path::new("."));
    let mut paths = Vec::new();
    for pin in &module.include_pins {
        paths.push(PathBuf::from(&pin.resolved));
    }
    for statement in &module.includes {
        let spelling = Path::new(&statement.path);
        paths.push(if spelling.is_absolute() {
            spelling.to_path_buf()
        } else {
            base.join(spelling)
        });
    }
    paths
}

fn emit_view(
    bytes: &ViewBytes,
    args: &Args,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    input: &Path,
    includes: &[PathBuf],
) -> i32 {
    let projected = if args.payload || args.hash {
        if args.hash {
            match &bytes.content_hash {
                Some(hash) => format!("{hash}\n").into_bytes(),
                None => return emit_terminal(stderr, "[Error] cannot project the agent view"),
            }
        } else {
            let text = std::str::from_utf8(&bytes.bytes).unwrap_or("");
            // The agent wrapper can legally sit at the evaluation depth
            // budget (256); serde_json's default recursion guard is 128,
            // so parse the one wrapper with the guard disabled.
            let mut deserializer = serde_json::Deserializer::from_str(text);
            deserializer.disable_recursion_limit();
            let mut stream = deserializer.into_iter::<serde_json::Value>();
            let json = match stream.next().transpose() {
                Ok(Some(value)) => value,
                _ => return emit_terminal(stderr, "[Error] cannot project the agent view"),
            };
            match json.get("value") {
                Some(value) => {
                    let mut text = active_core::envelope::canonical_json(value).into_bytes();
                    text.push(b'\n');
                    text
                }
                None => return emit_terminal(stderr, "[Error] cannot project the agent view"),
            }
        }
    } else {
        bytes.bytes.clone()
    };
    if let Some(out) = &args.out {
        if out == "-" {
            write_stdout(stdout, &projected);
            return 0;
        }
        if atomic_write(Path::new(out), &projected, input, includes).is_err() {
            return emit_terminal(stderr, "error: cannot write --out file");
        }
        return 0;
    }
    write_stdout(stdout, &projected);
    0
}

fn run_inner(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let parsed = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(ParseFailure::Usage(reason)) => return emit_usage(stderr, &reason),
    };
    if parsed.budget_profile.is_none() {
        for (field, value) in &parsed.maxes {
            if *value > i64::MAX as u64 {
                return emit_usage(stderr, &format!("{} value exceeds i64::MAX", field.flag()));
            }
        }
    }
    let (view, input) = match validate_positional(&parsed) {
        Ok(pair) => pair,
        Err(ParseFailure::Usage(reason)) => return emit_usage(stderr, &reason),
    };
    if let Err(ParseFailure::Usage(reason)) = validate_combinations(&parsed, view) {
        return emit_usage(stderr, &reason);
    }
    if parsed.budget_profile.is_some() && !parsed.maxes.is_empty() {
        let _ = writeln!(
            stderr,
            "warning: --budget-profile overrides the explicit --max-* flags"
        );
    }
    let path = PathBuf::from(&input);
    let options = ParseOptions {
        resilient: false,
        // The human view keeps include statements unresolved; the
        // evaluating views resolve them at the input file's base.
        resolve_includes: view != View::Human,
        ..ParseOptions::default()
    };
    if let Ok(meta) = std::fs::metadata(&path) {
        if options.max_input_bytes != 0 && meta.len() > options.max_input_bytes as u64 {
            return emit_terminal(
                stderr,
                &format!(
                    "[Error] E029: parse budget exceeded: input is {} bytes; the limit is {}",
                    meta.len(),
                    options.max_input_bytes
                ),
            );
        }
    }
    let source = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(_) => return emit_terminal(stderr, "[Error] E017: cannot read input file"),
    };
    let Ok(source_text) = String::from_utf8(source.clone()) else {
        return emit_terminal(stderr, "[Error] E017: cannot read input file");
    };
    let (module, parse_diagnostics) =
        parse_text_recovering_with_file(&source_text, &input, options.clone(), &path);
    let include_paths = include_paths(&module, &path);
    let parse_profile = SecretProfile::analyze(&module);
    for diagnostic in &parse_diagnostics {
        let line = report_diagnostic(diagnostic, &parse_profile);
        let _ = stderr.write_all(line.as_bytes());
    }
    if has_error(&parse_diagnostics) {
        return 1;
    }

    if view == View::Human {
        let metadata = ViewMetadata {
            budget: resolved_budget(parsed.budget_profile, &parsed.maxes),
            capability: Some(parsed.budget_profile.unwrap_or(BudgetProfileName::Strict)),
            mode: module.mode,
            profile: None,
            schema_version: active_core::envelope::document_schema_version(&module),
            tainted: false,
            secret_profile: &SecretProfile::default(),
        };
        let options = ViewOptions {
            style: parsed.style.unwrap_or(Style::Preserve),
            max_view_bytes: view_ceiling(parsed.budget_profile),
        };
        let bytes = match render_view(&module, None, &metadata, View::Human, &options) {
            Ok(bytes) => bytes,
            Err(error) => {
                return match error {
                    ViewError::Usage(reason) => emit_usage(stderr, &reason),
                    ViewError::X008 { .. } | ViewError::X009 => {
                        emit_terminal(stderr, &error.to_string())
                    }
                    _ => emit_terminal(stderr, &format!("[Error] {error}")),
                }
            }
        };
        if parsed.check {
            if bytes.bytes == source {
                return 0;
            }
            return 1;
        }
        return emit_view(&bytes, &parsed, stdout, stderr, &path, &include_paths);
    }

    let budget = resolved_budget(parsed.budget_profile, &parsed.maxes);
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    engine.budget = budget;
    engine.profile_override = parsed.profile.clone();
    engine.pure = parsed.pure;
    engine.capabilities = CapabilitySet::all();
    let env_snapshot: HashMap<String, String> = parsed.env.iter().cloned().collect();
    engine = engine.with_env(env_snapshot);
    let (value, eval_diagnostics, seeds) = match engine.evaluate_with_seeds(&module) {
        Ok(result) => result,
        Err(error) => return emit_terminal(stderr, &eval_line(&error)),
    };
    let profile = SecretProfile::for_engine(&module, &engine, &seeds);
    for diagnostic in &eval_diagnostics {
        let line = report_diagnostic(diagnostic, &profile);
        let _ = stderr.write_all(line.as_bytes());
    }
    if has_error(&eval_diagnostics) {
        return 1;
    }
    let capability = if let Some(profile_name) = parsed.budget_profile {
        Some(profile_name)
    } else if parsed.maxes.is_empty() {
        Some(BudgetProfileName::Strict)
    } else {
        None
    };
    // Only an explicit selector or a literal document selector is named.
    // A computed selector is applied by evaluation but omitted here: the
    // metadata must never echo an env-derived value.
    let selector = parsed
        .profile
        .clone()
        .or_else(|| active_core::secret::active_profile_name(&module));
    let metadata = ViewMetadata {
        budget,
        capability,
        mode: module.mode,
        profile: selector,
        schema_version: active_core::envelope::document_schema_version(&module),
        tainted: active_core::envelope::payload_tainted(&value),
        secret_profile: &profile,
    };
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: view_ceiling(parsed.budget_profile),
    };
    let bytes = match render_view(&module, Some(&value), &metadata, view, &options) {
        Ok(bytes) => bytes,
        Err(error) => {
            return match error {
                ViewError::Usage(reason) => emit_usage(stderr, &reason),
                ViewError::X008 { .. } | ViewError::X009 => {
                    emit_terminal(stderr, &error.to_string())
                }
                _ => emit_terminal(stderr, &format!("[Error] {error}")),
            }
        }
    };
    if let Some(expected) = &parsed.expect_hash {
        if bytes.content_hash.as_deref() != Some(expected.as_str()) {
            return emit_terminal(stderr, "error: content_hash mismatch");
        }
    }
    emit_view(&bytes, &parsed, stdout, stderr, &path, &include_paths)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let code = run_inner(&args, &mut stdout, &mut stderr);
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_input(name: &str, source: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("active-view-cli-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join(format!("{name}.active"));
        std::fs::write(&path, source).expect("fixture");
        path
    }

    fn run(args: &[&str]) -> (i32, String, String) {
        let raw: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_inner(&raw, &mut stdout, &mut stderr);
        (
            code,
            String::from_utf8_lossy(&stdout).to_string(),
            String::from_utf8_lossy(&stderr).to_string(),
        )
    }

    #[test]
    fn view_budget_zero_large_and_warning() {
        let file = temp_input("budget", "port = 1\n");
        let input = file.to_string_lossy().to_string();
        let (code, stdout, stderr) = run(&["agent", "--max-nodes", "0", &input]);
        assert_eq!(code, 0, "{stderr}");
        let json: serde_json::Value = serde_json::from_str(&stdout).expect("agent json");
        assert_eq!(json["metadata"]["budget"]["nodes"], i64::MAX);

        let (code, stdout, stderr) = run(&[
            "agent",
            "--budget-profile",
            "strict",
            "--max-nodes",
            "0",
            &input,
        ]);
        assert_eq!(code, 0, "{stderr}");
        assert!(stderr.contains("warning: --budget-profile overrides the explicit --max-* flags"));
        let json: serde_json::Value = serde_json::from_str(&stdout).expect("agent json");
        assert_eq!(json["metadata"]["budget"]["nodes"], 100000);

        let (code, stdout, stderr) = run(&["agent", "--max-nodes", "18446744073709551615", &input]);
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert_eq!(stderr, "error: --max-nodes value exceeds i64::MAX\n");

        let (code, _, stderr) = run(&["agent", "--max-nodes", "9223372036854775807", &input]);
        assert_eq!(code, 0, "{stderr}");

        let (code, stdout, stderr) = run(&["human", "--max-nodes", "1", &input]);
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            "error: --max-nodes is not allowed for the human view\n"
        );
    }

    #[test]
    fn view_clock_now_human_unchanged_and_agent_machine_e056() {
        // L-P63: the human view does not evaluate and renders clock.now
        // source unchanged; agent and machine views evaluate, and with no
        // clock channel a clock.now read is E056-requires.
        let input = temp_input("clock-now", "a = clock.now\n")
            .to_string_lossy()
            .to_string();
        let (code, stdout, stderr) = run(&["human", &input]);
        assert_eq!(code, 0, "{stderr}");
        assert_eq!(stdout, "a = clock.now\n", "human view keeps source bytes");
        assert!(stderr.is_empty(), "{stderr}");
        eprintln!("clock_gate_precedence_matrix#active-view-human-clock-now ok");
        for view in ["agent", "machine"] {
            let (code, stdout, stderr) = run(&[view, &input]);
            assert_eq!(code, 1, "{view}: {stderr}");
            assert!(stdout.is_empty(), "{view}: {stdout}");
            assert!(
                stderr.contains("E056") && stderr.contains("clock.now requires a declared instant"),
                "{view}: {stderr}"
            );
        }
        eprintln!("clock_gate_precedence_matrix#active-view-agent-machine-e056 ok");
        // clock.<other> keeps its parse E056 unknown-member diagnostic in
        // every view, the human view included.
        let bad_member = temp_input("clock-foo", "a = clock.foo\n")
            .to_string_lossy()
            .to_string();
        for view in ["human", "agent", "machine"] {
            let (code, stdout, stderr) = run(&[view, &bad_member]);
            assert_eq!(code, 1, "{view}: {stderr}");
            assert!(stdout.is_empty(), "{view}: {stdout}");
            assert!(
                stderr.contains("E056")
                    && stderr.contains("unknown clock member 'foo' (only 'now' is admitted)"),
                "{view}: {stderr}"
            );
        }
        eprintln!("clock_gate_precedence_matrix#active-view-clock-unknown-member ok");
    }

    #[test]
    fn view_env_snapshot_and_metadata_omission() {
        let file = temp_input("env", "a = env.FOO\nb = env.BAR\n");
        let input = file.to_string_lossy().to_string();
        let (code, stdout, stderr) =
            run(&["agent", "--env", "FOO=one", "--env", "bar=two", &input]);
        assert_eq!(code, 0, "{stderr}");
        let json: serde_json::Value = serde_json::from_str(&stdout).expect("json");
        assert_eq!(json["value"]["a"], "one");
        assert_eq!(json["value"]["b"], "two");
        assert!(json["metadata"].get("profile").is_none());
        assert!(json["metadata"].get("schema").is_none());
        assert!(json["metadata"].get("schema_version").is_none());
        assert!(!stderr.contains("FOO"));
        assert!(!stderr.contains("BAR"));

        let (code, stdout, stderr) =
            run(&["agent", "--env", "FOO=one", "--env", "foo=two", &input]);
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert_eq!(stderr, "error: duplicate --env key\n");

        let (code, stdout, stderr) = run(&["agent", "--env", "FOO=one", "--pure", &input]);
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert_eq!(stderr, "error: --env and --pure cannot be used together\n");
    }

    #[test]
    fn view_agent_machine_diagnostics_strict() {
        let broken = temp_input("broken", "x = [\n")
            .to_string_lossy()
            .to_string();
        let (code, stdout, stderr) = run(&["agent", &broken]);
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert!(stderr.contains("[Error]"), "{stderr}");

        let warned = temp_input("warned", "x = missing\nout = 1\n")
            .to_string_lossy()
            .to_string();
        let (code, stdout, stderr) = run(&["agent", &warned]);
        assert_eq!(code, 0, "{stderr}");
        assert!(!stdout.is_empty());
        assert!(stderr.contains("W001"), "{stderr}");

        let bad_eval = temp_input("bad-eval", "x = 1 + \"a\"\n")
            .to_string_lossy()
            .to_string();
        let (code, stdout, stderr) = run(&["machine", &bad_eval]);
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert!(stderr.contains("T001"), "{stderr}");

        let healed = temp_input("healed", "x = \"abc\n")
            .to_string_lossy()
            .to_string();
        let (code, stdout, stderr) = run(&["human", &healed]);
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert!(stderr.contains("[Error]"), "{stderr}");
    }

    #[test]
    fn view_cli_flag_table_and_projections() {
        let file = temp_input("flags", "port = 5432\n");
        let input = file.to_string_lossy().to_string();

        for args in [
            vec!["human", "--help", &input],
            vec!["human", "-h", &input],
            vec!["human", "--version", &input],
            vec!["human", "-V", &input],
            vec!["human", "--bogus", &input],
        ] {
            let (code, stdout, stderr) = run(&args);
            assert_eq!(code, 2, "{args:?}");
            assert!(stdout.is_empty());
            assert_eq!(stderr, "error: unknown flag\n");
        }

        let (code, stdout, stderr) = run(&[]);
        assert_eq!(code, 2);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            "error: missing view name (expected human|agent|machine)\n"
        );
        let (code, _, stderr) = run(&["bogus", &input]);
        assert_eq!(code, 2);
        assert_eq!(
            stderr,
            "error: unknown view name (expected human|agent|machine)\n"
        );
        let (code, _, stderr) = run(&["human"]);
        assert_eq!(code, 2);
        assert_eq!(stderr, "error: missing input path\n");
        let (code, _, stderr) = run(&["human", &input, "extra"]);
        assert_eq!(code, 2);
        assert_eq!(stderr, "error: unexpected extra positional argument\n");

        for (args, reason) in [
            (
                vec!["human", "--style", "bad", &input],
                "error: invalid --style value (expected brace|indent|preserve)\n",
            ),
            (
                vec!["agent", "--budget-profile", "bad", &input],
                "error: invalid --budget-profile value (expected strict|interactive|trusted)\n",
            ),
            (
                vec!["agent", "--max-nodes", "-1", &input],
                "error: invalid --max-nodes value (expected an unsigned 64-bit integer)\n",
            ),
            (
                vec!["agent", "--env", "KEY", &input],
                "error: malformed --env pair (expected KEY=VALUE)\n",
            ),
            (
                vec!["agent", "--env", "=value", &input],
                "error: malformed --env pair (expected KEY=VALUE)\n",
            ),
            (
                vec!["agent", "--expect-hash", "sha256:ABC", &input],
                "error: malformed --expect-hash value (expected sha256:<64 lowercase hex>)\n",
            ),
            (
                vec!["agent", "--style", "preserve", &input],
                "error: --style is not allowed for the agent view\n",
            ),
            (
                vec!["machine", "--payload", &input],
                "error: --payload is not allowed for the machine view\n",
            ),
            (
                vec!["human", "--payload", &input],
                "error: --payload is not allowed for the human view\n",
            ),
            (
                vec!["agent", "--payload", "--hash", &input],
                "error: --payload and --hash cannot be used together\n",
            ),
            (
                vec!["human", "--check", "--out", "x", &input],
                "error: --check cannot be used with --out\n",
            ),
            (
                vec!["human", "--profile", "p", &input],
                "error: --profile is not allowed for the human view\n",
            ),
        ] {
            let (code, stdout, stderr) = run(&args);
            assert_eq!(code, 2, "{args:?}: {stderr}");
            assert!(stdout.is_empty(), "{args:?}");
            assert_eq!(stderr, reason, "{args:?}");
        }

        let (code, stdout, stderr) = run(&["agent", "--hash", &input]);
        assert_eq!(code, 0, "{stderr}");
        assert!(stdout.starts_with("sha256:"));
        assert!(stdout.ends_with('\n'));

        let (code, stdout, stderr) = run(&["agent", "--payload", &input]);
        assert_eq!(code, 0, "{stderr}");
        assert_eq!(stdout, "{\"port\":5432}\n");

        let (code, stdout, stderr) = run(&["human", "--check", &input]);
        assert_eq!(code, 0, "{stderr}");
        assert!(stdout.is_empty());

        let noncanonical = temp_input("noncanonical", "port=5432\n")
            .to_string_lossy()
            .to_string();
        let (code, stdout, stderr) = run(&["human", "--check", &noncanonical]);
        assert_eq!(code, 1, "{stderr}");
        assert!(stdout.is_empty());

        let (code, stdout, stderr) = run(&[
            "agent",
            "--expect-hash",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            &input,
        ]);
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert_eq!(stderr, "error: content_hash mismatch\n");

        // --out: "-" is stdout, a file gets the same bytes atomically, an
        // identity target is refused byte-unchanged, and an unwritable
        // directory refuses without a partial file.
        let out_path = file.with_file_name("out.bin");
        let out_str = out_path.to_string_lossy().to_string();
        let (code, stdout, stderr) = run(&["agent", "--out", &out_str, &input]);
        assert_eq!(code, 0, "{stderr}");
        assert!(stdout.is_empty());
        let written = std::fs::read(&out_path).expect("out file");
        let (code, plain, stderr) = run(&["agent", &input]);
        assert_eq!(code, 0, "{stderr}");
        assert_eq!(written, plain.as_bytes());
        let (code, dash, stderr) = run(&["agent", "--out", "-", &input]);
        assert_eq!(code, 0, "{stderr}");
        assert_eq!(dash, plain);
        let before = std::fs::read(&file).expect("input");
        let (code, stdout, stderr) = run(&["agent", "--out", &input, &input]);
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert!(
            stderr.starts_with("error: cannot write --out file"),
            "{stderr}"
        );
        assert_eq!(std::fs::read(&file).expect("input"), before);
        let child = file.parent().expect("dir").join("include-child.active");
        std::fs::write(&child, "child_value = 1\n").expect("child");
        let parent = file.parent().expect("dir").join("include-parent.active");
        std::fs::write(&parent, "include \"include-child.active\"\nx = 1\n").expect("parent");
        let child_before = std::fs::read(&child).expect("child");
        let (code, stdout, stderr) = run(&[
            "agent",
            "--out",
            &child.to_string_lossy(),
            &parent.to_string_lossy(),
        ]);
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert!(stderr.starts_with("error: cannot write --out file"));
        assert_eq!(std::fs::read(&child).expect("child"), child_before);
        let missing = file
            .parent()
            .expect("dir")
            .join("missing-dir")
            .join("out.bin");
        let (code, stdout, stderr) = run(&["agent", "--out", &missing.to_string_lossy(), &input]);
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert!(stderr.starts_with("error: cannot write --out file"));

        let (code, machine, stderr) = run(&["machine", &input]);
        assert_eq!(code, 0, "{stderr}");
        assert!(!machine.is_empty());

        let (code, hash, stderr) = run(&["agent", "--hash", &input]);
        assert_eq!(code, 0, "{stderr}");
        let hash = hash.trim().to_string();
        let (code, stdout, stderr) = run(&["agent", "--expect-hash", &hash, &input]);
        assert_eq!(code, 0, "{stderr}");
        assert!(!stdout.is_empty());

        let profile_file = temp_input(
            "profile",
            "active_profile = env.P\nprofile \"prod\" { x = 2 }\nx = 1\n",
        )
        .to_string_lossy()
        .to_string();
        let (code, stdout, stderr) = run(&["agent", "--env", "P=prod", &profile_file]);
        assert_eq!(code, 0, "{stderr}");
        let json: serde_json::Value = serde_json::from_str(&stdout).expect("json");
        assert!(json["metadata"].get("profile").is_none());
        assert_eq!(json["value"]["x"], 2);

        let literal_profile = temp_input(
            "literal-profile",
            "active_profile = \"prod\"\nprofile \"prod\" { x = 2 }\nx = 1\n",
        )
        .to_string_lossy()
        .to_string();
        let (code, stdout, stderr) = run(&["agent", &literal_profile]);
        assert_eq!(code, 0, "{stderr}");
        let json: serde_json::Value = serde_json::from_str(&stdout).expect("json");
        assert_eq!(json["metadata"]["profile"], "prod");

        // A legal 200-deep agent value must project without serde_json's
        // 128-frame default recursion guard.
        let mut deep = String::from("{\"content_hash\":\"sha256:x\",\"metadata\":{},\"value\":");
        for _ in 0..200 {
            deep.push('[');
        }
        deep.push('1');
        for _ in 0..200 {
            deep.push(']');
        }
        deep.push_str(",\"view\":\"agent\"}\n");
        let deep_bytes = ViewBytes {
            bytes: deep.into_bytes(),
            content_hash: Some("sha256:x".to_string()),
        };
        let deep_args = Args {
            payload: true,
            ..Args::default()
        };
        let mut deep_out = Vec::new();
        let mut deep_err = Vec::new();
        let code = emit_view(
            &deep_bytes,
            &deep_args,
            &mut deep_out,
            &mut deep_err,
            Path::new("deep"),
            &[],
        );
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&deep_err));
        assert!(deep_out.starts_with(b"["));
    }
}

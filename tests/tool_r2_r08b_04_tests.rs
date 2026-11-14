//! R2-R08B-04: the argument allowlist checks tokens in isolation, never
//! order or operand role.
//!
//! `LocalProcess::permitted` is a per-argument set-membership test, so with
//! `/bin/cp` and exact allowlist entries `{src.txt, dst.txt}` both `cp src
//! dst` (intended) and `cp dst src` (overwrites the operator's input file
//! with the other file's bytes, exit 0) are admitted. The fix adds
//! order-aware allowlisting: `LocalProcess::allow_sequences` /
//! `with_allow_sequence` configure ordered argument templates, and a call
//! whose whole argv does not match one template in order is refused before
//! anything spawns. A template narrows the token allowlist; it never
//! widens it — every argument must still be permitted on its own.
//!
//! The `cp` test is Linux-only (the audit's probe, same shape). The echo
//! tests are cross-platform: they refuse the reversed order before the
//! spawn, so the program never runs, and they pin the opt-in boundary —
//! with no template configured the token set still decides, exactly as
//! before.

use active_rpc::kernel::Provider;
use active_rpc::tool::LocalProcess;
use active_rpc::value::{Arg, Call, Response, Value};

fn run_call(tool: &mut LocalProcess, args: Vec<Arg>) -> active_rpc::Result<Response> {
    let mut call = Call::new("run", args);
    call.tool_allows_process = true;
    Provider::invoke(tool, 0, &call)
}

/// The program and flag that run a two-operand echo on this host.
fn echo_program() -> (&'static str, Vec<&'static str>) {
    #[cfg(windows)]
    {
        ("C:\\Windows\\System32\\cmd.exe", vec!["/C", "echo"])
    }
    #[cfg(not(windows))]
    {
        ("/bin/echo", vec![])
    }
}

/// The argv for `echo <first> <second>`, in order, on this host.
fn echo_argv(first: &str, second: &str) -> Vec<String> {
    let (_, prefix) = echo_program();
    let mut argv: Vec<String> = prefix.iter().map(|arg| arg.to_string()).collect();
    argv.push(first.to_string());
    argv.push(second.to_string());
    argv
}

/// Build an echo tool whose token allowlist admits `alpha` and `beta` and
/// whose only template is the forward order.
fn echo_tool() -> LocalProcess {
    let (program, _) = echo_program();
    let template = echo_argv("alpha", "beta");
    let allow: Vec<&str> = template.iter().map(String::as_str).collect();
    LocalProcess::new(program, &allow)
        .expect("an absolute program")
        .with_allow_sequence(&template.iter().map(String::as_str).collect::<Vec<_>>())
}

fn stdout_text(response: Response) -> String {
    let Response::Value(Value::Map(entries)) = response else {
        panic!("expected a map response, got {response:?}");
    };
    match entries.get("stdout") {
        Some(Value::Text(text)) => text.trim().to_string(),
        other => panic!("unexpected stdout {other:?}"),
    }
}

#[cfg(unix)]
fn unique_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "r08b04-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

// R2-R08B-04 (repro, the audit's exact observation): with /bin/cp and two
// exact file arguments, swapping them overwrites the file the operator
// listed as the input, using only allowed tokens. Pre-fix the reversed
// call succeeds and `src` holds the other file's bytes; post-fix the call
// is refused before the spawn and `src` is untouched.
#[test]
#[cfg(unix)]
fn reversed_cp_does_not_overwrite_the_intended_input() {
    // Control: forward order copies src -> dst, as the operator intended.
    let dir = unique_dir("cp-control");
    let src = dir.join("src.txt");
    let dst = dir.join("dst.txt");
    std::fs::write(&src, "ORIGINAL-INPUT").expect("write src");
    std::fs::write(&dst, "OTHER").expect("write dst");
    let mut tool = LocalProcess::new(
        "/bin/cp",
        &[src.to_str().expect("utf8"), dst.to_str().expect("utf8")],
    )
    .expect("an absolute program")
    .with_allow_sequence(&[src.to_str().expect("utf8"), dst.to_str().expect("utf8")]);
    run_call(
        &mut tool,
        vec![
            Arg::text(src.to_str().unwrap()),
            Arg::text(dst.to_str().unwrap()),
        ],
    )
    .expect("forward cp must succeed");
    assert_eq!(
        std::fs::read_to_string(&dst).expect("read dst"),
        "ORIGINAL-INPUT",
        "control: forward order copies src into dst"
    );

    // Attack: the same two allowed tokens, reversed. Post-fix this is
    // refused before the spawn; pre-fix it exits 0 and overwrites src.
    let dir2 = unique_dir("cp-reversed");
    let src2 = dir2.join("src.txt");
    let dst2 = dir2.join("dst.txt");
    std::fs::write(&src2, "ORIGINAL-INPUT").expect("write src");
    std::fs::write(&dst2, "OTHER").expect("write dst");
    let mut tool2 = LocalProcess::new(
        "/bin/cp",
        &[src2.to_str().expect("utf8"), dst2.to_str().expect("utf8")],
    )
    .expect("an absolute program")
    .with_allow_sequence(&[src2.to_str().expect("utf8"), dst2.to_str().expect("utf8")]);
    let calls_before = tool2.calls;
    let error = run_call(
        &mut tool2,
        vec![
            Arg::text(dst2.to_str().unwrap()),
            Arg::text(src2.to_str().unwrap()),
        ],
    )
    .expect_err("reversed cp must be refused: the template admits only src dst");
    assert_eq!(error.code(), "rpc/tool-policy", "{error}");
    assert_eq!(tool2.calls, calls_before, "the refused call never spawned");
    assert_eq!(
        std::fs::read_to_string(&src2).expect("read src"),
        "ORIGINAL-INPUT",
        "the refused call left the intended input untouched"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

/// The forward order runs with the intended effect; the reversed order —
/// the same two allowed tokens — is refused before the spawn.
#[test]
fn reversed_echo_operands_are_refused_when_a_sequence_is_configured() {
    let mut tool = echo_tool();
    let forward: Vec<Arg> = echo_argv("alpha", "beta")
        .iter()
        .map(|arg| Arg::text(arg.as_str()))
        .collect();
    let response = run_call(&mut tool, forward).expect("forward order must run");
    assert_eq!(stdout_text(response), "alpha beta");
    assert_eq!(tool.calls, 1, "one admitted call spawned");

    let reversed: Vec<Arg> = echo_argv("beta", "alpha")
        .iter()
        .map(|arg| Arg::text(arg.as_str()))
        .collect();
    let error = run_call(&mut tool, reversed)
        .expect_err("reversed order must be refused: the template admits only alpha beta");
    assert_eq!(error.code(), "rpc/tool-policy", "{error}");
    assert!(
        format!("{error}").contains("sequence"),
        "the refusal names the sequence check: {error}"
    );
    assert_eq!(tool.calls, 1, "the refused call never spawned");
}

/// A call with the wrong arity is refused even when every token it passes
/// is allowlisted: the template is a whole-argv match, not a per-token one.
#[test]
fn a_call_with_the_wrong_arity_is_refused_when_a_sequence_is_configured() {
    let mut tool = echo_tool();
    let short: Vec<Arg> = echo_argv("alpha", "beta")[..echo_argv("alpha", "beta").len() - 1]
        .iter()
        .map(|arg| Arg::text(arg.as_str()))
        .collect();
    let error = run_call(&mut tool, short)
        .expect_err("a missing operand must be refused: the template has two slots");
    assert_eq!(error.code(), "rpc/tool-policy", "{error}");
    assert_eq!(tool.calls, 0, "the refused call never spawned");

    let mut long = echo_argv("alpha", "beta");
    long.push("alpha".to_string());
    let long: Vec<Arg> = long.iter().map(|arg| Arg::text(arg.as_str())).collect();
    let error = run_call(&mut tool, long)
        .expect_err("an extra operand must be refused even though it is an allowed token");
    assert_eq!(error.code(), "rpc/tool-policy", "{error}");
    assert_eq!(tool.calls, 0, "the refused call never spawned");
}

/// A prefix slot inside a template still admits its prefix — and the
/// template still pins the order: the same two prefix-matched tokens
/// swapped are refused.
#[test]
fn a_prefix_slot_still_admits_its_prefix_in_order() {
    let (program, _) = echo_program();
    let full_template = echo_argv("a-*", "b-*");
    let allow: Vec<&str> = full_template.iter().map(String::as_str).collect();
    let mut tool = LocalProcess::new(program, &allow)
        .expect("an absolute program")
        .with_allow_sequence(&full_template.iter().map(String::as_str).collect::<Vec<_>>());
    let forward: Vec<Arg> = echo_argv("a-1", "b-2")
        .iter()
        .map(|arg| Arg::text(arg.as_str()))
        .collect();
    let response = run_call(&mut tool, forward).expect("prefix slots must admit a-1 b-2");
    assert_eq!(stdout_text(response), "a-1 b-2");
    assert_eq!(tool.calls, 1);

    let reversed: Vec<Arg> = echo_argv("b-2", "a-1")
        .iter()
        .map(|arg| Arg::text(arg.as_str()))
        .collect();
    let error =
        run_call(&mut tool, reversed).expect_err("swapped prefix-matched tokens must be refused");
    assert_eq!(error.code(), "rpc/tool-policy", "{error}");
    assert_eq!(tool.calls, 1, "the refused call never spawned");
}

/// Guard: with no template configured the token set still decides, exactly
/// as before — the fix is opt-in, not a silent behaviour change. The
/// reversed order runs, because nothing pins an order.
#[test]
fn without_a_sequence_the_token_set_still_applies() {
    let (program, _) = echo_program();
    let template = echo_argv("alpha", "beta");
    let allow: Vec<&str> = template.iter().map(String::as_str).collect();
    let mut tool = LocalProcess::new(program, &allow).expect("an absolute program");
    let reversed: Vec<Arg> = echo_argv("beta", "alpha")
        .iter()
        .map(|arg| Arg::text(arg.as_str()))
        .collect();
    let response = run_call(&mut tool, reversed).expect("with no template the token set decides");
    assert_eq!(stdout_text(response), "beta alpha");
    assert_eq!(tool.calls, 1);
}

/// Guard: several templates are several allowed orderings — either listed
/// order runs, and an unlisted one is refused.
#[test]
fn a_second_template_admits_a_second_ordering() {
    let (program, _) = echo_program();
    let forward = echo_argv("alpha", "beta");
    let reversed = echo_argv("beta", "alpha");
    let allow: Vec<&str> = forward.iter().map(String::as_str).collect();
    let mut tool = LocalProcess::new(program, &allow)
        .expect("an absolute program")
        .with_allow_sequence(&forward.iter().map(String::as_str).collect::<Vec<_>>())
        .with_allow_sequence(&reversed.iter().map(String::as_str).collect::<Vec<_>>());
    let call_forward: Vec<Arg> = forward.iter().map(|arg| Arg::text(arg.as_str())).collect();
    let response = run_call(&mut tool, call_forward).expect("the first template must run");
    assert_eq!(stdout_text(response), "alpha beta");
    let call_reversed: Vec<Arg> = reversed.iter().map(|arg| Arg::text(arg.as_str())).collect();
    let response = run_call(&mut tool, call_reversed).expect("the second template must run");
    assert_eq!(stdout_text(response), "beta alpha");
    assert_eq!(tool.calls, 2);
}

/// Guard: a template narrows the token allowlist; it never widens it. A
/// slot naming a token outside `allow_args` admits nothing — the per-token
/// refusal still fires first.
#[test]
fn a_template_slot_outside_the_allowlist_admits_nothing() {
    let (program, _) = echo_program();
    let mut tool = LocalProcess::new(program, &["alpha"])
        .expect("an absolute program")
        .with_allow_sequence(&["alpha", "beta"]);
    // "beta" is not an allowed token, so the per-token refusal fires
    // first — the template did not widen the grant. (On Windows the
    // "/C echo" prefix is not in this tool's allowlist either; the
    // refusal is the per-token one either way, which is the point.)
    let call: Vec<Arg> = echo_argv("alpha", "beta")
        .iter()
        .map(|arg| Arg::text(arg.as_str()))
        .collect();
    let error = run_call(&mut tool, call).expect_err("beta is not an allowed token");
    assert_eq!(error.code(), "rpc/tool-policy", "{error}");
    assert!(
        format!("{error}").contains("not allowed"),
        "the refusal is the per-token one, not the sequence one: {error}"
    );
    assert_eq!(tool.calls, 0, "the refused call never spawned");
}

/// Guard: a bare `"*"` slot is inert without the opt-in, exactly like a
/// bare `"*"` token rule (RPC-40) — a template must not smuggle the
/// any-argument grant past it.
#[test]
fn a_star_slot_is_inert_without_the_opt_in() {
    let (program, _) = echo_program();
    let mut tool = LocalProcess::new(program, &["*"])
        .expect("an absolute program")
        .with_allow_sequence(&["*"]);
    let call: Vec<Arg> = echo_argv("alpha", "beta")
        .iter()
        .map(|arg| Arg::text(arg.as_str()))
        .collect();
    let error = run_call(&mut tool, call).expect_err("an inert * rule admits nothing");
    assert_eq!(error.code(), "rpc/tool-policy", "{error}");
    assert_eq!(tool.calls, 0, "the refused call never spawned");
}

/// The hand-written `Debug` still redacts exact entries in the new field:
/// a template slot that is an exact token prints only its length, while a
/// prefix slot prints verbatim — the same rule as `allow_args`.
#[test]
fn debug_redacts_exact_sequence_slots_like_allow_args() {
    let (program, _) = echo_program();
    let tool = LocalProcess::new(program, &["alpha"])
        .expect("an absolute program")
        .with_allow_sequence(&["alpha", "b-*"]);
    let rendered = format!("{tool:?}");
    assert!(
        !rendered.contains("alpha"),
        "an exact sequence slot must not leak into Debug: {rendered}"
    );
    assert!(
        rendered.contains("b-*"),
        "a prefix sequence slot prints verbatim, like a prefix rule: {rendered}"
    );
}

//! Investigation skills served as MCP prompts.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::Stdio;

use common::McpProcess;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SKILLS: [&str; 6] = [
    "compromised_user_skill",
    "incident_investigation_skill",
    "ioc_sweep_skill",
    "kql_hunting_skill",
    "live_response_script_skill",
    "persistence_hunt_skill",
];

fn prompt_text(resp: &Value) -> &str {
    resp["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("no prompt text in {resp}"))
}

#[test]
fn test_prompts_are_listed_with_their_arguments() {
    let mut server = McpProcess::start(&["--read-only"], &[]);
    let resp = server.request("prompts/list", json!({}));
    let prompts = resp["result"]["prompts"].as_array().expect("prompts array");
    let mut names: Vec<&str> = prompts.iter().filter_map(|p| p["name"].as_str()).collect();
    names.sort();
    assert_eq!(names, SKILLS);

    let ioc = prompts
        .iter()
        .find(|p| p["name"] == "ioc_sweep_skill")
        .unwrap();
    let args: Vec<(&str, bool)> = ioc["arguments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["name"].as_str().unwrap(),
                a["required"].as_bool().unwrap_or(false),
            )
        })
        .collect();
    assert!(args.contains(&("indicators", true)));
    assert!(args.contains(&("lookback", false)));
    assert!(server.shutdown().success());
}

#[test]
fn test_ioc_sweep_renders_classified_kql() {
    let mut server = McpProcess::start(&["--read-only"], &[]);
    let resp = server.request(
        "prompts/get",
        json!({ "name": "ioc_sweep_skill", "arguments": { "indicators": "1.2.3.4, evil[.]example[.]com", "lookback": "3d" } }),
    );
    let text = prompt_text(&resp);
    assert!(text.contains("# Indicator (IOC) Sweep"));
    assert!(text.contains("let lookback = 3d;"));
    assert!(text.contains("let ips = dynamic([\"1.2.3.4\"]);"));
    assert!(text.contains("let domains = dynamic([\"evil.example.com\"]);"));
    assert!(text.contains("DeviceNetworkEvents"));
    assert!(server.shutdown().success());
}

#[test]
fn test_prompt_arguments_are_validated() {
    let mut server = McpProcess::start(&["--read-only"], &[]);
    let resp = server.request(
        "prompts/get",
        json!({ "name": "compromised_user_skill", "arguments": { "account": "a\" | take 1" } }),
    );
    assert!(resp.get("error").is_some(), "expected an error: {resp}");

    let resp = server.request(
        "prompts/get",
        json!({ "name": "compromised_user_skill", "arguments": { "account": "jdoe@contoso.com", "lookback": "14d" } }),
    );
    let text = prompt_text(&resp);
    assert!(text.contains("AccountUpn =~ \"jdoe@contoso.com\""));
    assert!(text.contains("ago(14d)"));
    assert!(!text.contains("<account>"));
    assert!(server.shutdown().success());
}

#[test]
fn test_kql_hunting_skill_needs_no_arguments() {
    let mut server = McpProcess::start(&[], &[]);
    let resp = server.request("prompts/get", json!({ "name": "kql_hunting_skill" }));
    assert!(prompt_text(&resp).contains("DeviceProcessEvents"));
    assert!(server.shutdown().success());
}

#[test]
fn test_live_response_script_skill_fills_machine_id_and_rejects_bad_ids() {
    let machine = "1e5bc9d7e413ddd7902c2932e418702b84d0cc07";
    let mut server = McpProcess::start(&[], &[]);
    let resp = server.request(
        "prompts/get",
        json!({ "name": "live_response_script_skill", "arguments": { "machine_id": machine, "goal": "list autoruns" } }),
    );
    let text = prompt_text(&resp);
    assert!(
        text.contains("\"action\": \"run_library_script\""),
        "{text}"
    );
    assert!(
        text.contains(&format!("\"machine_id\": \"{machine}\"")),
        "{text}"
    );
    assert!(!text.contains("<machine id>"), "{text}");
    assert!(text.contains("list autoruns"), "{text}");

    let resp = server.request(
        "prompts/get",
        json!({ "name": "live_response_script_skill", "arguments": { "machine_id": "host01\" }" } }),
    );
    assert!(resp["error"].is_object(), "{resp}");
    assert!(server.shutdown().success());
}

const SKILL_URI: &str = "skill://defender-hunting/SKILL.md";

fn read_text(server: &mut McpProcess, uri: &str) -> String {
    let resp = server.request("resources/read", json!({ "uri": uri }));
    resp["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("no text for {uri} in {resp}"))
        .to_string()
}

#[test]
fn test_hunting_skill_is_served_through_the_skills_extension() {
    let mut server = McpProcess::start(&["--read-only"], &[]);
    let resp = server.request("skills/list", json!({}));
    let skills = resp["result"]["skills"]
        .as_array()
        .unwrap_or_else(|| panic!("no skills in {resp}"));
    assert_eq!(skills.len(), 1, "{resp}");
    let skill = &skills[0];
    assert_eq!(skill["uri"], SKILL_URI);
    assert_eq!(skill["frontmatter"]["name"], "defender-hunting");
    assert_eq!(resp["result"]["ttlMs"], 3_600_000, "{resp}");
    let manifest = skill["resources"].as_array().expect("file manifest");
    assert_eq!(manifest.len(), 7, "{skill}");

    let got = server.request("skills/get", json!({ "uri": SKILL_URI }));
    assert_eq!(&got["result"]["skill"], skill, "{got}");

    // Every manifest entry reads back with the digest it was listed with.
    for entry in manifest {
        let uri = entry["uri"].as_str().expect("entry uri");
        let text = read_text(&mut server, uri);
        let hex: String = Sha256::digest(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let digest = format!("sha256:{hex}");
        assert_eq!(entry["digest"], digest, "{uri}");
    }

    let skill_md = read_text(&mut server, SKILL_URI);
    assert!(skill_md.contains("references/techniques.md"));
    let kql = read_text(&mut server, "skill://defender-hunting/references/kql.md");
    for needle in [
        "defender_hunting",
        "maxRows",
        "truncated",
        "timespan",
        "arg_min",
        "dcount(DeviceName)",
    ] {
        assert!(kql.contains(needle), "kql.md lacks {needle}");
    }

    let resp = server.request(
        "skills/get",
        json!({ "uri": "skill://defender-hunting/other/SKILL.md" }),
    );
    assert!(resp.get("error").is_some(), "expected an error: {resp}");
    let resp = server.request(
        "resources/read",
        json!({ "uri": "skill://ms-defender/kql-hunting" }),
    );
    assert!(resp.get("error").is_some(), "expected an error: {resp}");
    assert!(server.shutdown().success());
}

/// Sends `initialize` naming `requested` to a fresh server and returns the response, with the
/// child and its pipes for the rest of the session.
fn legacy_initialize(
    requested: &str,
) -> (
    std::process::Child,
    std::process::ChildStdin,
    BufReader<std::process::ChildStdout>,
    Value,
) {
    let mut child = common::server_command(&["--read-only"], &[])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn server");
    let mut stdin = child.stdin.take().expect("child stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("child stdout"));
    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": requested,
            "capabilities": {},
            "clientInfo": { "name": "legacy", "version": "0" }
        }
    });
    writeln!(stdin, "{init}").expect("write initialize");
    stdin.flush().expect("flush initialize");
    let mut line = String::new();
    stdout
        .read_line(&mut line)
        .expect("read initialize response");
    let resp: Value = serde_json::from_str(&line).expect("JSON response");
    (child, stdin, stdout, resp)
}

#[test]
fn test_legacy_initialize_is_accepted() {
    let (mut child, mut stdin, mut stdout, resp) = legacy_initialize("2025-11-25");
    assert_eq!(resp["result"]["protocolVersion"], "2025-11-25", "{resp}");
    for msg in [
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    ] {
        writeln!(stdin, "{msg}").expect("write request");
    }
    stdin.flush().expect("flush requests");
    let mut line = String::new();
    stdout
        .read_line(&mut line)
        .expect("read tools/list response");
    let resp: Value = serde_json::from_str(&line).expect("JSON response");
    assert_eq!(resp["id"], 2, "{resp}");
    let tools = resp["result"]["tools"].as_array().expect("tools array");
    assert!(!tools.is_empty(), "{resp}");
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();

    // `initialize` naming 2026-07-28 (which has no handshake) falls back to the newest legacy
    // revision instead of failing.
    let (mut child, stdin, _stdout, resp) = legacy_initialize("2026-07-28");
    assert_eq!(resp["result"]["protocolVersion"], "2025-11-25", "{resp}");
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn test_instructions_are_short_and_point_to_the_skill() {
    let server = common::test_server("http://127.0.0.1:9", common::base_config());
    let info = rmcp::ServerHandler::get_info(&server);
    let instructions = info.instructions.expect("instructions");
    // Agent runtimes truncate longer instructions (omp keeps 4000 characters).
    assert!(
        instructions.chars().count() < 4000,
        "instructions are {} characters",
        instructions.chars().count()
    );
    assert!(instructions.contains(SKILL_URI));
    for tool in [
        "defender_hunting",
        "defender_ti",
        "defender_incidents_alerts",
        "defender_machines",
        "defender_vulnerabilities",
        "defender_forensics",
        "defender_response",
        "defender_device_response",
        "defender_indicators",
        "defender_triage",
    ] {
        assert!(instructions.contains(tool), "instructions lack {tool}");
    }
    let caps = info.capabilities;
    assert!(caps.tools.is_some() && caps.prompts.is_some() && caps.resources.is_some());
    assert!(
        caps.extensions
            .as_ref()
            .is_some_and(|e| e.contains_key("io.modelcontextprotocol/skills")),
        "skills extension not declared: {:?}",
        caps.extensions
    );
    assert_eq!(info.server_info.name, "microsoft-defender-mcp");
}

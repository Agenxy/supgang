use super::{duration, parse_since};
use crate::{
    cli::run,
    ids::NodeId,
    record::ServiceName,
    tunnel_log::{Direction, Outcome, TunnelLog},
};

type Error = Box<dyn std::error::Error>;

#[test]
fn since_reads_ages_and_times_and_refuses_everything_else() {
    assert_eq!(parse_since("90s", 1_000), Some(910));
    assert_eq!(parse_since("2h", 10_000), Some(2_800));
    assert_eq!(parse_since("1d", 100), Some(0));
    assert_eq!(parse_since("1970-01-01T00:01:00Z", 1_000), Some(60));
    for wrong in [
        "",
        "7",
        "d",
        "-1d",
        "1w",
        "1.5h",
        "yesterday",
        "99999999999999999999d",
        "9999999999999999999d",
    ] {
        assert_eq!(parse_since(wrong, 1_000), None, "{wrong}");
    }
    assert_eq!(
        (duration(119), duration(120), duration(7_260)),
        ("119 s".to_owned(), "2 min".to_owned(), "2 h 1 min".to_owned())
    );
}

fn output(arguments: &[&str]) -> (bool, String) {
    let (mut output, mut error) = (Vec::new(), Vec::new());
    let code = run(arguments.iter().copied(), &mut output, &mut error);
    let text = if output.is_empty() { error } else { output };
    (
        code == std::process::ExitCode::SUCCESS,
        String::from_utf8_lossy(&text).into_owned(),
    )
}

#[tokio::test]
async fn the_command_filters_by_peer_and_time_and_limits_from_the_newest() -> Result<(), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let state_path = temporary.path().join("state");
    drop(crate::state::initialize(&state_path)?);
    let path = state_path.to_str().ok_or("non-UTF-8 test state")?;
    let (one, other) = (NodeId::from_bytes([0xab; 32]), NodeId::from_bytes([0xcd; 32]));
    let log = TunnelLog::start(&state_path);
    let ssh = ServiceName::new("ssh")?;
    let mut open = log.attempt(one, Direction::Inbound, Some(ssh.clone())).open();
    open.ended_cleanly();
    drop(open);
    log.attempt(other, Direction::Outbound, Some(ssh))
        .refuse(Outcome::NotExposed);
    log.session_refused(one, Direction::Inbound, Outcome::Blocked);
    log.close().await;

    let selector = one.to_string();
    let base = ["supgang", "--state-dir", path, "--json", "tunnel-log"];
    let json = |more: &[&str]| -> Result<serde_json::Value, Error> {
        let (ok, text) = output(&[&base[..], more].concat());
        assert!(ok, "{text}");
        Ok(serde_json::from_str(&text)?)
    };
    let outcomes = |value: &serde_json::Value| {
        let rows = value.get("records").and_then(serde_json::Value::as_array);
        rows.into_iter()
            .flatten()
            .map(|row| {
                let text = |key: &str| {
                    row.get(key)
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("-")
                        .to_owned()
                };
                format!("{} {} {}", text("event"), text("scope"), text("outcome"))
            })
            .collect::<Vec<_>>()
    };
    let all = json(&[])?;
    assert_eq!(all.get("schema"), Some(&serde_json::json!("supgang.tunnel-log/v1")));
    assert_eq!(all.get("damaged"), Some(&serde_json::json!(0)));
    assert_eq!(
        outcomes(&all),
        [
            "started - -",
            "opened tunnel opened",
            "closed tunnel closed",
            "refused tunnel not-exposed",
            "refused session blocked"
        ]
    );
    let theirs = json(&["--peer", &selector, "--since", "1h", "--limit", "2"])?;
    assert_eq!(outcomes(&theirs), ["closed tunnel closed", "refused session blocked"]);
    assert_eq!(theirs.get("omitted"), Some(&serde_json::json!(1)));
    assert_eq!(outcomes(&json(&["--since", "2999-01-01T00:00:00Z"])?), [""; 0]);

    let (ok, text) = output(&["supgang", "--state-dir", path, "tunnel-log"]);
    assert!(
        ok && text.contains("from (no record) [abababab]  ssh  closed after 0 s"),
        "{text}"
    );
    assert!(text.contains("to   (no record) [cdcdcdcd]  ssh  not-exposed"), "{text}");
    let (ok, text) = output(&["supgang", "--state-dir", path, "tunnel-log", "--since", "soon"]);
    assert!(!ok && text.contains("is not a time"), "{text}");
    Ok(())
}

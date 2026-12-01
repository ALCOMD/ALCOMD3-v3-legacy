use clap::Parser;
use std::path::PathBuf;
#[derive(Parser)]
#[command(version, about = "Complete a confirmed ALCOMD3 handoff transaction")]
struct Arguments {
    #[arg(long,required_unless_present_any=["machine_retirement_transfer","machine_retirement_stdin","confirm_no_source","macos_retirement_request"])]
    request: Option<PathBuf>,
    #[arg(long, requires="ack_nonce", conflicts_with_all=["request","machine_retirement_transfer","machine_retirement_stdin"])]
    confirm_no_source: Option<PathBuf>,
    #[arg(long, requires="macos_request_sha256", conflicts_with_all=["request","confirm_no_source","machine_retirement_transfer","machine_retirement_stdin","ack_nonce","source_pid","source_start_time","requester_pid"])]
    macos_retirement_request: Option<PathBuf>,
    #[arg(long, requires = "macos_retirement_request")]
    macos_request_sha256: Option<String>,
    #[arg(long)]
    ack_nonce: Option<uuid::Uuid>,
    #[arg(long, requires = "source_start_time")]
    source_pid: Option<u32>,
    #[arg(long, requires = "source_pid")]
    source_start_time: Option<u64>,
    #[arg(long,requires="requester_pid",conflicts_with_all=["request","machine_retirement_stdin"])]
    machine_retirement_transfer: Option<String>,
    #[arg(long,requires="requester_pid",conflicts_with_all=["request","machine_retirement_transfer"])]
    machine_retirement_stdin: bool,
    #[arg(long)]
    requester_pid: Option<u32>,
}
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Arguments::parse();
    if let Some(path) = args.macos_retirement_request {
        let result = alcomd3_handoff::macos_retirement_worker(
            &path,
            args.macos_request_sha256
                .as_deref()
                .expect("clap required request digest"),
        )?;
        println!("{}", serde_json::to_string(&result)?);
        return Ok(());
    }
    if args.machine_retirement_transfer.is_some() || args.machine_retirement_stdin {
        let result = tokio::task::spawn_blocking(move || {
            alcomd3_handoff::machine::worker(
                args.machine_retirement_transfer.as_deref(),
                args.machine_retirement_stdin,
                args.requester_pid.expect("clap required requester"),
            )
        })
        .await??;
        std::process::exit(result as i32);
    }
    if let Some(path) = args.confirm_no_source {
        return alcomd3_handoff::run_no_source(
            &path,
            args.ack_nonce.expect("clap required nonce"),
            args.source_pid.zip(args.source_start_time),
        )
        .await;
    }
    let request = args.request.expect("clap required request");
    let result = alcomd3_handoff::run(
        &request,
        args.ack_nonce.unwrap_or_else(uuid::Uuid::new_v4),
        args.source_pid.zip(args.source_start_time),
    )
    .await;
    if let Err(error) = result {
        anyhow::bail!(alcomd3_handoff::source_error_message(&error));
    }
    Ok(())
}

#[cfg(test)]
mod argument_tests {
    use super::*;
    fn worker_arguments() -> Vec<String> {
        vec![
            "alcomd3-handoff".into(),
            "--macos-retirement-request".into(),
            "/isolated/worker-request.json".into(),
            "--macos-request-sha256".into(),
            "1".repeat(64),
        ]
    }
    #[test]
    fn mac_worker_requires_both_private_arguments_without_a_profile_request() {
        assert!(Arguments::try_parse_from(["helper"]).is_err());
        let parsed =
            Arguments::try_parse_from(worker_arguments()).expect("dedicated worker arguments");
        assert!(
            parsed.request.is_none()
                && parsed.confirm_no_source.is_none()
                && parsed.ack_nonce.is_none()
        );
        assert!(
            Arguments::try_parse_from([
                "helper",
                "--macos-retirement-request",
                "/isolated/request.json"
            ])
            .is_err()
        );
        assert!(Arguments::try_parse_from(["helper", "--macos-request-sha256", "digest"]).is_err());
    }
    #[test]
    fn mac_worker_cannot_enter_normal_profile_or_other_worker_modes() {
        for extra in [
            vec!["--request", "/isolated/profile.json"],
            vec![
                "--confirm-no-source",
                "/isolated/profile.json",
                "--ack-nonce",
                "00000000-0000-4000-8000-000000000001",
            ],
            vec!["--machine-retirement-stdin", "--requester-pid", "1"],
            vec![
                "--machine-retirement-transfer",
                "fixture",
                "--requester-pid",
                "1",
            ],
            vec!["--ack-nonce", "00000000-0000-4000-8000-000000000001"],
            vec!["--source-pid", "1", "--source-start-time", "1"],
            vec!["--requester-pid", "1"],
        ] {
            let mut args = worker_arguments();
            args.extend(extra.into_iter().map(str::to_owned));
            assert!(Arguments::try_parse_from(args).is_err());
        }
    }
}

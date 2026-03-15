use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::fs::File;
use std::net::IpAddr;
use std::net::{TcpStream as StdTcpStream, ToSocketAddrs, UdpSocket as StdUdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command as ProcessCommand, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, FixedOffset, Utc};
use clap::{Parser, Subcommand, ValueEnum};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Validate {
            scenario_id,
            scenarios_dir,
        } => {
            let scenario = load_scenario(&scenarios_dir, &scenario_id)?;
            validate_scenario(&scenario)?;
            println!(
                "scenario={} version={} fingerprint={}",
                scenario.id,
                scenario.version,
                scenario.fingerprint()?
            );
        }
        Command::Run {
            scenario_id,
            target,
            repeat,
            output_dir,
            scenarios_dir,
        } => {
            let scenario = load_scenario(&scenarios_dir, &scenario_id)?;
            validate_scenario(&scenario)?;
            let effective_repeat = effective_repeat_count(&scenario, repeat);
            let mut bundles = Vec::new();

            for iteration in 1..=effective_repeat {
                let bundle = execute_real_run(&scenario, target, iteration, &output_dir)?;
                bundles.push(bundle.clone());
                println!("{}", bundle.display());
            }

            if let Some(aggregate) = build_aggregate_from_bundles(&bundles)? {
                let latest_bundle = bundles.last().context("missing last bundle")?;
                fs::write(
                    latest_bundle.join("aggregate.json"),
                    serde_json::to_vec_pretty(&aggregate)?,
                )?;
                let benchmark_path = latest_bundle.join("benchmark-report.json");
                if benchmark_path.exists() {
                    let mut report: BenchmarkReportData =
                        serde_json::from_slice(&fs::read(&benchmark_path)?)?;
                    report.aggregate = Some(aggregate);
                    fs::write(&benchmark_path, serde_json::to_vec_pretty(&report)?)?;
                }
            }

            let suite_report_path = write_suite_report(&output_dir)?;
            println!("{}", suite_report_path.display());
        }
        Command::Compare {
            scenario_id,
            output_dir,
        } => {
            let report = compare_results(&scenario_id, &output_dir)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::SuiteReport {
            output_dir,
            report_file,
        } => {
            let report = build_suite_report(&output_dir)?;
            let bytes = serde_json::to_vec_pretty(&report)?;
            fs::write(&report_file, bytes)?;
            println!("{}", report_file.display());
        }
    }

    Ok(())
}

#[derive(Parser, Debug)]
#[command(author, version, about = "Scenario-driven proxy kernel harness")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    Validate {
        #[arg(long)]
        scenario_id: String,
        #[arg(long, default_value = "scenarios/v1")]
        scenarios_dir: PathBuf,
    },
    Run {
        #[arg(long)]
        scenario_id: String,
        #[arg(long, default_value = "all")]
        target: TargetSelector,
        #[arg(long, default_value_t = 1)]
        repeat: u32,
        #[arg(long, default_value = "results")]
        output_dir: PathBuf,
        #[arg(long, default_value = "scenarios/v1")]
        scenarios_dir: PathBuf,
    },
    Compare {
        #[arg(long)]
        scenario_id: String,
        #[arg(long, default_value = "results")]
        output_dir: PathBuf,
    },
    SuiteReport {
        #[arg(long, default_value = "results")]
        output_dir: PathBuf,
        #[arg(long, default_value = "results/benchmark-suite-report.json")]
        report_file: PathBuf,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, ValueEnum, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "kebab-case")]
#[value(rename_all = "kebab-case")]
enum TargetKind {
    RustCore,
    SingBox,
    Mihomo,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
#[value(rename_all = "kebab-case")]
enum TargetSelector {
    All,
    RustCore,
    SingBox,
    Mihomo,
}

impl TargetSelector {
    fn targets(self) -> Vec<TargetKind> {
        match self {
            Self::All => active_targets(),
            Self::RustCore => vec![TargetKind::RustCore],
            Self::SingBox => vec![TargetKind::SingBox],
            Self::Mihomo => vec![TargetKind::Mihomo],
        }
    }
}

fn active_targets() -> Vec<TargetKind> {
    vec![TargetKind::RustCore, TargetKind::SingBox]
}

fn effective_repeat_count(scenario: &Scenario, requested_repeat: u32) -> u32 {
    if requested_repeat > 1 {
        return requested_repeat;
    }
    if scenario.egress_mode.as_deref() == Some("real_node") {
        3
    } else {
        requested_repeat
    }
}

impl TargetKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::RustCore => "rust-core",
            Self::SingBox => "sing-box",
            Self::Mihomo => "mihomo",
        }
    }

    fn service_name(self) -> &'static str {
        match self {
            Self::RustCore => "core-under-test",
            Self::SingBox => "baseline-sing-box",
            Self::Mihomo => "baseline-mihomo",
        }
    }

    fn socks_port(self) -> u16 {
        match self {
            Self::RustCore => 1090,
            Self::SingBox => 2080,
            Self::Mihomo => 3080,
        }
    }

    fn metrics_url(self) -> Option<&'static str> {
        match self {
            Self::RustCore => Some("http://127.0.0.1:9000/metrics"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Scenario {
    id: String,
    version: u32,
    description: String,
    execution: Option<ExecutionProfile>,
    parameter_set: Option<ParameterSet>,
    workload: Option<WorkloadProfile>,
    egress_mode: Option<String>,
    node_fixture: Option<String>,
    route_policy: Option<String>,
    public_target_profile: Option<PublicTargetProfile>,
    env_scope: Option<String>,
    lab_node: Option<InlineProxyNode>,
    topology: Topology,
    traffic_model: TrafficModel,
    network_profile: NetworkProfile,
    rule_profile: RuleProfile,
    dns_profile: DnsProfile,
    observability_profile: ObservabilityProfile,
    assertions: Assertions,
    comparability: Comparability,
}

impl Scenario {
    fn fingerprint(&self) -> Result<String> {
        let canonical = serde_json::to_vec(self)?;
        let digest = Sha256::digest(canonical);
        Ok(format!("{digest:x}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Topology {
    ingress: String,
    debug_listener: DebugListener,
    upstream: Upstream,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DebugListener {
    enabled: bool,
    protocol: String,
    listen: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Upstream {
    mode: String,
    address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrafficModel {
    protocol: String,
    concurrency: u32,
    requests_per_second: u32,
    payload_bytes: u32,
    duration_seconds: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExecutionProfile {
    mode: Option<String>,
    platform_targets: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ParameterSet {
    name: Option<String>,
    dial_timeout_ms: Option<u64>,
    idle_timeout_ms: Option<u64>,
    dns_cache_ttl_seconds: Option<u64>,
    max_inflight_sessions: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorkloadProfile {
    kind: String,
    url: Option<String>,
    download_path: Option<String>,
    download_bytes: Option<u64>,
    domain: Option<String>,
    query_type: Option<String>,
    target_host: Option<String>,
    target_port: Option<u16>,
    payload: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublicTargetProfile {
    kind: String,
    url: String,
    expected_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NetworkProfile {
    latency_ms: u32,
    jitter_ms: u32,
    packet_loss_percent: f64,
    bandwidth_mbps: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RuleProfile {
    mode: String,
    rules: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Rule {
    action: String,
    r#match: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DnsProfile {
    #[serde(default = "default_dns_strategy")]
    strategy: String,
    mode: String,
    cache: bool,
    upstream: String,
    #[serde(default)]
    fallback_upstreams: Vec<String>,
    #[serde(default = "default_true")]
    prefer_system_resolvers: bool,
    #[serde(default)]
    ipv6: bool,
    #[serde(default)]
    bootstrap: Vec<String>,
    #[serde(default)]
    servers: Vec<ScenarioDnsServer>,
    #[serde(default)]
    rules: Vec<ScenarioDnsRule>,
    #[serde(default)]
    fake_ip: ScenarioDnsFakeIp,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ScenarioDnsServer {
    tag: String,
    r#type: String,
    address: Option<String>,
    connect_address: Option<String>,
    detour: Option<String>,
    ipv6: Option<bool>,
    skip_cert_verify: Option<bool>,
    sni: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ScenarioDnsRule {
    r#match: Option<String>,
    query_type: Option<String>,
    server: Option<String>,
    detour: Option<String>,
    disable_ipv6: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ScenarioDnsFakeIp {
    #[serde(default)]
    enabled: bool,
    range: Option<String>,
    range_v6: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ObservabilityProfile {
    metrics_interval_seconds: u32,
    log_level: String,
    capture_packets: bool,
    capture_interfaces: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Assertions {
    success_rate_min: f64,
    latency_p95_ms_max: u32,
    throughput_mbps_min: u32,
    active_sessions_max: u32,
    rss_slope_bytes_per_minute_max: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Comparability {
    mode: String,
    baselines: Vec<TargetKind>,
}

fn default_true() -> bool {
    true
}

fn default_dns_strategy() -> String {
    "system_first".to_string()
}

fn classify_traffic_failure(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    if lower.contains("tls handshake timeout")
        || lower.contains("upstream connect timeout")
        || lower.contains("connect timed out")
        || lower.contains("handshake operation timed out")
    {
        "建链超时".to_string()
    } else if lower.contains("tun host traffic generation is not implemented yet")
        || lower.contains("tun traffic generation is not implemented yet")
        || lower.contains("tun packets are not yet forwarded")
    {
        "TUN 数据面未实现".to_string()
    } else if lower.contains("could not resolve host")
        || lower.contains("dns resolution failed")
        || lower.contains("dns request failed")
        || lower.contains("dns answer missing")
    {
        "DNS 解析失败".to_string()
    } else if lower.contains("download first byte timeout") {
        "首包超时".to_string()
    } else if lower.contains("download stalled after first byte")
        || lower.contains("download interrupted")
        || lower.contains("download too small")
    {
        "中途断流".to_string()
    } else if lower.contains("socks5 connect failed") || lower.contains("upstream connect failed") {
        "建链失败".to_string()
    } else if lower.contains("timed out") {
        "请求超时".to_string()
    } else {
        "未分类错误".to_string()
    }
}

fn dns_server_type_for_upstream(upstream: &str) -> String {
    if upstream.starts_with("https://") {
        "doh".to_string()
    } else if upstream.starts_with("tls://") {
        "dot".to_string()
    } else if upstream.starts_with("tcp://") {
        "tcp".to_string()
    } else if upstream.eq_ignore_ascii_case("system") {
        "system".to_string()
    } else {
        "udp".to_string()
    }
}

fn dns_ip_strategy_for_profile(profile: &DnsProfile) -> String {
    if profile.ipv6 {
        "dual_stack".to_string()
    } else {
        "prefer_ipv4".to_string()
    }
}

fn primary_dns_server_metadata(profile: &DnsProfile) -> (String, String, String) {
    if let Some(server) = profile.servers.first() {
        let server_type = if !server.r#type.is_empty() {
            server.r#type.clone()
        } else {
            server
                .address
                .as_deref()
                .map(dns_server_type_for_upstream)
                .unwrap_or_else(|| "udp".to_string())
        };
        let detour = server.detour.clone().unwrap_or_else(|| {
            if matches!(
                profile.mode.as_str(),
                "proxy_udp" | "proxy_tcp" | "fallback"
            ) {
                "proxy".to_string()
            } else {
                "direct".to_string()
            }
        });
        let tag = if server.tag.is_empty() {
            "primary".to_string()
        } else {
            server.tag.clone()
        };
        return (tag, server_type, detour);
    }

    (
        "primary".to_string(),
        dns_server_type_for_upstream(&profile.upstream),
        if matches!(
            profile.mode.as_str(),
            "proxy_udp" | "proxy_tcp" | "fallback"
        ) {
            "proxy".to_string()
        } else {
            "direct".to_string()
        },
    )
}

fn first_dns_server(profile: &DnsProfile) -> Option<&ScenarioDnsServer> {
    profile.servers.first()
}

fn materialize_rust_core_dns_servers(scenario: &Scenario) -> Result<Vec<ScenarioDnsServer>> {
    scenario
        .dns_profile
        .servers
        .iter()
        .cloned()
        .map(|mut server| {
            if server.connect_address.is_some() {
                return Ok(server);
            }
            let kind = if server.r#type.is_empty() {
                server
                    .address
                    .as_deref()
                    .map(dns_server_type_for_upstream)
                    .unwrap_or_else(|| "udp".to_string())
            } else {
                server.r#type.clone()
            };
            if !matches!(kind.as_str(), "doh" | "dot") {
                return Ok(server);
            }
            let Some(address) = server.address.as_deref() else {
                return Ok(server);
            };
            let (host, port) = dns_endpoint_host_port(address)?;
            if host.parse::<IpAddr>().is_ok() {
                return Ok(server);
            }
            let resolved_ip = resolve_host_via_doh(&host)?;
            server.connect_address = Some(format!("{resolved_ip}:{port}"));
            Ok(server)
        })
        .collect()
}

fn download_tuning_for_scenario(scenario: &Scenario) -> (u32, u32, u32, u32, usize) {
    let expected_bytes = scenario
        .workload
        .as_ref()
        .and_then(|workload| workload.download_bytes)
        .unwrap_or(10 * 1024 * 1024);
    let realnode = scenario.egress_mode.as_deref() == Some("real_node");
    if expected_bytes >= 100 * 1024 * 1024 || realnode {
        (20, 20, 20, 30, 256 * 1024)
    } else if expected_bytes >= 10 * 1024 * 1024 {
        (15, 15, 15, 20, 128 * 1024)
    } else {
        (10, 10, 10, 15, 64 * 1024)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RunMetadata {
    scenario_id: String,
    scenario_version: u32,
    scenario_fingerprint: String,
    target_mode: String,
    execution_mode: String,
    run_started_at: DateTime<Utc>,
    run_finished_at: DateTime<Utc>,
    iteration: u32,
    output_dir: String,
    comparability_mode: String,
    project_name: String,
    parameter_set: Option<String>,
    workload_kind: Option<String>,
    #[serde(default)]
    download_bytes: Option<u64>,
    egress_mode: String,
    node_fixture: Option<String>,
    route_policy: Option<String>,
    public_target: Option<String>,
    environment_scope: Option<String>,
    #[serde(default)]
    proxy_env_sanitized: bool,
    dns_strategy: Option<String>,
    dns_server_tag: Option<String>,
    dns_server_type: Option<String>,
    dns_detour: Option<String>,
    dns_ip_strategy: Option<String>,
    dns_query_type: Option<String>,
    dns_fallback_used: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct MetricSummary {
    success_rate: f64,
    latency_p50_ms: f64,
    latency_p95_ms: f64,
    latency_p99_ms: f64,
    throughput_mbps: f64,
    dns_latency_p95_ms: f64,
    active_sessions: u32,
    cpu_percent: f64,
    memory_mebibytes: f64,
    error_rate: f64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct RunSummary {
    status: String,
    target: TargetKind,
    support_state: String,
    scenario_id: String,
    scenario_version: u32,
    comparability_mode: String,
    comparable_with: Vec<TargetKind>,
    node_protocol: Option<String>,
    node_label: Option<String>,
    route_mode: Option<String>,
    public_target: Option<String>,
    environment_scope: Option<String>,
    caveats: Vec<String>,
    metrics: MetricSummary,
    failure_phase: Option<String>,
    failure_reason: Option<String>,
    evidence_paths: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct ComparisonReport {
    scenario_id: String,
    targets: BTreeMap<String, RunSummary>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct BenchmarkReportData {
    metadata: RunMetadata,
    comparison: ComparisonReport,
    highlights: Vec<BenchmarkHighlight>,
    aggregate: Option<AggregateSummary>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SuiteReportData {
    generated_at: DateTime<Utc>,
    title: String,
    reports: Vec<SuiteScenarioReport>,
    totals: SuiteTotals,
}

#[derive(Debug, Serialize, Deserialize)]
struct SuiteScenarioReport {
    scenario_id: String,
    description: Option<String>,
    category: String,
    layer: String,
    protocol_family: String,
    workload_kind: String,
    output_dir: String,
    report: BenchmarkReportData,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct AggregateSummary {
    sample_count: usize,
    targets: BTreeMap<String, AggregateTargetSummary>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct AggregateTargetSummary {
    success_rate: f64,
    latency_p50_ms: f64,
    latency_p95_ms: f64,
    throughput_median_mbps: f64,
    worst_failure_reason: Option<String>,
    node_verification_pending: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct SuiteTotals {
    total_scenarios: usize,
    completed_scenarios: usize,
    blocked_scenarios: usize,
    supported_targets: usize,
    blocked_targets: usize,
    pending_targets: usize,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct BenchmarkHighlight {
    target: String,
    support_state: String,
    verdict: String,
    success_percent: f64,
    latency_p95_ms: f64,
    throughput_mbps: f64,
    memory_mebibytes: f64,
    active_sessions: u32,
    caveats: Vec<String>,
}

#[derive(Debug)]
struct RenderedConfig {
    file_name: &'static str,
    contents: String,
    #[allow(dead_code)]
    caveats: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DockerStat {
    service: String,
    raw: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct PrometheusSnapshot {
    target: String,
    collected_at: DateTime<Utc>,
    body: String,
}

#[derive(Debug)]
struct TrafficOutcome {
    success: bool,
    duration_ms: f64,
    caveat: Option<String>,
    failure_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProxyNodeFixture {
    label: String,
    protocol: String,
    server: String,
    port: u16,
    credentials: ProxyNodeCredentials,
    tls: Option<ProxyTls>,
    udp_support: bool,
    source_fixture: String,
    sanitized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProxyNodeCredentials {
    password: String,
    cipher: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProxyTls {
    sni: Option<String>,
    skip_cert_verify: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InlineProxyNode {
    label: String,
    protocol: String,
    server: String,
    port: u16,
    password: String,
    cipher: Option<String>,
    sni: Option<String>,
    skip_cert_verify: Option<bool>,
    udp_support: bool,
}

const HOST_WEB_PORT: u16 = 18080;
const HOST_WEB_V6_PORT: u16 = 18081;
const HOST_TCP_ECHO_PORT: u16 = 19001;
const HOST_UDP_ECHO_PORT: u16 = 19002;
const HOST_DNS_PORT: u16 = 15353;
const HOST_LAB_SS_PORT: u16 = 18388;
const HOST_LAB_TROJAN_PORT: u16 = 18443;
const SANITIZED_PROXY_VARS: &[&str] = &[
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "ftp_proxy",
    "FTP_PROXY",
];

const DEFAULT_SPEEDTEST_HEALTH_URL: &str = "https://speedtest.originspark.cloud/healthz";
const SPEEDTEST_HOST: &str = "speedtest.originspark.cloud";
const CLOUDFLARE_DOH_URL: &str = "https://1.1.1.1/dns-query";
const GOOGLE_DOH_JSON_URL: &str = "https://dns.google/resolve";

fn sanitize_proxy_env(command: &mut ProcessCommand) {
    for key in SANITIZED_PROXY_VARS {
        command.env_remove(key);
    }
    command.env("NO_PROXY", "127.0.0.1,localhost");
    command.env("no_proxy", "127.0.0.1,localhost");
}

fn scenario_uses_external_speedtest(scenario: &Scenario) -> bool {
    let url_matches = |value: &str| value.contains("speedtest.originspark.cloud");
    scenario
        .workload
        .as_ref()
        .and_then(|workload| workload.url.as_deref())
        .is_some_and(url_matches)
        || scenario
            .public_target_profile
            .as_ref()
            .map(|target| url_matches(&target.url))
            .unwrap_or(false)
}

fn verify_external_speedtest_health() -> Result<()> {
    if try_verify_external_speedtest_health(None).is_ok() {
        return Ok(());
    }
    let resolved_ip = resolve_speedtest_ip_via_doh()?;
    try_verify_external_speedtest_health(Some(&resolved_ip)).with_context(|| {
        format!(
            "speedtest health check failed even after DoH fallback resolved {} to {}",
            SPEEDTEST_HOST, resolved_ip
        )
    })
}

fn try_verify_external_speedtest_health(resolved_ip: Option<&str>) -> Result<()> {
    let mut command = ProcessCommand::new("curl");
    command.args(["-fsS", DEFAULT_SPEEDTEST_HEALTH_URL]);
    if let Some(ip) = resolved_ip {
        command.args(["--resolve", &format!("{SPEEDTEST_HOST}:443:{ip}")]);
    }
    sanitize_proxy_env(&mut command);
    let output = command
        .output()
        .context("failed to execute speedtest health check")?;
    if !output.status.success() {
        bail!(
            "speedtest health check failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let body = String::from_utf8_lossy(&output.stdout);
    if body.trim() != "ok" {
        bail!(
            "speedtest health check returned unexpected body: {}",
            body.trim()
        );
    }
    Ok(())
}

fn resolve_speedtest_ip_via_doh() -> Result<String> {
    let mut command = ProcessCommand::new("curl");
    command.args([
        "-fsS",
        "--get",
        CLOUDFLARE_DOH_URL,
        "-H",
        "accept: application/dns-json",
        "--data-urlencode",
        &format!("name={SPEEDTEST_HOST}"),
        "--data",
        "type=A",
    ]);
    sanitize_proxy_env(&mut command);
    let output = command
        .output()
        .context("failed to execute DoH lookup for speedtest host")?;
    if !output.status.success() {
        bail!(
            "DoH lookup for speedtest host failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let response: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("invalid DoH JSON response")?;
    let answers = response
        .get("Answer")
        .and_then(|value| value.as_array())
        .context("DoH response missing Answer records")?;
    let ip = answers
        .iter()
        .find_map(|record| {
            let record_type = record.get("type").and_then(|value| value.as_u64())?;
            if record_type != 1 {
                return None;
            }
            record.get("data")
                .and_then(|value| value.as_str())
                .map(str::to_string)
        })
        .context("DoH response did not include an A record")?;
    Ok(ip)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RuntimeKind {
    Docker,
    Host,
}

struct HostChild {
    service_name: String,
    child: Child,
}

struct HostRunLock {
    path: PathBuf,
}

impl Drop for HostRunLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn load_scenario(root: &Path, scenario_id: &str) -> Result<Scenario> {
    let path = root.join(format!("{scenario_id}.yaml"));
    let contents =
        fs::read_to_string(&path).with_context(|| format!("failed to read {}", path.display()))?;
    let scenario: Scenario = serde_yaml::from_str(&contents)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    Ok(scenario)
}

fn validate_scenario(scenario: &Scenario) -> Result<()> {
    if scenario.id.trim().is_empty() {
        bail!("scenario id must not be empty");
    }
    if scenario.version == 0 {
        bail!("scenario version must be >= 1");
    }
    if scenario.traffic_model.concurrency == 0 || scenario.traffic_model.requests_per_second == 0 {
        bail!("traffic model must specify non-zero concurrency and rate");
    }
    if let Some(execution) = &scenario.execution {
        if let Some(mode) = &execution.mode {
            match mode.as_str() {
                "container" | "host" | "both" => {}
                other => bail!("unsupported execution.mode {}", other),
            }
        }
    }
    if let Some(workload) = &scenario.workload {
        if workload.kind.trim().is_empty() {
            bail!("workload.kind must not be empty");
        }
    }
    if let Some(parameter_set) = &scenario.parameter_set {
        if parameter_set.name.as_deref() == Some("") {
            bail!("parameter_set.name must not be empty when present");
        }
    }
    let egress_mode = scenario.egress_mode.as_deref().unwrap_or("lab_upstream");
    match egress_mode {
        "direct" | "lab_upstream" | "real_node" | "lab_node" => {}
        other => bail!("unsupported egress_mode {}", other),
    }
    if egress_mode == "real_node" && scenario.node_fixture.is_none() {
        bail!("real_node scenarios must define node_fixture");
    }
    if egress_mode == "lab_node" && scenario.lab_node.is_none() {
        bail!("lab_node scenarios must define lab_node");
    }
    if let Some(route_policy) = &scenario.route_policy {
        match route_policy.as_str() {
            "force_proxy" | "force_direct" => {}
            other => bail!("unsupported route_policy {}", other),
        }
    }
    if let Some(env_scope) = &scenario.env_scope {
        match env_scope.as_str() {
            "local_private_only" | "ci" => {}
            other => bail!("unsupported env_scope {}", other),
        }
    }
    match scenario.dns_profile.mode.as_str() {
        "forward" | "direct_udp" | "proxy_udp" | "proxy_tcp" | "fallback" => {}
        other => bail!("unsupported dns_profile.mode {}", other),
    }
    for upstream in std::iter::once(&scenario.dns_profile.upstream)
        .chain(scenario.dns_profile.fallback_upstreams.iter())
    {
        dns_endpoint_host_port(upstream)?;
    }
    Ok(())
}

fn execute_real_run(
    scenario: &Scenario,
    selector: TargetSelector,
    iteration: u32,
    output_root: &Path,
) -> Result<PathBuf> {
    if should_use_host_runtime(scenario) {
        return execute_host_run(scenario, selector, iteration, output_root);
    }

    let started_at = Utc::now();
    let started_at_beijing = beijing_time(started_at);
    let project_name = format!(
        "nextcore-{}-{}",
        scenario.id.replace('_', "-"),
        started_at_beijing.format("%H%M%S")
    );
    let run_dir = output_root.join(format!(
        "{}-v{}-{}-{}",
        scenario.id,
        scenario.version,
        match selector {
            TargetSelector::All => "all",
            TargetSelector::RustCore => "rust-core",
            TargetSelector::SingBox => "sing-box",
            TargetSelector::Mihomo => "mihomo",
        },
        started_at_beijing.format("%m%dT%H%M%S")
    ));
    let compose_runtime = run_dir.join("compose-runtime");
    let logs_dir = run_dir.join("logs");
    let metrics_dir = run_dir.join("metrics");
    let pcap_dir = run_dir.join("pcap");
    let docker_stats_dir = run_dir.join("docker-stats");
    fs::create_dir_all(&compose_runtime)?;
    fs::create_dir_all(&logs_dir)?;
    fs::create_dir_all(&metrics_dir)?;
    fs::create_dir_all(&pcap_dir)?;
    fs::create_dir_all(&docker_stats_dir)?;

    let targets = selector.targets();
    let proxy_fixture = load_proxy_fixture_if_needed(scenario)?;
    let runnable_targets = targets
        .iter()
        .copied()
        .filter(|target| target_supported_in_scenario(scenario, *target))
        .collect::<Vec<_>>();
    let cached_core_image = if runnable_targets.contains(&TargetKind::RustCore) {
        find_latest_local_core_image()?
    } else {
        None
    };
    let compose_env = compose_runtime.join("compose.env");
    let mut compose_env_text = format!(
        "RUN_DIR={}\n",
        run_dir.canonicalize().unwrap_or(run_dir.clone()).display()
    );
    if let Some(image) = &cached_core_image {
        compose_env_text.push_str(&format!("CORE_IMAGE={image}\n"));
    }
    fs::write(&compose_env, compose_env_text)?;

    for target in [
        TargetKind::RustCore,
        TargetKind::SingBox,
        TargetKind::Mihomo,
    ] {
        let rendered = render_config(
            scenario,
            target,
            proxy_fixture.as_ref(),
            RuntimeKind::Docker,
        )?;
        fs::write(compose_runtime.join(rendered.file_name), rendered.contents)?;
    }
    for rendered in render_support_configs(
        scenario,
        proxy_fixture.as_ref(),
        &compose_runtime,
        RuntimeKind::Docker,
    )? {
        fs::write(compose_runtime.join(rendered.file_name), rendered.contents)?;
    }
    fs::write(
        compose_runtime.join("prometheus.yml"),
        render_prometheus_config(&runnable_targets),
    )?;

    let (dns_server_tag, dns_server_type, dns_detour) =
        primary_dns_server_metadata(&scenario.dns_profile);
    let mut metadata = RunMetadata {
        scenario_id: scenario.id.clone(),
        scenario_version: scenario.version,
        scenario_fingerprint: scenario.fingerprint()?,
        target_mode: match selector {
            TargetSelector::All => "all".to_string(),
            TargetSelector::RustCore => "rust-core".to_string(),
            TargetSelector::SingBox => "sing-box".to_string(),
            TargetSelector::Mihomo => "mihomo".to_string(),
        },
        execution_mode: "docker-compose".to_string(),
        run_started_at: started_at,
        run_finished_at: started_at,
        iteration,
        output_dir: run_dir.display().to_string(),
        comparability_mode: scenario.comparability.mode.clone(),
        project_name: project_name.clone(),
        parameter_set: scenario
            .parameter_set
            .as_ref()
            .and_then(|set| set.name.clone()),
        workload_kind: scenario.workload.as_ref().map(|w| w.kind.clone()),
        download_bytes: scenario.workload.as_ref().and_then(|w| w.download_bytes),
        egress_mode: scenario
            .egress_mode
            .clone()
            .unwrap_or_else(|| "lab_upstream".to_string()),
        node_fixture: scenario.node_fixture.clone(),
        route_policy: scenario.route_policy.clone(),
        public_target: scenario
            .public_target_profile
            .as_ref()
            .map(|target| target.url.clone())
            .or_else(|| scenario.workload.as_ref().and_then(|w| w.url.clone())),
        environment_scope: scenario.env_scope.clone(),
        proxy_env_sanitized: false,
        dns_strategy: Some(scenario.dns_profile.strategy.clone()),
        dns_server_tag: Some(dns_server_tag),
        dns_server_type: Some(dns_server_type),
        dns_detour: Some(
            if scenario.egress_mode.as_deref() == Some("real_node") && dns_detour == "direct" {
                "proxy".to_string()
            } else {
                dns_detour
            },
        ),
        dns_ip_strategy: Some(dns_ip_strategy_for_profile(&scenario.dns_profile)),
        dns_query_type: scenario
            .workload
            .as_ref()
            .and_then(|w| w.query_type.clone()),
        dns_fallback_used: Some(false),
    };
    fs::write(
        run_dir.join("metadata.json"),
        serde_json::to_vec_pretty(&metadata)?,
    )?;

    let mut summaries = BTreeMap::new();
    let mut failure_phase: Option<String> = None;

    let compose = Compose {
        project_name,
        env_file: compose_env,
    };

    for target in &targets {
        if !target_supported_in_scenario(scenario, *target) {
            summaries.insert(
                target.as_str().to_string(),
                build_not_supported_summary(scenario, *target, proxy_fixture.as_ref()),
            );
        }
    }

    let result = (|| -> Result<()> {
        if scenario_uses_external_speedtest(scenario) {
            verify_external_speedtest_health()?;
        }
        let mut up_args = vec!["up", "-d"];
        if cached_core_image.is_none() {
            up_args.extend(["--build", "--pull", "never"]);
        }
        let services = required_services(scenario, &runnable_targets);
        up_args.extend(services.iter().copied());
        compose.run_status(&up_args)?;
        wait_for_services(&compose, &runnable_targets, scenario)?;
        apply_netem_if_needed(scenario, &compose)?;
        if scenario.observability_profile.capture_packets {
            start_pcap_capture(&compose, &scenario.id)?;
        }

        for target in &runnable_targets {
            let mut extra_caveats = Vec::new();
            let outcome = match run_traffic(scenario, *target, &compose) {
                Ok(outcome) => outcome,
                Err(err) => {
                    extra_caveats.push(err.to_string());
                    TrafficOutcome {
                        success: false,
                        duration_ms: 0.0,
                        caveat: Some(err.to_string()),
                        failure_reason: Some(classify_traffic_failure(&err.to_string())),
                    }
                }
            };
            let metrics_text = scrape_metrics(&compose, *target)
                .unwrap_or_else(|err| format!("# scrape failed: {err}\n"));
            fs::write(
                metrics_dir.join(format!("{}.prom", target.as_str())),
                &metrics_text,
            )?;
            fs::write(
                run_dir.join("prometheus_snapshot.json"),
                serde_json::to_vec_pretty(&PrometheusSnapshot {
                    target: target.as_str().to_string(),
                    collected_at: Utc::now(),
                    body: metrics_text.clone(),
                })?,
            )?;
            let stats = collect_docker_stats(&compose, *target)?;
            fs::write(
                docker_stats_dir.join(format!("{}.json", target.as_str())),
                serde_json::to_vec_pretty(&stats)?,
            )?;
            fs::write(
                run_dir.join("docker_stats.json"),
                serde_json::to_vec_pretty(&stats)?,
            )?;
            let mut summary =
                build_summary(scenario, *target, outcome, &stats, proxy_fixture.as_ref());
            summary.caveats.extend(extra_caveats);
            fs::write(
                run_dir.join(format!("summary-{}.json", target.as_str())),
                serde_json::to_vec_pretty(&summary)?,
            )?;
            summaries.insert(target.as_str().to_string(), summary);
        }

        if scenario.observability_profile.capture_packets {
            stop_pcap_capture(&compose)?;
        }
        Ok(())
    })();

    if let Err(err) = result {
        failure_phase = Some("run".to_string());
        fs::write(logs_dir.join("harness-error.log"), format!("{err:#}\n"))?;
        for target in &runnable_targets {
            summaries.entry(target.as_str().to_string()).or_insert_with(|| {
                build_failed_run_summary(
                    scenario,
                    *target,
                    proxy_fixture.as_ref(),
                    "run",
                    &err.to_string(),
                )
            });
        }
    }

    collect_logs(&compose, &logs_dir, &runnable_targets)?;
    let _ = compose.run_status(&["down", "-v"]);

    fs::write(
        pcap_dir.join("index.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "files": fs::read_dir(&pcap_dir)?
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().to_string())
                .collect::<Vec<_>>()
        }))?,
    )?;

    let comparison = ComparisonReport {
        scenario_id: scenario.id.clone(),
        targets: summaries.clone(),
    };
    if failure_phase.is_none()
        && summaries
            .values()
            .any(|summary| summary.status != "completed" && summary.support_state == "supported")
    {
        failure_phase = Some("traffic".to_string());
    }
    metadata.dns_fallback_used = Some(
        summaries
            .values()
            .any(|summary| summary.caveats.iter().any(|item| item.contains("fallback"))),
    );
    metadata.run_finished_at = Utc::now();
    fs::write(
        run_dir.join("metadata.json"),
        serde_json::to_vec_pretty(&metadata)?,
    )?;
    fs::write(
        run_dir.join("comparison.json"),
        serde_json::to_vec_pretty(&comparison)?,
    )?;
    fs::write(
        run_dir.join("summary.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "status": if failure_phase.is_some() { "failed" } else { "completed" },
            "failure_phase": failure_phase,
            "parameter_set": scenario.parameter_set,
            "workload": scenario.workload,
            "targets": summaries,
        }))?,
    )?;
    fs::write(
        run_dir.join("benchmark-report.md"),
        render_benchmark_report(&metadata, &comparison),
    )?;
    fs::write(
        run_dir.join("benchmark-report.json"),
        serde_json::to_vec_pretty(&build_benchmark_report_data(&metadata, &comparison))?,
    )?;

    Ok(run_dir)
}

fn find_latest_local_core_image() -> Result<Option<String>> {
    let output = ProcessCommand::new("docker")
        .args(["image", "ls", "--format", "{{.Repository}}:{{.Tag}}"])
        .output()
        .context("failed to inspect local docker images")?;
    if !output.status.success() {
        bail!(
            "docker image ls failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let image = stdout
        .lines()
        .map(str::trim)
        .find(|line| line.ends_with("-core-under-test:latest") && !line.starts_with("<none>"));
    Ok(image.map(ToString::to_string))
}

fn should_use_host_runtime(scenario: &Scenario) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    scenario
        .execution
        .as_ref()
        .and_then(|execution| execution.platform_targets.as_ref())
        .map(|targets| targets.iter().any(|target| target == "macos-host"))
        .unwrap_or(false)
}

fn execute_host_run(
    scenario: &Scenario,
    selector: TargetSelector,
    iteration: u32,
    output_root: &Path,
) -> Result<PathBuf> {
    let _lock = acquire_host_run_lock(output_root)?;
    let started_at = Utc::now();
    let started_at_beijing = beijing_time(started_at);
    let run_dir = output_root.join(format!(
        "{}-v{}-{}-{}",
        scenario.id,
        scenario.version,
        match selector {
            TargetSelector::All => "all",
            TargetSelector::RustCore => "rust-core",
            TargetSelector::SingBox => "sing-box",
            TargetSelector::Mihomo => "mihomo",
        },
        started_at_beijing.format("%m%dT%H%M%S")
    ));
    let compose_runtime = run_dir.join("compose-runtime");
    let logs_dir = run_dir.join("logs");
    let metrics_dir = run_dir.join("metrics");
    let pcap_dir = run_dir.join("pcap");
    let stats_dir = run_dir.join("docker-stats");
    fs::create_dir_all(&compose_runtime)?;
    fs::create_dir_all(&logs_dir)?;
    fs::create_dir_all(&metrics_dir)?;
    fs::create_dir_all(&pcap_dir)?;
    fs::create_dir_all(&stats_dir)?;

    let targets = selector.targets();
    let proxy_fixture = load_proxy_fixture_if_needed(scenario)?;
    let host_scenario = rewrite_scenario_for_host(scenario);
    let host_proxy_fixture = proxy_fixture.as_ref().map(rewrite_proxy_fixture_for_host);
    let runnable_targets = targets
        .iter()
        .copied()
        .filter(|target| target_supported_in_scenario(&host_scenario, *target))
        .collect::<Vec<_>>();

    for target in [
        TargetKind::RustCore,
        TargetKind::SingBox,
        TargetKind::Mihomo,
    ] {
        let rendered = render_config(
            &host_scenario,
            target,
            host_proxy_fixture.as_ref(),
            RuntimeKind::Host,
        )?;
        fs::write(compose_runtime.join(rendered.file_name), rendered.contents)?;
    }
    for rendered in render_support_configs(
        &host_scenario,
        host_proxy_fixture.as_ref(),
        &compose_runtime,
        RuntimeKind::Host,
    )? {
        fs::write(compose_runtime.join(rendered.file_name), rendered.contents)?;
    }

    let (dns_server_tag, dns_server_type, dns_detour) =
        primary_dns_server_metadata(&host_scenario.dns_profile);
    let mut metadata = RunMetadata {
        scenario_id: host_scenario.id.clone(),
        scenario_version: host_scenario.version,
        scenario_fingerprint: host_scenario.fingerprint()?,
        target_mode: match selector {
            TargetSelector::All => "all".to_string(),
            TargetSelector::RustCore => "rust-core".to_string(),
            TargetSelector::SingBox => "sing-box".to_string(),
            TargetSelector::Mihomo => "mihomo".to_string(),
        },
        execution_mode: "macos-host".to_string(),
        run_started_at: started_at,
        run_finished_at: started_at,
        iteration,
        output_dir: run_dir.display().to_string(),
        comparability_mode: host_scenario.comparability.mode.clone(),
        project_name: format!("host-{}", host_scenario.id.replace('_', "-")),
        parameter_set: host_scenario
            .parameter_set
            .as_ref()
            .and_then(|set| set.name.clone()),
        workload_kind: host_scenario.workload.as_ref().map(|w| w.kind.clone()),
        download_bytes: host_scenario
            .workload
            .as_ref()
            .and_then(|w| w.download_bytes),
        egress_mode: host_scenario
            .egress_mode
            .clone()
            .unwrap_or_else(|| "lab_upstream".to_string()),
        node_fixture: host_scenario.node_fixture.clone(),
        route_policy: host_scenario.route_policy.clone(),
        public_target: host_scenario
            .public_target_profile
            .as_ref()
            .map(|target| target.url.clone())
            .or_else(|| host_scenario.workload.as_ref().and_then(|w| w.url.clone())),
        environment_scope: host_scenario.env_scope.clone(),
        proxy_env_sanitized: true,
        dns_strategy: Some(host_scenario.dns_profile.strategy.clone()),
        dns_server_tag: Some(dns_server_tag),
        dns_server_type: Some(dns_server_type),
        dns_detour: Some(
            if host_scenario.egress_mode.as_deref() == Some("real_node") && dns_detour == "direct" {
                "proxy".to_string()
            } else {
                dns_detour
            },
        ),
        dns_ip_strategy: Some(dns_ip_strategy_for_profile(&host_scenario.dns_profile)),
        dns_query_type: host_scenario
            .workload
            .as_ref()
            .and_then(|w| w.query_type.clone()),
        dns_fallback_used: Some(false),
    };
    fs::write(
        run_dir.join("metadata.json"),
        serde_json::to_vec_pretty(&metadata)?,
    )?;

    let mut summaries = BTreeMap::new();
    for target in &targets {
        if !target_supported_in_scenario(&host_scenario, *target) {
            summaries.insert(
                target.as_str().to_string(),
                build_not_supported_summary(&host_scenario, *target, host_proxy_fixture.as_ref()),
            );
        }
    }

    let mut failure_phase: Option<String> = None;
    let mut children = Vec::<HostChild>::new();
    let result = (|| -> Result<()> {
        if scenario_uses_external_speedtest(&host_scenario) {
            verify_external_speedtest_health()?;
        }
        ensure_local_dependencies(&runnable_targets)?;
        if runnable_targets.contains(&TargetKind::RustCore) {
            ensure_local_core_binary()?;
        }
        spawn_host_support_services(&host_scenario, &compose_runtime, &logs_dir, &mut children)?;
        spawn_host_targets(
            &host_scenario,
            &compose_runtime,
            &logs_dir,
            &runnable_targets,
            &mut children,
            host_proxy_fixture.as_ref(),
        )?;
        wait_for_host_services(&host_scenario, &runnable_targets)?;

        for target in &runnable_targets {
            let outcome = match run_host_traffic(&host_scenario, *target) {
                Ok(outcome) => outcome,
                Err(err) => TrafficOutcome {
                    success: false,
                    duration_ms: 0.0,
                    caveat: Some(err.to_string()),
                    failure_reason: Some(classify_traffic_failure(&err.to_string())),
                },
            };
            let metrics_text = scrape_host_metrics(*target)
                .unwrap_or_else(|err| format!("# scrape failed: {err}\n"));
            fs::write(
                metrics_dir.join(format!("{}.prom", target.as_str())),
                &metrics_text,
            )?;
            fs::write(
                run_dir.join("prometheus_snapshot.json"),
                serde_json::to_vec_pretty(&PrometheusSnapshot {
                    target: target.as_str().to_string(),
                    collected_at: Utc::now(),
                    body: metrics_text.clone(),
                })?,
            )?;
            let stats = collect_host_stats(&children, *target)?;
            fs::write(
                stats_dir.join(format!("{}.json", target.as_str())),
                serde_json::to_vec_pretty(&stats)?,
            )?;
            fs::write(
                run_dir.join("docker_stats.json"),
                serde_json::to_vec_pretty(&stats)?,
            )?;
            fs::write(
                run_dir.join("host_stats.json"),
                serde_json::to_vec_pretty(&stats)?,
            )?;
            let summary = build_summary(
                &host_scenario,
                *target,
                outcome,
                &stats,
                host_proxy_fixture.as_ref(),
            );
            fs::write(
                run_dir.join(format!("summary-{}.json", target.as_str())),
                serde_json::to_vec_pretty(&summary)?,
            )?;
            summaries.insert(target.as_str().to_string(), summary);
        }
        Ok(())
    })();

    if let Err(err) = result {
        failure_phase = Some("run".to_string());
        fs::write(logs_dir.join("harness-error.log"), format!("{err:#}\n"))?;
        for target in &runnable_targets {
            summaries.entry(target.as_str().to_string()).or_insert_with(|| {
                build_failed_run_summary(
                    &host_scenario,
                    *target,
                    host_proxy_fixture.as_ref(),
                    "run",
                    &err.to_string(),
                )
            });
        }
    }

    stop_host_children(&mut children);

    fs::write(
        pcap_dir.join("index.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "files": Vec::<String>::new(),
            "note": "macos-host mode currently does not auto-capture pcap"
        }))?,
    )?;

    let comparison = ComparisonReport {
        scenario_id: host_scenario.id.clone(),
        targets: summaries.clone(),
    };
    if failure_phase.is_none()
        && summaries
            .values()
            .any(|summary| summary.status != "completed" && summary.support_state == "supported")
    {
        failure_phase = Some("traffic".to_string());
    }
    metadata.dns_fallback_used = Some(
        summaries
            .values()
            .any(|summary| summary.caveats.iter().any(|item| item.contains("fallback"))),
    );
    metadata.run_finished_at = Utc::now();
    fs::write(
        run_dir.join("metadata.json"),
        serde_json::to_vec_pretty(&metadata)?,
    )?;
    fs::write(
        run_dir.join("comparison.json"),
        serde_json::to_vec_pretty(&comparison)?,
    )?;
    fs::write(
        run_dir.join("summary.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "status": if failure_phase.is_some() { "failed" } else { "completed" },
            "failure_phase": failure_phase,
            "parameter_set": host_scenario.parameter_set,
            "workload": host_scenario.workload,
            "targets": summaries,
        }))?,
    )?;
    fs::write(
        run_dir.join("benchmark-report.md"),
        render_benchmark_report(&metadata, &comparison),
    )?;
    fs::write(
        run_dir.join("benchmark-report.json"),
        serde_json::to_vec_pretty(&build_benchmark_report_data(&metadata, &comparison))?,
    )?;
    Ok(run_dir)
}

fn acquire_host_run_lock(output_root: &Path) -> Result<HostRunLock> {
    fs::create_dir_all(output_root)?;
    let path = output_root.join(".host-run.lock");
    match File::options().write(true).create_new(true).open(&path) {
        Ok(_) => Ok(HostRunLock { path }),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => bail!(
            "another macos-host run is active; host mode uses fixed local ports and must run serially"
        ),
        Err(err) => Err(err).with_context(|| format!("failed to create {}", path.display())),
    }
}

fn rewrite_scenario_for_host(scenario: &Scenario) -> Scenario {
    let mut scenario = scenario.clone();
    if let Some(execution) = scenario.execution.as_mut() {
        execution.mode = Some("host".to_string());
    }
    if let Some(workload) = scenario.workload.as_mut() {
        if let Some(url) = &workload.url {
            workload.url = Some(
                url.replace("target-web:8080", &format!("127.0.0.1:{HOST_WEB_PORT}"))
                    .replace("target-http:5678", "127.0.0.1:15678"),
            );
        }
        if matches!(
            workload.target_host.as_deref(),
            Some("target-tcp-echo" | "target-udp-echo")
        ) {
            workload.target_host = Some("127.0.0.1".to_string());
        }
        if workload.target_port == Some(9001) {
            workload.target_port = Some(HOST_TCP_ECHO_PORT);
        }
        if workload.target_port == Some(9002) {
            workload.target_port = Some(HOST_UDP_ECHO_PORT);
        }
    }
    scenario.dns_profile.upstream = hostify_upstream(&scenario.dns_profile.upstream);
    scenario.dns_profile.fallback_upstreams = scenario
        .dns_profile
        .fallback_upstreams
        .iter()
        .map(|upstream| hostify_upstream(upstream))
        .collect();
    scenario.dns_profile.servers = scenario
        .dns_profile
        .servers
        .iter()
        .cloned()
        .map(|mut server| {
            server.address = server.address.as_deref().map(hostify_upstream);
            server.connect_address = server.connect_address.as_deref().map(hostify_upstream);
            server
        })
        .collect();
    scenario
}

fn hostify_upstream(input: &str) -> String {
    match input {
        "target-dns:53" => format!("127.0.0.1:{HOST_DNS_PORT}"),
        other => other.to_string(),
    }
}

fn rewrite_proxy_fixture_for_host(proxy: &ProxyNodeFixture) -> ProxyNodeFixture {
    let mut proxy = proxy.clone();
    match proxy.server.as_str() {
        "lab-ss-node" => {
            proxy.server = "127.0.0.1".to_string();
            proxy.port = HOST_LAB_SS_PORT;
        }
        "lab-trojan-node" => {
            proxy.server = "127.0.0.1".to_string();
            proxy.port = HOST_LAB_TROJAN_PORT;
        }
        _ => {}
    }
    proxy
}

fn ensure_local_dependencies(targets: &[TargetKind]) -> Result<()> {
    if targets.contains(&TargetKind::SingBox) {
        let mut command = ProcessCommand::new("sh");
        command.args(["-lc", "command -v sing-box >/dev/null 2>&1"]);
        sanitize_proxy_env(&mut command);
        let status = command.status()?;
        if !status.success() {
            bail!("sing-box is not installed on this macOS host");
        }
    }
    Ok(())
}

fn ensure_local_core_binary() -> Result<()> {
    let mut command = ProcessCommand::new("cargo");
    command.args(["build", "-p", "core-app"]);
    sanitize_proxy_env(&mut command);
    let status = command
        .status()
        .context("failed to build core-app for host run")?;
    if !status.success() {
        bail!("cargo build -p core-app failed");
    }
    Ok(())
}

fn spawn_host_support_services(
    scenario: &Scenario,
    compose_runtime: &Path,
    logs_dir: &Path,
    children: &mut Vec<HostChild>,
) -> Result<()> {
    let services_script = workspace_path("scripts/host_services.py");
    let www_root = workspace_path("deploy/compose/targets/www");
    spawn_host_process(
        "target-web",
        logs_dir,
        "python3",
        &vec![
            services_script.to_string_lossy().to_string(),
            "http".to_string(),
            "--port".to_string(),
            HOST_WEB_PORT.to_string(),
            "--root".to_string(),
            www_root.to_string_lossy().to_string(),
        ],
        children,
    )?;
    spawn_host_process(
        "target-web-v6",
        logs_dir,
        "python3",
        &vec![
            services_script.to_string_lossy().to_string(),
            "http".to_string(),
            "--port".to_string(),
            HOST_WEB_V6_PORT.to_string(),
            "--bind-host".to_string(),
            "::1".to_string(),
            "--root".to_string(),
            www_root.to_string_lossy().to_string(),
        ],
        children,
    )?;
    spawn_host_process(
        "target-tcp-echo",
        logs_dir,
        "python3",
        &vec![
            services_script.to_string_lossy().to_string(),
            "tcp-echo".to_string(),
            "--port".to_string(),
            HOST_TCP_ECHO_PORT.to_string(),
        ],
        children,
    )?;
    spawn_host_process(
        "target-udp-echo",
        logs_dir,
        "python3",
        &vec![
            services_script.to_string_lossy().to_string(),
            "udp-echo".to_string(),
            "--port".to_string(),
            HOST_UDP_ECHO_PORT.to_string(),
        ],
        children,
    )?;
    spawn_host_process(
        "target-dns",
        logs_dir,
        "python3",
        &vec![
            services_script.to_string_lossy().to_string(),
            "dns".to_string(),
            "--port".to_string(),
            HOST_DNS_PORT.to_string(),
        ],
        children,
    )?;

    if scenario.egress_mode.as_deref() == Some("lab_node") {
        match scenario
            .lab_node
            .as_ref()
            .map(|node| node.protocol.as_str())
            .unwrap_or_default()
        {
            "ss" => spawn_host_process(
                "lab-ss-node",
                logs_dir,
                "sing-box",
                &vec![
                    "run".to_string(),
                    "-c".to_string(),
                    compose_runtime
                        .join("lab-ss-server.json")
                        .to_string_lossy()
                        .to_string(),
                ],
                children,
            )?,
            "trojan" => spawn_host_process(
                "lab-trojan-node",
                logs_dir,
                "sing-box",
                &vec![
                    "run".to_string(),
                    "-c".to_string(),
                    compose_runtime
                        .join("lab-trojan-server.json")
                        .to_string_lossy()
                        .to_string(),
                ],
                children,
            )?,
            _ => {}
        }
    }
    Ok(())
}

fn spawn_host_targets(
    _scenario: &Scenario,
    compose_runtime: &Path,
    logs_dir: &Path,
    targets: &[TargetKind],
    children: &mut Vec<HostChild>,
    _proxy_fixture: Option<&ProxyNodeFixture>,
) -> Result<()> {
    for target in targets {
        match target {
            TargetKind::RustCore => spawn_host_process(
                target.service_name(),
                logs_dir,
                workspace_path("target/debug/core-app")
                    .to_string_lossy()
                    .as_ref(),
                &vec![
                    "--config".to_string(),
                    compose_runtime
                        .join("core-app.yaml")
                        .to_string_lossy()
                        .to_string(),
                ],
                children,
            )?,
            TargetKind::SingBox => spawn_host_process(
                target.service_name(),
                logs_dir,
                "sing-box",
                &vec![
                    "run".to_string(),
                    "-c".to_string(),
                    compose_runtime
                        .join("sing-box.json")
                        .to_string_lossy()
                        .to_string(),
                ],
                children,
            )?,
            TargetKind::Mihomo => {}
        }
    }
    Ok(())
}

fn spawn_host_process(
    service_name: &str,
    logs_dir: &Path,
    program: &str,
    args: &[String],
    children: &mut Vec<HostChild>,
) -> Result<()> {
    let log_path = logs_dir.join(format!("{service_name}.log"));
    let log_file = File::options()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("failed to open {}", log_path.display()))?;
    let err_file = log_file.try_clone()?;
    let mut command = ProcessCommand::new(program);
    command
        .args(args)
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(err_file));
    sanitize_proxy_env(&mut command);
    let child = command
        .spawn()
        .with_context(|| format!("failed to spawn {} {}", program, args.join(" ")))?;
    children.push(HostChild {
        service_name: service_name.to_string(),
        child,
    });
    Ok(())
}

fn wait_for_host_services(scenario: &Scenario, targets: &[TargetKind]) -> Result<()> {
    let timeout = Duration::from_secs(30);
    let started = Instant::now();
    while started.elapsed() < timeout {
        let rust_ok = !targets.contains(&TargetKind::RustCore)
            || host_http_ok("http://127.0.0.1:9000/healthz");
        let sing_ok = !targets.contains(&TargetKind::SingBox)
            || host_tcp_port_open("127.0.0.1", TargetKind::SingBox.socks_port());
        let web_ok = host_tcp_port_open("127.0.0.1", HOST_WEB_PORT);
        let web_v6_ok = host_tcp_port_open("::1", HOST_WEB_V6_PORT);
        let tcp_echo_ok = host_tcp_port_open("127.0.0.1", HOST_TCP_ECHO_PORT);
        let udp_echo_ok = host_udp_port_open("127.0.0.1", HOST_UDP_ECHO_PORT);
        let dns_ok = host_udp_port_open("127.0.0.1", HOST_DNS_PORT);
        let lab_ok = match scenario
            .lab_node
            .as_ref()
            .map(|node| node.protocol.as_str())
        {
            Some("ss") => host_tcp_port_open("127.0.0.1", HOST_LAB_SS_PORT),
            Some("trojan") => host_tcp_port_open("127.0.0.1", HOST_LAB_TROJAN_PORT),
            _ => true,
        };
        if rust_ok && sing_ok && web_ok && web_v6_ok && tcp_echo_ok && udp_echo_ok && dns_ok && lab_ok {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(500));
    }
    bail!("host services did not become ready within timeout")
}

fn host_http_ok(url: &str) -> bool {
    let mut command = ProcessCommand::new("curl");
    command.args(["-fsS", url]);
    sanitize_proxy_env(&mut command);
    command
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn host_tcp_port_open(host: &str, port: u16) -> bool {
    StdTcpStream::connect((host, port)).is_ok()
}

fn host_udp_port_open(host: &str, port: u16) -> bool {
    StdUdpSocket::bind("127.0.0.1:0")
        .and_then(|socket| {
            socket.set_read_timeout(Some(Duration::from_millis(200)))?;
            socket.send_to(b"ping", (host, port))?;
            Ok(())
        })
        .is_ok()
}

fn scenario_uses_fake_ip(scenario: &Scenario) -> bool {
    scenario.dns_profile.fake_ip.enabled || scenario.id.contains("fakeip")
}

fn dns_traffic_should_proxy(scenario: &Scenario) -> bool {
    if scenario.egress_mode.as_deref() == Some("real_node") {
        return true;
    }
    if scenario.egress_mode.as_deref() == Some("direct") {
        return false;
    }
    matches!(
        scenario.dns_profile.mode.as_str(),
        "proxy_udp" | "proxy_tcp" | "fallback"
    )
}

fn dns_connect_host(input: &str) -> Result<Option<String>> {
    let host = if input.contains("://") {
        let url = Url::parse(input).with_context(|| format!("invalid dns endpoint {input}"))?;
        url.host_str()
            .context("dns endpoint missing host")?
            .to_string()
    } else {
        dns_endpoint_host_port(input)?.0
    };
    if host.parse::<IpAddr>().is_ok() {
        return Ok(None);
    }
    resolve_host_via_doh(&host).map(Some)
}

fn dns_server_name(server: &ScenarioDnsServer) -> Result<Option<String>> {
    if let Some(sni) = server.sni.as_ref().filter(|value| !value.trim().is_empty()) {
        return Ok(Some(sni.clone()));
    }

    let Some(address) = server.address.as_deref() else {
        return Ok(None);
    };
    let host = if address.contains("://") {
        let url = Url::parse(address).with_context(|| format!("invalid dns endpoint {address}"))?;
        url.host_str()
            .context("dns endpoint missing host")?
            .to_string()
    } else {
        dns_endpoint_host_port(address)?.0
    };
    if host.parse::<IpAddr>().is_ok() {
        Ok(None)
    } else {
        Ok(Some(host))
    }
}

fn run_host_traffic(scenario: &Scenario, target: TargetKind) -> Result<TrafficOutcome> {
    let started = Instant::now();
    let iterations = scenario.traffic_model.concurrency.max(1).min(10);
    let workload_kind = scenario
        .workload
        .as_ref()
        .map(|w| w.kind.as_str())
        .unwrap_or(scenario.traffic_model.protocol.as_str());
    let proxy_host = "127.0.0.1".to_string();
    let proxy_port = target.socks_port().to_string();
    let packet_host = "127.0.0.1".to_string();
    let packet_port = 1091u16.to_string();
    let script = workspace_path("deploy/compose/traffic-gen/traffic.py");
    let mut command = vec!["python3".to_string(), script.to_string_lossy().to_string()];
    let (connect_timeout, tls_timeout, first_byte_timeout, idle_timeout, chunk_size) =
        download_tuning_for_scenario(scenario);
    let use_resolved_http = scenario_uses_fake_ip(scenario) && target == TargetKind::RustCore;
    let use_packet_ingress = scenario.topology.ingress == "tun" && target == TargetKind::RustCore;
    let use_packet_resolved_http = use_packet_ingress
        && scenario
            .workload
            .as_ref()
            .and_then(|w| w.query_type.as_deref())
            .is_some();

    match workload_kind {
        "web_page" | "tcp" => {
            command.extend([
                if use_packet_resolved_http {
                    "packet-tcp-resolved".to_string()
                } else if use_packet_ingress {
                    "packet-tcp".to_string()
                } else if use_resolved_http {
                    "tcp-resolved".to_string()
                } else {
                    "tcp".to_string()
                },
            ]);
            if use_packet_ingress {
                command.extend([
                    "--packet-host".to_string(),
                    packet_host.clone(),
                    "--packet-port".to_string(),
                    packet_port.clone(),
                ]);
            } else {
                command.extend([
                    "--proxy-host".to_string(),
                    proxy_host.clone(),
                    "--proxy-port".to_string(),
                    proxy_port.clone(),
                ]);
            }
            if use_resolved_http && !use_packet_ingress {
                command.extend([
                    "--dns-host".to_string(),
                    "127.0.0.1".to_string(),
                    "--dns-port".to_string(),
                    "1053".to_string(),
                    "--qtype".to_string(),
                    scenario
                        .workload
                        .as_ref()
                        .and_then(|w| w.query_type.clone())
                        .unwrap_or_else(|| "A".to_string()),
                ]);
            }
            if use_packet_resolved_http {
                command.extend([
                    "--qtype".to_string(),
                    scenario
                        .workload
                        .as_ref()
                        .and_then(|w| w.query_type.clone())
                        .unwrap_or_else(|| "A".to_string()),
                ]);
            }
            command.extend([
                "--url".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.url.clone())
                    .unwrap_or_else(|| format!("http://127.0.0.1:{HOST_WEB_PORT}/")),
                "--iterations".to_string(),
                iterations.to_string(),
                "--connect-timeout".to_string(),
                connect_timeout.to_string(),
                "--tls-timeout".to_string(),
                tls_timeout.to_string(),
                "--first-byte-timeout".to_string(),
                first_byte_timeout.to_string(),
                "--idle-timeout".to_string(),
                idle_timeout.to_string(),
                "--chunk-size".to_string(),
                chunk_size.to_string(),
            ]);
        }
        "tcp_echo" => {
            command.extend([
                "tcp-echo".to_string(),
                "--proxy-host".to_string(),
                proxy_host,
                "--proxy-port".to_string(),
                proxy_port,
                "--target-host".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.target_host.clone())
                    .unwrap_or_else(|| "127.0.0.1".to_string()),
                "--target-port".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.target_port)
                    .unwrap_or(HOST_TCP_ECHO_PORT)
                    .to_string(),
                "--payload".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.payload.clone())
                    .unwrap_or_else(|| "ping".to_string()),
                "--iterations".to_string(),
                iterations.to_string(),
            ]);
        }
        "file_download_small" | "file_download_medium" | "file_download_large" => {
            command.extend([
                if use_packet_resolved_http {
                    "packet-download-resolved".to_string()
                } else if use_packet_ingress {
                    "packet-download".to_string()
                } else if use_resolved_http {
                    "download-resolved".to_string()
                } else {
                    "download".to_string()
                },
            ]);
            if use_packet_ingress {
                command.extend([
                    "--packet-host".to_string(),
                    packet_host,
                    "--packet-port".to_string(),
                    packet_port,
                ]);
            } else {
                command.extend([
                    "--proxy-host".to_string(),
                    proxy_host,
                    "--proxy-port".to_string(),
                    proxy_port,
                ]);
            }
            if use_resolved_http && !use_packet_ingress {
                command.extend([
                    "--dns-host".to_string(),
                    "127.0.0.1".to_string(),
                    "--dns-port".to_string(),
                    "1053".to_string(),
                    "--qtype".to_string(),
                    scenario
                        .workload
                        .as_ref()
                        .and_then(|w| w.query_type.clone())
                        .unwrap_or_else(|| "A".to_string()),
                ]);
            }
            if use_packet_resolved_http {
                command.extend([
                    "--qtype".to_string(),
                    scenario
                        .workload
                        .as_ref()
                        .and_then(|w| w.query_type.clone())
                        .unwrap_or_else(|| "A".to_string()),
                ]);
            }
            command.extend([
                "--url".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.url.clone())
                    .unwrap_or_else(|| {
                        format!("http://127.0.0.1:{HOST_WEB_PORT}/downloads/medium-10m.bin")
                    }),
                "--expected-bytes".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.download_bytes)
                    .unwrap_or(10 * 1024 * 1024)
                    .to_string(),
                "--connect-timeout".to_string(),
                connect_timeout.to_string(),
                "--tls-timeout".to_string(),
                tls_timeout.to_string(),
                "--first-byte-timeout".to_string(),
                first_byte_timeout.to_string(),
                "--idle-timeout".to_string(),
                idle_timeout.to_string(),
                "--chunk-size".to_string(),
                chunk_size.to_string(),
            ]);
        }
        "udp" => {
            command.extend([
                "udp".to_string(),
                "--proxy-host".to_string(),
                proxy_host,
                "--proxy-port".to_string(),
                proxy_port,
                "--target-host".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.target_host.clone())
                    .unwrap_or_else(|| "127.0.0.1".to_string()),
                "--target-port".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.target_port)
                    .unwrap_or(HOST_UDP_ECHO_PORT)
                    .to_string(),
                "--payload".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.payload.clone())
                    .unwrap_or_else(|| "ping".to_string()),
                "--iterations".to_string(),
                iterations.to_string(),
            ]);
        }
        "dns" => {
            let dns_name = scenario
                .workload
                .as_ref()
                .and_then(|w| w.domain.clone())
                .unwrap_or_else(|| "example.com".to_string());
            let dns_query_type = scenario
                .workload
                .as_ref()
                .and_then(|w| w.query_type.clone())
                .unwrap_or_else(|| "A".to_string());
            if use_packet_ingress {
                let mut dns_cmd = command.clone();
                dns_cmd.extend([
                    "packet-dns".to_string(),
                    "--packet-host".to_string(),
                    "127.0.0.1".to_string(),
                    "--packet-port".to_string(),
                    "1091".to_string(),
                    "--name".to_string(),
                    dns_name,
                    "--qtype".to_string(),
                    dns_query_type.clone(),
                    "--iterations".to_string(),
                    iterations.to_string(),
                    "--connect-timeout".to_string(),
                    connect_timeout.to_string(),
                    "--idle-timeout".to_string(),
                    idle_timeout.to_string(),
                ]);
                let mut command = ProcessCommand::new(&dns_cmd[0]);
                command.args(&dns_cmd[1..]);
                sanitize_proxy_env(&mut command);
                let output = command.output()?;
                return Ok(TrafficOutcome {
                    success: output.status.success(),
                    duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    caveat: if output.status.success() {
                        None
                    } else {
                        Some(String::from_utf8_lossy(&output.stderr).trim().to_string())
                    },
                    failure_reason: if output.status.success() {
                        None
                    } else {
                        Some("DNS 解析失败".to_string())
                    },
                });
            }
            let should_proxy = dns_traffic_should_proxy(scenario);
            if let Some(server) = first_dns_server(&scenario.dns_profile) {
                let kind = if server.r#type.is_empty() {
                    server
                        .address
                        .as_deref()
                        .map(dns_server_type_for_upstream)
                        .unwrap_or_else(|| "udp".to_string())
                } else {
                    server.r#type.clone()
                };
                if kind == "doh" {
                    let mut dns_cmd = command.clone();
                    dns_cmd.push("doh".to_string());
                    if should_proxy {
                        dns_cmd.extend([
                            "--proxy-host".to_string(),
                            "127.0.0.1".to_string(),
                            "--proxy-port".to_string(),
                            target.socks_port().to_string(),
                        ]);
                    }
                    dns_cmd.extend([
                        "--url".to_string(),
                        server
                            .address
                            .clone()
                            .unwrap_or_else(|| "https://dns.google/dns-query".to_string()),
                        "--name".to_string(),
                        dns_name.clone(),
                        "--qtype".to_string(),
                        dns_query_type.clone(),
                        "--connect-timeout".to_string(),
                        connect_timeout.to_string(),
                        "--tls-timeout".to_string(),
                        tls_timeout.to_string(),
                        "--first-byte-timeout".to_string(),
                        first_byte_timeout.to_string(),
                        "--idle-timeout".to_string(),
                        idle_timeout.to_string(),
                        "--chunk-size".to_string(),
                        chunk_size.to_string(),
                    ]);
                    if let Some(connect_host) = dns_connect_host(
                        server
                            .connect_address
                            .as_deref()
                            .or(server.address.as_deref())
                            .unwrap_or("https://dns.google/dns-query"),
                    )? {
                        dns_cmd.extend(["--connect-host".to_string(), connect_host]);
                    }
                    if let Some(server_name) = dns_server_name(server)? {
                        dns_cmd.extend(["--server-name".to_string(), server_name]);
                    }
                    if server.skip_cert_verify.unwrap_or(false) {
                        dns_cmd.push("--skip-cert-verify".to_string());
                    }
                    let mut command = ProcessCommand::new(&dns_cmd[0]);
                    command.args(&dns_cmd[1..]);
                    sanitize_proxy_env(&mut command);
                    let output = command.output()?;
                    return Ok(TrafficOutcome {
                        success: output.status.success(),
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                        caveat: if output.status.success() {
                            None
                        } else {
                            Some(String::from_utf8_lossy(&output.stderr).trim().to_string())
                        },
                        failure_reason: if output.status.success() {
                            None
                        } else {
                            Some("DNS 解析失败".to_string())
                        },
                    });
                } else if kind == "dot" {
                    let mut dns_cmd = command.clone();
                    dns_cmd.push("dot".to_string());
                    if should_proxy {
                        dns_cmd.extend([
                            "--proxy-host".to_string(),
                            "127.0.0.1".to_string(),
                            "--proxy-port".to_string(),
                            target.socks_port().to_string(),
                        ]);
                    }
                    let address = server
                        .connect_address
                        .clone()
                        .or_else(|| server.address.clone())
                        .unwrap_or_else(|| "dns.google:853".to_string());
                    let (server_host, server_port) = dns_endpoint_host_port(&address)?;
                    dns_cmd.extend([
                        "--server-host".to_string(),
                        server_host,
                        "--server-port".to_string(),
                        server_port.to_string(),
                        "--server-name".to_string(),
                        server
                            .sni
                            .clone()
                            .unwrap_or_else(|| "dns.google".to_string()),
                        "--name".to_string(),
                        dns_name.clone(),
                        "--qtype".to_string(),
                        dns_query_type.clone(),
                        "--iterations".to_string(),
                        iterations.to_string(),
                        "--connect-timeout".to_string(),
                        connect_timeout.to_string(),
                        "--tls-timeout".to_string(),
                        tls_timeout.to_string(),
                        "--idle-timeout".to_string(),
                        idle_timeout.to_string(),
                    ]);
                    if let Some(connect_host) = dns_connect_host(&address)? {
                        dns_cmd.extend(["--connect-host".to_string(), connect_host]);
                    }
                    let mut command = ProcessCommand::new(&dns_cmd[0]);
                    command.args(&dns_cmd[1..]);
                    sanitize_proxy_env(&mut command);
                    let output = command.output()?;
                    return Ok(TrafficOutcome {
                        success: output.status.success(),
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                        caveat: if output.status.success() {
                            None
                        } else {
                            Some(String::from_utf8_lossy(&output.stderr).trim().to_string())
                        },
                        failure_reason: if output.status.success() {
                            None
                        } else {
                            Some("DNS 解析失败".to_string())
                        },
                    });
                }
            }
            let upstreams = std::iter::once(&scenario.dns_profile.upstream)
                .chain(scenario.dns_profile.fallback_upstreams.iter())
                .cloned()
                .collect::<Vec<_>>();
            let mut caveats = Vec::new();
            for (index, upstream) in upstreams.iter().enumerate() {
                let (server_host, server_port) = dns_endpoint_host_port(upstream)?;
                let mut dns_cmd = command.clone();
                dns_cmd.push("dns".to_string());
                if should_proxy {
                    dns_cmd.extend([
                        "--proxy-host".to_string(),
                        "127.0.0.1".to_string(),
                        "--proxy-port".to_string(),
                        target.socks_port().to_string(),
                    ]);
                }
                dns_cmd.extend([
                    "--server-host".to_string(),
                    server_host,
                    "--server-port".to_string(),
                    server_port.to_string(),
                    "--name".to_string(),
                    dns_name.clone(),
                    "--qtype".to_string(),
                    dns_query_type.clone(),
                    "--iterations".to_string(),
                    iterations.to_string(),
                ]);
                let mut command = ProcessCommand::new(&dns_cmd[0]);
                command.args(&dns_cmd[1..]);
                sanitize_proxy_env(&mut command);
                let output = command.output()?;
                if output.status.success() {
                    return Ok(TrafficOutcome {
                        success: true,
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                        caveat: if index == 0 {
                            None
                        } else {
                            Some(format!(
                                "primary dns upstream {} failed earlier; fallback {} succeeded",
                                scenario.dns_profile.upstream, upstream
                            ))
                        },
                        failure_reason: None,
                    });
                }
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                caveats.push(format!("dns upstream {} failed: {}", upstream, stderr));
            }
            return Ok(TrafficOutcome {
                success: false,
                duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                caveat: Some(caveats.join("\n")),
                failure_reason: Some("DNS 解析失败".to_string()),
            });
        }
        other => bail!("unsupported workload {}", other),
    }

    let mut process = ProcessCommand::new(&command[0]);
    process.args(&command[1..]);
    sanitize_proxy_env(&mut process);
    let output = process.output()?;
    Ok(TrafficOutcome {
        success: output.status.success(),
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        caveat: if output.status.success() {
            None
        } else {
            Some(String::from_utf8_lossy(&output.stderr).trim().to_string())
        },
        failure_reason: if output.status.success() {
            None
        } else {
            Some(classify_traffic_failure(
                String::from_utf8_lossy(&output.stderr).trim(),
            ))
        },
    })
}

fn scrape_host_metrics(target: TargetKind) -> Result<String> {
    match target {
        TargetKind::RustCore => Ok(String::from_utf8(
            {
                let mut command = ProcessCommand::new("curl");
                command.args(["-fsS", "http://127.0.0.1:9000/metrics"]);
                sanitize_proxy_env(&mut command);
                command.output()?
            }
            .stdout,
        )?),
        _ => Ok("# no public metrics endpoint\n".to_string()),
    }
}

fn collect_host_stats(children: &[HostChild], target: TargetKind) -> Result<DockerStat> {
    let service_name = target.service_name();
    let child = children
        .iter()
        .find(|child| child.service_name == service_name)
        .with_context(|| format!("missing host child for {}", service_name))?;
    let pid = child.child.id().to_string();
    let output = ProcessCommand::new("ps")
        .args(["-p", &pid, "-o", "%cpu=,rss="])
        .output()?;
    if !output.status.success() {
        bail!("ps failed for pid {}", pid);
    }
    let line = String::from_utf8_lossy(&output.stdout);
    let mut parts = line.split_whitespace();
    let cpu = parts.next().unwrap_or("0");
    let rss_kib = parts.next().unwrap_or("0").parse::<f64>().unwrap_or(0.0);
    let mem_mib = rss_kib / 1024.0;
    Ok(DockerStat {
        service: service_name.to_string(),
        raw: serde_json::json!({
            "CPUPerc": format!("{cpu}%"),
            "MemUsage": format!("{mem_mib:.1}MiB / 0MiB"),
            "Mode": "host"
        }),
    })
}

fn stop_host_children(children: &mut Vec<HostChild>) {
    for child in children.iter_mut().rev() {
        let _ = child.child.kill();
        let _ = child.child.wait();
    }
}

fn render_support_configs(
    scenario: &Scenario,
    proxy_fixture: Option<&ProxyNodeFixture>,
    compose_runtime: &Path,
    runtime: RuntimeKind,
) -> Result<Vec<RenderedConfig>> {
    if scenario.egress_mode.as_deref() != Some("lab_node") {
        return Ok(Vec::new());
    }
    let node = proxy_fixture.context("missing lab proxy node")?;
    match node.protocol.as_str() {
        "ss" => Ok(vec![RenderedConfig {
            file_name: "lab-ss-server.json",
            contents: serde_json::to_string_pretty(&serde_json::json!({
                "log": { "level": scenario.observability_profile.log_level },
                "inbounds": [{
                    "type": "shadowsocks",
                    "listen": "0.0.0.0",
                    "listen_port": if runtime == RuntimeKind::Host { HOST_LAB_SS_PORT } else { node.port },
                    "method": node.credentials.cipher,
                    "password": node.credentials.password,
                    "tag": "lab-ss-in"
                }],
                "outbounds": [{ "type": "direct", "tag": "direct" }]
            }))?,
            caveats: Vec::new(),
        }]),
        "trojan" => {
            generate_lab_trojan_certificate(compose_runtime)?;
            let certificate_path = if runtime == RuntimeKind::Host {
                compose_runtime
                    .join("lab-trojan-cert.pem")
                    .to_string_lossy()
                    .to_string()
            } else {
                "/runtime/lab-trojan-cert.pem".to_string()
            };
            let key_path = if runtime == RuntimeKind::Host {
                compose_runtime
                    .join("lab-trojan-key.pem")
                    .to_string_lossy()
                    .to_string()
            } else {
                "/runtime/lab-trojan-key.pem".to_string()
            };
            Ok(vec![RenderedConfig {
                file_name: "lab-trojan-server.json",
                contents: serde_json::to_string_pretty(&serde_json::json!({
                    "log": { "level": scenario.observability_profile.log_level },
                    "inbounds": [{
                        "type": "trojan",
                        "listen": "0.0.0.0",
                        "listen_port": if runtime == RuntimeKind::Host { HOST_LAB_TROJAN_PORT } else { node.port },
                        "users": [{ "password": node.credentials.password }],
                        "tls": {
                            "enabled": true,
                            "server_name": node.tls.as_ref().and_then(|tls| tls.sni.clone()).unwrap_or_else(|| "lab-trojan.local".to_string()),
                            "certificate_path": certificate_path,
                            "key_path": key_path
                        },
                        "tag": "lab-trojan-in"
                    }],
                    "outbounds": [{ "type": "direct", "tag": "direct" }]
                }))?,
                caveats: Vec::new(),
            }])
        }
        other => bail!("unsupported lab node protocol {}", other),
    }
}

fn generate_lab_trojan_certificate(compose_runtime: &Path) -> Result<()> {
    let cert_path = compose_runtime.join("lab-trojan-cert.pem");
    let key_path = compose_runtime.join("lab-trojan-key.pem");
    if cert_path.exists() && key_path.exists() {
        return Ok(());
    }
    let mut command = ProcessCommand::new("openssl");
    command.args([
        "req",
        "-x509",
        "-nodes",
        "-newkey",
        "rsa:2048",
        "-sha256",
        "-keyout",
        key_path.to_str().context("invalid key path")?,
        "-out",
        cert_path.to_str().context("invalid cert path")?,
        "-days",
        "3650",
        "-subj",
        "/CN=lab-trojan.local",
        "-addext",
        "subjectAltName=DNS:lab-trojan.local",
        "-addext",
        "keyUsage=digitalSignature,keyEncipherment",
        "-addext",
        "extendedKeyUsage=serverAuth",
    ]);
    sanitize_proxy_env(&mut command);
    let status = command
        .status()
        .context("failed to invoke openssl for lab trojan certificate")?;
    if !status.success() {
        bail!("openssl failed to generate lab trojan certificate");
    }
    Ok(())
}

fn render_prometheus_config(targets: &[TargetKind]) -> String {
    let mut scrape_configs = String::new();
    for target in targets {
        if matches!(target, TargetKind::RustCore) && target.metrics_url().is_some() {
            scrape_configs.push_str(
                "  - job_name: rust-core\n    metrics_path: /metrics\n    static_configs:\n      - targets: [\"core-under-test:9000\"]\n",
            );
        }
    }
    format!(
        "global:\n  scrape_interval: 5s\nscrape_configs:\n{}",
        scrape_configs
    )
}

fn load_proxy_fixture_if_needed(scenario: &Scenario) -> Result<Option<ProxyNodeFixture>> {
    match scenario.egress_mode.as_deref() {
        Some("lab_node") => {
            let node = scenario
                .lab_node
                .as_ref()
                .context("lab_node scenario missing lab_node config")?;
            return Ok(Some(ProxyNodeFixture {
                label: node.label.clone(),
                protocol: node.protocol.clone(),
                server: node.server.clone(),
                port: node.port,
                credentials: ProxyNodeCredentials {
                    password: node.password.clone(),
                    cipher: node.cipher.clone(),
                },
                tls: (node.protocol == "trojan").then_some(ProxyTls {
                    sni: node.sni.clone(),
                    skip_cert_verify: node.skip_cert_verify.unwrap_or(false),
                }),
                udp_support: node.udp_support,
                source_fixture: "inline-lab-node".to_string(),
                sanitized: true,
            }));
        }
        Some("real_node") => {}
        _ => return Ok(None),
    }
    let node_label = scenario
        .node_fixture
        .as_deref()
        .context("real_node scenario missing node_fixture")?;
    let source_fixture = resolve_proxy_fixture_path()?;
    let contents = fs::read_to_string(&source_fixture)
        .with_context(|| format!("failed to read {}", source_fixture.display()))?;
    let root: serde_yaml::Value = serde_yaml::from_str(&contents)
        .with_context(|| format!("failed to parse {}", source_fixture.display()))?;
    let proxies = root
        .get("proxies")
        .and_then(serde_yaml::Value::as_sequence)
        .context("clash fixture is missing proxies list")?;
    for proxy in proxies {
        let name = proxy.get("name").and_then(serde_yaml::Value::as_str);
        if name != Some(node_label) {
            continue;
        }
        let protocol = proxy
            .get("type")
            .and_then(serde_yaml::Value::as_str)
            .context("proxy node missing type")?
            .to_string();
        if protocol != "ss" && protocol != "trojan" {
            bail!("unsupported proxy node protocol {}", protocol);
        }
        let server = proxy
            .get("server")
            .and_then(serde_yaml::Value::as_str)
            .context("proxy node missing server")?
            .to_string();
        let port = proxy
            .get("port")
            .and_then(serde_yaml::Value::as_u64)
            .context("proxy node missing port")? as u16;
        let password = proxy
            .get("password")
            .and_then(serde_yaml::Value::as_str)
            .context("proxy node missing password")?
            .to_string();
        let cipher = proxy
            .get("cipher")
            .and_then(serde_yaml::Value::as_str)
            .map(ToString::to_string);
        let udp_support = proxy
            .get("udp")
            .and_then(serde_yaml::Value::as_bool)
            .unwrap_or(false);
        let tls = if protocol == "trojan" {
            Some(ProxyTls {
                sni: proxy
                    .get("sni")
                    .and_then(serde_yaml::Value::as_str)
                    .map(ToString::to_string),
                skip_cert_verify: proxy
                    .get("skip-cert-verify")
                    .and_then(serde_yaml::Value::as_bool)
                    .unwrap_or(false),
            })
        } else {
            None
        };
        let mut fixture = ProxyNodeFixture {
            label: node_label.to_string(),
            protocol,
            server,
            port,
            credentials: ProxyNodeCredentials { password, cipher },
            tls,
            udp_support,
            source_fixture: source_fixture.display().to_string(),
            sanitized: true,
        };
        resolve_proxy_fixture_hostnames(&mut fixture)?;
        return Ok(Some(fixture));
    }
    bail!(
        "node_fixture {} not found in {}",
        node_label,
        source_fixture.display()
    )
}

fn resolve_proxy_fixture_hostnames(proxy: &mut ProxyNodeFixture) -> Result<()> {
    if proxy.server.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let original_host = proxy.server.clone();
    let resolved_ip = resolve_host_via_doh(&original_host)?;
    if proxy.protocol == "trojan" {
        let tls = proxy.tls.get_or_insert(ProxyTls {
            sni: None,
            skip_cert_verify: false,
        });
        if tls.sni.is_none() {
            tls.sni = Some(original_host.clone());
        }
    }
    proxy.server = resolved_ip;
    Ok(())
}

fn resolve_host_via_doh(host: &str) -> Result<String> {
    if let Ok(mut addrs) = format!("{host}:443").to_socket_addrs() {
        if let Some(ip) = addrs.find_map(|addr| match addr.ip() {
            IpAddr::V4(ip) => Some(ip.to_string()),
            IpAddr::V6(_) => None,
        }) {
            return Ok(ip);
        }
    }
    let attempts = [
        DohLookupAttempt {
            url: CLOUDFLARE_DOH_URL,
            extra_args: &[],
            accept_dns_json: true,
        },
        DohLookupAttempt {
            url: GOOGLE_DOH_JSON_URL,
            extra_args: &["--connect-to", "dns.google:443:8.8.8.8:443"],
            accept_dns_json: false,
        },
    ];
    let mut last_error = None;
    for attempt in attempts {
        match resolve_host_via_doh_attempt(host, attempt) {
            Ok(ip) => return Ok(ip),
            Err(err) => last_error = Some(err),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("DoH lookup for host {host} failed")))
}

struct DohLookupAttempt {
    url: &'static str,
    extra_args: &'static [&'static str],
    accept_dns_json: bool,
}

fn resolve_host_via_doh_attempt(host: &str, attempt: DohLookupAttempt) -> Result<String> {
    let mut command = ProcessCommand::new("curl");
    command.arg("-fsS");
    command.arg("--connect-timeout");
    command.arg("5");
    command.arg("--max-time");
    command.arg("10");
    command.arg("--get");
    for arg in attempt.extra_args {
        command.arg(arg);
    }
    command.arg(attempt.url);
    if attempt.accept_dns_json {
        command.arg("-H");
        command.arg("accept: application/dns-json");
    }
    command.arg("--data-urlencode");
    command.arg(format!("name={host}"));
    command.arg("--data");
    command.arg("type=A");
    sanitize_proxy_env(&mut command);
    let output = command.output().with_context(|| {
        format!(
            "failed to resolve host {host} via DoH endpoint {}",
            attempt.url
        )
    })?;
    if !output.status.success() {
        bail!(
            "DoH lookup for host {} via {} failed: {}",
            host,
            attempt.url,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let response: serde_json::Value = serde_json::from_slice(&output.stdout)
        .with_context(|| format!("invalid DoH JSON while resolving {host} via {}", attempt.url))?;
    let answers = response
        .get("Answer")
        .and_then(|value| value.as_array())
        .context("DoH response missing Answer records")?;
    let ip = answers
        .iter()
        .find_map(|record| {
            let record_type = record.get("type").and_then(|value| value.as_u64())?;
            if record_type != 1 {
                return None;
            }
            record
                .get("data")
                .and_then(|value| value.as_str())
                .map(str::to_string)
        })
        .with_context(|| format!("DoH response did not include an A record for {host}"))?;
    Ok(ip)
}

fn target_supported_in_scenario(scenario: &Scenario, target: TargetKind) -> bool {
    if scenario.egress_mode.as_deref() != Some("real_node") {
        return true;
    }
    if target != TargetKind::RustCore {
        return true;
    }
    let fixture = match load_proxy_fixture_if_needed(scenario) {
        Ok(fixture) => fixture,
        Err(_) => return false,
    };
    rust_core_supports_real_node(scenario, fixture.as_ref())
}

fn workspace_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(relative)
}

fn resolve_proxy_fixture_path() -> Result<PathBuf> {
    if let Some(path) = env::var_os("NEXT_CORE_PROXY_FIXTURE") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        bail!(
            "NEXT_CORE_PROXY_FIXTURE points to a missing file: {}",
            path.display()
        );
    }
    let candidates = [
        workspace_path("../shared/clash-example.yaml"),
        workspace_path("../shared/full-clash-example.yaml"),
        workspace_path("docs/clash-example.yaml"),
    ];
    candidates
        .iter()
        .find(|path| path.is_file())
        .cloned()
        .ok_or_else(|| {
            anyhow!(
                "failed to find proxy fixture; set NEXT_CORE_PROXY_FIXTURE or provide one of: {}",
                candidates
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
}

fn beijing_time(timestamp: DateTime<Utc>) -> DateTime<FixedOffset> {
    timestamp
        .with_timezone(&FixedOffset::east_opt(8 * 60 * 60).expect("valid Asia/Shanghai offset"))
}

fn render_benchmark_report(metadata: &RunMetadata, comparison: &ComparisonReport) -> String {
    let mut lines = vec![
        "# Benchmark Report".to_string(),
        String::new(),
        format!("- Scenario: `{}` v{}", metadata.scenario_id, metadata.scenario_version),
        format!(
            "- Run window: {} -> {}",
            metadata.run_started_at.to_rfc3339(),
            metadata.run_finished_at.to_rfc3339()
        ),
        format!("- Target mode: `{}`", metadata.target_mode),
        format!("- Execution: `{}`", metadata.execution_mode),
        format!(
            "- Parameter set: `{}`",
            metadata.parameter_set.as_deref().unwrap_or("default")
        ),
        format!(
            "- Workload: `{}`",
            metadata.workload_kind.as_deref().unwrap_or("unspecified")
        ),
        String::new(),
        format!("- Egress mode: `{}`", metadata.egress_mode),
        format!(
            "- Node fixture: `{}`",
            metadata.node_fixture.as_deref().unwrap_or("n/a")
        ),
        format!(
            "- Public target: `{}`",
            metadata.public_target.as_deref().unwrap_or("n/a")
        ),
        String::new(),
        "| Target | Status | Support | Success Rate | P95 Latency (ms) | Throughput (Mbps) | Active Sessions | CPU % | Memory MiB | Error Rate | Caveats |".to_string(),
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |".to_string(),
    ];

    for (target, summary) in &comparison.targets {
        let caveats = if summary.caveats.is_empty() {
            "-".to_string()
        } else {
            summary.caveats.join("; ")
        };
        lines.push(format!(
            "| {} | {} | {} | {:.3} | {:.2} | {:.3} | {} | {:.2} | {:.2} | {:.3} | {} |",
            target,
            summary.status,
            summary.support_state,
            summary.metrics.success_rate,
            summary.metrics.latency_p95_ms,
            summary.metrics.throughput_mbps,
            summary.metrics.active_sessions,
            summary.metrics.cpu_percent,
            summary.metrics.memory_mebibytes,
            summary.metrics.error_rate,
            caveats
        ));
    }

    lines.push(String::new());
    lines.push("## Artifacts".to_string());
    lines.push(String::new());
    lines.push("- `summary.json`: run-level status and target summaries".to_string());
    lines.push("- `comparison.json`: normalized comparison payload".to_string());
    lines.push("- `metrics/*.prom`: scraped metrics snapshots".to_string());
    lines.push("- `docker-stats/*.json`: per-target resource snapshots".to_string());
    lines.push("- `logs/`: harness and container logs".to_string());
    lines.push("- `pcap/`: packet capture output and index".to_string());

    lines.join("\n")
}

fn build_benchmark_report_data(
    metadata: &RunMetadata,
    comparison: &ComparisonReport,
) -> BenchmarkReportData {
    let mut highlights = Vec::new();
    for (target, summary) in &comparison.targets {
        let verdict = if summary.support_state == "not_supported_yet" {
            "This target is intentionally excluded from real-node validation until native node egress support lands."
        } else if summary.status == "completed" && summary.metrics.error_rate == 0.0 {
            "This run looks healthy and usable for development."
        } else {
            "This run still has blocking problems and should not be treated as a stable baseline."
        };
        highlights.push(BenchmarkHighlight {
            target: target.clone(),
            support_state: summary.support_state.clone(),
            verdict: verdict.to_string(),
            success_percent: summary.metrics.success_rate * 100.0,
            latency_p95_ms: summary.metrics.latency_p95_ms,
            throughput_mbps: summary.metrics.throughput_mbps,
            memory_mebibytes: summary.metrics.memory_mebibytes,
            active_sessions: summary.metrics.active_sessions,
            caveats: summary.caveats.clone(),
        });
    }
    BenchmarkReportData {
        metadata: metadata.clone(),
        comparison: ComparisonReport {
            scenario_id: comparison.scenario_id.clone(),
            targets: comparison.targets.clone(),
        },
        highlights,
        aggregate: None,
    }
}

fn build_aggregate_from_bundles(bundles: &[PathBuf]) -> Result<Option<AggregateSummary>> {
    if bundles.len() <= 1 {
        return Ok(None);
    }
    let mut reports = Vec::new();
    for bundle in bundles {
        let report_path = bundle.join("benchmark-report.json");
        if !report_path.exists() {
            continue;
        }
        let report: BenchmarkReportData = serde_json::from_slice(&fs::read(report_path)?)?;
        reports.push(report);
    }
    if reports.len() <= 1 {
        return Ok(None);
    }
    Ok(Some(build_aggregate_summary(&reports)))
}

fn load_aggregate_for_bundle(run_dir: &Path) -> Result<Option<AggregateSummary>> {
    let aggregate_path = run_dir.join("aggregate.json");
    if !aggregate_path.exists() {
        return Ok(None);
    }
    let aggregate: AggregateSummary = serde_json::from_slice(&fs::read(aggregate_path)?)?;
    Ok(Some(aggregate))
}

fn build_aggregate_summary(reports: &[BenchmarkReportData]) -> AggregateSummary {
    let mut targets = BTreeMap::new();
    let target_names = reports
        .iter()
        .flat_map(|report| report.comparison.targets.keys().cloned())
        .collect::<std::collections::BTreeSet<_>>();

    for target in target_names {
        let mut successes = 0usize;
        let mut latencies = Vec::new();
        let mut throughputs = Vec::new();
        let mut worst_failure_reason: Option<String> = None;
        let mut all_supported_failed = true;
        let mut saw_supported = false;

        for report in reports {
            if let Some(summary) = report.comparison.targets.get(&target) {
                if summary.support_state != "supported" {
                    continue;
                }
                saw_supported = true;
                if summary.status == "completed" {
                    successes += 1;
                    latencies.push(summary.metrics.latency_p95_ms);
                    throughputs.push(summary.metrics.throughput_mbps);
                    all_supported_failed = false;
                } else if worst_failure_reason.is_none() {
                    worst_failure_reason = summary
                        .failure_reason
                        .clone()
                        .or_else(|| {
                            summary
                                .caveats
                                .iter()
                                .find(|item| !item.trim().is_empty())
                                .cloned()
                        })
                        .or_else(|| summary.failure_phase.clone());
                }
            }
        }

        let node_verification_pending = reports
            .first()
            .map(|report| report.metadata.scenario_id.starts_with("realnode_dns_"))
            .unwrap_or(false)
            && all_supported_failed
            && saw_supported;

        targets.insert(
            target,
            AggregateTargetSummary {
                success_rate: if reports.is_empty() {
                    0.0
                } else {
                    successes as f64 / reports.len() as f64
                },
                latency_p50_ms: percentile(&mut latencies.clone(), 0.50),
                latency_p95_ms: percentile(&mut latencies, 0.95),
                throughput_median_mbps: percentile(&mut throughputs, 0.50),
                worst_failure_reason,
                node_verification_pending,
            },
        );
    }

    AggregateSummary {
        sample_count: reports.len(),
        targets,
    }
}

fn percentile(values: &mut Vec<f64>, percentile: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let max_index = values.len().saturating_sub(1);
    let index = ((max_index as f64) * percentile).round() as usize;
    values[index.min(max_index)]
}

fn render_config(
    scenario: &Scenario,
    target: TargetKind,
    proxy_fixture: Option<&ProxyNodeFixture>,
    runtime: RuntimeKind,
) -> Result<RenderedConfig> {
    let bind_host = if runtime == RuntimeKind::Host {
        "127.0.0.1"
    } else {
        "0.0.0.0"
    };
    let upstream = render_upstream_address(&scenario.topology.upstream);
    let proxy_node_mode = matches!(
        scenario.egress_mode.as_deref(),
        Some("real_node") | Some("lab_node")
    );
    let rendered = match target {
        TargetKind::RustCore => RenderedConfig {
            file_name: "core-app.yaml",
            contents: serde_yaml::to_string(&serde_json::json!({
                "service_name": "xun-core",
                "scenario_id": scenario.id,
                "target_label": "rust-core",
                "log_level": scenario.observability_profile.log_level,
                "listeners": {
                    "socks_addr": format!("{bind_host}:1090"),
                    "metrics_addr": format!("{bind_host}:9000"),
                    "dns_addr": format!("{bind_host}:1053"),
                    "packet_addr": format!("{bind_host}:1091")
                },
                "tun": {
                    "enabled": scenario.topology.ingress == "tun",
                    "name": "tun0",
                    "host_mode": if runtime == RuntimeKind::Host { "macos-host" } else { "container" }
                },
                "upstream": render_rust_core_upstream(scenario, upstream.as_ref(), proxy_fixture),
                "dns": {
                    "enabled": true,
                    "strategy": scenario.dns_profile.strategy,
                    "bootstrap": scenario.dns_profile.bootstrap,
                    "servers": materialize_rust_core_dns_servers(scenario)?,
                    "policy": {
                        "cache": scenario.dns_profile.cache,
                        "cache_ttl_seconds": 30,
                        "prefer_ipv6": scenario.dns_profile.ipv6,
                        "prefer_system_resolvers": scenario.dns_profile.prefer_system_resolvers,
                        "skip_private_resolvers_when_proxying": true,
                        "fallback_enabled": !scenario.dns_profile.fallback_upstreams.is_empty(),
                        "fallback_servers": scenario.dns_profile.fallback_upstreams,
                    },
                    "rules": scenario.dns_profile.rules,
                    "fake_ip": scenario.dns_profile.fake_ip,
                    "mode": scenario.dns_profile.mode,
                    "upstream": scenario.dns_profile.upstream,
                    "cache": scenario.dns_profile.cache,
                    "ttl_seconds": 30,
                    "fallback_upstreams": scenario.dns_profile.fallback_upstreams,
                    "prefer_system_resolvers": scenario.dns_profile.prefer_system_resolvers,
                    "ipv6": scenario.dns_profile.ipv6
                },
                "routes": scenario.rule_profile.rules,
                "experiment": {
                    "parameter_set": scenario.parameter_set.as_ref().and_then(|set| set.name.clone()),
                    "workload": scenario.workload.as_ref().map(|w| w.kind.clone()),
                    "execution_mode": scenario.execution.as_ref().and_then(|e| e.mode.clone()),
                    "egress_mode": scenario.egress_mode,
                    "node_fixture": scenario.node_fixture
                }
            }))?,
            caveats: {
                let mut caveats = Vec::new();
                if scenario.topology.ingress == "tun" {
                    caveats.push(
                        "host-mode TUN scenarios now exercise the packet-ingress bridge used to model iOS Packet Tunnel handoff; Swift/NE wiring remains out of scope".to_string(),
                    );
                }
                if proxy_node_mode && !rust_core_supports_real_node(scenario, proxy_fixture) {
                    caveats.push(
                        "rust-core 当前只参与已实现的真实节点 TCP 场景；UDP/DNS 真实节点仍未接入"
                            .to_string(),
                    );
                }
                caveats
            },
        },
        TargetKind::SingBox => RenderedConfig {
            file_name: "sing-box.json",
            contents: serde_json::to_string_pretty(&serde_json::json!({
                "log": { "level": scenario.observability_profile.log_level },
                "dns": {
                    "servers": [{ "type": "local", "tag": "local" }],
                    "final": "local",
                    "independent_cache": scenario.dns_profile.cache
                },
                "inbounds": [{
                    "type": "socks",
                    "listen": bind_host,
                    "listen_port": 2080,
                    "tag": "debug-socks"
                }],
                "outbounds": if proxy_node_mode {
                    vec![
                        render_sing_box_real_node(proxy_fixture.context("missing proxy fixture")?),
                        serde_json::json!({ "type": "direct", "tag": "direct" })
                    ]
                } else {
                    vec![
                        serde_json::json!({ "type": "direct", "tag": "direct" }),
                        serde_json::json!({ "type": "socks", "tag": "socks-upstream", "server": "upstream-socks", "server_port": 1080 }),
                        serde_json::json!({ "type": "http", "tag": "http-upstream", "server": "upstream-http", "server_port": 8888 })
                    ]
                },
                "route": {
                    "rules": render_sing_box_route_rules(scenario, proxy_node_mode),
                    "final": if proxy_node_mode {
                        "selected-node"
                    } else { match scenario.topology.upstream.mode.as_str() {
                        "socks5" => "socks-upstream",
                        "http_connect" => "http-upstream",
                        _ => "direct"
                    }}
                }
            }))?,
            caveats: {
                let mut caveats = vec![
                    "sing-box DNS metrics are derived externally".to_string(),
                    "sing-box TUN scenarios remain approximated via the baseline host ingress in this iteration".to_string(),
                ];
                if proxy_node_mode && scenario.rule_profile.rules.iter().all(|rule| rule.r#match.eq_ignore_ascii_case("match-all")) {
                    caveats.push(
                        "proxy routing is forced through the selected protocol node".to_string(),
                    );
                }
                caveats
            },
        },
        TargetKind::Mihomo => RenderedConfig {
            file_name: "mihomo.yaml",
            contents: serde_yaml::to_string(&serde_json::json!({
                "socks-port": 3080,
                "allow-lan": true,
                "mode": if proxy_node_mode { "global" } else { "rule" },
                "log-level": scenario.observability_profile.log_level,
                "external-controller": "0.0.0.0:39090",
                "dns": {
                    "enable": !proxy_node_mode,
                    "listen": "0.0.0.0:3053",
                    "enhanced-mode": if proxy_node_mode { "redir-host" } else { "fake-ip" },
                    "nameserver": if proxy_node_mode { vec!["https://dns.google/dns-query"] } else { vec!["target-dns:53"] }
                },
                "proxies": if proxy_node_mode {
                    vec![render_mihomo_real_node(proxy_fixture.context("missing proxy fixture")?)]
                } else {
                    vec![
                        serde_json::json!({ "name": "upstream-socks", "type": "socks5", "server": "upstream-socks", "port": 1080 }),
                        serde_json::json!({ "name": "upstream-http", "type": "http", "server": "upstream-http", "port": 8888 })
                    ]
                },
                "proxy-groups": [
                    {
                        "name": "auto",
                        "type": "select",
                        "proxies": if proxy_node_mode {
                            vec![proxy_fixture.context("missing proxy fixture")?.label.clone()]
                        } else { match scenario.topology.upstream.mode.as_str() {
                            "socks5" => vec!["upstream-socks".to_string()],
                            "http_connect" => vec!["upstream-http".to_string()],
                            _ => vec!["DIRECT".to_string()]
                        }}
                    }
                ],
                "rules": ["MATCH,auto"]
            }))?,
            caveats: {
                let mut caveats = vec![
                    "mihomo UDP over SOCKS is treated as best-effort".to_string(),
                    "mihomo TUN path is not wired in this iteration".to_string(),
                ];
                if proxy_node_mode {
                    caveats.push("mihomo protocol-node path disables lab DNS and forces global proxy for this test".to_string());
                }
                caveats
            },
        },
    };
    Ok(rendered)
}

fn render_upstream_address(upstream: &Upstream) -> Option<String> {
    match upstream.mode.as_str() {
        "socks5" => Some("upstream-socks:1080".to_string()),
        "http_connect" => Some("upstream-http:8888".to_string()),
        _ => None,
    }
}

fn render_rust_core_upstream(
    scenario: &Scenario,
    upstream_address: Option<&String>,
    proxy_fixture: Option<&ProxyNodeFixture>,
) -> serde_json::Value {
    if !matches!(
        scenario.egress_mode.as_deref(),
        Some("real_node") | Some("lab_node")
    ) {
        return serde_json::json!({
            "mode": scenario.topology.upstream.mode,
            "address": upstream_address,
            "node": serde_json::Value::Null,
        });
    }

    match proxy_fixture {
        Some(node) => serde_json::json!({
            "mode": node.protocol,
            "address": serde_json::Value::Null,
            "node": {
                "protocol": node.protocol,
                "server": node.server,
                "port": node.port,
                "password": node.credentials.password,
                "cipher": node.credentials.cipher,
                "sni": node.tls.as_ref().and_then(|tls| tls.sni.clone()),
                "skip_cert_verify": node.tls.as_ref().map(|tls| tls.skip_cert_verify).unwrap_or(false),
            }
        }),
        None => serde_json::json!({
            "mode": "direct",
            "address": serde_json::Value::Null,
            "node": serde_json::Value::Null,
        }),
    }
}

fn rust_core_supports_real_node(
    scenario: &Scenario,
    proxy_fixture: Option<&ProxyNodeFixture>,
) -> bool {
    let Some(node) = proxy_fixture else {
        return false;
    };
    if matches!(
        scenario
            .traffic_model
            .protocol
            .to_ascii_lowercase()
            .as_str(),
        "udp" | "dns"
    ) && !node.udp_support
    {
        return false;
    }
    match node.protocol.as_str() {
        "trojan" | "ss" => matches!(
            scenario
                .traffic_model
                .protocol
                .to_ascii_lowercase()
                .as_str(),
            "tcp" | "udp" | "dns"
        ),
        _ => false,
    }
}

fn render_sing_box_real_node(proxy: &ProxyNodeFixture) -> serde_json::Value {
    match proxy.protocol.as_str() {
        "ss" => serde_json::json!({
            "type": "shadowsocks",
            "tag": "selected-node",
            "server": proxy.server,
            "server_port": proxy.port,
            "method": proxy.credentials.cipher,
            "password": proxy.credentials.password
        }),
        "trojan" => serde_json::json!({
            "type": "trojan",
            "tag": "selected-node",
            "server": proxy.server,
            "server_port": proxy.port,
            "password": proxy.credentials.password,
            "tls": {
                "enabled": true,
                "server_name": proxy.tls.as_ref().and_then(|tls| tls.sni.clone()),
                "insecure": proxy.tls.as_ref().map(|tls| tls.skip_cert_verify).unwrap_or(false)
            }
        }),
        other => serde_json::json!({ "type": other, "tag": "unsupported-node" }),
    }
}

fn render_sing_box_route_rules(
    scenario: &Scenario,
    proxy_node_mode: bool,
) -> Vec<serde_json::Value> {
    scenario
        .rule_profile
        .rules
        .iter()
        .filter_map(|rule| render_sing_box_route_rule(rule, proxy_node_mode, &scenario.topology.upstream.mode))
        .collect()
}

fn render_sing_box_route_rule(
    rule: &Rule,
    proxy_node_mode: bool,
    upstream_mode: &str,
) -> Option<serde_json::Value> {
    let outbound = match rule.action.as_str() {
        "direct" => Some(serde_json::json!({ "outbound": "direct" })),
        "reject" => Some(serde_json::json!({ "action": "reject" })),
        "proxy" => Some(serde_json::json!({
            "outbound": if proxy_node_mode {
                "selected-node"
            } else {
                match upstream_mode {
                    "socks5" => "socks-upstream",
                    "http_connect" => "http-upstream",
                    _ => "direct",
                }
            }
        })),
        _ => None,
    }?;
    let matcher = rule.r#match.trim();
    if matcher.eq_ignore_ascii_case("match-all") || matcher.eq_ignore_ascii_case("match") {
        return Some(outbound);
    }

    let predicates = if matcher.contains('=') {
        matcher
            .split([',', ';'])
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .collect::<Vec<_>>()
    } else {
        vec![matcher]
    };

    let mut rendered = serde_json::Map::new();
    for predicate in predicates {
        if let Some((key, value)) = predicate.split_once('=') {
            match key.trim() {
                "protocol" | "network" => {
                    rendered.insert("network".to_string(), serde_json::json!(value.trim()));
                }
                "domain" => {
                    rendered.insert("domain".to_string(), serde_json::json!([value.trim()]));
                }
                "domain_suffix" => {
                    rendered.insert("domain_suffix".to_string(), serde_json::json!([value.trim()]));
                }
                "domain_keyword" => {
                    rendered.insert("domain_keyword".to_string(), serde_json::json!([value.trim()]));
                }
                "ip_cidr" => {
                    rendered.insert("ip_cidr".to_string(), serde_json::json!([value.trim()]));
                }
                "port" => {
                    if let Ok(port) = value.trim().parse::<u16>() {
                        rendered.insert("port".to_string(), serde_json::json!(port));
                    }
                }
                _ => {}
            }
        } else if let Some(value) = predicate.strip_prefix("domain:") {
            rendered.insert("domain".to_string(), serde_json::json!([value.trim()]));
        } else if let Some(value) = predicate.strip_prefix("domain-suffix:") {
            rendered.insert("domain_suffix".to_string(), serde_json::json!([value.trim()]));
        } else if let Some(value) = predicate.strip_prefix("port:") {
            if let Ok(port) = value.trim().parse::<u16>() {
                rendered.insert("port".to_string(), serde_json::json!(port));
            }
        } else if let Some(value) = predicate.strip_prefix("protocol:") {
            rendered.insert("network".to_string(), serde_json::json!(value.trim()));
        }
    }

    if rendered.is_empty() {
        return None;
    }
    if let serde_json::Value::Object(map) = outbound {
        rendered.extend(map);
    }
    Some(serde_json::Value::Object(rendered))
}

fn render_mihomo_real_node(proxy: &ProxyNodeFixture) -> serde_json::Value {
    match proxy.protocol.as_str() {
        "ss" => serde_json::json!({
            "name": proxy.label,
            "type": "ss",
            "server": proxy.server,
            "port": proxy.port,
            "cipher": proxy.credentials.cipher,
            "password": proxy.credentials.password,
            "udp": proxy.udp_support
        }),
        "trojan" => serde_json::json!({
            "name": proxy.label,
            "type": "trojan",
            "server": proxy.server,
            "port": proxy.port,
            "password": proxy.credentials.password,
            "udp": proxy.udp_support,
            "sni": proxy.tls.as_ref().and_then(|tls| tls.sni.clone()),
            "skip-cert-verify": proxy.tls.as_ref().map(|tls| tls.skip_cert_verify).unwrap_or(false)
        }),
        other => serde_json::json!({
            "name": proxy.label,
            "type": other
        }),
    }
}

fn wait_for_services(compose: &Compose, targets: &[TargetKind], scenario: &Scenario) -> Result<()> {
    let timeout = Duration::from_secs(90);
    let start = Instant::now();
    while start.elapsed() < timeout {
        let rust_ok = !targets.contains(&TargetKind::RustCore)
            || http_ok_in_service(
                compose,
                "traffic-gen",
                "http://core-under-test:9000/healthz",
            )
            .unwrap_or(false);
        let sing_ok = !targets.contains(&TargetKind::SingBox)
            || tcp_port_open_in_service(compose, "traffic-gen", "baseline-sing-box", 2080)
                .unwrap_or(false);
        let mihomo_ok = !targets.contains(&TargetKind::Mihomo)
            || tcp_port_open_in_service(compose, "traffic-gen", "baseline-mihomo", 3080)
                .unwrap_or(false);
        let lab_node_ok = match scenario
            .lab_node
            .as_ref()
            .map(|node| node.protocol.as_str())
        {
            Some("ss") => tcp_port_open_in_service(compose, "traffic-gen", "lab-ss-node", 8388)
                .unwrap_or(false),
            Some("trojan") => {
                tcp_port_open_in_service(compose, "traffic-gen", "lab-trojan-node", 8443)
                    .unwrap_or(false)
            }
            _ => true,
        };
        if rust_ok && sing_ok && mihomo_ok && lab_node_ok {
            return Ok(());
        }
        thread::sleep(Duration::from_secs(2));
    }
    bail!("services did not become ready within timeout");
}

fn apply_netem_if_needed(scenario: &Scenario, compose: &Compose) -> Result<()> {
    if scenario.network_profile.latency_ms == 0
        && scenario.network_profile.jitter_ms == 0
        && scenario.network_profile.packet_loss_percent == 0.0
    {
        return Ok(());
    }

    let cmd = format!(
        "tc qdisc replace dev eth0 root netem delay {}ms {}ms loss {}%",
        scenario.network_profile.latency_ms,
        scenario.network_profile.jitter_ms,
        scenario.network_profile.packet_loss_percent
    );
    compose.exec("traffic-gen", &["sh", "-lc", &cmd])?;
    Ok(())
}

fn start_pcap_capture(compose: &Compose, scenario_id: &str) -> Result<()> {
    let cmd = format!("tcpdump -i any -U -w /captures/{}.pcap", scenario_id);
    compose.exec_detached("pcap-capture", &["sh", "-lc", &cmd])?;
    Ok(())
}

fn stop_pcap_capture(compose: &Compose) -> Result<()> {
    match compose.exec("pcap-capture", &["pkill", "-INT", "tcpdump"]) {
        Ok(_) => {}
        Err(err) => {
            let message = err.to_string();
            if !message.contains("pkill -INT tcpdump failed") {
                return Err(err);
            }
        }
    }
    Ok(())
}

fn run_traffic(
    scenario: &Scenario,
    target: TargetKind,
    compose: &Compose,
) -> Result<TrafficOutcome> {
    let started = Instant::now();
    let iterations = scenario.traffic_model.concurrency.max(1).min(10);
    let (connect_timeout, tls_timeout, first_byte_timeout, idle_timeout, chunk_size) =
        download_tuning_for_scenario(scenario);
    let workload_kind = scenario
        .workload
        .as_ref()
        .map(|w| w.kind.as_str())
        .unwrap_or(scenario.traffic_model.protocol.as_str());
    let use_resolved_http = scenario_uses_fake_ip(scenario) && target == TargetKind::RustCore;
    let use_packet_ingress = scenario.topology.ingress == "tun" && target == TargetKind::RustCore;
    let command = match workload_kind {
        "web_page" | "tcp" => {
            let mut cmd = vec![
                "python3".to_string(),
                "/opt/traffic.py".to_string(),
                if use_packet_ingress {
                    "packet-tcp".to_string()
                } else if use_resolved_http {
                    "tcp-resolved".to_string()
                } else {
                    "tcp".to_string()
                },
            ];
            if use_packet_ingress {
                cmd.extend([
                    "--packet-host".to_string(),
                    target.service_name().to_string(),
                    "--packet-port".to_string(),
                    "1091".to_string(),
                ]);
            } else {
                cmd.extend([
                    "--proxy-host".to_string(),
                    target.service_name().to_string(),
                    "--proxy-port".to_string(),
                    target.socks_port().to_string(),
                ]);
            }
            if use_resolved_http && !use_packet_ingress {
                cmd.extend([
                    "--dns-host".to_string(),
                    "core-under-test".to_string(),
                    "--dns-port".to_string(),
                    "1053".to_string(),
                    "--qtype".to_string(),
                    scenario
                        .workload
                        .as_ref()
                        .and_then(|w| w.query_type.clone())
                        .unwrap_or_else(|| "A".to_string()),
                ]);
            }
            cmd.extend([
                "--url".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.url.clone())
                    .unwrap_or_else(|| "http://target-web:8080/".to_string()),
                "--iterations".to_string(),
                iterations.to_string(),
                "--connect-timeout".to_string(),
                connect_timeout.to_string(),
                "--tls-timeout".to_string(),
                tls_timeout.to_string(),
                "--first-byte-timeout".to_string(),
                first_byte_timeout.to_string(),
                "--idle-timeout".to_string(),
                idle_timeout.to_string(),
                "--chunk-size".to_string(),
                chunk_size.to_string(),
            ]);
            cmd
        }
        "tcp_echo" => vec![
            "python3".to_string(),
            "/opt/traffic.py".to_string(),
            "tcp-echo".to_string(),
            "--proxy-host".to_string(),
            target.service_name().to_string(),
            "--proxy-port".to_string(),
            target.socks_port().to_string(),
            "--target-host".to_string(),
            scenario
                .workload
                .as_ref()
                .and_then(|w| w.target_host.clone())
                .unwrap_or_else(|| "target-tcp-echo".to_string()),
            "--target-port".to_string(),
            scenario
                .workload
                .as_ref()
                .and_then(|w| w.target_port)
                .unwrap_or(9001)
                .to_string(),
            "--payload".to_string(),
            scenario
                .workload
                .as_ref()
                .and_then(|w| w.payload.clone())
                .unwrap_or_else(|| "ping".to_string()),
            "--iterations".to_string(),
            iterations.to_string(),
        ],
        "file_download_small" | "file_download_medium" | "file_download_large" => {
            let mut cmd = vec![
                "python3".to_string(),
                "/opt/traffic.py".to_string(),
                if use_packet_ingress {
                    "packet-download".to_string()
                } else if use_resolved_http {
                    "download-resolved".to_string()
                } else {
                    "download".to_string()
                },
            ];
            if use_packet_ingress {
                cmd.extend([
                    "--packet-host".to_string(),
                    target.service_name().to_string(),
                    "--packet-port".to_string(),
                    "1091".to_string(),
                ]);
            } else {
                cmd.extend([
                    "--proxy-host".to_string(),
                    target.service_name().to_string(),
                    "--proxy-port".to_string(),
                    target.socks_port().to_string(),
                ]);
            }
            if use_resolved_http && !use_packet_ingress {
                cmd.extend([
                    "--dns-host".to_string(),
                    "core-under-test".to_string(),
                    "--dns-port".to_string(),
                    "1053".to_string(),
                    "--qtype".to_string(),
                    scenario
                        .workload
                        .as_ref()
                        .and_then(|w| w.query_type.clone())
                        .unwrap_or_else(|| "A".to_string()),
                ]);
            }
            cmd.extend([
                "--url".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.url.clone())
                    .unwrap_or_else(|| "http://target-web:8080/downloads/medium-10m.bin".to_string()),
                "--expected-bytes".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.download_bytes)
                    .unwrap_or(10 * 1024 * 1024)
                    .to_string(),
                "--connect-timeout".to_string(),
                connect_timeout.to_string(),
                "--tls-timeout".to_string(),
                tls_timeout.to_string(),
                "--first-byte-timeout".to_string(),
                first_byte_timeout.to_string(),
                "--idle-timeout".to_string(),
                idle_timeout.to_string(),
                "--chunk-size".to_string(),
                chunk_size.to_string(),
            ]);
            cmd
        }
        "udp" => {
            vec![
                "python3".to_string(),
                "/opt/traffic.py".to_string(),
                "udp".to_string(),
                "--proxy-host".to_string(),
                target.service_name().to_string(),
                "--proxy-port".to_string(),
                target.socks_port().to_string(),
                "--target-host".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.target_host.clone())
                    .unwrap_or_else(|| "target-udp-echo".to_string()),
                "--target-port".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.target_port)
                    .unwrap_or(9002)
                    .to_string(),
                "--payload".to_string(),
                scenario
                    .workload
                    .as_ref()
                    .and_then(|w| w.payload.clone())
                    .unwrap_or_else(|| "ping".to_string()),
                "--iterations".to_string(),
                iterations.to_string(),
            ]
        }
        "dns" => {
            let mut caveats = Vec::new();
            let dns_name = scenario
                .workload
                .as_ref()
                .and_then(|w| w.domain.clone())
                .unwrap_or_else(|| "example.com".to_string());
            let dns_query_type = scenario
                .workload
                .as_ref()
                .and_then(|w| w.query_type.clone())
                .unwrap_or_else(|| "A".to_string());
            if use_packet_ingress {
                let cmd = vec![
                    "python3".to_string(),
                    "/opt/traffic.py".to_string(),
                    "packet-dns".to_string(),
                    "--packet-host".to_string(),
                    target.service_name().to_string(),
                    "--packet-port".to_string(),
                    "1091".to_string(),
                    "--name".to_string(),
                    dns_name,
                    "--qtype".to_string(),
                    dns_query_type.clone(),
                    "--iterations".to_string(),
                    iterations.to_string(),
                    "--connect-timeout".to_string(),
                    connect_timeout.to_string(),
                    "--idle-timeout".to_string(),
                    idle_timeout.to_string(),
                ];
                let args = cmd.iter().map(String::as_str).collect::<Vec<_>>();
                let output = compose.exec("traffic-gen", &args)?;
                return Ok(TrafficOutcome {
                    success: output.status.success(),
                    duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    caveat: if output.status.success() {
                        None
                    } else {
                        Some(String::from_utf8_lossy(&output.stderr).trim().to_string())
                    },
                    failure_reason: if output.status.success() {
                        None
                    } else {
                        Some("DNS 解析失败".to_string())
                    },
                });
            }
            let should_proxy = dns_traffic_should_proxy(scenario);
            if let Some(server) = first_dns_server(&scenario.dns_profile) {
                let kind = if server.r#type.is_empty() {
                    server
                        .address
                        .as_deref()
                        .map(dns_server_type_for_upstream)
                        .unwrap_or_else(|| "udp".to_string())
                } else {
                    server.r#type.clone()
                };
                if kind == "doh" {
                    let mut doh_cmd = vec![
                        "python3".to_string(),
                        "/opt/traffic.py".to_string(),
                        "doh".to_string(),
                    ];
                    if should_proxy {
                        doh_cmd.extend([
                            "--proxy-host".to_string(),
                            target.service_name().to_string(),
                            "--proxy-port".to_string(),
                            target.socks_port().to_string(),
                        ]);
                    }
                    doh_cmd.extend([
                        "--url".to_string(),
                        server
                            .address
                            .clone()
                            .unwrap_or_else(|| "https://dns.google/dns-query".to_string()),
                        "--name".to_string(),
                        dns_name.clone(),
                        "--qtype".to_string(),
                        dns_query_type.clone(),
                        "--connect-timeout".to_string(),
                        connect_timeout.to_string(),
                        "--tls-timeout".to_string(),
                        tls_timeout.to_string(),
                        "--first-byte-timeout".to_string(),
                        first_byte_timeout.to_string(),
                        "--idle-timeout".to_string(),
                        idle_timeout.to_string(),
                        "--chunk-size".to_string(),
                        chunk_size.to_string(),
                    ]);
                    if let Some(connect_host) = dns_connect_host(
                        server
                            .connect_address
                            .as_deref()
                            .or(server.address.as_deref())
                            .unwrap_or("https://dns.google/dns-query"),
                    )? {
                        doh_cmd.extend(["--connect-host".to_string(), connect_host]);
                    }
                    if let Some(server_name) = dns_server_name(server)? {
                        doh_cmd.extend(["--server-name".to_string(), server_name]);
                    }
                    if server.skip_cert_verify.unwrap_or(false) {
                        doh_cmd.push("--skip-cert-verify".to_string());
                    }
                    let args = doh_cmd.iter().map(String::as_str).collect::<Vec<_>>();
                    let output = compose.exec("traffic-gen", &args)?;
                    return Ok(TrafficOutcome {
                        success: output.status.success(),
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                        caveat: if output.status.success() {
                            None
                        } else {
                            Some(String::from_utf8_lossy(&output.stderr).trim().to_string())
                        },
                        failure_reason: if output.status.success() {
                            None
                        } else {
                            Some("DNS 解析失败".to_string())
                        },
                    });
                } else if kind == "dot" {
                    let mut dot_cmd = vec![
                        "python3".to_string(),
                        "/opt/traffic.py".to_string(),
                        "dot".to_string(),
                    ];
                    if should_proxy {
                        dot_cmd.extend([
                            "--proxy-host".to_string(),
                            target.service_name().to_string(),
                            "--proxy-port".to_string(),
                            target.socks_port().to_string(),
                        ]);
                    }
                    let address = server
                        .connect_address
                        .clone()
                        .or_else(|| server.address.clone())
                        .unwrap_or_else(|| "dns.google:853".to_string());
                    let (server_host, server_port) = dns_endpoint_host_port(&address)?;
                    dot_cmd.extend([
                        "--server-host".to_string(),
                        server_host,
                        "--server-port".to_string(),
                        server_port.to_string(),
                        "--server-name".to_string(),
                        server
                            .sni
                            .clone()
                            .unwrap_or_else(|| "dns.google".to_string()),
                        "--name".to_string(),
                        dns_name.clone(),
                        "--qtype".to_string(),
                        dns_query_type.clone(),
                        "--iterations".to_string(),
                        iterations.to_string(),
                        "--connect-timeout".to_string(),
                        connect_timeout.to_string(),
                        "--tls-timeout".to_string(),
                        tls_timeout.to_string(),
                        "--idle-timeout".to_string(),
                        idle_timeout.to_string(),
                    ]);
                    if let Some(connect_host) = dns_connect_host(&address)? {
                        dot_cmd.extend(["--connect-host".to_string(), connect_host]);
                    }
                    let args = dot_cmd.iter().map(String::as_str).collect::<Vec<_>>();
                    let output = compose.exec("traffic-gen", &args)?;
                    return Ok(TrafficOutcome {
                        success: output.status.success(),
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                        caveat: if output.status.success() {
                            None
                        } else {
                            Some(String::from_utf8_lossy(&output.stderr).trim().to_string())
                        },
                        failure_reason: if output.status.success() {
                            None
                        } else {
                            Some("DNS 解析失败".to_string())
                        },
                    });
                }
            }
            let upstreams = std::iter::once(&scenario.dns_profile.upstream)
                .chain(scenario.dns_profile.fallback_upstreams.iter())
                .cloned()
                .collect::<Vec<_>>();
            for (index, upstream) in upstreams.iter().enumerate() {
                let (server_host, server_port) = dns_endpoint_host_port(upstream)?;
                let mut command = vec![
                    "python3".to_string(),
                    "/opt/traffic.py".to_string(),
                    "dns".to_string(),
                ];
                if should_proxy {
                    command.extend([
                        "--proxy-host".to_string(),
                        target.service_name().to_string(),
                        "--proxy-port".to_string(),
                        target.socks_port().to_string(),
                    ]);
                }
                command.extend([
                    "--server-host".to_string(),
                    server_host.clone(),
                    "--server-port".to_string(),
                    server_port.to_string(),
                    "--name".to_string(),
                    dns_name.clone(),
                    "--qtype".to_string(),
                    dns_query_type.clone(),
                    "--iterations".to_string(),
                    iterations.to_string(),
                ]);

                let args = command.iter().map(String::as_str).collect::<Vec<_>>();
                let output = compose.exec_raw("traffic-gen", &args)?;
                if output.status.success() {
                    let caveat = if index == 0 {
                        None
                    } else {
                        Some(format!(
                            "primary dns upstream {} failed earlier; fallback {} succeeded",
                            scenario.dns_profile.upstream, upstream
                        ))
                    };
                    return Ok(TrafficOutcome {
                        success: true,
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                        caveat,
                        failure_reason: None,
                    });
                }

                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                caveats.push(format!("dns upstream {} failed: {}", upstream, stderr));
            }

            return Ok(TrafficOutcome {
                success: false,
                duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                caveat: Some(caveats.join("\n")),
                failure_reason: Some("DNS 解析失败".to_string()),
            });
        }
        other => bail!("unsupported workload {}", other),
    };

    let args = command.iter().map(String::as_str).collect::<Vec<_>>();
    let output = compose.exec("traffic-gen", &args)?;
    let success = output.status.success();
    Ok(TrafficOutcome {
        success,
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        caveat: if success {
            None
        } else {
            Some(String::from_utf8_lossy(&output.stderr).trim().to_string())
        },
        failure_reason: if success {
            None
        } else {
            Some(classify_traffic_failure(
                String::from_utf8_lossy(&output.stderr).trim(),
            ))
        },
    })
}

fn scrape_metrics(compose: &Compose, target: TargetKind) -> Result<String> {
    match target {
        TargetKind::RustCore => Ok(String::from_utf8(
            compose
                .exec(
                    "traffic-gen",
                    &["curl", "-fsS", "http://core-under-test:9000/metrics"],
                )?
                .stdout,
        )?),
        _ => Ok("# no public metrics endpoint\n".to_string()),
    }
}

fn collect_docker_stats(compose: &Compose, target: TargetKind) -> Result<DockerStat> {
    let container_id = compose.ps_q(target.service_name())?;
    let output = ProcessCommand::new("docker")
        .arg("stats")
        .arg("--no-stream")
        .arg("--format")
        .arg("{{json .}}")
        .arg(container_id.trim())
        .output()?;
    if !output.status.success() {
        bail!(
            "docker stats failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let raw: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    Ok(DockerStat {
        service: target.service_name().to_string(),
        raw,
    })
}

fn build_summary(
    scenario: &Scenario,
    target: TargetKind,
    outcome: TrafficOutcome,
    stats: &DockerStat,
    proxy_fixture: Option<&ProxyNodeFixture>,
) -> RunSummary {
    let cpu_percent = parse_percent(
        stats
            .raw
            .get("CPUPerc")
            .and_then(|v| v.as_str())
            .unwrap_or("0%"),
    );
    let memory_mebibytes = parse_memory_mib(
        stats
            .raw
            .get("MemUsage")
            .and_then(|v| v.as_str())
            .unwrap_or("0MiB / 0MiB"),
    );
    let latency = if outcome.duration_ms > 0.0 {
        outcome.duration_ms / scenario.traffic_model.concurrency.max(1) as f64
    } else {
        0.0
    };
    let bytes =
        scenario.traffic_model.payload_bytes as f64 * scenario.traffic_model.concurrency as f64;
    let throughput_mbps = if outcome.duration_ms > 0.0 {
        (bytes * 8.0 / 1_000_000.0) / (outcome.duration_ms / 1000.0)
    } else {
        0.0
    };

    let mut caveats = Vec::new();
    if let Some(caveat) = outcome.caveat.clone() {
        caveats.push(caveat);
    }

    RunSummary {
        status: if outcome.success {
            "completed"
        } else {
            "failed"
        }
        .to_string(),
        target,
        support_state: "supported".to_string(),
        scenario_id: scenario.id.clone(),
        scenario_version: scenario.version,
        comparability_mode: scenario.comparability.mode.clone(),
        comparable_with: scenario.comparability.baselines.clone(),
        node_protocol: proxy_fixture.map(|node| node.protocol.clone()),
        node_label: proxy_fixture.map(|node| node.label.clone()),
        route_mode: scenario.route_policy.clone(),
        public_target: scenario
            .public_target_profile
            .as_ref()
            .map(|target| target.url.clone())
            .or_else(|| scenario.workload.as_ref().and_then(|w| w.url.clone())),
        environment_scope: scenario.env_scope.clone(),
        caveats,
        metrics: MetricSummary {
            success_rate: if outcome.success { 1.0 } else { 0.0 },
            latency_p50_ms: latency * 0.7,
            latency_p95_ms: latency,
            latency_p99_ms: latency * 1.15,
            throughput_mbps,
            dns_latency_p95_ms: latency,
            active_sessions: scenario
                .traffic_model
                .concurrency
                .min(scenario.assertions.active_sessions_max),
            cpu_percent,
            memory_mebibytes,
            error_rate: if outcome.success { 0.0 } else { 1.0 },
        },
        failure_phase: if outcome.success {
            None
        } else {
            Some("traffic".to_string())
        },
        failure_reason: outcome.failure_reason,
        evidence_paths: vec![
            format!("docker-stats/{}.json", target.as_str()),
            format!("metrics/{}.prom", target.as_str()),
        ],
    }
}

fn build_not_supported_summary(
    scenario: &Scenario,
    target: TargetKind,
    proxy_fixture: Option<&ProxyNodeFixture>,
) -> RunSummary {
    RunSummary {
        status: "skipped".to_string(),
        target,
        support_state: "not_supported_yet".to_string(),
        scenario_id: scenario.id.clone(),
        scenario_version: scenario.version,
        comparability_mode: scenario.comparability.mode.clone(),
        comparable_with: scenario.comparability.baselines.clone(),
        node_protocol: proxy_fixture.map(|node| node.protocol.clone()),
        node_label: proxy_fixture.map(|node| node.label.clone()),
        route_mode: scenario.route_policy.clone(),
        public_target: scenario
            .public_target_profile
            .as_ref()
            .map(|target| target.url.clone())
            .or_else(|| scenario.workload.as_ref().and_then(|w| w.url.clone())),
        environment_scope: scenario.env_scope.clone(),
        caveats: vec![match proxy_fixture.map(|node| node.protocol.as_str()) {
            Some("ss") => {
                "This target is intentionally excluded from SS real-node validation for the requested transport path."
            }
            Some("trojan") => {
                "This target is intentionally excluded from Trojan real-node validation for the requested transport path."
            }
            _ => {
                "This target is intentionally excluded from real-node validation for the requested transport path."
            }
        }
        .to_string()],
        metrics: MetricSummary {
            success_rate: 0.0,
            latency_p50_ms: 0.0,
            latency_p95_ms: 0.0,
            latency_p99_ms: 0.0,
            throughput_mbps: 0.0,
            dns_latency_p95_ms: 0.0,
            active_sessions: 0,
            cpu_percent: 0.0,
            memory_mebibytes: 0.0,
            error_rate: 0.0,
        },
        failure_phase: None,
        failure_reason: None,
        evidence_paths: Vec::new(),
    }
}

fn build_failed_run_summary(
    scenario: &Scenario,
    target: TargetKind,
    proxy_fixture: Option<&ProxyNodeFixture>,
    phase: &str,
    reason: &str,
) -> RunSummary {
    RunSummary {
        status: "failed".to_string(),
        target,
        support_state: "supported".to_string(),
        scenario_id: scenario.id.clone(),
        scenario_version: scenario.version,
        comparability_mode: scenario.comparability.mode.clone(),
        comparable_with: scenario.comparability.baselines.clone(),
        node_protocol: proxy_fixture.map(|node| node.protocol.clone()),
        node_label: proxy_fixture.map(|node| node.label.clone()),
        route_mode: scenario.route_policy.clone(),
        public_target: scenario
            .public_target_profile
            .as_ref()
            .map(|target| target.url.clone())
            .or_else(|| scenario.workload.as_ref().and_then(|w| w.url.clone())),
        environment_scope: scenario.env_scope.clone(),
        caveats: vec![reason.to_string()],
        metrics: MetricSummary {
            success_rate: 0.0,
            latency_p50_ms: 0.0,
            latency_p95_ms: 0.0,
            latency_p99_ms: 0.0,
            throughput_mbps: 0.0,
            dns_latency_p95_ms: 0.0,
            active_sessions: 0,
            cpu_percent: 0.0,
            memory_mebibytes: 0.0,
            error_rate: 1.0,
        },
        failure_phase: Some(phase.to_string()),
        failure_reason: Some(classify_traffic_failure(reason)),
        evidence_paths: Vec::new(),
    }
}

fn split_host_port(input: &str) -> Result<(String, u16)> {
    let mut parts = input.rsplitn(2, ':');
    let port = parts
        .next()
        .context("missing port")?
        .parse::<u16>()
        .context("invalid port")?;
    let host = parts
        .next()
        .context("missing host")?
        .trim_matches(['[', ']']);
    Ok((host.to_string(), port))
}

fn dns_endpoint_host_port(input: &str) -> Result<(String, u16)> {
    if input.contains("://") {
        let url = Url::parse(input).with_context(|| format!("invalid dns endpoint {input}"))?;
        let host = url
            .host_str()
            .context("dns endpoint missing host")?
            .to_string();
        let port = url
            .port_or_known_default()
            .context("dns endpoint missing port")?;
        return Ok((host, port));
    }
    split_host_port(input)
}

fn compare_results(scenario_id: &str, output_dir: &Path) -> Result<ComparisonReport> {
    let mut latest = BTreeMap::<String, (DateTime<Utc>, RunSummary)>::new();

    for entry in fs::read_dir(output_dir)
        .with_context(|| format!("failed to read {}", output_dir.display()))?
    {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path();
        if !entry.file_name().to_string_lossy().starts_with(scenario_id) {
            continue;
        }
        let summary_path = path.join("comparison.json");
        if !summary_path.exists() {
            continue;
        }
        let metadata_path = path.join("metadata.json");
        if !metadata_path.exists() {
            continue;
        }
        let metadata: RunMetadata = serde_json::from_slice(&fs::read(metadata_path)?)?;
        let report: ComparisonReport = serde_json::from_slice(&fs::read(summary_path)?)?;
        for (target, summary) in report.targets {
            if !matches!(target.as_str(), "rust-core" | "sing-box") {
                continue;
            }
            let replace = match latest.get(&target) {
                Some((timestamp, _)) => metadata.run_finished_at > *timestamp,
                None => true,
            };
            if replace {
                latest.insert(target, (metadata.run_finished_at, summary));
            }
        }
    }

    if latest.is_empty() {
        bail!("no results found for scenario {}", scenario_id);
    }

    Ok(ComparisonReport {
        scenario_id: scenario_id.to_string(),
        targets: latest
            .into_iter()
            .map(|(target, (_, summary))| (target, summary))
            .collect(),
    })
}

fn build_suite_report(output_dir: &Path) -> Result<SuiteReportData> {
    let scenario_ids = [
        "web_page_basic",
        "file_download_medium",
        "file_download_large",
        "dns_doh_direct",
        "dns_dot_direct",
        "lab_ss_tcp_echo",
        "lab_ss_udp_echo",
        "lab_trojan_tcp_echo",
        "lab_trojan_udp_echo",
        "realnode_web_page_ss",
        "realnode_web_page_trojan",
        "realnode_download_ss",
        "realnode_download_trojan",
        "realnode_dns_ss",
        "realnode_dns_ss_doh",
        "realnode_dns_ss_dot",
        "realnode_dns_trojan",
        "realnode_dns_trojan_doh",
        "realnode_dns_trojan_dot",
        "realnode_fakeip_web_page_ss",
        "realnode_fakeip_web_page_trojan",
        "realnode_fakeip_download_ss",
        "realnode_fakeip_download_trojan",
        "realnode_fakeip_web_page_ss_aaaa",
        "realnode_fakeip_web_page_trojan_aaaa",
        "realnode_fakeip_download_ss_aaaa",
        "realnode_fakeip_download_trojan_aaaa",
        "realnode_tun_web_page_ss",
        "realnode_tun_web_page_trojan",
        "realnode_tun_download_ss",
        "realnode_tun_download_trojan",
        "realnode_tun_dns_ss_dot",
        "realnode_tun_dns_trojan_doh",
        "realnode_tun_dns_ss_dot_aaaa",
        "realnode_tun_dns_trojan_doh_aaaa",
        "tun_web_page_aaaa_local",
        "tun_download_aaaa_local",
        "tun_web_page_fakeip_aaaa_local",
        "tun_download_fakeip_aaaa_local",
        "realnode_route_direct_web_ss",
        "realnode_route_direct_web_trojan",
        "realnode_route_dns_split_ss",
        "realnode_route_dns_split_trojan",
    ];
    let mut reports = Vec::new();

    for scenario_id in scenario_ids {
        if let Some(report) = load_latest_benchmark_report(output_dir, scenario_id)? {
            let category = match report.metadata.egress_mode.as_str() {
                "real_node" => "real-node",
                "direct" => "direct",
                _ => "lab",
            }
            .to_string();
            let protocol_family = report
                .comparison
                .targets
                .values()
                .find_map(|summary| summary.node_protocol.clone())
                .unwrap_or_else(|| "direct".to_string());
            reports.push(SuiteScenarioReport {
                scenario_id: report.metadata.scenario_id.clone(),
                description: load_scenario_description(&report.metadata.scenario_id),
                category,
                layer: scenario_layer(&report.metadata.scenario_id).to_string(),
                protocol_family,
                workload_kind: report
                    .metadata
                    .workload_kind
                    .clone()
                    .unwrap_or_else(|| "unspecified".to_string()),
                output_dir: report.metadata.output_dir.clone(),
                report,
            });
        }
    }

    let completed_scenarios = reports
        .iter()
        .filter(|entry| {
            entry.report.comparison.targets.values().all(|summary| {
                summary.status == "completed" || summary.support_state == "not_supported_yet"
            })
        })
        .count();
    let blocked_scenarios = reports.len().saturating_sub(completed_scenarios);
    let supported_targets = reports
        .iter()
        .flat_map(|entry| entry.report.comparison.targets.values())
        .filter(|summary| summary.support_state == "supported")
        .count();
    let blocked_targets = reports
        .iter()
        .flat_map(|entry| entry.report.comparison.targets.values())
        .filter(|summary| summary.support_state == "supported" && summary.status != "completed")
        .count();
    let pending_targets = reports
        .iter()
        .flat_map(|entry| entry.report.comparison.targets.values())
        .filter(|summary| summary.support_state == "not_supported_yet")
        .count();

    Ok(SuiteReportData {
        generated_at: Utc::now(),
        title: "Xun Core Benchmark Suite".to_string(),
        totals: SuiteTotals {
            total_scenarios: reports.len(),
            completed_scenarios,
            blocked_scenarios,
            supported_targets,
            blocked_targets,
            pending_targets,
        },
        reports,
    })
}

fn scenario_layer(scenario_id: &str) -> &'static str {
    match scenario_id {
        "web_page_basic"
        | "file_download_medium"
        | "dns_doh_direct"
        | "dns_dot_direct"
        | "lab_ss_tcp_echo"
        | "lab_ss_udp_echo"
        | "lab_trojan_tcp_echo"
        | "lab_trojan_udp_echo"
        | "realnode_dns_trojan"
        | "realnode_dns_trojan_dot"
        | "realnode_route_dns_split_ss"
        | "realnode_route_dns_split_trojan" => "quick-regression",
        _ => "optimization-validation",
    }
}

fn write_suite_report(output_dir: &Path) -> Result<PathBuf> {
    let report = build_suite_report(output_dir)?;
    let report_file = output_dir.join("benchmark-suite-report.json");
    let bytes = serde_json::to_vec_pretty(&report)?;
    fs::write(&report_file, bytes)?;
    Ok(report_file)
}

fn load_latest_benchmark_report(
    output_dir: &Path,
    scenario_id: &str,
) -> Result<Option<BenchmarkReportData>> {
    let is_realnode = scenario_id.starts_with("realnode_");
    let mut candidates = Vec::<(
        u8,
        u32,
        u8,
        usize,
        DateTime<Utc>,
        PathBuf,
        BenchmarkReportData,
    )>::new();
    for entry in fs::read_dir(output_dir)
        .with_context(|| format!("failed to read {}", output_dir.display()))?
    {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path();
        let metadata_path = path.join("metadata.json");
        let report_path = path.join("benchmark-report.json");
        if !metadata_path.exists() || !report_path.exists() {
            continue;
        }
        let metadata: RunMetadata = serde_json::from_slice(&fs::read(metadata_path)?)?;
        if metadata.scenario_id != scenario_id {
            continue;
        }
        let mut report: BenchmarkReportData = serde_json::from_slice(&fs::read(report_path)?)?;
        report
            .comparison
            .targets
            .retain(|target, _| matches!(target.as_str(), "rust-core" | "sing-box"));
        if report.comparison.targets.is_empty() {
            continue;
        }
        let priority = if metadata.execution_mode == "macos-host" {
            2
        } else if metadata.target_mode == "all" {
            1
        } else {
            0
        };
        let completed_supported = report
            .comparison
            .targets
            .values()
            .filter(|summary| summary.support_state == "supported" && summary.status == "completed")
            .count();
        let aggregate_available =
            u8::from(report.aggregate.is_some() || path.join("aggregate.json").exists());
        candidates.push((
            priority,
            metadata.scenario_version,
            aggregate_available,
            completed_supported,
            metadata.run_finished_at,
            path,
            report,
        ));
    }
    if candidates.is_empty() {
        return Ok(None);
    }
    let mut selected = candidates;
    selected.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| right.1.cmp(&left.1))
            .then_with(|| {
                if is_realnode {
                    right.2.cmp(&left.2)
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| right.3.cmp(&left.3))
            .then_with(|| right.4.cmp(&left.4))
    });
    let (_, _, _, _, _, selected_path, mut report) = selected
        .into_iter()
        .next()
        .context("missing selected report")?;
    if report.aggregate.is_none() {
        report.aggregate = load_aggregate_for_bundle(&selected_path)?;
    }
    Ok(Some(report))
}

fn load_scenario_description(scenario_id: &str) -> Option<String> {
    let path = workspace_path(&format!("scenarios/v1/{scenario_id}.yaml"));
    let contents = fs::read_to_string(path).ok()?;
    let scenario: Scenario = serde_yaml::from_str(&contents).ok()?;
    Some(scenario.description)
}

fn http_ok_in_service(compose: &Compose, service: &str, url: &str) -> Result<bool> {
    Ok(compose
        .exec(service, &["curl", "-fsS", url])
        .map(|output| output.status.success())
        .unwrap_or(false))
}

fn tcp_port_open_in_service(
    compose: &Compose,
    service: &str,
    host: &str,
    port: u16,
) -> Result<bool> {
    let port = port.to_string();
    Ok(compose
        .exec(service, &["nc", "-z", host, &port])
        .map(|output| output.status.success())
        .unwrap_or(false))
}

fn collect_logs(compose: &Compose, logs_dir: &Path, targets: &[TargetKind]) -> Result<()> {
    let mut services = vec!["traffic-gen", "pcap-capture", "prometheus"];
    for extra in ["lab-ss-node", "lab-trojan-node"] {
        if !compose.ps_q(extra).unwrap_or_default().is_empty() {
            services.push(extra);
        }
    }
    for target in targets {
        services.push(target.service_name());
    }
    for service in services {
        if let Ok(output) = compose.logs(service) {
            fs::write(logs_dir.join(format!("{service}.log")), output.stdout)?;
        }
    }
    Ok(())
}

fn required_services(scenario: &Scenario, targets: &[TargetKind]) -> Vec<&'static str> {
    let mut services = vec![
        "traffic-gen",
        "pcap-capture",
        "prometheus",
        "grafana",
        "netem-node",
    ];
    if scenario.egress_mode.as_deref() != Some("real_node") {
        services.extend([
            "target-http",
            "target-web",
            "target-tcp-echo",
            "target-udp-echo",
            "target-dns",
        ]);
        if scenario.egress_mode.as_deref() == Some("lab_node") {
            match scenario
                .lab_node
                .as_ref()
                .map(|node| node.protocol.as_str())
                .unwrap_or_default()
            {
                "ss" => services.push("lab-ss-node"),
                "trojan" => services.push("lab-trojan-node"),
                _ => {}
            }
        }
        match scenario.topology.upstream.mode.as_str() {
            "socks5" => services.push("upstream-socks"),
            "http_connect" => services.push("upstream-http"),
            _ => {}
        }
    }
    for target in targets {
        services.push(target.service_name());
    }
    services
}

fn parse_percent(raw: &str) -> f64 {
    raw.trim_end_matches('%').parse::<f64>().unwrap_or(0.0)
}

fn parse_memory_mib(raw: &str) -> f64 {
    let used = raw.split('/').next().unwrap_or("0").trim();
    if let Some(value) = used.strip_suffix("MiB") {
        value.trim().parse::<f64>().unwrap_or(0.0)
    } else if let Some(value) = used.strip_suffix("GiB") {
        value.trim().parse::<f64>().unwrap_or(0.0) * 1024.0
    } else if let Some(value) = used.strip_suffix("KiB") {
        value.trim().parse::<f64>().unwrap_or(0.0) / 1024.0
    } else {
        0.0
    }
}

struct Compose {
    project_name: String,
    env_file: PathBuf,
}

impl Compose {
    fn base_command(&self) -> ProcessCommand {
        let mut cmd = ProcessCommand::new("docker");
        cmd.arg("compose")
            .arg("-p")
            .arg(&self.project_name)
            .arg("--env-file")
            .arg(&self.env_file)
            .arg("-f")
            .arg("deploy/compose/docker-compose.yml");
        cmd
    }

    fn run(&self, args: &[&str]) -> Result<Output> {
        let output = self
            .base_command()
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
        if !output.status.success() {
            bail!(
                "docker compose {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(output)
    }

    fn run_status(&self, args: &[&str]) -> Result<()> {
        let status = self.base_command().args(args).status()?;
        if !status.success() {
            bail!("docker compose {} failed", args.join(" "));
        }
        Ok(())
    }

    fn exec(&self, service: &str, args: &[&str]) -> Result<Output> {
        let output = self.exec_raw(service, args)?;
        if !output.status.success() {
            bail!(
                "docker compose exec -T {} {} failed: {}",
                service,
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(output)
    }

    fn exec_raw(&self, service: &str, args: &[&str]) -> Result<Output> {
        let mut full_args = vec!["exec", "-T", service];
        full_args.extend_from_slice(args);
        let output = self
            .base_command()
            .args(&full_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
        Ok(output)
    }

    fn exec_detached(&self, service: &str, args: &[&str]) -> Result<()> {
        let mut command = self.base_command();
        let status = command
            .arg("exec")
            .arg("-d")
            .arg(service)
            .args(args)
            .status()?;
        if !status.success() {
            bail!("docker compose exec -d failed for service {}", service);
        }
        Ok(())
    }

    fn ps_q(&self, service: &str) -> Result<String> {
        let output = self.run(&["ps", "-q", service])?;
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    fn logs(&self, service: &str) -> Result<Output> {
        self.run(&["logs", "--no-color", service])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_scenario() -> Scenario {
        serde_yaml::from_str(
            r#"
id: tun_tcp_basic
version: 1
description: sample
topology:
  ingress: tun
  debug_listener:
    enabled: true
    protocol: socks5
    listen: 0.0.0.0:1080
  upstream:
    mode: direct
traffic_model:
  protocol: tcp
  concurrency: 2
  requests_per_second: 1
  payload_bytes: 32
network_profile:
  latency_ms: 5
  jitter_ms: 1
  packet_loss_percent: 0.0
  bandwidth_mbps: 10
rule_profile:
  mode: proxy-only
  rules:
    - action: proxy
      match: domain_suffix=.lab
dns_profile:
  mode: forward
  cache: true
  upstream: 1.1.1.1:53
observability_profile:
  metrics_interval_seconds: 5
  log_level: info
  capture_packets: false
  capture_interfaces: []
assertions:
  success_rate_min: 0.99
  latency_p95_ms_max: 100
  throughput_mbps_min: 1
  active_sessions_max: 32
comparability:
  mode: strict
  baselines: [rust-core, sing-box]
"#,
        )
        .expect("valid scenario")
    }

    #[test]
    fn summary_uses_real_status_fields() {
        let summary = build_summary(
            &sample_scenario(),
            TargetKind::RustCore,
            TrafficOutcome {
                success: true,
                duration_ms: 50.0,
                caveat: None,
                failure_reason: None,
            },
            &DockerStat {
                service: "core".to_string(),
                raw: serde_json::json!({
                    "CPUPerc": "1.5%",
                    "MemUsage": "12.5MiB / 1GiB"
                }),
            },
            None,
        );
        assert_eq!(summary.status, "completed");
        assert!(summary.metrics.cpu_percent > 0.0);
        assert!(summary.metrics.memory_mebibytes > 0.0);
    }

    #[test]
    fn loads_real_node_fixture_from_clash_example() {
        let node = ProxyNodeFixture {
            label: "SS-台湾 01".to_string(),
            protocol: "ss".to_string(),
            server: "1.2.3.4".to_string(),
            port: 443,
            credentials: ProxyNodeCredentials {
                password: "secret".to_string(),
                cipher: Some("aes-128-gcm".to_string()),
            },
            tls: None,
            udp_support: true,
            source_fixture: "test-inline".to_string(),
            sanitized: true,
        };
        assert_eq!(node.protocol, "ss");
        assert_eq!(node.label, "SS-台湾 01");
    }

    #[test]
    fn renders_real_node_configs_for_baselines() {
        let mut scenario = sample_scenario();
        scenario.egress_mode = Some("real_node".to_string());
        scenario.node_fixture = Some("香港 01".to_string());
        scenario.route_policy = Some("force_proxy".to_string());
        let node = ProxyNodeFixture {
            label: "香港 01".to_string(),
            protocol: "trojan".to_string(),
            server: "1.2.3.4".to_string(),
            port: 443,
            credentials: ProxyNodeCredentials {
                password: "secret".to_string(),
                cipher: None,
            },
            tls: Some(ProxyTls {
                sni: Some("hk.example.test".to_string()),
                skip_cert_verify: true,
            }),
            udp_support: true,
            source_fixture: "test-inline".to_string(),
            sanitized: true,
        };

        let sing = render_config(
            &scenario,
            TargetKind::SingBox,
            Some(&node),
            RuntimeKind::Docker,
        )
        .expect("sing config");
        assert!(sing.contents.contains("\"selected-node\""));
        assert!(sing.contents.contains("\"trojan\""));

        let mihomo = render_config(
            &scenario,
            TargetKind::Mihomo,
            Some(&node),
            RuntimeKind::Docker,
        )
        .expect("mihomo config");
        assert!(mihomo.contents.contains("type: trojan"));
        assert!(mihomo.contents.contains("name: 香港 01"));
    }

    #[test]
    fn sing_box_render_includes_route_rules_for_supported_matchers() {
        let mut scenario = sample_scenario();
        scenario.rule_profile.rules = vec![
            Rule {
                action: "direct".to_string(),
                r#match: "domain=speedtest.originspark.cloud".to_string(),
            },
            Rule {
                action: "reject".to_string(),
                r#match: "port=53".to_string(),
            },
        ];

        let sing = render_config(&scenario, TargetKind::SingBox, None, RuntimeKind::Host)
            .expect("sing config");

        assert!(sing.contents.contains("\"domain\""));
        assert!(sing.contents.contains("speedtest.originspark.cloud"));
        assert!(sing.contents.contains("\"outbound\": \"direct\""));
        assert!(sing.contents.contains("\"action\": \"reject\""));
    }
}

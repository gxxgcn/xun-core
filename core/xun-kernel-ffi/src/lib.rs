#![allow(non_camel_case_types)]

use std::collections::VecDeque;
use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr;
use std::slice;
use std::sync::{Arc, Once, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use core_engine::{
    CoreConfig, DnsConfig, DnsFakeIpConfig, DnsPolicyConfig, DnsRuleConfig, DnsServerConfig,
    EngineState, ExperimentTags, ListenerConfig, NormalizedConfig, ProxyNodeConfig, RouteRule,
    TunConfig, UpstreamConfig, handle_dns_request, handle_packet_connection, handle_socks_connection,
};
use core_observability::{MetricsBundle, init_logging};
use parking_lot::Mutex;
use tokio::net::{TcpListener, UdpSocket};
use tokio::runtime::{Builder, Runtime};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

pub const XUN_KERNEL_OK: i32 = 0;
pub const XUN_KERNEL_ERROR_INVALID_ARGUMENT: i32 = -1;
pub const XUN_KERNEL_ERROR_INVALID_STATE: i32 = -2;
pub const XUN_KERNEL_ERROR_CONFIG: i32 = -3;
pub const XUN_KERNEL_ERROR_INTERNAL: i32 = -4;
pub const XUN_KERNEL_ERROR_UNSUPPORTED: i32 = -5;

static INSTALL_RUSTLS: Once = Once::new();
static INSTALL_LOGGING: OnceLock<()> = OnceLock::new();

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct xun_optional_bool_t {
    pub is_some: bool,
    pub value: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct xun_optional_u64_t {
    pub is_some: bool,
    pub value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct xun_listener_config_t {
    pub socks_addr: *const c_char,
    pub metrics_addr: *const c_char,
    pub dns_addr: *const c_char,
    pub packet_addr: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct xun_tun_config_t {
    pub enabled: bool,
    pub name: *const c_char,
    pub host_mode: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct xun_proxy_node_config_t {
    pub protocol_name: *const c_char,
    pub server: *const c_char,
    pub port: u16,
    pub password: *const c_char,
    pub cipher: *const c_char,
    pub sni: *const c_char,
    pub skip_cert_verify: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct xun_upstream_config_t {
    pub mode: *const c_char,
    pub address: *const c_char,
    pub node: *const xun_proxy_node_config_t,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct xun_dns_server_config_t {
    pub tag: *const c_char,
    pub kind: *const c_char,
    pub address: *const c_char,
    pub connect_address: *const c_char,
    pub detour: *const c_char,
    pub ipv6: xun_optional_bool_t,
    pub skip_cert_verify: xun_optional_bool_t,
    pub sni: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct xun_dns_policy_config_t {
    pub cache: bool,
    pub cache_ttl_seconds: xun_optional_u64_t,
    pub prefer_ipv6: bool,
    pub prefer_system_resolvers: bool,
    pub skip_private_resolvers_when_proxying: bool,
    pub fallback_enabled: bool,
    pub fallback_servers: *const *const c_char,
    pub fallback_servers_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct xun_dns_rule_config_t {
    pub matcher: *const c_char,
    pub query_type: *const c_char,
    pub server: *const c_char,
    pub detour: *const c_char,
    pub disable_ipv6: xun_optional_bool_t,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct xun_dns_fake_ip_config_t {
    pub enabled: bool,
    pub range: *const c_char,
    pub range_v6: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct xun_dns_config_t {
    pub enabled: bool,
    pub strategy: *const c_char,
    pub bootstrap: *const *const c_char,
    pub bootstrap_len: usize,
    pub servers: *const xun_dns_server_config_t,
    pub servers_len: usize,
    pub policy: xun_dns_policy_config_t,
    pub rules: *const xun_dns_rule_config_t,
    pub rules_len: usize,
    pub fake_ip: xun_dns_fake_ip_config_t,
    pub mode: *const c_char,
    pub upstream: *const c_char,
    pub cache: bool,
    pub ttl_seconds: xun_optional_u64_t,
    pub fallback_upstreams: *const *const c_char,
    pub fallback_upstreams_len: usize,
    pub prefer_system_resolvers: bool,
    pub ipv6: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct xun_route_rule_t {
    pub action: *const c_char,
    pub matcher: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct xun_experiment_tags_t {
    pub parameter_set: *const c_char,
    pub workload: *const c_char,
    pub execution_mode: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct xun_core_config_t {
    pub service_name: *const c_char,
    pub scenario_id: *const c_char,
    pub target_label: *const c_char,
    pub log_level: *const c_char,
    pub listeners: xun_listener_config_t,
    pub tun: xun_tun_config_t,
    pub upstream: xun_upstream_config_t,
    pub dns: xun_dns_config_t,
    pub routes: *const xun_route_rule_t,
    pub routes_len: usize,
    pub experiment: xun_experiment_tags_t,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct xun_kernel_packet_t {
    pub bytes: *const u8,
    pub length: usize,
    pub protocol_number: u32,
}

pub type xun_kernel_packet_callback_t =
    Option<unsafe extern "C" fn(*const xun_kernel_packet_t, usize, *mut c_void)>;
pub type xun_kernel_event_callback_t =
    Option<unsafe extern "C" fn(i32, *const c_char, *mut c_void)>;

#[derive(Clone, Debug)]
struct OwnedKernelPacket {
    bytes: Vec<u8>,
    protocol_number: u32,
}

#[derive(Clone, Copy, Debug)]
struct PacketCallbackRegistration {
    callback: xun_kernel_packet_callback_t,
    context: *mut c_void,
}

// SAFETY: the callback function pointer and opaque context are only invoked by the
// embedding process; synchronization is handled by the surrounding mutex.
unsafe impl Send for PacketCallbackRegistration {}

#[derive(Clone, Copy, Debug)]
struct EventCallbackRegistration {
    callback: xun_kernel_event_callback_t,
    context: *mut c_void,
}

// SAFETY: the callback function pointer and opaque context are only invoked by the
// embedding process; synchronization is handled by the surrounding mutex.
unsafe impl Send for EventCallbackRegistration {}

struct KernelRuntime {
    runtime: Runtime,
    tasks: Vec<JoinHandle<()>>,
}

impl KernelRuntime {
    fn shutdown(self) {
        for task in &self.tasks {
            task.abort();
        }
        self.runtime.shutdown_timeout(Duration::from_secs(1));
    }
}

pub struct xun_kernel_handle_t {
    config: CoreConfig,
    engine: Option<Arc<EngineState>>,
    metrics: Option<Arc<MetricsBundle>>,
    runtime: Option<KernelRuntime>,
    packet_queue: Mutex<VecDeque<OwnedKernelPacket>>,
    read_buffers: Vec<OwnedKernelPacket>,
    packet_callback: Mutex<Option<PacketCallbackRegistration>>,
    event_callback: Mutex<Option<EventCallbackRegistration>>,
    last_error: CString,
}

impl Drop for xun_kernel_handle_t {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown();
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn xun_kernel_create(config: *const xun_core_config_t) -> *mut xun_kernel_handle_t {
    match create_handle(config) {
        Ok(handle) => Box::into_raw(Box::new(handle)),
        Err(_) => ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn xun_kernel_start(handle: *mut xun_kernel_handle_t) -> i32 {
    with_handle_mut(handle, |kernel| {
        if kernel.engine.is_some() {
            bail!("kernel is already running");
        }

        INSTALL_RUSTLS.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });

        NormalizedConfig::try_from(&kernel.config).context("config validation failed")?;
        install_logging_once(&kernel.config)?;
        emit_event(kernel, 100, "starting");

        let metrics = Arc::new(MetricsBundle::new(
            &kernel.config.target_label,
            &kernel.config.scenario_id,
        )?);
        let engine = Arc::new(EngineState::new(kernel.config.clone(), Arc::clone(&metrics)));
        let runtime = start_runtime(Arc::clone(&engine))?;
        kernel.metrics = Some(metrics);
        kernel.engine = Some(engine);
        kernel.runtime = Some(runtime);
        emit_event(kernel, 101, "running");
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn xun_kernel_stop(handle: *mut xun_kernel_handle_t) -> i32 {
    with_handle_mut(handle, |kernel| {
        if kernel.engine.is_none() {
            bail!("kernel is not running");
        }

        emit_event(kernel, 102, "stopping");
        if let Some(runtime) = kernel.runtime.take() {
            runtime.shutdown();
        }
        kernel.engine = None;
        kernel.metrics = None;
        kernel.packet_queue.lock().clear();
        kernel.read_buffers.clear();
        emit_event(kernel, 103, "stopped");
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn xun_kernel_destroy(handle: *mut xun_kernel_handle_t) {
    if handle.is_null() {
        return;
    }

    // SAFETY: `handle` was allocated by `Box::into_raw` in `xun_kernel_create`
    // and this function is the unique destructor entrypoint for that allocation.
    unsafe {
        drop(Box::from_raw(handle));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn xun_kernel_last_error_message(
    handle: *const xun_kernel_handle_t,
) -> *const c_char {
    if handle.is_null() {
        return ptr::null();
    }

    // SAFETY: null was checked above and the handle points to a valid allocation
    // owned by the caller until `xun_kernel_destroy`.
    unsafe { (*handle).last_error.as_ptr() }
}

#[unsafe(no_mangle)]
pub extern "C" fn xun_kernel_set_packet_callback(
    handle: *mut xun_kernel_handle_t,
    callback: xun_kernel_packet_callback_t,
    context: *mut c_void,
) -> i32 {
    with_handle_mut(handle, |kernel| {
        *kernel.packet_callback.lock() = Some(PacketCallbackRegistration { callback, context });
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn xun_kernel_set_event_callback(
    handle: *mut xun_kernel_handle_t,
    callback: xun_kernel_event_callback_t,
    context: *mut c_void,
) -> i32 {
    with_handle_mut(handle, |kernel| {
        *kernel.event_callback.lock() = Some(EventCallbackRegistration { callback, context });
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn xun_kernel_write_packets(
    handle: *mut xun_kernel_handle_t,
    packets: *const xun_kernel_packet_t,
    count: usize,
) -> i32 {
    with_handle_mut(handle, |kernel| {
        ensure_running(kernel)?;
        let owned = copy_packet_batch(packets, count)?;
        if owned.is_empty() {
            return Ok(());
        }

        kernel.packet_queue.lock().extend(owned.iter().cloned());
        invoke_packet_callback(kernel, &owned);
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn xun_kernel_read_packets(
    handle: *mut xun_kernel_handle_t,
    packets: *mut xun_kernel_packet_t,
    capacity: usize,
    written_count: *mut usize,
) -> i32 {
    if !written_count.is_null() {
        // SAFETY: pointer is provided by caller and only written when non-null.
        unsafe { *written_count = 0 };
    }

    with_handle_mut(handle, |kernel| {
        ensure_running(kernel)?;
        if capacity == 0 {
            return Ok(());
        }
        if packets.is_null() {
            bail!("packet buffer must not be null when capacity is non-zero");
        }

        let mut queue = kernel.packet_queue.lock();
        kernel.read_buffers.clear();
        let drained = capacity.min(queue.len());
        for _ in 0..drained {
            if let Some(packet) = queue.pop_front() {
                kernel.read_buffers.push(packet);
            }
        }
        drop(queue);

        // SAFETY: `packets` is non-null for `capacity > 0` and the caller owns at
        // least `capacity` writable slots. Each `bytes` pointer references memory
        // held in `kernel.read_buffers`, which remains alive until the next read or destroy.
        unsafe {
            for (index, packet) in kernel.read_buffers.iter().enumerate() {
                packets.add(index).write(xun_kernel_packet_t {
                    bytes: packet.bytes.as_ptr(),
                    length: packet.bytes.len(),
                    protocol_number: packet.protocol_number,
                });
            }
            if !written_count.is_null() {
                *written_count = kernel.read_buffers.len();
            }
        }
        Ok(())
    })
}

fn create_handle(config: *const xun_core_config_t) -> Result<xun_kernel_handle_t> {
    if config.is_null() {
        bail!("config pointer must not be null");
    }

    // SAFETY: pointer is validated non-null above and only borrowed for the
    // duration of this conversion.
    let config = unsafe { ffi_core_config_to_rust(&*config) }?;
    Ok(xun_kernel_handle_t {
        config,
        engine: None,
        metrics: None,
        runtime: None,
        packet_queue: Mutex::new(VecDeque::new()),
        read_buffers: Vec::new(),
        packet_callback: Mutex::new(None),
        event_callback: Mutex::new(None),
        last_error: CString::new("").expect("empty CString should build"),
    })
}

fn with_handle_mut(
    handle: *mut xun_kernel_handle_t,
    op: impl FnOnce(&mut xun_kernel_handle_t) -> Result<()>,
) -> i32 {
    if handle.is_null() {
        return XUN_KERNEL_ERROR_INVALID_ARGUMENT;
    }

    // SAFETY: pointer is validated non-null above and treated as uniquely
    // borrowed for the duration of this function.
    let kernel = unsafe { &mut *handle };
    match op(kernel) {
        Ok(()) => {
            kernel.last_error = CString::new("").expect("empty CString should build");
            XUN_KERNEL_OK
        }
        Err(err) => {
            kernel.last_error = sanitize_error_message(&err);
            emit_event(kernel, -1, kernel.last_error.as_c_str().to_str().unwrap_or("kernel error"));
            classify_error(&err)
        }
    }
}

fn ensure_running(kernel: &xun_kernel_handle_t) -> Result<()> {
    if kernel.engine.is_none() {
        bail!("kernel is not running");
    }
    Ok(())
}

fn install_logging_once(config: &CoreConfig) -> Result<()> {
    if INSTALL_LOGGING.get().is_some() {
        return Ok(());
    }

    match init_logging(&config.service_name, &config.log_level) {
        Ok(()) => {
            let _ = INSTALL_LOGGING.set(());
            Ok(())
        }
        Err(err) if err.to_string().contains("global default trace dispatcher has already been set") => {
            let _ = INSTALL_LOGGING.set(());
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn emit_event(kernel: &xun_kernel_handle_t, code: i32, message: &str) {
    let registration = *kernel.event_callback.lock();
    let Some(registration) = registration else {
        return;
    };
    let Some(callback) = registration.callback else {
        return;
    };
    let message = message.replace('\0', " ");
    let c_message = CString::new(message).expect("event message should be CString-safe");
    // SAFETY: callback signature and context are owned by the embedding process; the
    // string remains valid for the duration of this synchronous callback.
    unsafe {
        callback(code, c_message.as_ptr(), registration.context);
    }
}

fn invoke_packet_callback(kernel: &xun_kernel_handle_t, packets: &[OwnedKernelPacket]) {
    let registration = *kernel.packet_callback.lock();
    let Some(registration) = registration else {
        return;
    };
    let Some(callback) = registration.callback else {
        return;
    };

    let ffi_packets: Vec<xun_kernel_packet_t> = packets
        .iter()
        .map(|packet| xun_kernel_packet_t {
            bytes: packet.bytes.as_ptr(),
            length: packet.bytes.len(),
            protocol_number: packet.protocol_number,
        })
        .collect();

    // SAFETY: each packet pointer references bytes owned by `packets`, which outlive
    // this synchronous callback invocation.
    unsafe {
        callback(ffi_packets.as_ptr(), ffi_packets.len(), registration.context);
    }
}

fn copy_packet_batch(packets: *const xun_kernel_packet_t, count: usize) -> Result<Vec<OwnedKernelPacket>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if packets.is_null() {
        bail!("packet batch must not be null when count is non-zero");
    }

    // SAFETY: caller guarantees `packets` points to `count` readable entries.
    let packets = unsafe { slice::from_raw_parts(packets, count) };
    packets
        .iter()
        .map(|packet| {
            if packet.length > 0 && packet.bytes.is_null() {
                bail!("packet bytes must not be null when length is non-zero");
            }
            let bytes = if packet.length == 0 {
                Vec::new()
            } else {
                // SAFETY: validated above; caller owns `length` readable bytes.
                unsafe { slice::from_raw_parts(packet.bytes, packet.length) }.to_vec()
            };
            Ok(OwnedKernelPacket {
                bytes,
                protocol_number: packet.protocol_number,
            })
        })
        .collect()
}

fn start_runtime(engine: Arc<EngineState>) -> Result<KernelRuntime> {
    let runtime = Builder::new_multi_thread()
        .enable_all()
        .thread_name("xun-kernel")
        .build()
        .context("failed to build kernel runtime")?;
    let tasks = runtime.block_on(async move { spawn_listeners(engine).await })?;
    Ok(KernelRuntime { runtime, tasks })
}

async fn spawn_listeners(engine: Arc<EngineState>) -> Result<Vec<JoinHandle<()>>> {
    let socks_listener = TcpListener::bind(&engine.config.listeners.socks_addr)
        .await
        .context("failed to bind socks listener")?;
    let dns_socket = Arc::new(
        UdpSocket::bind(&engine.config.listeners.dns_addr)
            .await
            .context("failed to bind dns listener")?,
    );
    let packet_listener = TcpListener::bind(&engine.config.listeners.packet_addr)
        .await
        .context("failed to bind packet listener")?;

    info!(listen_addr = %engine.config.listeners.socks_addr, "ffi socks listener started");
    info!(listen_addr = %engine.config.listeners.dns_addr, "ffi dns listener started");
    info!(listen_addr = %engine.config.listeners.packet_addr, "ffi packet listener started");

    Ok(vec![
        tokio::spawn(run_socks_listener(socks_listener, Arc::clone(&engine))),
        tokio::spawn(run_dns_listener(dns_socket, Arc::clone(&engine))),
        tokio::spawn(run_packet_listener(packet_listener, engine)),
    ])
}

async fn run_socks_listener(listener: TcpListener, engine: Arc<EngineState>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let engine = Arc::clone(&engine);
                tokio::spawn(async move {
                    if let Err(err) = handle_socks_connection(stream, peer, engine).await {
                        if is_benign_upstream_close(&err) {
                            warn!(error = %err, "ffi socks upstream closed connection without TLS close_notify");
                        } else {
                            error!(error = %err, "ffi socks connection failed");
                        }
                    }
                });
            }
            Err(err) => {
                error!(error = %err, "ffi socks listener accept failed");
                return;
            }
        }
    }
}

async fn run_packet_listener(listener: TcpListener, engine: Arc<EngineState>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let engine = Arc::clone(&engine);
                tokio::spawn(async move {
                    if let Err(err) = handle_packet_connection(stream, peer, engine).await {
                        if is_benign_upstream_close(&err) {
                            warn!(error = %err, "ffi packet upstream closed connection without TLS close_notify");
                        } else {
                            error!(error = %err, "ffi packet connection failed");
                        }
                    }
                });
            }
            Err(err) => {
                error!(error = %err, "ffi packet listener accept failed");
                return;
            }
        }
    }
}

async fn run_dns_listener(socket: Arc<UdpSocket>, engine: Arc<EngineState>) {
    let mut buffer = vec![0u8; 4096];
    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((size, peer)) => {
                let packet = buffer[..size].to_vec();
                let engine = Arc::clone(&engine);
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    if let Err(err) = handle_dns_request(socket, peer, packet, engine).await {
                        error!(error = %err, "ffi dns request failed");
                    }
                });
            }
            Err(err) => {
                error!(error = %err, "ffi dns listener recv failed");
                return;
            }
        }
    }
}

fn is_benign_upstream_close(err: &anyhow::Error) -> bool {
    let message = err.to_string();
    message.contains("peer closed connection without sending TLS close_notify")
        || message.contains("unexpected eof")
}

fn sanitize_error_message(err: &anyhow::Error) -> CString {
    let mut message = err.to_string();
    if message.as_bytes().contains(&0) {
        message = message.replace('\0', " ");
    }
    CString::new(message).expect("sanitized error message should be CString-safe")
}

fn classify_error(err: &anyhow::Error) -> i32 {
    let message = err.to_string();
    if message.contains("must not be null") {
        XUN_KERNEL_ERROR_INVALID_ARGUMENT
    } else if message.contains("already running") || message.contains("not running") {
        XUN_KERNEL_ERROR_INVALID_STATE
    } else if message.contains("validation failed") || message.contains("requires") {
        XUN_KERNEL_ERROR_CONFIG
    } else if message.contains("not implemented yet") {
        XUN_KERNEL_ERROR_UNSUPPORTED
    } else {
        XUN_KERNEL_ERROR_INTERNAL
    }
}

unsafe fn ffi_core_config_to_rust(config: &xun_core_config_t) -> Result<CoreConfig> {
    Ok(CoreConfig {
        service_name: required_string(config.service_name, "service_name")?,
        scenario_id: required_string(config.scenario_id, "scenario_id")?,
        target_label: required_string(config.target_label, "target_label")?,
        log_level: required_string(config.log_level, "log_level")?,
        listeners: ffi_listener_config_to_rust(&config.listeners)?,
        tun: ffi_tun_config_to_rust(&config.tun)?,
        upstream: ffi_upstream_config_to_rust(&config.upstream)?,
        dns: ffi_dns_config_to_rust(&config.dns)?,
        routes: ffi_struct_slice(config.routes, config.routes_len, "routes")?
            .iter()
            .map(|route| ffi_route_rule_to_rust(route))
            .collect::<Result<Vec<_>>>()?,
        experiment: ffi_experiment_tags_to_rust(&config.experiment)?,
    })
}

fn ffi_listener_config_to_rust(config: &xun_listener_config_t) -> Result<ListenerConfig> {
    Ok(ListenerConfig {
        socks_addr: required_string(config.socks_addr, "listeners.socks_addr")?,
        metrics_addr: required_string(config.metrics_addr, "listeners.metrics_addr")?,
        dns_addr: required_string(config.dns_addr, "listeners.dns_addr")?,
        packet_addr: required_string(config.packet_addr, "listeners.packet_addr")?,
    })
}

fn ffi_tun_config_to_rust(config: &xun_tun_config_t) -> Result<TunConfig> {
    Ok(TunConfig {
        enabled: config.enabled,
        name: required_string(config.name, "tun.name")?,
        host_mode: optional_string(config.host_mode)?,
    })
}

fn ffi_proxy_node_config_to_rust(config: &xun_proxy_node_config_t) -> Result<ProxyNodeConfig> {
    Ok(ProxyNodeConfig {
        protocol: required_string(config.protocol_name, "upstream.node.protocol")?,
        server: required_string(config.server, "upstream.node.server")?,
        port: config.port,
        password: required_string(config.password, "upstream.node.password")?,
        cipher: optional_string(config.cipher)?,
        sni: optional_string(config.sni)?,
        skip_cert_verify: config.skip_cert_verify,
    })
}

fn ffi_upstream_config_to_rust(config: &xun_upstream_config_t) -> Result<UpstreamConfig> {
    let node = if config.node.is_null() {
        None
    } else {
        // SAFETY: non-null was checked above and the pointed-to config is only
        // borrowed for immediate conversion.
        Some(unsafe { ffi_proxy_node_config_to_rust(&*config.node)? })
    };

    Ok(UpstreamConfig {
        mode: required_string(config.mode, "upstream.mode")?,
        address: optional_string(config.address)?,
        node,
    })
}

fn ffi_dns_server_config_to_rust(config: &xun_dns_server_config_t) -> Result<DnsServerConfig> {
    Ok(DnsServerConfig {
        tag: required_string(config.tag, "dns.servers.tag")?,
        kind: required_string(config.kind, "dns.servers.kind")?,
        address: optional_string(config.address)?,
        connect_address: optional_string(config.connect_address)?,
        detour: optional_string(config.detour)?,
        ipv6: optional_bool(config.ipv6),
        skip_cert_verify: optional_bool(config.skip_cert_verify),
        sni: optional_string(config.sni)?,
    })
}

fn ffi_dns_policy_config_to_rust(config: &xun_dns_policy_config_t) -> Result<DnsPolicyConfig> {
    Ok(DnsPolicyConfig {
        cache: config.cache,
        cache_ttl_seconds: optional_u64(config.cache_ttl_seconds),
        prefer_ipv6: config.prefer_ipv6,
        prefer_system_resolvers: config.prefer_system_resolvers,
        skip_private_resolvers_when_proxying: config.skip_private_resolvers_when_proxying,
        fallback_enabled: config.fallback_enabled,
        fallback_servers: ffi_string_list(config.fallback_servers, config.fallback_servers_len, "dns.policy.fallback_servers")?,
    })
}

fn ffi_dns_rule_config_to_rust(config: &xun_dns_rule_config_t) -> Result<DnsRuleConfig> {
    Ok(DnsRuleConfig {
        matcher: optional_string(config.matcher)?,
        query_type: optional_string(config.query_type)?,
        server: optional_string(config.server)?,
        detour: optional_string(config.detour)?,
        disable_ipv6: optional_bool(config.disable_ipv6),
    })
}

fn ffi_dns_fake_ip_config_to_rust(config: &xun_dns_fake_ip_config_t) -> Result<DnsFakeIpConfig> {
    Ok(DnsFakeIpConfig {
        enabled: config.enabled,
        range: optional_string(config.range)?,
        range_v6: optional_string(config.range_v6)?,
    })
}

fn ffi_dns_config_to_rust(config: &xun_dns_config_t) -> Result<DnsConfig> {
    Ok(DnsConfig {
        enabled: config.enabled,
        strategy: required_string(config.strategy, "dns.strategy")?,
        bootstrap: ffi_string_list(config.bootstrap, config.bootstrap_len, "dns.bootstrap")?,
        servers: ffi_struct_slice(config.servers, config.servers_len, "dns.servers")?
            .iter()
            .map(ffi_dns_server_config_to_rust)
            .collect::<Result<Vec<_>>>()?,
        policy: ffi_dns_policy_config_to_rust(&config.policy)?,
        rules: ffi_struct_slice(config.rules, config.rules_len, "dns.rules")?
            .iter()
            .map(ffi_dns_rule_config_to_rust)
            .collect::<Result<Vec<_>>>()?,
        fake_ip: ffi_dns_fake_ip_config_to_rust(&config.fake_ip)?,
        mode: required_string(config.mode, "dns.mode")?,
        upstream: required_string(config.upstream, "dns.upstream")?,
        cache: config.cache,
        ttl_seconds: optional_u64(config.ttl_seconds),
        fallback_upstreams: ffi_string_list(
            config.fallback_upstreams,
            config.fallback_upstreams_len,
            "dns.fallback_upstreams",
        )?,
        prefer_system_resolvers: config.prefer_system_resolvers,
        ipv6: config.ipv6,
    })
}

fn ffi_route_rule_to_rust(config: &xun_route_rule_t) -> Result<RouteRule> {
    Ok(RouteRule {
        action: required_string(config.action, "routes.action")?,
        r#match: required_string(config.matcher, "routes.matcher")?,
    })
}

fn ffi_experiment_tags_to_rust(config: &xun_experiment_tags_t) -> Result<ExperimentTags> {
    Ok(ExperimentTags {
        parameter_set: optional_string(config.parameter_set)?,
        workload: optional_string(config.workload)?,
        execution_mode: optional_string(config.execution_mode)?,
    })
}

fn required_string(ptr: *const c_char, field: &str) -> Result<String> {
    optional_string(ptr)?.ok_or_else(|| anyhow!("{field} is required"))
}

fn optional_string(ptr: *const c_char) -> Result<Option<String>> {
    if ptr.is_null() {
        return Ok(None);
    }

    // SAFETY: caller guarantees `ptr` is a valid NUL-terminated C string for
    // the duration of this conversion.
    let value = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .context("invalid UTF-8 string")?
        .to_string();
    Ok(Some(value))
}

fn optional_bool(value: xun_optional_bool_t) -> Option<bool> {
    value.is_some.then_some(value.value)
}

fn optional_u64(value: xun_optional_u64_t) -> Option<u64> {
    value.is_some.then_some(value.value)
}

fn ffi_string_list(
    ptr: *const *const c_char,
    len: usize,
    field: &str,
) -> Result<Vec<String>> {
    ffi_pointer_slice(ptr, len, field)?
        .iter()
        .map(|value| {
            if value.is_null() {
                bail!("{field} contains null string entry");
            }
            optional_string(*value)?.ok_or_else(|| anyhow!("{field} contains empty string entry"))
        })
        .collect()
}

fn ffi_struct_slice<'a, T>(ptr: *const T, len: usize, field: &str) -> Result<&'a [T]> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        bail!("{field} pointer is null while len is {len}");
    }

    // SAFETY: pointer is checked non-null above and caller provides a valid
    // contiguous array with `len` initialized elements.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

fn ffi_pointer_slice<'a, T>(ptr: *const T, len: usize, field: &str) -> Result<&'a [T]> {
    ffi_struct_slice(ptr, len, field)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct OwnedConfigStrings {
        service_name: CString,
        scenario_id: CString,
        target_label: CString,
        log_level: CString,
        socks_addr: CString,
        metrics_addr: CString,
        dns_addr: CString,
        packet_addr: CString,
        tun_name: CString,
        tun_host_mode: CString,
        upstream_mode: CString,
        dns_strategy: CString,
        dns_mode: CString,
        dns_upstream: CString,
    }

    impl OwnedConfigStrings {
        fn new() -> Self {
            Self {
                service_name: CString::new("xun-core").unwrap(),
                scenario_id: CString::new("ffi-test").unwrap(),
                target_label: CString::new("ios").unwrap(),
                log_level: CString::new("info").unwrap(),
                socks_addr: CString::new("127.0.0.1:1090").unwrap(),
                metrics_addr: CString::new("127.0.0.1:9000").unwrap(),
                dns_addr: CString::new("127.0.0.1:1053").unwrap(),
                packet_addr: CString::new("127.0.0.1:1091").unwrap(),
                tun_name: CString::new("utun233").unwrap(),
                tun_host_mode: CString::new("apple_packet_tunnel").unwrap(),
                upstream_mode: CString::new("direct").unwrap(),
                dns_strategy: CString::new("system_first").unwrap(),
                dns_mode: CString::new("direct_udp").unwrap(),
                dns_upstream: CString::new("1.1.1.1:53").unwrap(),
            }
        }
    }

    fn test_config(strings: &OwnedConfigStrings) -> xun_core_config_t {
        xun_core_config_t {
            service_name: strings.service_name.as_ptr(),
            scenario_id: strings.scenario_id.as_ptr(),
            target_label: strings.target_label.as_ptr(),
            log_level: strings.log_level.as_ptr(),
            listeners: xun_listener_config_t {
                socks_addr: strings.socks_addr.as_ptr(),
                metrics_addr: strings.metrics_addr.as_ptr(),
                dns_addr: strings.dns_addr.as_ptr(),
                packet_addr: strings.packet_addr.as_ptr(),
            },
            tun: xun_tun_config_t {
                enabled: true,
                name: strings.tun_name.as_ptr(),
                host_mode: strings.tun_host_mode.as_ptr(),
            },
            upstream: xun_upstream_config_t {
                mode: strings.upstream_mode.as_ptr(),
                address: ptr::null(),
                node: ptr::null(),
            },
            dns: xun_dns_config_t {
                enabled: true,
                strategy: strings.dns_strategy.as_ptr(),
                bootstrap: ptr::null(),
                bootstrap_len: 0,
                servers: ptr::null(),
                servers_len: 0,
                policy: xun_dns_policy_config_t {
                    cache: true,
                    cache_ttl_seconds: xun_optional_u64_t {
                        is_some: true,
                        value: 30,
                    },
                    prefer_ipv6: false,
                    prefer_system_resolvers: true,
                    skip_private_resolvers_when_proxying: true,
                    fallback_enabled: true,
                    fallback_servers: ptr::null(),
                    fallback_servers_len: 0,
                },
                rules: ptr::null(),
                rules_len: 0,
                fake_ip: xun_dns_fake_ip_config_t {
                    enabled: false,
                    range: ptr::null(),
                    range_v6: ptr::null(),
                },
                mode: strings.dns_mode.as_ptr(),
                upstream: strings.dns_upstream.as_ptr(),
                cache: true,
                ttl_seconds: xun_optional_u64_t {
                    is_some: true,
                    value: 30,
                },
                fallback_upstreams: ptr::null(),
                fallback_upstreams_len: 0,
                prefer_system_resolvers: true,
                ipv6: false,
            },
            routes: ptr::null(),
            routes_len: 0,
            experiment: xun_experiment_tags_t {
                parameter_set: ptr::null(),
                workload: ptr::null(),
                execution_mode: ptr::null(),
            },
        }
    }

    #[test]
    fn ffi_config_converts_to_core_config() {
        let strings = OwnedConfigStrings::new();
        let config = test_config(&strings);

        // SAFETY: all pointers in the test config are valid C strings for the
        // duration of this call.
        let rust_config = unsafe { ffi_core_config_to_rust(&config) }.unwrap();
        assert_eq!(rust_config.service_name, "xun-core");
        assert!(rust_config.tun.enabled);
        assert_eq!(rust_config.dns.mode, "direct_udp");
    }

    #[test]
    fn lifecycle_abi_start_stop_destroy() {
        let strings = OwnedConfigStrings::new();
        let config = test_config(&strings);

        let handle = xun_kernel_create(&config);
        assert!(!handle.is_null());
        assert_eq!(xun_kernel_start(handle), XUN_KERNEL_OK);
        assert_eq!(xun_kernel_stop(handle), XUN_KERNEL_OK);
        xun_kernel_destroy(handle);
    }

    #[test]
    fn invalid_config_reports_message() {
        let strings = OwnedConfigStrings::new();
        let mut config = test_config(&strings);
        let upstream_mode = CString::new("ss").unwrap();
        config.upstream.mode = upstream_mode.as_ptr();

        let handle = xun_kernel_create(&config);
        assert!(!handle.is_null());
        assert_eq!(xun_kernel_start(handle), XUN_KERNEL_ERROR_CONFIG);

        let message = unsafe { CStr::from_ptr(xun_kernel_last_error_message(handle)) }
            .to_str()
            .unwrap()
            .to_string();
        assert!(!message.is_empty());

        xun_kernel_destroy(handle);
    }
}

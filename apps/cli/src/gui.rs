//! The local graphical interface.
//!
//! Serves a self-contained single-page interface from assets embedded in the
//! binary, bound to IPv4 loopback only, and opens the user's default browser.
//!
//! # Why a local web interface
//!
//! It needs no GUI toolkit, no platform binding, and no new dependency: the
//! project already has an async runtime and a TCP listener. It also works the
//! same on Windows, macOS, and Linux, which is what "used by anyone anywhere"
//! has to mean for a project whose whole point is being offline. Nothing is
//! loaded from the internet: the HTML, CSS, and JavaScript are compiled in.
//!
//! The interface is a *front end*, not a second implementation. Every button
//! drives the same [`Session`] code the command line drives, so a bug fixed in
//! one is fixed in both.
//!
//! # Why this is safe to expose
//!
//! A server that opens outbound connections is a local attack surface, so three
//! things are deliberately narrow:
//!
//! 1. **It binds loopback only.** Nothing on the network can reach it.
//! 2. **It requires a one-time token.** A malicious web page in any other
//!    browser tab can otherwise POST to `127.0.0.1` - standard CSRF - and make
//!    this binary connect to an address of the attacker's choosing. The token
//!    lives in the URL *fragment*, which browsers never send, and is required
//!    on every state and command request.
//! 3. **It refuses cross-origin requests** even with a token, by checking
//!    `Origin` when a browser sends one.
//!
//! Every request is bounded: fixed header and body limits, an I/O deadline, a
//! fixed route table, and a cap on concurrent connections.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc, oneshot};

use vacuumdrop_protocol::VacuumDropMessage;
use vacuumdrop_protocol::message::GoodbyeReason;
use vacuumdrop_protocol::session::{Session, SessionConfig, SessionError};
use vacuumdrop_transport::tcp::{TcpConnector, TcpTransportListener};
use vacuumdrop_transport::{Connector, Transport, TransportListener};

use crate::commands::{config, next_session_id};

/// The interface assets, compiled into the binary.
///
/// `include_str!` rather than loading from disk: the released binary must work
/// when copied anywhere, and a missing asset file would otherwise be a blank
/// page with no explanation.
const INDEX_HTML: &str = include_str!("../ui/index.html");
const APP_CSS: &str = include_str!("../ui/app.css");
const APP_JS: &str = include_str!("../ui/app.js");

/// Longest request head accepted. A header block larger than this is refused
/// before it is buffered further.
const MAX_HEADER_BYTES: usize = 8 * 1024;

/// Longest request body accepted. Commands are a dozen short fields.
const MAX_BODY_BYTES: usize = 4 * 1024;

/// Deadline for reading one request.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Automation is not the target; this is a person clicking buttons.
const MAX_CONNECTIONS: usize = 16;

/// Entries kept in the activity log. Bounded like every other buffer here:
/// a long-running session must not grow it without limit.
const LOG_CAPACITY: usize = 400;

/// Queued commands. A person cannot outrun this, and an unbounded queue is the
/// one thing Charter 7 forbids outright.
const JOB_QUEUE: usize = 16;

/// Sent with every response. The interface needs no inline script or style, so
/// the policy can be this strict.
const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; \
     style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; \
     form-action 'none'; frame-ancestors 'none'";

/// Anything that stops the interface from starting.
#[derive(Debug)]
pub enum GuiError {
    /// The configured device name failed validation.
    Config(vacuumdrop_core::Violation),
    /// The loopback listener could not be bound.
    Bind(std::io::Error),
}

impl std::fmt::Display for GuiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GuiError::Config(v) => write!(f, "invalid session parameter: {v}"),
            GuiError::Bind(e) => write!(f, "could not bind the interface on 127.0.0.1: {e}"),
        }
    }
}

impl std::error::Error for GuiError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            GuiError::Bind(e) => Some(e),
            GuiError::Config(_) => None,
        }
    }
}

/// One line of the activity log.
#[derive(Debug, Clone)]
struct LogLine {
    /// Monotonic sequence number, so the client can append incrementally.
    seq: u64,
    /// Severity, used for colouring.
    level: &'static str,
    /// What happened.
    text: String,
}

/// The last negotiated session, shown in the session panel.
#[derive(Debug, Clone)]
struct SessionView {
    peer: String,
    version: String,
    chunk_size: u32,
    transport: String,
    id: String,
    state: &'static str,
}

/// Everything the interface can see.
#[derive(Debug)]
struct GuiState {
    /// The name this binary was started with. Editable in the interface, where
    /// the edited value is sent with each command instead.
    device_name: String,
    log: VecDeque<LogLine>,
    next_seq: u64,
    /// The action currently running, if any.
    busy: Option<&'static str>,
    session: Option<SessionView>,
    /// Whether this build compiled in the Windows Wi-Fi Direct adapter.
    wifi_available: bool,
    /// Addresses a peer on the local network can reach this machine on.
    addresses: Vec<String>,
    /// Cancels the running job, if one is running.
    cancel: Option<oneshot::Sender<()>>,
}

impl GuiState {
    fn new(device_name: String) -> Self {
        Self {
            device_name,
            log: VecDeque::new(),
            next_seq: 1,
            busy: None,
            session: None,
            wifi_available: cfg!(all(windows, feature = "wifi-direct")),
            addresses: local_addresses(),
            cancel: None,
        }
    }

    fn push(&mut self, level: &'static str, text: impl Into<String>) {
        if self.log.len() >= LOG_CAPACITY {
            self.log.pop_front();
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.log.push_back(LogLine {
            seq,
            level,
            text: text.into(),
        });
    }

    /// Records a finished session, keeping the row visible as `closed`.
    fn mark_session_closed(&mut self) {
        if let Some(view) = self.session.as_mut() {
            view.state = "closed";
        }
    }
}

type Shared = Arc<Mutex<GuiState>>;

/// Appends a line to the activity log.
async fn log(state: &Shared, level: &'static str, text: impl Into<String>) {
    state.lock().await.push(level, text);
}

/// What a command can fail with on the worker side.
#[derive(Debug)]
enum JobError {
    Session(SessionError),
    /// A platform-level message, already rendered for the activity log.
    ///
    /// The adapter's error type stays inside the platform crate: this binary is
    /// the only place allowed to know about both a platform and a protocol.
    Message(String),
}

impl std::fmt::Display for JobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JobError::Session(e) => write!(f, "{e}"),
            JobError::Message(m) => f.write_str(m),
        }
    }
}

impl From<SessionError> for JobError {
    fn from(e: SessionError) -> Self {
        JobError::Session(e)
    }
}

impl From<vacuumdrop_core::TransportError> for JobError {
    fn from(e: vacuumdrop_core::TransportError) -> Self {
        JobError::Session(SessionError::from(e))
    }
}

/// A unit of work requested by the interface.
#[derive(Debug)]
enum Job {
    Listen {
        bind: SocketAddr,
        device_name: String,
    },
    Connect {
        addr: SocketAddr,
        device_name: String,
    },
    Ping {
        addr: SocketAddr,
        device_name: String,
    },
    WifiProbe {
        device_name: String,
    },
    WifiDiscover,
    WifiAdvertise {
        seconds: u64,
    },
    WifiConnect {
        device_id: String,
        device_name: String,
    },
}

impl Job {
    /// The label shown in the status pill while this runs.
    fn label(&self) -> &'static str {
        match self {
            Job::Listen { .. } => "Listening",
            Job::Connect { .. } => "Connecting",
            Job::Ping { .. } => "Pinging",
            Job::WifiProbe { .. } => "Probing Wi-Fi Direct",
            Job::WifiDiscover => "Discovering peers",
            Job::WifiAdvertise { .. } => "Advertising",
            Job::WifiConnect { .. } => "Forming a group",
        }
    }

    async fn run(self, state: &Shared) -> Result<(), JobError> {
        match self {
            Job::Listen { bind, device_name } => run_listen(bind, &device_name, state).await,
            Job::Connect { addr, device_name } => run_connect(addr, &device_name, state).await,
            Job::Ping { addr, device_name } => run_ping(addr, &device_name, state).await,
            Job::WifiProbe { device_name } => run_wifi_probe(&device_name, state).await,
            Job::WifiDiscover => run_wifi_discover(state).await,
            Job::WifiAdvertise { seconds } => run_wifi_advertise(seconds, state).await,
            Job::WifiConnect {
                device_id,
                device_name,
            } => run_wifi_connect(&device_id, &device_name, state).await,
        }
    }
}

/// Runs commands one at a time.
///
/// Serially rather than concurrently: these are handshake demos a person starts
/// by clicking, and two simultaneous listeners on one machine is a state the UI
/// has no way to present. It also keeps the activity log in causal order.
async fn worker(mut jobs: mpsc::Receiver<Job>, state: Shared) {
    while let Some(job) = jobs.recv().await {
        let label = job.label();

        // A job can be long by design: `listen` waits for a peer, and
        // `advertise` waits out its duration. Both must be stoppable, or the
        // interface is frozen behind one click.
        let (cancel, cancelled) = oneshot::channel::<()>();
        {
            let mut guard = state.lock().await;
            guard.busy = Some(label);
            guard.cancel = Some(cancel);
        }

        tokio::select! {
            result = job.run(&state) => {
                if let Err(e) = result {
                    log(&state, "error", e.to_string()).await;
                }
            }
            _ = cancelled => {
                log(&state, "warn", format!("{label} stopped")).await;
            }
        }

        {
            let mut guard = state.lock().await;
            guard.busy = None;
            guard.cancel = None;
        }
    }
}

/// Interrupts the job the worker is running, if any.
async fn stop_current(state: &Shared) -> bool {
    let sender = state.lock().await.cancel.take();
    match sender {
        Some(sender) => sender.send(()).is_ok(),
        None => false,
    }
}

/// Addresses a peer on the local network can dial.
///
/// No interface enumeration: a connected UDP socket sends nothing, it only asks
/// the operating system which local address the route would use. That answers
/// the only question here - "what do I tell the person connecting to me?" - and
/// it needs no dependency and no `unsafe`.
fn local_addresses() -> Vec<String> {
    let mut out = Vec::new();

    // TEST-NET-1 is never routed, so nothing leaves the machine.
    if let Ok(socket) = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        && socket.connect(("192.0.2.1", 9)).is_ok()
        && let Ok(addr) = socket.local_addr()
    {
        let ip = addr.ip();
        if !ip.is_loopback() && !ip.is_unspecified() {
            out.push(ip.to_string());
        }
    }

    out
}

fn config_for(device_name: &str) -> Result<SessionConfig, JobError> {
    config(device_name).map_err(JobError::Session)
}

async fn record_session(state: &Shared, view: SessionView) {
    state.lock().await.session = Some(view);
}

/// Waits for one peer, negotiates, then answers keepalive probes.
///
/// The serving loop is why `p2p ping` has a peer to answer: a listener that
/// closed immediately after the handshake left every probe unanswered.
async fn run_listen(bind: SocketAddr, device_name: &str, state: &Shared) -> Result<(), JobError> {
    let config = config_for(device_name)?;
    let limits = config.limits.clone();

    let listener = TcpTransportListener::bind(
        bind,
        limits.idle_timeout,
        limits.idle_timeout,
        limits.idle_timeout,
    )
    .await?;

    let actual = listener.local_addr()?;
    log(state, "info", format!("listening on {actual}")).await;

    let transport = listener.accept().await?;
    let described = transport.describe();
    log(state, "info", format!("peer connected: {described}")).await;

    let transport: Arc<dyn Transport> = Arc::from(transport);
    let mut session = Session::new(next_session_id(), transport, limits.clone())?;
    let params = session.run_server_handshake(&config).await?;

    let view = SessionView {
        peer: params.peer.display_name().to_owned(),
        version: params.version.to_string(),
        chunk_size: params.chunk_size(),
        transport: described,
        id: session.id().to_string(),
        state: "established",
    };

    log(
        state,
        "ok",
        format!(
            "session {} established · {} · peer {}",
            view.id, view.version, view.peer
        ),
    )
    .await;
    record_session(state, view).await;

    // Serve keepalives until the peer closes or the link goes idle. Bounded by
    // the idle timeout, so this cannot wait forever.
    let idle = limits.idle_timeout;
    let mut peer_closed = false;

    loop {
        match session.receive(idle).await {
            Ok(Some(VacuumDropMessage::Ping(p))) => {
                session.send(Session::pong_for(p.nonce)).await?;
                log(state, "info", format!("answered keepalive {:#x}", p.nonce)).await;
            }
            Ok(Some(VacuumDropMessage::Goodbye(g))) => {
                log(
                    state,
                    "info",
                    format!("peer closed the session ({:?})", g.reason),
                )
                .await;
                peer_closed = true;
                break;
            }
            Ok(Some(other)) => {
                log(
                    state,
                    "warn",
                    format!("ignored {}, which is not valid here", other.name()),
                )
                .await;
            }
            Ok(None) => {
                log(state, "info", "peer closed the connection").await;
                peer_closed = true;
                break;
            }
            Err(SessionError::Timeout { .. }) => {
                log(state, "warn", "nothing arrived within the idle timeout").await;
                break;
            }
            Err(e) => return Err(JobError::Session(e)),
        }
    }

    if !peer_closed {
        session.close(GoodbyeReason::Shutdown).await?;
    }

    state.lock().await.mark_session_closed();
    Ok(())
}

async fn run_connect(addr: SocketAddr, device_name: &str, state: &Shared) -> Result<(), JobError> {
    let config = config_for(device_name)?;
    let limits = config.limits.clone();

    let connector = TcpConnector::new(
        limits.connect_timeout,
        limits.idle_timeout,
        limits.idle_timeout,
    );
    log(state, "info", format!("connecting to {addr}")).await;

    let transport = connector.connect(addr).await?;
    let described = transport.describe();
    log(state, "info", format!("connected: {described}")).await;

    let transport: Arc<dyn Transport> = Arc::from(transport);
    let mut session = Session::new(next_session_id(), transport, limits.clone())?;
    let params = session.run_client_handshake(&config).await?;

    let view = SessionView {
        peer: params.peer.display_name().to_owned(),
        version: params.version.to_string(),
        chunk_size: params.chunk_size(),
        transport: described,
        id: session.id().to_string(),
        state: "established",
    };

    log(
        state,
        "ok",
        format!(
            "session {} established · {} · peer {} · {}",
            view.id, view.version, view.peer, view.chunk_size
        ),
    )
    .await;
    record_session(state, view).await;

    session.close(GoodbyeReason::Shutdown).await?;
    state.lock().await.mark_session_closed();
    Ok(())
}

async fn run_ping(addr: SocketAddr, device_name: &str, state: &Shared) -> Result<(), JobError> {
    let config = config_for(device_name)?;
    let limits = config.limits.clone();

    let connector = TcpConnector::new(
        limits.connect_timeout,
        limits.idle_timeout,
        limits.idle_timeout,
    );
    log(state, "info", format!("pinging {addr}")).await;

    let transport = connector.connect(addr).await?;
    let transport: Arc<dyn Transport> = Arc::from(transport);
    let mut session = Session::new(next_session_id(), transport, limits.clone())?;

    let params = session.run_client_handshake(&config).await?;
    log(
        state,
        "info",
        format!("session established with {}", params.peer.display_name()),
    )
    .await;

    // Derived from the session id: correlatable, and carrying no security
    // weight, so it needs no random source.
    let nonce = session.id().get() ^ 0x504E_4700;
    let timeout = limits.idle_timeout.min(Duration::from_secs(10));

    session.ping(nonce).await?;

    match session.receive(timeout).await? {
        Some(VacuumDropMessage::Pong(p)) if p.nonce == nonce => {
            log(
                state,
                "ok",
                format!("pong from {} (nonce {:#x})", params.peer.display_name(), p.nonce),
            )
            .await;
            session.close(GoodbyeReason::Complete).await?;
            Ok(())
        }
        Some(VacuumDropMessage::Pong(p)) => {
            log(
                state,
                "error",
                format!(
                    "pong carried nonce {:#x}, not the {nonce:#x} we sent",
                    p.nonce
                ),
            )
            .await;
            let _ = session.close(GoodbyeReason::Idle).await;
            Err(JobError::Message(
                "the peer answered a probe this side never sent".to_owned(),
            ))
        }
        Some(other) => {
            let _ = session.close(GoodbyeReason::Idle).await;
            Err(JobError::Message(format!(
                "the peer sent {} instead of answering the probe",
                other.name()
            )))
        }
        None => {
            log(state, "error", "the peer closed before answering").await;
            Err(JobError::Message(
                "the peer closed before answering the probe".to_owned(),
            ))
        }
    }
}

#[cfg(all(windows, feature = "wifi-direct"))]
async fn run_wifi_probe(device_name: &str, state: &Shared) -> Result<(), JobError> {
    use vacuumdrop_platform_windows::Capability;

    log(state, "info", "probing the Wi-Fi Direct stack").await;

    let adapter = vacuumdrop_platform_windows::Adapter::new(device_name);
    match adapter.detect_capability() {
        Capability::Available { adapter } => {
            log(
                state,
                "ok",
                format!("available ({adapter}) — a group could be formed as group owner"),
            )
            .await;
            Ok(())
        }
        Capability::NoAdapter => {
            log(
                state,
                "warn",
                "Windows returned no Wi-Fi Direct selector; check that Wi-Fi is enabled",
            )
            .await;
            Ok(())
        }
        Capability::Disabled { adapter, reason } => {
            log(
                state,
                "warn",
                format!("disabled ({adapter}): {reason} — usually policy, not hardware"),
            )
            .await;
            Ok(())
        }
        Capability::ProbeFailed { adapter, error } => {
            log(state, "error", format!("probe failed ({adapter}): {error}")).await;
            Ok(())
        }
    }
}

#[cfg(not(all(windows, feature = "wifi-direct")))]
async fn run_wifi_probe(_device_name: &str, state: &Shared) -> Result<(), JobError> {
    log(
        state,
        "warn",
        "this build has no Wi-Fi Direct support; rebuild with --features wifi-direct",
    )
    .await;
    Ok(())
}

#[cfg(all(windows, feature = "wifi-direct"))]
async fn run_wifi_discover(state: &Shared) -> Result<(), JobError> {
    log(state, "info", "scanning for Wi-Fi Direct peers").await;

    let report = vacuumdrop_platform_windows::discovery::scan(
        vacuumdrop_platform_windows::DEFAULT_DISCOVERY_TIMEOUT,
    )
    .await
    .map_err(|e| JobError::Message(e.to_string()))?;

    for selector in &report.per_selector {
        match &selector.error {
            None => {
                log(
                    state,
                    "info",
                    format!("{}: {} device(s)", selector.label, selector.count),
                )
                .await;
            }
            Some(reason) => {
                log(
                    state,
                    "warn",
                    format!("{}: unavailable ({reason})", selector.label),
                )
                .await;
            }
        }
    }

    if report.selector_empty {
        log(
            state,
            "warn",
            "this machine enumerates NO Wi-Fi Direct devices; that is a radio, driver or policy condition, not an empty room",
        )
        .await;
        return Ok(());
    }

    if report.peers.is_empty() {
        log(
            state,
            "info",
            "scan finished: no peers nearby. A peer appears only while it is advertising, and a device never discovers itself",
        )
        .await;
    } else {
        log(
            state,
            "ok",
            format!("scan finished: {} peer(s) found", report.peers.len()),
        )
        .await;
        for peer in &report.peers {
            log(state, "info", format!("found {}", peer.device_id)).await;
        }
    }

    Ok(())
}

#[cfg(not(all(windows, feature = "wifi-direct")))]
async fn run_wifi_discover(state: &Shared) -> Result<(), JobError> {
    log(
        state,
        "warn",
        "this build has no Wi-Fi Direct support; rebuild with --features wifi-direct",
    )
    .await;
    Ok(())
}

#[cfg(all(windows, feature = "wifi-direct"))]
async fn run_wifi_advertise(seconds: u64, state: &Shared) -> Result<(), JobError> {
    use vacuumdrop_platform_windows::discovery;

    let mut guard = discovery::advertise(false).map_err(|e| JobError::Message(e.to_string()))?;
    log(
        state,
        "info",
        format!("discoverable for {seconds}s — normal discoverability"),
    )
    .await;

    // Sleep rather than poll: there is nothing to poll for, and the requested
    // duration is the deadline.
    tokio::time::sleep(Duration::from_secs(seconds)).await;

    guard.stop();
    log(state, "info", "stopped advertising").await;
    Ok(())
}

#[cfg(not(all(windows, feature = "wifi-direct")))]
async fn run_wifi_advertise(_seconds: u64, state: &Shared) -> Result<(), JobError> {
    log(
        state,
        "warn",
        "this build has no Wi-Fi Direct support; rebuild with --features wifi-direct",
    )
    .await;
    Ok(())
}

#[cfg(all(windows, feature = "wifi-direct"))]
async fn run_wifi_connect(
    device_id: &str,
    device_name: &str,
    state: &Shared,
) -> Result<(), JobError> {
    use crate::commands::GROUP_FORMATION_BUDGET;

    let config = config_for(device_name)?;
    let limits = config.limits.clone();

    log(
        state,
        "info",
        format!("forming a Wi-Fi Direct group with {device_id}"),
    )
    .await;

    // Group formation gets its own budget, not the protocol's TCP connect
    // timeout. Discovery plus group-owner negotiation plus DHCP takes longer
    // than one TCP connect on a LAN, and reusing the shorter value made every
    // failure look like "Wi-Fi Direct is broken".
    let adapter = vacuumdrop_platform_windows::Adapter::new(device_name)
        .connect_timeout(GROUP_FORMATION_BUDGET);

    let info = adapter
        .connect_by_id(device_id)
        .await
        .map_err(|e| JobError::Message(e.to_string()))?;

    let peer_addr = info.socket_addr();
    log(state, "ok", format!("group formed · peer address {peer_addr}")).await;

    // From here this is the ordinary path. The radio's only job was producing
    // an address a socket can be opened to.
    let connector = TcpConnector::new(
        limits.connect_timeout,
        limits.idle_timeout,
        limits.idle_timeout,
    );
    let transport = connector.connect(peer_addr).await?;
    let described = transport.describe();
    log(state, "info", format!("connected over TCP: {described}")).await;

    let transport: Arc<dyn Transport> = Arc::from(transport);
    let mut session = Session::new(next_session_id(), transport, limits.clone())?;
    let params = session.run_client_handshake(&config).await?;

    let view = SessionView {
        peer: params.peer.display_name().to_owned(),
        version: params.version.to_string(),
        chunk_size: params.chunk_size(),
        transport: format!("{described} · Wi-Fi Direct"),
        id: session.id().to_string(),
        state: "established",
    };

    log(
        state,
        "ok",
        format!(
            "session {} established over Wi-Fi Direct · {} · peer {}",
            view.id, view.version, view.peer
        ),
    )
    .await;
    record_session(state, view).await;

    session.close(GoodbyeReason::Shutdown).await?;
    adapter.shutdown();
    state.lock().await.mark_session_closed();
    Ok(())
}

#[cfg(not(all(windows, feature = "wifi-direct")))]
async fn run_wifi_connect(
    _device_id: &str,
    _device_name: &str,
    state: &Shared,
) -> Result<(), JobError> {
    log(
        state,
        "warn",
        "this build has no Wi-Fi Direct support; rebuild with --features wifi-direct",
    )
    .await;
    Ok(())
}

/* ------------------------------------------------------------------ */
/* request handling                                                    */
/* ------------------------------------------------------------------ */

struct Request {
    method: String,
    path: String,
    query: String,
    origin: Option<String>,
    body: String,
}

#[derive(Debug)]
enum HttpError {
    Io(std::io::Error),
    TooLarge(&'static str),
    Malformed(&'static str),
    Timeout,
}

impl From<std::io::Error> for HttpError {
    fn from(e: std::io::Error) -> Self {
        HttpError::Io(e)
    }
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpError::Io(e) => write!(f, "{e}"),
            HttpError::TooLarge(what) => write!(f, "{what} too large"),
            HttpError::Malformed(what) => write!(f, "malformed {what}"),
            HttpError::Timeout => f.write_str("timed out"),
        }
    }
}

/// Everything a request handler needs.
#[derive(Clone)]
struct Context {
    token: Arc<String>,
    state: Shared,
    jobs: mpsc::Sender<Job>,
    /// The origin this server was reached on, for the cross-origin check.
    origin: Arc<String>,
}

async fn read_request(stream: &mut TcpStream) -> Result<Request, HttpError> {
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let head_end;

    loop {
        match find_head_end(&buf) {
            Some(pos) => {
                head_end = pos;
                break;
            }
            None => {
                if buf.len() > MAX_HEADER_BYTES {
                    return Err(HttpError::TooLarge("request head"));
                }
                let mut chunk = [0u8; 1024];
                let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
                    .await
                    .map_err(|_| HttpError::Timeout)?
                    .map_err(HttpError::Io)?;
                if n == 0 {
                    return Err(HttpError::Malformed("request"));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
        }
    }

    let head = std::str::from_utf8(&buf[..head_end - 4])
        .map_err(|_| HttpError::Malformed("request head"))?;

    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(HttpError::Malformed("request line"))?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(HttpError::Malformed("method"))?;
    let target = parts.next().ok_or(HttpError::Malformed("target"))?;

    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target, ""),
    };

    let mut origin = None;
    let mut content_length: usize = 0;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "origin" => origin = Some(value.to_owned()),
            "content-length" => {
                content_length = value
                    .parse()
                    .map_err(|_| HttpError::Malformed("content-length"))?;
                if content_length > MAX_BODY_BYTES {
                    return Err(HttpError::TooLarge("request body"));
                }
            }
            _ => {}
        }
    }

    let mut body = buf[head_end..].to_vec();
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let mut chunk = vec![0u8; remaining.min(1024)];
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| HttpError::Timeout)?
            .map_err(HttpError::Io)?;
        if n == 0 {
            return Err(HttpError::Malformed("request body"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Ok(Request {
        method: method.to_owned(),
        path: path.to_owned(),
        query: query.to_owned(),
        origin,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

/// Decodes percent-encoding and `+`.
///
/// Required rather than optional: the client sends its fields with
/// `URLSearchParams`, which encodes `:` in an address as `%3A`.
fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let high = (bytes[i + 1] as char).to_digit(16);
                let low = (bytes[i + 2] as char).to_digit(16);
                match (high, low) {
                    (Some(high), Some(low)) => {
                        out.push((high * 16 + low) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn query_value(query: &str, key: &str) -> Option<String> {
    form_value(query, key)
}

fn form_value(body: &str, key: &str) -> Option<String> {
    for pair in body.split('&') {
        match pair.split_once('=') {
            Some((name, value)) if url_decode(name) == key => {
                return Some(url_decode(value));
            }
            None if url_decode(pair) == key => return Some(String::new()),
            _ => {}
        }
    }
    None
}

async fn respond(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
) -> std::io::Result<()> {
    let mut head = String::with_capacity(384);
    let _ = write!(head, "HTTP/1.1 {status} {reason}\r\n");
    let _ = write!(head, "Content-Type: {content_type}\r\n");
    let _ = write!(head, "Content-Length: {}\r\n", body.len());
    head.push_str("Connection: close\r\n");
    head.push_str("Cache-Control: no-store\r\n");
    head.push_str("X-Content-Type-Options: nosniff\r\n");
    head.push_str("Referrer-Policy: no-referrer\r\n");
    head.push_str("Cross-Origin-Resource-Policy: same-origin\r\n");
    let _ = write!(head, "Content-Security-Policy: {CONTENT_SECURITY_POLICY}\r\n");
    head.push_str("\r\n");

    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await
}

async fn handle_connection(mut stream: TcpStream, ctx: Context) {
    let _ = serve_one(&mut stream, &ctx).await;
    let _ = stream.shutdown().await;
}

async fn serve_one(stream: &mut TcpStream, ctx: &Context) -> Result<(), HttpError> {
    let request = match read_request(stream).await {
        Ok(request) => request,
        Err(e) => {
            let _ = respond(
                stream,
                400,
                "Bad Request",
                "application/json",
                &error_json(&e.to_string()),
            )
            .await;
            return Ok(());
        }
    };

    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/") => {
            respond(stream, 200, "OK", "text/html; charset=utf-8", INDEX_HTML).await?;
        }
        ("GET", "/app.css") => {
            respond(stream, 200, "OK", "text/css; charset=utf-8", APP_CSS).await?;
        }
        ("GET", "/app.js") => {
            respond(stream, 200, "OK", "text/javascript; charset=utf-8", APP_JS).await?;
        }
        ("GET", "/api/state") => {
            if !authorised(&request, ctx) {
                respond(
                    stream,
                    403,
                    "Forbidden",
                    "application/json",
                    &error_json("token"),
                )
                .await?;
                return Ok(());
            }

            let body = {
                let state = ctx.state.lock().await;
                state_json(&state)
            };
            respond(stream, 200, "OK", "application/json", &body).await?;
        }
        ("POST", "/api/command") => {
            if !authorised(&request, ctx) {
                respond(
                    stream,
                    403,
                    "Forbidden",
                    "application/json",
                    &error_json("token"),
                )
                .await?;
                return Ok(());
            }

            // Stopping is not a queued job: it interrupts the one running.
            if form_value(&request.body, "action").as_deref() == Some("cancel") {
                if stop_current(&ctx.state).await {
                    respond(
                        stream,
                        202,
                        "Accepted",
                        "application/json",
                        "{\"stopped\":true}",
                    )
                    .await?;
                } else {
                    respond(
                        stream,
                        409,
                        "Conflict",
                        "application/json",
                        &error_json("nothing is running"),
                    )
                    .await?;
                }
                return Ok(());
            }

            match build_job(&request.body, &ctx.state).await {
                Ok(job) => match ctx.jobs.try_send(job) {
                    Ok(()) => {
                        respond(stream, 202, "Accepted", "application/json", "{\"queued\":true}")
                            .await?;
                    }
                    Err(_) => {
                        respond(
                            stream,
                            429,
                            "Too Many Requests",
                            "application/json",
                            &error_json("the command queue is full; wait for the current one"),
                        )
                        .await?;
                    }
                },
                Err(message) => {
                    respond(
                        stream,
                        400,
                        "Bad Request",
                        "application/json",
                        &error_json(&message),
                    )
                    .await?;
                }
            }
        }
        ("GET", _) | ("POST", _) => {
            respond(
                stream,
                404,
                "Not Found",
                "application/json",
                &error_json("no such route"),
            )
            .await?;
        }
        _ => {
            respond(
                stream,
                405,
                "Method Not Allowed",
                "application/json",
                &error_json("only GET and POST are allowed"),
            )
            .await?;
        }
    }

    Ok(())
}

/// Whether a request carries the right token and is not cross-origin.
fn authorised(request: &Request, ctx: &Context) -> bool {
    if let Some(origin) = &request.origin {
        if origin != ctx.origin.as_str() {
            return false;
        }
    }

    match query_value(&request.query, "token") {
        Some(supplied) => constant_time_eq(supplied.as_bytes(), ctx.token.as_bytes()),
        None => false,
    }
}

/// Compares without an early exit.
///
/// The token is random and long, so a timing leak is not a practical attack
/// here, but comparing secrets character by character is the kind of detail
/// that gets copied into a place where it matters.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Turns a form body into a job, validating it before it is queued.
///
/// Validation happens here rather than in the worker so the user gets the answer
/// immediately instead of watching a queued command fail.
async fn build_job(body: &str, state: &Shared) -> Result<Job, String> {
    let action = form_value(body, "action").ok_or("the request had no action")?;

    let device_name = match form_value(body, "name") {
        Some(name) if !name.trim().is_empty() => name.trim().to_owned(),
        _ => state.lock().await.device_name.clone(),
    };

    let config = SessionConfig::new(device_name.clone());
    config.validate().map_err(|v| v.to_string())?;

    let address = |label: &str| -> Result<SocketAddr, String> {
        let raw = form_value(body, "addr").ok_or_else(|| format!("{label} is required"))?;
        let raw = raw.trim().to_owned();
        raw.parse::<SocketAddr>()
            .map_err(|_| format!("`{raw}` is not a valid address (expected host:port)"))
    };

    match action.as_str() {
        "listen" => Ok(Job::Listen {
            bind: address("bind address")?,
            device_name,
        }),
        "connect" => Ok(Job::Connect {
            addr: address("peer address")?,
            device_name,
        }),
        "ping" => Ok(Job::Ping {
            addr: address("peer address")?,
            device_name,
        }),
        "wifi-probe" => Ok(Job::WifiProbe { device_name }),
        "wifi-discover" => Ok(Job::WifiDiscover),
        "wifi-advertise" => {
            let raw = form_value(body, "seconds").unwrap_or_else(|| "120".to_owned());
            let seconds: u64 = raw
                .trim()
                .parse()
                .map_err(|_| format!("`{raw}` is not a number of seconds"))?;
            if seconds == 0 {
                return Err("advertising for zero seconds would do nothing".to_owned());
            }
            Ok(Job::WifiAdvertise {
                seconds: seconds.min(3600),
            })
        }
        "wifi-connect" => {
            let device_id = form_value(body, "id")
                .map(|id| id.trim().to_owned())
                .filter(|id| !id.is_empty())
                .ok_or("a nearby device id is required")?;
            Ok(Job::WifiConnect {
                device_id,
                device_name,
            })
        }
        other => Err(format!("unknown action `{other}`")),
    }
}

/* ------------------------------------------------------------------ */
/* rendering                                                           */
/* ------------------------------------------------------------------ */

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn error_json(message: &str) -> String {
    format!("{{\"error\":\"{}\"}}", json_escape(message))
}

fn state_json(state: &GuiState) -> String {
    let mut out = String::with_capacity(2048);

    out.push('{');
    let _ = write!(
        out,
        "\"version\":\"{}\",\"protocol\":{},\"deviceName\":\"{}\",",
        env!("CARGO_PKG_VERSION"),
        vacuumdrop_protocol::VERSION,
        json_escape(&state.device_name)
    );

    match state.busy {
        Some(busy) => {
            let _ = write!(out, "\"busy\":\"{}\",", json_escape(busy));
        }
        None => out.push_str("\"busy\":null,"),
    }

    let _ = write!(
        out,
        "\"wifi\":{{\"available\":{}}},",
        state.wifi_available
    );

    out.push_str("\"addresses\":[");
    for (index, address) in state.addresses.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\"", json_escape(address));
    }
    out.push_str("],");

    match &state.session {
        Some(view) => {
            let _ = write!(
                out,
                "\"session\":{{\"peer\":\"{}\",\"version\":\"{}\",\"chunkSize\":{},\
                 \"transport\":\"{}\",\"id\":\"{}\",\"state\":\"{}\"}},",
                json_escape(&view.peer),
                json_escape(&view.version),
                view.chunk_size,
                json_escape(&view.transport),
                json_escape(&view.id),
                json_escape(view.state)
            );
        }
        None => out.push_str("\"session\":null,"),
    }

    out.push_str("\"log\":[");
    for (index, line) in state.log.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"seq\":{},\"level\":\"{}\",\"text\":\"{}\"}}",
            line.seq,
            line.level,
            json_escape(&line.text)
        );
    }
    out.push_str("]}");

    out
}

/* ------------------------------------------------------------------ */
/* entry point                                                         */
/* ------------------------------------------------------------------ */

/// Serves the interface until the process is stopped.
///
/// `open` launches the default browser. When that fails the URL is still
/// printed, so the interface remains usable on a machine with no browser
/// association - and a headless machine can be reached over a forwarded port.
pub async fn serve(port: u16, open: bool, device_name: &str) -> Result<(), GuiError> {
    let config = SessionConfig::new(device_name);
    config.validate().map_err(GuiError::Config)?;

    // Loopback only. Binding `0.0.0.0` here would put a command interface on
    // the network, which is the one mistake this feature could make that turns
    // a convenience into a vulnerability.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .map_err(GuiError::Bind)?;
    let addr = listener.local_addr().map_err(GuiError::Bind)?;

    let token = Arc::new(new_token());
    let state = Arc::new(Mutex::new(GuiState::new(device_name.to_owned())));

    let (jobs, job_rx) = mpsc::channel::<Job>(JOB_QUEUE);
    tokio::spawn(worker(job_rx, Arc::clone(&state)));

    let url = format!("http://{addr}/#{token}");
    println!("interface: {url}");
    println!("  serving the interface on {addr} (loopback only)");
    println!("  press Ctrl+C to stop");
    println!();

    if open {
        if let Err(e) = open_browser(&url) {
            eprintln!("could not open a browser ({e}); open the link above yourself");
        }
    }

    let ctx = Context {
        token,
        state,
        jobs,
        origin: Arc::new(format!("http://{addr}")),
    };

    let active = Arc::new(AtomicUsize::new(0));

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                // A failed accept must not stop the interface: the common case
                // is one aborted connection, not a broken listener.
                eprintln!("interface: could not accept a connection: {e}");
                continue;
            }
        };

        // Loopback only, checked as well as bound: a forwarded or proxied
        // connection would otherwise arrive from elsewhere.
        if !peer.ip().is_loopback() {
            continue;
        }

        if active.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::Relaxed);
            drop(stream);
            continue;
        }

        let ctx = ctx.clone();
        let active = Arc::clone(&active);
        tokio::spawn(async move {
            handle_connection(stream, ctx).await;
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

/// A one-time token, derived from OS-seeded hasher keys.
///
/// 128 bits from two `RandomState` instances. Each one is seeded by the
/// standard library from the operating system, so this needs no dependency and
/// no `unsafe`.
fn new_token() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    let mut token = String::with_capacity(32);
    for _ in 0..2 {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u64(std::process::id() as u64);
        // Also fold in the clock: two processes starting in the same tick
        // should not get the same keys.
        hasher.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        let _ = write!(token, "{:016x}", hasher.finish());
    }
    token
}

fn open_browser(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        // The empty argument is the window title `start` expects; without it a
        // quoted URL would be treated as the title.
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(url).spawn()?;
        Ok(())
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open").arg(url).spawn()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_assets_are_embedded_and_non_empty() {
        assert!(INDEX_HTML.contains("VacuumDrop"));
        assert!(APP_CSS.contains(".card"));
        assert!(APP_JS.contains("fetchState"));
    }

    #[test]
    fn the_assets_reference_nothing_remote() {
        // Offline first: the interface must not fetch a font, a script, or an
        // image from the network. Without this, "works anywhere" would quietly
        // depend on a CDN being reachable.
        for asset in [INDEX_HTML, APP_CSS, APP_JS] {
            for needle in ["http://", "https://", "//cdn"] {
                assert!(
                    !asset.contains(needle),
                    "an asset references `{needle}`, so the interface is not offline"
                );
            }
        }
    }

    #[test]
    fn the_markup_references_only_served_assets() {
        // The server has a fixed route table; a reference to anything else is a
        // request that will 404.
        for reference in ["/app.css", "/app.js"] {
            assert!(INDEX_HTML.contains(reference), "missing {reference}");
        }
    }

    #[test]
    fn percent_encoding_round_trips_addresses() {
        // The client sends `URLSearchParams`, which encodes `:` as `%3A`.
        assert_eq!(url_decode("127.0.0.1%3A9000"), "127.0.0.1:9000");
        assert_eq!(url_decode("a+b"), "a b");
        assert_eq!(url_decode("100%25"), "100%");
        // A truncated escape must not panic.
        assert_eq!(url_decode("bad%"), "bad%");
        assert_eq!(url_decode("bad%2"), "bad%2");
    }

    #[test]
    fn form_values_are_decoded() {
        let body = "action=connect&addr=127.0.0.1%3A9000&name=B%C3%BCro";
        assert_eq!(form_value(body, "action").as_deref(), Some("connect"));
        assert_eq!(form_value(body, "addr").as_deref(), Some("127.0.0.1:9000"));
        assert_eq!(form_value(body, "name").as_deref(), Some("Büro"));
        assert_eq!(form_value(body, "missing"), None);
    }

    #[test]
    fn json_escaping_covers_the_dangerous_bytes() {
        assert_eq!(json_escape("a\"b"), "a\\\"b");
        assert_eq!(json_escape("a\\b"), "a\\\\b");
        assert_eq!(json_escape("a\nb"), "a\\nb");
        assert_eq!(json_escape("a\u{1}b"), "a\\u0001b");
        // A name that was refused is never rendered, but log text can contain
        // these, and unescaped they would break the JSON.
        assert!(!json_escape("a\u{1}b").contains('\u{1}'));
    }

    #[test]
    fn request_head_end_is_found() {
        assert_eq!(find_head_end(b"GET / HTTP/1.1\r\n\r\n"), Some(18));
        assert_eq!(find_head_end(b"GET / HT"), None);
    }

    #[test]
    fn tokens_are_long_and_differ() {
        let a = new_token();
        let b = new_token();
        assert_eq!(a.len(), 32, "expected 128 bits of hex");
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b, "two tokens must not be identical");
    }

    #[test]
    fn constant_time_comparison_is_still_comparison() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn state_json_is_well_formed_enough_to_parse() {
        let mut state = GuiState::new("Büro \"test\"".to_owned());
        state.push("info", "line one");
        state.push("error", "line \"two\"");

        let json = state_json(&state);
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(json.contains("\"busy\":null"));
        assert!(json.contains("\"session\":null"));
        assert!(json.contains("Büro \\\"test\\\""));
        assert!(json.contains("\"seq\":1"));
        // Balanced quotes: an unescaped quote would break the client's parse.
        let quotes = json.matches("\\\"").count();
        assert!(quotes >= 2);
    }

    #[test]
    fn the_log_is_bounded() {
        let mut state = GuiState::new("dev".to_owned());
        for i in 0..LOG_CAPACITY * 2 {
            state.push("info", format!("entry {i}"));
        }
        assert_eq!(state.log.len(), LOG_CAPACITY);
        // The oldest entries are dropped, and sequence numbers keep increasing.
        assert_eq!(state.log.front().map(|l| l.seq), Some(LOG_CAPACITY as u64 + 1));
    }

    #[test]
    fn bad_commands_are_refused_with_a_readable_reason() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        runtime.block_on(async {
            let state = Arc::new(Mutex::new(GuiState::new("dev".to_owned())));

            assert!(build_job("", &state).await.is_err());
            assert!(
                build_job("action=connect", &state)
                    .await
                    .is_err(),
                "a connect with no address must be refused"
            );
            assert!(
                build_job("action=connect&addr=nope", &state)
                    .await
                    .is_err(),
                "a malformed address must be refused"
            );
            assert!(
                build_job("action=connect&addr=127.0.0.1:9000&name=%1B%5B31m", &state)
                    .await
                    .is_err(),
                "a name with a control character must be refused before queueing"
            );
            assert!(
                build_job("action=nonsense", &state).await.is_err(),
                "an unknown action must be refused"
            );
            assert!(
                build_job("action=connect&addr=127.0.0.1%3A9000", &state)
                    .await
                    .is_ok(),
                "a well-formed connect must be accepted"
            );
        });
    }
}

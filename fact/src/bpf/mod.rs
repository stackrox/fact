use std::{ffi::CStr, io};

use anyhow::{Context, bail};
use aya::{
    Btf, Ebpf,
    maps::{HashMap, LpmTrie, MapData, PerCpuArray, RingBuf},
    programs::{Program, lsm::LsmLink, tp_btf::BtfTracePointLink, trace_point::TracePointLink},
};
use checks::Checks;
use libc::c_char;
use log::{error, info, warn};
use tokio::{
    io::unix::AsyncFd,
    sync::{mpsc, watch},
    task::JoinSet,
};

use crate::{
    config::{BpfConfig, PathsConfig},
    event::Event,
    host_info,
    metrics::EventCounter,
};

use fact_ebpf::{
    LPM_SIZE_MAX, event_t, identity_t, inode_key_t, inode_value_t, metrics_t, path_prefix_t,
};

mod checks;

const RINGBUFFER_NAME: &str = "rb";

pub struct Bpf {
    obj: Ebpf,
    checks: Checks,

    tx: mpsc::Sender<Event>,

    paths_config: watch::Receiver<PathsConfig>,
    paths_lpm_map: LpmTrie<MapData, [c_char; LPM_SIZE_MAX as usize], c_char>,

    links: Vec<ProgLink>,

    running: watch::Receiver<bool>,
    metrics: EventCounter,
}

impl Bpf {
    pub fn new(
        paths_config: watch::Receiver<PathsConfig>,
        bpf_config: &BpfConfig,
        running: watch::Receiver<bool>,
        metrics: EventCounter,
    ) -> anyhow::Result<(Self, mpsc::Receiver<Event>)> {
        Bpf::bump_memlock_rlimit()?;

        let btf = Btf::from_sys_fs()?;
        let checks = Checks::new(&btf)?;

        // Include the BPF object as raw bytes at compile-time and load it
        // at runtime.
        let mut obj = Bpf::load_ebpf(&checks, bpf_config)?;

        Bpf::validate_config(&obj, bpf_config);
        let paths_lpm_map = Bpf::take_path_prefix(&mut obj);

        let (tx, rx) = mpsc::channel(100);
        let mut bpf = Bpf {
            obj,
            checks,
            tx,
            paths_config,
            paths_lpm_map,
            links: Vec::new(),
            running,
            metrics,
        };

        bpf.load_progs(&btf, bpf_config)?;
        bpf.load_paths()?;

        Ok((bpf, rx))
    }

    fn bump_memlock_rlimit() -> anyhow::Result<()> {
        // Bump the memlock rlimit. This is needed for older kernels that don't use the
        // new memcg based accounting, see https://lwn.net/Articles/837122/
        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
        if ret != 0 {
            bail!(
                "Remove limit on locked memory failed, ret: {ret}, errno: {:?}",
                io::Error::last_os_error()
            );
        }
        Ok(())
    }

    fn load_ebpf(checks: &Checks, bpf_config: &BpfConfig) -> anyhow::Result<Ebpf> {
        // Include the BPF object as raw bytes at compile-time and load it
        // at runtime.
        aya::EbpfLoader::new()
            // task_identity (BPF_MAP_TYPE_TASK_STORAGE) is only accessed
            // from eBPF code; aya has no typed userspace API for it, so
            // without this flag the loader rejects the whole object.
            .allow_unsupported_maps()
            .override_global("host_mount_ns", &host_info::get_host_mount_ns(), true)
            .override_global(
                "path_hooks_support_bpf_d_path",
                &(checks.path_hooks_support_bpf_d_path as u8),
                true,
            )
            .map_max_entries(RINGBUFFER_NAME, bpf_config.ringbuf_size() * 1024)
            .map_max_entries("inode_map", bpf_config.inodes_max())
            .map_max_entries("d_instantiate_ctx", bpf_config.d_instantiate_ctx_size())
            .load(fact_ebpf::EBPF_OBJ)
            .context("failed to load eBPF object")
    }

    pub fn take_inode_map(
        &mut self,
    ) -> anyhow::Result<HashMap<MapData, inode_key_t, inode_value_t>> {
        let Some(inode_map) = self.obj.take_map("inode_map") else {
            bail!("inode_map not found");
        };
        Ok(inode_map.try_into()?)
    }

    pub fn take_metrics(&mut self) -> anyhow::Result<PerCpuArray<MapData, metrics_t>> {
        let metrics = match self.obj.take_map("metrics") {
            Some(m) => m,
            None => bail!("metrics map not found"),
        };
        Ok(PerCpuArray::try_from(metrics)?)
    }

    fn take_path_prefix(
        obj: &mut Ebpf,
    ) -> LpmTrie<MapData, [c_char; LPM_SIZE_MAX as usize], c_char> {
        let Some(paths_lpm_prefix) = obj.take_map("path_prefix") else {
            unreachable!("path_prefix map not found");
        };

        match paths_lpm_prefix.try_into() {
            Ok(map) => map,
            Err(_) => unreachable!("path_prefix map is not LpmTrie"),
        }
    }

    fn take_ringbuffer(&mut self) -> anyhow::Result<RingBuf<MapData>> {
        let ringbuf = match self.obj.take_map(RINGBUFFER_NAME) {
            Some(r) => r,
            None => bail!("Ring buffer not found"),
        };
        Ok(RingBuf::try_from(ringbuf)?)
    }

    fn cleanup_lpm_map(&mut self, new_paths: &[path_prefix_t]) -> anyhow::Result<()> {
        let to_be_removed = self
            .paths_lpm_map
            .keys()
            .filter_map(|p| match p {
                Ok(p) => {
                    let p = path_prefix_t::from(p);
                    if !new_paths.contains(&p) {
                        Some(Ok(p))
                    } else {
                        None
                    }
                }
                Err(e) => Some(Err(e)),
            })
            .collect::<Result<Vec<_>, _>>()?;

        for p in to_be_removed {
            self.paths_lpm_map.remove(&p.into())?;
        }

        Ok(())
    }

    fn load_paths(&mut self) -> anyhow::Result<()> {
        if self.paths_config.borrow().patterns().is_empty() {
            self.detach_progs();
            self.cleanup_lpm_map(&[])?;
            return Ok(());
        }

        if self.links.is_empty() {
            self.attach_progs()?;
        }

        // Add the new prefixes
        let new_paths = {
            let paths_config = self.paths_config.borrow();
            let patterns = paths_config.patterns();
            let mut new_paths = Vec::with_capacity(patterns.len());
            for p in patterns.iter().map(|p| host_info::remove_host_mount(p)) {
                let prefix = path_prefix_t::try_from(p)?;
                self.paths_lpm_map.insert(&prefix.into(), &0, 0)?;
                new_paths.push(prefix);
            }
            new_paths
        };

        self.cleanup_lpm_map(&new_paths)?;

        Ok(())
    }

    fn load_progs(&mut self, btf: &Btf, bpf_config: &BpfConfig) -> anyhow::Result<()> {
        for (name, prog) in self.obj.programs_mut() {
            // The format used for our hook names is `trace_<hook>`, so
            // we can just strip trace_ to get the hook name we need for
            // loading.
            let Some(hook) = name.strip_prefix("trace_") else {
                bail!("Invalid hook name: {name}");
            };

            if !bpf_config.program_is_enabled(hook) {
                info!("Skipping {hook} loading");
                continue;
            }

            // Skip hooks that the kernel doesn't support
            if self.checks.is_unsupported_hook(hook) {
                info!("Skipping {hook}: not supported on this kernel");
                continue;
            }

            match prog {
                Program::Lsm(prog) => prog.load(hook, btf)?,
                Program::TracePoint(prog) => prog.load()?,
                // The hook name is the tracepoint name, e.g.
                // "sched_process_fork".
                Program::BtfTracePoint(prog) => prog.load(hook, btf)?,
                u => unimplemented!("{u:?}"),
            };
        }
        Ok(())
    }

    /// Attaches the supplied BPF program if it is loaded into the kernel.
    fn attach_prog(name: &str, prog: &mut Program) -> Result<ProgLink, BpfAttachError> {
        // Hook names are `trace_<hook>`; `load_progs` rejects other names.
        let hook = name.strip_prefix("trace_").unwrap_or(name);
        match prog {
            Program::Lsm(prog) if prog.fd().is_ok() => {
                let link_id = prog.attach()?;
                Ok(ProgLink::Lsm(prog.take_link(link_id)?))
            }
            Program::TracePoint(prog) if prog.fd().is_ok() => {
                // All our tracepoints are in the "sched" category.
                let link_id = prog.attach("sched", hook)?;
                Ok(ProgLink::TracePoint(prog.take_link(link_id)?))
            }
            Program::BtfTracePoint(prog) if prog.fd().is_ok() => {
                let link_id = prog.attach()?;
                Ok(ProgLink::BtfTracePoint(prog.take_link(link_id)?))
            }
            Program::Lsm(_) | Program::TracePoint(_) | Program::BtfTracePoint(_) => {
                Err(BpfAttachError::NotLoaded)
            }
            u => unimplemented!("{u:?}"),
        }
    }

    /// Attaches all loaded BPF programs. Programs that were not loaded
    /// (e.g. optional hooks on unsupported kernels) are skipped.
    ///
    /// If any attach fails, programs that were already attached during
    /// this call are dropped.
    fn attach_progs(&mut self) -> anyhow::Result<()> {
        self.links = self
            .obj
            .programs_mut()
            .filter_map(|(name, prog)| match Bpf::attach_prog(name, prog) {
                Ok(link) => Some(Ok(link)),
                Err(BpfAttachError::NotLoaded) => None,
                Err(e) => Some(Err(e)),
            })
            .collect::<Result<Vec<_>, BpfAttachError>>()?;

        Ok(())
    }

    /// Detaches all BPF programs by dropping owned links.
    fn detach_progs(&mut self) {
        self.links.clear();
    }

    /// Verify the current configuration for errors.
    ///
    /// Checks for hooks that are not implemented.
    fn validate_config(obj: &Ebpf, bpf_config: &BpfConfig) -> bool {
        let mut is_valid = true;

        for name in bpf_config.programs.keys() {
            let hook = "trace_".to_string() + name;
            if obj.program(&hook).is_none() {
                warn!("{name} is not a known program");
                is_valid = false;
            }
        }

        is_valid
    }

    /// Take the map resolving identity seeds into their identities, for
    /// the worker's seed resolution.
    fn take_seed_to_identity(&mut self) -> anyhow::Result<HashMap<MapData, u64, identity_t>> {
        let map: HashMap<MapData, u64, identity_t> = self
            .obj
            .take_map("seed_to_identity")
            .context("seed_to_identity map not found")?
            .try_into()
            .context("seed_to_identity map is not a hash map")?;
        Ok(map)
    }

    // Gather events from the ring buffer and print them out.
    pub fn start(mut self, task_set: &mut JoinSet<anyhow::Result<()>>) {
        info!("Starting BPF worker...");

        task_set.spawn(async move {
            let rb = self.take_ringbuffer()?;
            let mut fd = unsafe { AsyncFd::register(rb)? };
            let identity_map = self.take_seed_to_identity()?;
            let mut config_is_closed = false;

            loop {
                tokio::select! {
                    guard = fd.readable_mut() => {
                        let mut guard = guard
                            .context("ringbuffer guard held while runtime is stopping")?;
                        let ringbuf = guard.get_inner_mut();
                        while let Some(event) = ringbuf.next() {
                            let event: &event_t = unsafe { &*(event.as_ptr() as *const _) };
                            if event.process.identity_seed != 0 {
                                log_identity(&identity_map, event);
                            }
                            let event = match Event::try_from(event) {
                                Ok(event) => {
                                    // If the event is monitored by parent, we need to check
                                    // its host path, but we don't have that context here,
                                    // so we let the event go into HostScanner and make the
                                    // decision there.
                                    if !event.is_monitored_by_parent() &&
                                            event.is_ignored(&self.paths_config.borrow().globset) {
                                        self.metrics.ignored();
                                        continue;
                                    }
                                    event
                                },
                                Err(e) => {
                                    error!("Failed to parse event: '{e}'");
                                    self.metrics.dropped();
                                    continue;
                                }
                            };

                            self.metrics.added();
                            if self.tx.send(event).await.is_err() {
                                info!("No BPF consumers left, stopping...");
                                break;
                            }
                        }
                        guard.clear_ready();
                    },
                    // The precondition here could directly use `has_changed().is_err()`,
                    // however, since this is a tight loop processing events from the
                    // kernel, using a local variable should be more performant since
                    // `has_changed` reads an atomic variable.
                    //
                    // This approach also handles the case in which a value is sent
                    // on the channel and then closed, which should not happen in our
                    // code at the point this comment was written.
                    res = self.paths_config.changed(), if !config_is_closed => {
                        match res {
                            Ok(()) => self.load_paths().context("Failed to load paths")?,
                            Err(_) => config_is_closed = true,
                        }
                    },
                    _ = self.running.changed() => {
                        if !*self.running.borrow() {
                            info!("Stopping BPF worker...");
                            break;
                        }
                    },
                }
            }

            Ok(())
        });
    }
}

/// The NUL-terminated string stored in a fixed-size identity field.
fn identity_field(field: &[c_char]) -> String {
    unsafe { CStr::from_ptr(field.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

/// Resolve the seed carried by an event into its identity and log it.
/// Placeholder emit path — username and uid only, no proto changes; the
/// real enrichment (resolve-before-emit onto the output formats) layers
/// on top of this lookup once the wire format catches up.
fn log_identity(identity_map: &HashMap<MapData, u64, identity_t>, event: &event_t) {
    let filename = unsafe { CStr::from_ptr(event.filename.as_ptr()) }.to_string_lossy();
    match identity_map.get(&event.process.identity_seed, 0) {
        Ok(identity) => info!(
            "identity: {} (uid {}) generated an event on {filename}",
            identity_field(&identity.username),
            identity_field(&identity.uid)
        ),
        Err(e) => info!(
            "event on {filename} carries an unresolvable identity seed {}: {e}",
            event.process.identity_seed
        ),
    }
}

/// An owned link to an attached BPF program.
///
/// aya's `Link` trait is not object safe, so links for the different
/// program kinds are stored in an enum. The links are held only for
/// ownership: dropping a link detaches the program.
#[expect(dead_code)]
enum ProgLink {
    Lsm(LsmLink),
    TracePoint(TracePointLink),
    BtfTracePoint(BtfTracePointLink),
}

#[derive(thiserror::Error, Debug)]
enum BpfAttachError {
    #[error("attempted to attach unloaded program")]
    NotLoaded,
    #[error("program error: {0:?}")]
    ProgramError(#[from] aya::programs::ProgramError),
}

#[cfg(all(test, feature = "bpf-test"))]
mod bpf_tests {
    use std::{
        collections, env,
        ffi::CStr,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        process::{Child, Command},
        time::{Duration, Instant},
    };

    use aya::maps::Array;
    use fact_ebpf::identity_t;
    use tempfile::NamedTempFile;
    use tokio::{sync::watch, time::timeout};

    use crate::{
        config::{BpfProgConfig, FactConfig, reloader::Reloader},
        event::{EventTestData, process::Process},
        host_info,
        metrics::Metrics,
    };

    use super::*;

    #[tokio::test]
    async fn test_basic() {
        if let Ok(value) = std::env::var("FACT_LOGLEVEL") {
            let value = value.to_lowercase();
            if value == "debug" || value == "trace" {
                crate::init_log().unwrap();
            }
        }

        let monitored_path = env!("CARGO_MANIFEST_DIR");
        let monitored_path = PathBuf::from(monitored_path);
        let paths = [PathBuf::from(format!("{}/**/*", monitored_path.display()))];
        let mut config = FactConfig::default();
        config.set_paths(&paths);
        let bpf_config = config.bpf.clone();
        let reloader = Reloader::from(config);
        let metrics = Metrics::new();
        let (run_tx, run_rx) = watch::channel(true);
        let (bpf, mut rx) = Bpf::new(
            reloader.paths(),
            &bpf_config,
            run_rx,
            metrics.bpf_worker.clone(),
        )
        .expect("Failed to load BPF code");
        let mut task_set = JoinSet::new();

        bpf.start(&mut task_set);

        tokio::time::sleep(Duration::from_millis(500)).await;

        // Create a file
        let file = NamedTempFile::new_in(&monitored_path).expect("Failed to create temporary file");
        println!("Created {file:?}");

        // Trigger permission changes
        let mut perms = file
            .path()
            .metadata()
            .expect("Failed to read file permissions")
            .permissions();
        let old_perm = perms.mode() as u16;
        let new_perm: u16 = 0o666;
        perms.set_mode(new_perm as u32);
        std::fs::set_permissions(file.path(), perms).expect("Failed to set file permissions");

        let current = Process::current();
        let file_path = file.path().to_path_buf();

        // Trigger a file rename
        let renamed_path = monitored_path.join("target");
        std::fs::rename(&file, &renamed_path).expect("Failed to rename file");
        // Move the file back so it can be properly closed
        std::fs::rename(&renamed_path, &file).expect("Failed to rename file");

        let expected_events = [
            Event::new(
                EventTestData::Creation,
                host_info::get_hostname(),
                file_path.clone(),
                PathBuf::new(), // host path is resolved by HostScanner
                current.clone(),
            )
            .unwrap(),
            Event::new(
                EventTestData::Chmod(new_perm, old_perm),
                host_info::get_hostname(),
                file_path.clone(),
                PathBuf::new(), // host path is resolved by HostScanner
                current.clone(),
            )
            .unwrap(),
            Event::new(
                EventTestData::Rename(file_path.clone()),
                host_info::get_hostname(),
                renamed_path.clone(),
                PathBuf::new(),
                current.clone(),
            )
            .unwrap(),
            Event::new(
                EventTestData::Rename(renamed_path),
                host_info::get_hostname(),
                file_path.clone(),
                PathBuf::new(),
                current.clone(),
            )
            .unwrap(),
            Event::new(
                EventTestData::Unlink,
                host_info::get_hostname(),
                file_path,
                PathBuf::new(), // host path is resolved by HostScanner
                current,
            )
            .unwrap(),
        ];
        // Close the file, removing it
        file.close().expect("Failed to close temp file");

        let wait = timeout(Duration::from_secs(1), async move {
            for expected in expected_events {
                println!("expected: {expected:#?}");
                while let Some(event) = rx.recv().await {
                    println!("{event:#?}");
                    if event == expected {
                        println!("Found!");
                        break;
                    }
                }
            }
        });

        tokio::select! {
            res = wait => res.unwrap(),
            res = task_set.join_next() => res.unwrap().unwrap().unwrap(),
        }

        run_tx.send(false).unwrap();
    }

    /// Read a NUL-terminated C string from a `c_char` buffer.
    fn c_str(buf: &[c_char]) -> String {
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    }

    /// The filename a raw event was triggered on.
    fn event_filename(event: &event_t) -> String {
        c_str(&event.filename)
    }

    /// Whether `event` was triggered by `pid` operating on `file`.
    fn is_event_for(event: &event_t, pid: u32, file: &str) -> bool {
        event.process.pid == pid && event_filename(event) == file
    }

    /// Whether an identity matches the STACKROX_USER_* values it was
    /// scraped from.
    fn identity_matches(identity: &identity_t, username: &str, uid: &str) -> bool {
        c_str(&identity.username) == username && c_str(&identity.uid) == uid
    }

    /// Take the map resolving identity seeds into their blobs.
    fn take_seed_to_identity(bpf: &mut Bpf) -> HashMap<MapData, u64, identity_t> {
        bpf.obj
            .take_map("seed_to_identity")
            .expect("seed_to_identity map not found")
            .try_into()
            .expect("seed_to_identity map is not a hash map")
    }

    /// Take the map counting minted seeds.
    fn take_identity_counter(bpf: &mut Bpf) -> Array<MapData, u64> {
        bpf.obj
            .take_map("identity_counter")
            .expect("identity_counter map not found")
            .try_into()
            .expect("identity_counter map is not an array")
    }

    /// The number of seeds minted so far.
    fn minted_seeds(counter: &Array<MapData, u64>) -> u64 {
        counter.get(&0, 0).expect("failed to read identity_counter")
    }

    /// Poll the ring buffer for raw events until one matches `predicate`
    /// or the timeout expires. `RingBuf::next()` is synchronous and
    /// needs no AsyncFd, so a polling loop with a short sleep suffices.
    fn wait_for_event(
        rb: &mut RingBuf<MapData>,
        timeout: Duration,
        mut predicate: impl FnMut(&event_t) -> bool,
    ) -> anyhow::Result<event_t> {
        let deadline = Instant::now() + timeout;
        loop {
            while let Some(record) = rb.next() {
                let event: &event_t = unsafe { &*(record.as_ptr() as *const _) };
                if predicate(event) {
                    return Ok(*event);
                }
            }
            if Instant::now() >= deadline {
                bail!("timed out after {timeout:?} waiting for a matching event");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Wait for an event on `file` triggered by `child`, then reap
    /// `child` and make sure it exited successfully.
    fn wait_child_event(
        rb: &mut RingBuf<MapData>,
        child: &mut Child,
        file: &str,
        timeout: Duration,
    ) -> anyhow::Result<event_t> {
        let pid = child.id();
        let event = wait_for_event(rb, timeout, |e| is_event_for(e, pid, file));
        let status = child
            .wait()
            .context("failed to wait for scenario command")?;
        if !status.success() {
            bail!("scenario command failed: {status}");
        }
        event
    }

    /// Set the STACKROX_USER_* variables scraped by the exec hook.
    fn set_identity_env(cmd: &mut Command, name: &str, uid: &str) {
        cmd.env("STACKROX_USER_NAME", name)
            .env("STACKROX_USER_UID", uid);
    }

    /// A cgroup standing in for the container cgroup the runtime places
    /// launched processes into: moving a spawned process into it before
    /// exec makes the process a runtime entry for the identity gate (see
    /// identity_runtime_entry), because its parent stays outside.
    struct EntryCgroup {
        path: PathBuf,
    }

    impl EntryCgroup {
        fn new() -> Self {
            let path = PathBuf::from(format!(
                "/sys/fs/cgroup/fact_identity_test_{}",
                std::process::id()
            ));
            std::fs::create_dir(&path)
                .or_else(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        Ok(())
                    } else {
                        Err(e)
                    }
                })
                .expect("Failed to create entry cgroup (requires cgroup v2 and root)");
            Self { path }
        }

        /// Spawn `cmd` as a runtime entry: between fork and exec the
        /// child moves itself into the entry cgroup.
        fn spawn(&self, mut cmd: Command) -> Child {
            use std::os::unix::process::CommandExt;
            let procs = self.path.join("cgroup.procs");
            unsafe {
                cmd.pre_exec(move || {
                    std::fs::write(&procs, std::process::id().to_string())
                        .expect("Failed to move scenario process into the entry cgroup");
                    Ok(())
                });
            }
            cmd.spawn().expect("Failed to spawn scenario command")
        }
    }

    impl Drop for EntryCgroup {
        fn drop(&mut self) {
            // Best effort: fails only if a scenario process lingers.
            let _ = std::fs::remove_dir(&self.path);
        }
    }

    /// Prove the identity tree-colouring pipeline end to end under the
    /// runtime-entry gate: exec-time scraping of the STACKROX_USER_*
    /// variables for processes launched into a fresh cgroup (standing in
    /// for the runtime launching a container root or exec session), seed
    /// minting with deduplication, seed survival across an exec that
    /// strips the variables, fork propagation, recolouring of a
    /// runtime-entry task that re-execs with a new identity, and the
    /// impossibility of recolouring from inside the tree.
    ///
    /// Unlike `test_basic` the BPF worker is not started; the ring
    /// buffer is polled directly so scenarios can assert on raw events,
    /// which still carry the identity seed the userspace `Event` type
    /// does not expose.
    #[test]
    fn test_identity_tree_coloring() {
        if let Ok(value) = std::env::var("FACT_LOGLEVEL") {
            let value = value.to_lowercase();
            if value == "debug" || value == "trace" {
                crate::init_log().unwrap();
            }
        }

        // Monitor a private directory so scenarios only ever see their
        // own events: the exec hook fires for every exec system-wide.
        // The canonicalized path is used because that is what d_path
        // reports on events.
        let dir = tempfile::tempdir().expect("Failed to create temporary dir");
        let monitored_path = dir
            .path()
            .canonicalize()
            .expect("Failed to canonicalize temporary dir");

        let paths = [PathBuf::from(format!("{}/**/*", monitored_path.display()))];
        let mut config = FactConfig::default();
        config.set_paths(&paths);
        let bpf_config = config.bpf.clone();
        let reloader = Reloader::from(config);
        let metrics = Metrics::new();
        let (_run_tx, run_rx) = watch::channel(true);
        let (mut bpf, _rx) = Bpf::new(
            reloader.paths(),
            &bpf_config,
            run_rx,
            metrics.bpf_worker.clone(),
        )
        .expect("Failed to load BPF code");

        let mut rb = bpf.take_ringbuffer().expect("Failed to take ring buffer");
        let seed_to_identity = take_seed_to_identity(&mut bpf);
        let identity_counter = take_identity_counter(&mut bpf);
        // Scenarios only colour processes launched through this cgroup;
        // everything else on the system must stay unseeded.
        let entry = EntryCgroup::new();

        let timeout = Duration::from_secs(5);
        // Identities are unique per scenario and per test run so mints
        // can be attributed unambiguously.
        let suffix = std::process::id();

        // Seeding: a runtime entry exec'd with the STACKROX_USER_*
        // variables mints a seed that colors the resulting event and
        // resolves back to the scraped identity.
        let name = format!("proto-{suffix}");
        let file = format!("{}/seeded", monitored_path.display());
        let mut cmd = Command::new("touch");
        cmd.arg(&file);
        set_identity_env(&mut cmd, &name, "uid-proto");
        let mut child = entry.spawn(cmd);
        let event = wait_child_event(&mut rb, &mut child, &file, timeout)
            .expect("Failed to find seeding scenario event");

        let seed = event.process.identity_seed;
        assert_ne!(seed, 0, "an event from a seeded entry must carry a seed");
        let identity = seed_to_identity
            .get(&seed, 0)
            .expect("seed_to_identity must resolve the event's seed");
        assert!(
            identity_matches(&identity, &name, "uid-proto"),
            "identity for seed {seed} must match the scraped environment: {identity:?}"
        );

        // Deduplication: entry execs with identical values share a seed
        // that is minted exactly once.
        let name = format!("dedup-{suffix}");
        let file_a = format!("{}/dedup-a", monitored_path.display());
        let file_b = format!("{}/dedup-b", monitored_path.display());
        let mints_before = minted_seeds(&identity_counter);

        let mut cmd = Command::new("touch");
        cmd.arg(&file_a);
        set_identity_env(&mut cmd, &name, "uid-dedup");
        let mut child = entry.spawn(cmd);
        let event_a = wait_child_event(&mut rb, &mut child, &file_a, timeout)
            .expect("Failed to find dedup scenario event");

        let mut cmd = Command::new("touch");
        cmd.arg(&file_b);
        set_identity_env(&mut cmd, &name, "uid-dedup");
        let mut child = entry.spawn(cmd);
        let event_b = wait_child_event(&mut rb, &mut child, &file_b, timeout)
            .expect("Failed to find dedup scenario event");

        assert_ne!(event_a.process.identity_seed, 0);
        assert_eq!(
            event_a.process.identity_seed, event_b.process.identity_seed,
            "entries with identical identities must share a seed"
        );
        assert_eq!(
            minted_seeds(&identity_counter),
            mints_before + 1,
            "identical identities must mint exactly one seed"
        );

        // Inheritance: the entry process is seeded at its own exec, then
        // execs touch with the variables stripped; the event must carry
        // the entry's seed because an exec without the variables keeps
        // the existing one.
        let name = format!("inherit-{suffix}");
        let file = format!("{}/inherited", monitored_path.display());
        let mut cmd = Command::new("env");
        set_identity_env(&mut cmd, &name, "uid-inherit");
        cmd.args([
            "-u",
            "STACKROX_USER_NAME",
            "-u",
            "STACKROX_USER_UID",
            "touch",
            &file,
        ]);
        let mut child = entry.spawn(cmd);
        let event = wait_child_event(&mut rb, &mut child, &file, timeout)
            .expect("Failed to find inherit scenario event");

        let seed = event.process.identity_seed;
        assert_ne!(
            seed, 0,
            "an exec without the variables must keep the entry's seed"
        );
        let identity = seed_to_identity
            .get(&seed, 0)
            .expect("seed_to_identity must resolve the inherited seed");
        assert!(
            identity_matches(&identity, &name, "uid-inherit"),
            "the inherited seed must resolve to the entry's identity: {identity:?}"
        );

        // Fork propagation: the forked child never execs, so its event
        // must carry the seed of its parent.
        let name = format!("fork-{suffix}");
        let parent_file = format!("{}/fork-parent", monitored_path.display());
        let child_file = format!("{}/fork-child", monitored_path.display());
        let script = r#"
import os, sys
parent_file, child_file = sys.argv[1], sys.argv[2]
open(parent_file, "w").close()
pid = os.fork()
if pid == 0:
    open(child_file, "w").close()
    os._exit(0)
os.waitpid(pid, 0)
"#;
        let mut cmd = Command::new("python3");
        cmd.arg("-c").arg(script).arg(&parent_file).arg(&child_file);
        set_identity_env(&mut cmd, &name, "uid-fork");
        let mut child = entry.spawn(cmd);
        let parent_event = wait_child_event(&mut rb, &mut child, &parent_file, timeout)
            .expect("Failed to find fork scenario parent event");
        // The forked child's pid is not known to the test, so match on
        // the file it opens; the event is queued before the parent's
        // waitpid returns, hence before the parent is reaped.
        let child_event = wait_for_event(&mut rb, timeout, |e| event_filename(e) == child_file)
            .expect("Failed to find fork scenario child event");

        assert_ne!(parent_event.process.identity_seed, 0);
        assert_ne!(
            parent_event.process.pid, child_event.process.pid,
            "the forked child must be a distinct process"
        );
        assert_eq!(
            parent_event.process.identity_seed, child_event.process.identity_seed,
            "a forked child must carry its parent's seed"
        );

        // Recolouring: a runtime-entry task that re-execs with a new
        // identity — the argv-prepend carrier's wrapper chain — takes
        // the new colour. The `exec` builtin keeps it the same task, so
        // the second exec is still a runtime-entry exec and is rescraped.
        let name_a = format!("recolour-a-{suffix}");
        let name_b = format!("recolour-b-{suffix}");
        let file = format!("{}/recoloured", monitored_path.display());
        let mut cmd = Command::new("sh");
        set_identity_env(&mut cmd, &name_a, "uid-recolour-a");
        cmd.args([
            "-c",
            &format!(
                "exec env STACKROX_USER_NAME={name_b} STACKROX_USER_UID=uid-recolour-b touch {file}"
            ),
        ]);
        let mut child = entry.spawn(cmd);
        let event = wait_child_event(&mut rb, &mut child, &file, timeout)
            .expect("Failed to find recolour scenario event");

        let seed = event.process.identity_seed;
        assert_ne!(seed, 0, "the recoloured event must carry a seed");
        let identity = seed_to_identity
            .get(&seed, 0)
            .expect("seed_to_identity must resolve the recoloured seed");
        assert!(
            identity_matches(&identity, &name_b, "uid-recolour-b"),
            "a runtime-entry task re-execing with a new identity must take the new colour: {identity:?}"
        );

        // Tampering: a forked child of the entry task execs with a
        // fabricated identity (parentheses force a subshell, so the
        // command is an intra-tree exec, which the gate never scrapes).
        // The tree keeps its colour. touch runs in the forked subshell,
        // so match on the file rather than the shell's pid (same as the
        // fork scenario).
        let name_a = format!("tamper-a-{suffix}");
        let name_b = format!("tamper-b-{suffix}");
        let file = format!("{}/tampered", monitored_path.display());
        let mut cmd = Command::new("sh");
        set_identity_env(&mut cmd, &name_a, "uid-tamper-a");
        cmd.args([
            "-c",
            &format!(
                "( env STACKROX_USER_NAME={name_b} STACKROX_USER_UID=uid-tamper-b touch {file} )"
            ),
        ]);
        let mut child = entry.spawn(cmd);
        let event = wait_for_event(&mut rb, timeout, |e| event_filename(e) == file)
            .expect("Failed to find tamper scenario event");
        let status = child
            .wait()
            .expect("failed to wait for tamper scenario command");
        assert!(status.success(), "tamper scenario command failed: {status}");

        let seed = event.process.identity_seed;
        assert_ne!(seed, 0, "the tampered tree must still carry its colour");
        let identity = seed_to_identity
            .get(&seed, 0)
            .expect("seed_to_identity must resolve the tampered tree's seed");
        assert!(
            identity_matches(&identity, &name_a, "uid-tamper-a"),
            "an intra-tree exec with fabricated variables must not recolour the tree: {identity:?}"
        );

        // Deep environment: the identity variables sit beyond the first
        // 1 KiB scan window (a long padding variable comes first), so
        // finding them exercises the multi-window scan and the carry
        // between windows.
        let name = format!("deep-{suffix}");
        let file = format!("{}/deep", monitored_path.display());
        let mut cmd = Command::new("env");
        cmd.arg(format!("PADDING={}", "A".repeat(2500)))
            .arg(format!("STACKROX_USER_NAME={name}"))
            .arg("STACKROX_USER_UID=uid-deep")
            .arg("touch")
            .arg(&file);
        let mut child = entry.spawn(cmd);
        let event = wait_child_event(&mut rb, &mut child, &file, timeout)
            .expect("Failed to find deep-env scenario event");

        let seed = event.process.identity_seed;
        assert_ne!(
            seed, 0,
            "identity variables past the first scan window must still be found"
        );
        let identity = seed_to_identity
            .get(&seed, 0)
            .expect("seed_to_identity must resolve the deep-env seed");
        assert!(
            identity_matches(&identity, &name, "uid-deep"),
            "an identity past the first scan window must resolve correctly: {identity:?}"
        );
    }

    #[test]
    fn test_validate_config() {
        let tests = [
            (collections::HashMap::new(), true),
            (
                collections::HashMap::from([("file_open".into(), BpfProgConfig::default())]),
                true,
            ),
            (
                collections::HashMap::from([(
                    "file_open".into(),
                    BpfProgConfig {
                        enabled: Some(true),
                    },
                )]),
                true,
            ),
            (
                collections::HashMap::from([(
                    "file_open".into(),
                    BpfProgConfig {
                        enabled: Some(false),
                    },
                )]),
                true,
            ),
            (
                collections::HashMap::from([
                    (
                        "file_open".into(),
                        BpfProgConfig {
                            enabled: Some(false),
                        },
                    ),
                    (
                        "path_rename".into(),
                        BpfProgConfig {
                            enabled: Some(true),
                        },
                    ),
                    ("path_unlink".into(), BpfProgConfig::default()),
                ]),
                true,
            ),
            (
                collections::HashMap::from([("gibberish".into(), BpfProgConfig::default())]),
                false,
            ),
        ];

        let btf = Btf::from_sys_fs().expect("Failed to read BTF symbols");
        let checks = Checks::new(&btf).expect("Failed to create `checks`");
        let obj =
            Bpf::load_ebpf(&checks, &BpfConfig::default()).expect("Failed to load eBPF object");

        for (programs, expected) in tests {
            let mut bpf_config = BpfConfig::default();
            bpf_config.programs = programs.clone();

            let res = Bpf::validate_config(&obj, &bpf_config);

            assert_eq!(res, expected, "input: {programs:#?}");
        }
    }
}

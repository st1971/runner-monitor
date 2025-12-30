use std::{
    fs::{File, read_link, read_to_string},
    io::Write,
    str::from_utf8,
};

use aya::{
    Ebpf, EbpfLoader,
    maps::{MapData, RingBuf},
    programs::TracePoint,
};

use gitlab_runner_monitor_common::{DataEvent, EventType};
#[rustfmt::skip]
use log::{debug, warn};
use anyhow::Result;
use tokio::{io::unix::AsyncFd, signal};

#[allow(unused)]
#[derive(Debug)]
struct ProcessEvent {
    event_type: EventType,
    pid: Option<u32>,
    tgid: Option<u32>,
    p_pid: Option<u32>,
    p_tgid: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    fd: Option<u64>,
    fd_mapping: Option<String>,
    duration: Option<u64>,
    file_name: Option<String>,
    ci_project_namespace: Option<String>,
    ci_job_name: Option<String>,
}

impl ProcessEvent {
    fn new(event: DataEvent) -> Self {
        let mut process_event = Self {
            event_type: event.event_type,
            pid: Some(event.pid),
            tgid: Some(event.tgid),
            p_pid: Some(event.p_pid),
            p_tgid: Some(event.p_tgid),
            uid: Some(event.uid),
            gid: Some(event.gid),
            fd: None,
            fd_mapping: None,
            duration: None,
            file_name: None,
            ci_project_namespace: None,
            ci_job_name: None,
        };

        // get ci vars....
        // read environ file /proc/<pid>/environ
        if let Ok(environ) =
            read_to_string(format!("/proc/{}/environ", &process_event.pid.unwrap()))
        {
            let vars: Vec<(&str, &str)> = environ
                .split('\0')
                .filter(|s| s.starts_with("CI_PROJECT_NAMESPACE") || s.starts_with("CI_JOB_NAME"))
                .map(|s| {
                    let name_value: Vec<&str> = s.split("=").collect();
                    (name_value[0], name_value[1])
                })
                .collect();
            for var in vars {
                if var.0.contains("CI_PROJECT_NAMESPACE") {
                    process_event.ci_project_namespace = Some(var.1.to_string());
                } else if var.0.contains("CI_JOB_NAME") {
                    process_event.ci_job_name = Some(var.1.to_string());
                }
            }
        } else {
            warn!("/proc/{}/environ not found", &process_event.pid.unwrap())
        }

        match process_event.event_type {
            EventType::ProcessExec | EventType::OpenFile => {
                if let Ok(name) = from_utf8(&event.buf[0..event.buf_len]) {
                    process_event.file_name = Some(name.to_string());
                } else {
                    warn!("could not decode name from event");
                }
            }
            EventType::ProcessExit => {
                if let Ok(name) = from_utf8(&event.buf[0..event.buf_len]) {
                    process_event.file_name = Some(name.to_string());
                } else {
                    warn!("could not decode name from event");
                }
                process_event.duration = Some(event.duration);
            }
            EventType::WriteFile | EventType::ReadFile => {
                process_event.fd = Some(event.fd);
                if let Ok(link_name) = read_link(format!(
                    "/proc/{}/fd/{}",
                    &process_event.pid.unwrap(),
                    &process_event.fd.unwrap()
                )) {
                    process_event.fd_mapping = Some(link_name.to_string_lossy().to_string());
                } else {
                    warn!(
                        "/proc/{}/fd/{} not found",
                        &process_event.pid.unwrap(),
                        &process_event.fd.unwrap()
                    );
                }
            }
            EventType::TCPConnect => {} // not implemented yet
            EventType::TCPSend => {}    // not implemented yet
            EventType::TCPRecieve => {} // not implemented yet
        }

        process_event
    }
}

async fn ringbuf_reader_task(
    ring_buf: RingBuf<&mut MapData>,
    output_file: &mut File,
) -> Result<()> {
    let mut async_fd = AsyncFd::new(ring_buf)?;

    loop {
        tokio::select! {
            // Wait for readability
            result = async_fd.readable_mut() => {
                let mut guard = result?;
                let ring_buf = guard.get_inner_mut();

                while let Some(item) = ring_buf.next() {
                    let event: DataEvent = unsafe {
                        std::ptr::read(item.as_ptr() as *const DataEvent)
                    };
                    writeln!(output_file, "{:?}", ProcessEvent::new(event)).expect("Cannot write to file");
                }
                guard.clear_ready();
            }
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    let target = std::process::id();
    println!("mypid {}", target);

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Bpf::load_file` instead.
    let mut ebpf: Ebpf = EbpfLoader::new()
        .override_global("USERSPACE_PID", &target, true)
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/gitlab-runner-monitor"
        )))?;
    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            let mut logger =
                tokio::io::unix::AsyncFd::with_interest(logger, tokio::io::Interest::READABLE)?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }

    // Leak to get 'static lifetime (never deallocated!)
    let ebpf: &'static mut Ebpf = Box::leak(Box::new(ebpf));

    let traces = vec![
        ("trace_sys_enter_open", "syscalls", "sys_enter_open"),
        ("trace_sys_enter_openat", "syscalls", "sys_enter_openat"),
        ("trace_sys_enter_openat2", "syscalls", "sys_enter_openat2"),
        ("trace_sys_exit_open", "syscalls", "sys_exit_open"),
        ("trace_sys_exit_openat", "syscalls", "sys_exit_openat"),
        ("trace_sys_exit_openat2", "syscalls", "sys_exit_openat2"),
        ("trace_sys_enter_execve", "syscalls", "sys_enter_execve"),
        ("trace_sys_enter_execveat", "syscalls", "sys_enter_execveat"),
        ("trace_sched_process_exit", "sched", "sched_process_exit"),
        ("trace_sys_enter_write", "syscalls", "sys_enter_write"),
        ("trace_sys_enter_writev", "syscalls", "sys_enter_writev"),
        ("trace_sys_enter_read", "syscalls", "sys_enter_read"),
        ("trace_sys_enter_readv", "syscalls", "sys_enter_readv"),
    ];

    for trace in traces {
        // check on the existence of each tracepoint before trying install the monitor program.
        if let Ok(path_exists) = std::path::Path::new(
            format!("/sys/kernel/tracing/events/{}/{}", trace.1, trace.2).as_str(),
        )
        .try_exists()
            && path_exists
        {
            let program: &mut TracePoint = ebpf.program_mut(trace.0).unwrap().try_into()?;
            program.load()?;
            program.attach(trace.1, trace.2)?;
        };
    }

    let map = ebpf.map_mut("EVENTS").unwrap();
    let ring_buf = RingBuf::try_from(map)?;

    let output_file = File::create("output.txt").expect("Cannot create file");
    let output_file: &'static mut File = Box::leak(Box::new(output_file));

    tokio::spawn(ringbuf_reader_task(ring_buf, output_file));

    let ctrl_c = signal::ctrl_c();
    println!("Waiting for Ctrl-C...");
    ctrl_c.await?;
    println!("Exiting...");

    Ok(())
}

#![no_std]
#![no_main]

// vmlinux module is generated code which does not
// follow all the nice formatting rules, the large allow
// block just kills off all the noise from this module
#[allow(
    clippy::all,
    dead_code,
    improper_ctypes_definitions,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unnecessary_transmutes,
    unsafe_op_in_unsafe_fn,
)]
#[rustfmt::skip]
mod vmlinux;

use aya_ebpf::{
    cty::{c_uint, c_void},
    helpers::{
        bpf_get_current_comm, bpf_probe_read, bpf_probe_read_user_str_bytes,
        generated::{
            bpf_get_current_pid_tgid, bpf_get_current_task, bpf_get_current_uid_gid,
            bpf_ktime_get_ns,
        },
    },
    macros::{map, tracepoint},
    maps::{PerCpuArray, RingBuf},
    programs::TracePointContext,
};
#[allow(unused)] // ignore unused logger macro
use aya_log_ebpf::{debug, error, info};
use gitlab_runner_monitor_common::{DataEvent, EventType};

use crate::vmlinux::{task_struct, u64_};

#[unsafe(no_mangle)]
static USERSPACE_PID: u32 = 0;

// Ring buffer map to send events to user-space
#[map(name = "EVENTS")]
static EVENTS: RingBuf = RingBuf::with_byte_size(4096 * 128, 0);

// per cpu array to holder for data to send to userspace
#[map]
pub static TMP_EVENT_STORE: PerCpuArray<DataEvent> = PerCpuArray::with_max_entries(1, 0);

// name: sys_enter_open
// ID: 786
// format:
// 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
// 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
// 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
// 	field:int common_pid;	offset:4;	size:4;	signed:1;
//
// 	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
// 	field:const char * filename;	offset:16;	size:8;	signed:0;
// 	field:int flags;	offset:24;	size:8;	signed:0;
// 	field:umode_t mode;	offset:32;	size:8;	signed:0;
#[tracepoint]
pub fn trace_sys_enter_open(ctx: TracePointContext) -> u32 {
    match try_trace_enter_open(ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

// name: sys_enter_openat
// ID: 784
// format:
// 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
// 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
// 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
// 	field:int common_pid;	offset:4;	size:4;	signed:1;
//
// 	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
// 	field:int dfd;	offset:16;	size:8;	signed:0;
// 	field:const char * filename;	offset:24;	size:8;	signed:0;
// 	field:int flags;	offset:32;	size:8;	signed:0;
// 	field:umode_t mode;	offset:40;	size:8;	signed:0;
#[tracepoint]
pub fn trace_sys_enter_openat(ctx: TracePointContext) -> u32 {
    match try_trace_enter_open(ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

// name: sys_enter_openat2
// ID: 782
// format:
// 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
// 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
// 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
// 	field:int common_pid;	offset:4;	size:4;	signed:1;
//
// 	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
// 	field:int dfd;	offset:16;	size:8;	signed:0;
// 	field:const char * filename;	offset:24;	size:8;	signed:0;
// 	field:struct open_how * how;	offset:32;	size:8;	signed:0;
// 	field:size_t usize;	offset:40;	size:8;	signed:0;
#[tracepoint]
pub fn trace_sys_enter_openat2(ctx: TracePointContext) -> u32 {
    match try_trace_enter_open(ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

fn try_trace_enter_open(ctx: TracePointContext) -> Result<(), i64> {
    let (pid, tgid, p_pid, p_tgid, uid, gid) = get_all_ids()?;
    let userspace_pid = unsafe { core::ptr::read_volatile(&USERSPACE_PID) };
    if pid == userspace_pid {
        return Ok(());
    }

    let Ok(filename_ptr) = (unsafe { ctx.read_at::<u64>(16) }) else {
        return Ok(());
    };
    let filename_ptr = filename_ptr as *const u8;

    // most of the macros/functions being used are linked to kernel structures so are not safe in
    // rust terms so we have to use unsafe blocks
    unsafe {
        // get the pre-allocated struct from the per-cpu array
        if let Some(evt) = TMP_EVENT_STORE.get_ptr_mut(0) {
            (*evt).event_type = EventType::OpenFile;
            let empty: [u8; 0] = [0_u8; 0];
            let filename = match bpf_probe_read_user_str_bytes(filename_ptr, &mut (*evt).buf) {
                Ok(data) => data,
                Err(_) => {
                    // every now and again, cannot read the pointer address... pointer type looks
                    // right etc, will ignore for now, return empty array
                    &empty
                }
            };
            (*evt).buf_len = filename.len();
            (*evt).pid = pid;
            (*evt).tgid = tgid;
            (*evt).p_pid = p_pid;
            (*evt).p_tgid = p_tgid;
            (*evt).uid = uid;
            (*evt).gid = gid;
        } else {
            return Err(-1);
        };
    }
    Ok(())
}

// name: sys_exit_open
// ID: 785
// format:
// 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
// 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
// 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
// 	field:int common_pid;	offset:4;	size:4;	signed:1;
//
// 	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
// 	field:long ret;	offset:16;	size:8;	signed:1;
#[tracepoint]
pub fn trace_sys_exit_open(ctx: TracePointContext) -> u32 {
    match try_trace_exit_open(ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

// name: sys_exit_openat
// ID: 783
// format:
// 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
// 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
// 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
// 	field:int common_pid;	offset:4;	size:4;	signed:1;
//
// 	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
// 	field:long ret;	offset:16;	size:8;	signed:1;
#[tracepoint]
pub fn trace_sys_exit_openat(ctx: TracePointContext) -> u32 {
    match try_trace_exit_open(ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

// name: sys_exit_openat2
// ID: 781
// format:
// 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
// 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
// 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
// 	field:int common_pid;	offset:4;	size:4;	signed:1;
//
// 	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
// 	field:long ret;	offset:16;	size:8;	signed:1;
#[tracepoint]
pub fn trace_sys_exit_openat2(ctx: TracePointContext) -> u32 {
    match try_trace_exit_open(ctx) {
        Ok(_) => 0,
        Err(_) => 0,
    }
}

fn try_trace_exit_open(ctx: TracePointContext) -> Result<(), i64> {
    #[allow(unused_variables)]
    let (pid, tgid, p_pid, p_tgid, uid, gid) = get_all_ids()?;
    let userspace_pid = unsafe { core::ptr::read_volatile(&USERSPACE_PID) };
    if pid == userspace_pid {
        return Ok(());
    }

    unsafe {
        let Ok(fd) = ctx.read_at::<u64>(16) else {
            return Ok(());
        };

        if let Some(dst) = TMP_EVENT_STORE.get_ptr_mut(0) {
            (*dst).fd = fd;

            if let Some(mut entry) = EVENTS.reserve::<DataEvent>(0) {
                let event_ptr = entry.as_mut_ptr();

                // Safely copy data from the kernel allocated per-cpu array to the ring buffer to
                // send to userspace
                aya_ebpf::helpers::generated::bpf_probe_read(
                    event_ptr as *mut c_void,
                    core::mem::size_of::<DataEvent>() as u32,
                    dst as *const c_void,
                );

                // Submit to userspace
                entry.submit(0);
            } else {
                // we do not fail on full, we log and loose the event
                error!(&ctx, "Ring buffer full")
            }
        } else {
            // cannot get temp storage array element
            return Err(-1);
        }
    }

    Ok(())
}

// name: sys_enter_execve
// ID: 864
// format:
// 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
// 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
// 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
// 	field:int common_pid;	offset:4;	size:4;	signed:1;
//
// 	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
// 	field:const char * filename;	offset:16;	size:8;	signed:0;
// 	field:const char *const * argv;	offset:24;	size:8;	signed:0;
// 	field:const char *const * envp;	offset:32;	size:8;	signed:0;
#[tracepoint]
pub fn trace_sys_enter_execve(ctx: TracePointContext) -> u32 {
    match try_trace_execve(ctx, 16) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

// name: sys_enter_execveat
// ID: 862
// format:
// 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
// 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
// 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
// 	field:int common_pid;	offset:4;	size:4;	signed:1;
//
// 	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
// 	field:int fd;	offset:16;	size:8;	signed:0;
// 	field:const char * filename;	offset:24;	size:8;	signed:0;
// 	field:const char *const * argv;	offset:32;	size:8;	signed:0;
// 	field:const char *const * envp;	offset:40;	size:8;	signed:0;
// 	field:int flags;	offset:48;	size:8;	signed:0;
#[tracepoint]
pub fn trace_sys_enter_execveat(ctx: TracePointContext) -> u32 {
    match try_trace_execve(ctx, 24) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_trace_execve(ctx: TracePointContext, filename_offset: usize) -> Result<u32, u32> {
    let (pid, tgid, p_pid, p_tgid, uid, gid) = get_all_ids()?;
    let userspace_pid = unsafe { core::ptr::read_volatile(&USERSPACE_PID) };
    if pid == userspace_pid {
        return Ok(0_u32);
    }

    let Ok(filename_ptr) = (unsafe { ctx.read_at::<u64>(filename_offset) }) else {
        return Ok(0_u32);
    };
    let filename_ptr = filename_ptr as *const u8;

    unsafe {
        if let Some(mut entry) = EVENTS.reserve::<DataEvent>(0) {
            let event_ptr = entry.as_mut_ptr();

            let empty: [u8; 0] = [0_u8; 0];
            let filename = match bpf_probe_read_user_str_bytes(filename_ptr, &mut (*event_ptr).buf)
            {
                Ok(data) => data,
                Err(_) => {
                    // every now and again, cannot read the pointer address... pointer type looks
                    // right etc, will ignore for now, return empty array
                    &empty
                }
            };

            (*event_ptr).event_type = EventType::ProcessExec;
            (*event_ptr).buf_len = filename.len();
            (*event_ptr).pid = pid;
            (*event_ptr).tgid = tgid;
            (*event_ptr).p_pid = p_pid;
            (*event_ptr).p_tgid = p_tgid;
            (*event_ptr).uid = uid;
            (*event_ptr).gid = gid;

            // Submit to userspace
            entry.submit(0);
        } else {
            // we do not fail on full, we log and loose the event
            error!(&ctx, "Ring buffer full")
        }
    }
    Ok(0)
}

// name: sys_enter_write
// ID: 842
// format:
// 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
// 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
// 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
// 	field:int common_pid;	offset:4;	size:4;	signed:1;
//
// 	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
// 	field:unsigned int fd;	offset:16;	size:8;	signed:0;
// 	field:const char * buf;	offset:24;	size:8;	signed:0;
// 	field:size_t count;	offset:32;	size:8;	signed:0;
#[tracepoint]
pub fn trace_sys_enter_write(ctx: TracePointContext) -> u32 {
    match try_trace_file_write(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

// name: sys_enter_writev
// ID: 834
// format:
// 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
// 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
// 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
// 	field:int common_pid;	offset:4;	size:4;	signed:1;
//
// 	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
// 	field:unsigned long fd;	offset:16;	size:8;	signed:0;
// 	field:const struct iovec * vec;	offset:24;	size:8;	signed:0;
// 	field:unsigned long vlen;	offset:32;	size:8;	signed:0;
#[tracepoint]
pub fn trace_sys_enter_writev(ctx: TracePointContext) -> u32 {
    match try_trace_file_write(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

pub fn try_trace_file_write(ctx: TracePointContext) -> Result<u32, u32> {
    let (pid, tgid, p_pid, p_tgid, uid, gid) = get_all_ids()?;
    let userspace_pid = unsafe { core::ptr::read_volatile(&USERSPACE_PID) };
    if pid == userspace_pid {
        return Ok(0_u32);
    }

    let Ok(fd) = (unsafe { ctx.read_at::<u64>(16) }) else {
        return Ok(0_u32);
    };

    if fd < 3 {
        // this is stdin/stdout/stderr ignore it
        return Ok(0_u32);
    }

    unsafe {
        if let Some(mut entry) = EVENTS.reserve::<DataEvent>(0) {
            let event_ptr = entry.as_mut_ptr();
            (*event_ptr).event_type = EventType::WriteFile;
            (*event_ptr).buf_len = 0;
            (*event_ptr).pid = pid;
            (*event_ptr).tgid = tgid;
            (*event_ptr).p_pid = p_pid;
            (*event_ptr).p_tgid = p_tgid;
            (*event_ptr).uid = uid;
            (*event_ptr).gid = gid;
            (*event_ptr).fd = fd;

            entry.submit(0);
        }
    }
    Ok(0)
}

// name: sys_enter_read
// ID: 844
// format:
// 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
// 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
// 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
// 	field:int common_pid;	offset:4;	size:4;	signed:1;
//
// 	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
// 	field:unsigned int fd;	offset:16;	size:8;	signed:0;
// 	field:char * buf;	offset:24;	size:8;	signed:0;
// 	field:size_t count;	offset:32;	size:8;	signed:0;
#[tracepoint]
pub fn trace_sys_enter_read(ctx: TracePointContext) -> u32 {
    match try_trace_file_read(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

// name: sys_enter_readv
// ID: 836
// format:
// 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
// 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
// 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
// 	field:int common_pid;	offset:4;	size:4;	signed:1;
//
// 	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
// 	field:unsigned long fd;	offset:16;	size:8;	signed:0;
// 	field:const struct iovec * vec;	offset:24;	size:8;	signed:0;
// 	field:unsigned long vlen;	offset:32;	size:8;	signed:0;
#[tracepoint]
pub fn trace_sys_enter_readv(ctx: TracePointContext) -> u32 {
    match try_trace_file_read(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

pub fn try_trace_file_read(ctx: TracePointContext) -> Result<u32, u32> {
    let (pid, tgid, p_pid, p_tgid, uid, gid) = get_all_ids()?;
    let userspace_pid = unsafe { core::ptr::read_volatile(&USERSPACE_PID) };
    if pid == userspace_pid {
        return Ok(0_u32);
    }

    let Ok(fd) = (unsafe { ctx.read_at::<u64>(16) }) else {
        return Ok(0_u32);
    };

    if fd < 3 {
        // this is stdin/stdout/stderr ignore it
        return Ok(0_u32);
    }

    unsafe {
        if let Some(mut entry) = EVENTS.reserve::<DataEvent>(0) {
            let event_ptr = entry.as_mut_ptr();
            (*event_ptr).event_type = EventType::ReadFile;
            (*event_ptr).buf_len = 0;
            (*event_ptr).pid = pid;
            (*event_ptr).tgid = tgid;
            (*event_ptr).p_pid = p_pid;
            (*event_ptr).p_tgid = p_tgid;
            (*event_ptr).uid = uid;
            (*event_ptr).gid = gid;
            (*event_ptr).fd = fd;

            entry.submit(0);
        }
    }
    Ok(0)
}

// name: sched_process_exit
// ID: 304
// format:
// 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
// 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
// 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
// 	field:int common_pid;	offset:4;	size:4;	signed:1;
//
// 	field:char comm[16];	offset:8;	size:16;	signed:0;
// 	field:pid_t pid;	offset:24;	size:4;	signed:1;
// 	field:int prio;	offset:28;	size:4;	signed:1;
// 	field:bool group_dead;	offset:32;	size:1;	signed:0;
#[tracepoint]
pub fn trace_sched_process_exit(ctx: TracePointContext) -> u32 {
    match try_sched_process_exit(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

pub fn try_sched_process_exit(_ctx: TracePointContext) -> Result<u32, u32> {
    let (pid, tgid, p_pid, p_tgid, uid, gid) = get_all_ids()?;
    let userspace_pid = unsafe { core::ptr::read_volatile(&USERSPACE_PID) };
    if pid == userspace_pid {
        return Ok(0_u32);
    }

    let comm = bpf_get_current_comm().map_err(|_| 0_u32)?;
    let duration = get_task_runtime_nanos()?;

    unsafe {
        if let Some(mut entry) = EVENTS.reserve::<DataEvent>(0) {
            let event_ptr = entry.as_mut_ptr();
            aya_ebpf::helpers::generated::bpf_probe_read(
                (&(*event_ptr).buf as *const u8) as *mut c_void,
                16_u32,
                (&comm as *const u8) as *const c_void,
            );

            (*event_ptr).event_type = EventType::ProcessExit;
            (*event_ptr).buf_len = 16;
            (*event_ptr).pid = pid;
            (*event_ptr).tgid = tgid;
            (*event_ptr).p_pid = p_pid;
            (*event_ptr).p_tgid = p_tgid;
            (*event_ptr).uid = uid;
            (*event_ptr).gid = gid;
            (*event_ptr).duration = duration;

            entry.submit(0);
        }
    }
    Ok(0)
}

//
// helper functions

// common helper, if i was more intelligent this could be a
// macro, maybe later....
fn get_all_ids() -> Result<(u32, u32, u32, u32, u32, u32), u32> {
    unsafe {
        let gid = (bpf_get_current_uid_gid() >> 32) as u32;
        let uid = bpf_get_current_uid_gid() as u32;
        let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
        let tgid = bpf_get_current_pid_tgid() as u32;
        let (p_pid, p_tgid) = get_parent_task()?;
        Ok((pid, tgid, p_pid, p_tgid, uid, gid))
    }
}

// gets the parent task from current tasks then reads the
// process id and the thread group id of the parent process
fn get_parent_task() -> Result<(u32, u32), u32> {
    unsafe {
        let task: *const c_void = bpf_get_current_task() as *const c_void;
        let parent_location: *const u64 =
            task.add(core::mem::offset_of!(task_struct, real_parent)) as *const u64;
        let parent_task = bpf_probe_read(parent_location).map_err(|_| 0_u32)?;
        let parent_task: *const c_void = parent_task as *const c_void;
        let pid_location =
            parent_task.add(core::mem::offset_of!(task_struct, pid)) as *const c_uint;
        let tgid_location =
            parent_task.add(core::mem::offset_of!(task_struct, tgid)) as *const c_uint;
        let ppid = bpf_probe_read(pid_location).map_err(|_| 0_u32)?;
        let ptgid = bpf_probe_read(tgid_location).map_err(|_| 0_u32)?;
        Ok((ppid, ptgid))
    }
}

// helper for process exit, calculates the
// runtime of the process in nano_seconds
fn get_task_runtime_nanos() -> Result<u64, u32> {
    unsafe {
        let task: *const c_void = bpf_get_current_task() as *const c_void;
        let start_time_location =
            task.add(core::mem::offset_of!(task_struct, start_time)) as *const u64_;
        let start_time = bpf_probe_read(start_time_location).map_err(|_| 0_u32)?;
        Ok(bpf_ktime_get_ns() - start_time)
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

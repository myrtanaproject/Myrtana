//! Task 252: the child process dies with its parent on Linux (`prctl(PR_SET_PDEATHSIG, SIGKILL)`).
//!
//! The Windows analogue is the Job Object of task 247. On Linux the kernel sends `SIGKILL` to the
//! child when the *thread* that created it exits, so the child must be started by a thread that
//! lives as long as the node (the server's command thread does: it is the thread that runs the
//! commands of the core). `arm_parent_death` only sets the flag in the child, between `fork` and
//! `exec`; it does not kill anything itself. Windows and other systems: nothing happens.

#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::process::Command;

/// `PR_SET_PDEATHSIG` of `<sys/prctl.h>` (Linux).
#[cfg(target_os = "linux")]
const PR_SET_PDEATHSIG: i32 = 1;

#[cfg(target_os = "linux")]
unsafe extern "C" {
    // SAFETY-relevant declaration only: `prctl` is variadic in C; the call below passes the
    // option and one `unsigned long` argument, as the kernel reads them for this option.
    fn prctl(option: i32, arg2: std::ffi::c_ulong, ...) -> i32;
}

/// Make the child started from `cmd` receive `SIGKILL` when the thread that spawns it exits.
///
/// Linux only: on other systems the command is left unchanged.
pub fn arm_parent_death(cmd: &mut Command) {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: the closure runs in the forked child before `exec`. It calls only `prctl`, which
        // is async-signal-safe and allocates nothing; it does not touch locks or the heap.
        let hook = || {
            // SAFETY: `prctl` with a valid option and one integer argument; no memory is passed.
            let r = unsafe { prctl(PR_SET_PDEATHSIG, libc_sigkill() as std::ffi::c_ulong) };
            if r == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        };
        // SAFETY: `pre_exec` runs `hook` in the forked child before `exec`; `hook` only makes the
        // `prctl` call above, which is async-signal-safe and allocates nothing.
        unsafe {
            cmd.pre_exec(hook);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cmd;
    }
}

/// `SIGKILL` on Linux (signal 9 on every architecture Linux runs on).
#[cfg(target_os = "linux")]
const fn libc_sigkill() -> i32 {
    9
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm_leaves_a_command_usable() {
        let mut cmd = Command::new("true");
        arm_parent_death(&mut cmd);
        #[cfg(unix)]
        {
            let status = cmd.status().expect("the armed command runs");
            assert!(status.success());
        }
    }
}

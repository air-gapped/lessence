"""A memory ceiling for the analysis scripts in scripts/: import it first.

A watchdog thread reads this process's resident memory twice a second and ends the
process with exit code 3 and a message once it passes the ceiling, before the machine
runs out and the kernel's OOM killer takes the terminal with it (2026-11-29: a script
grew to 22.7 GiB in five minutes). Child processes (lessence, agents) are not limited:
an address-space rlimit would be inherited by them.

HUNT_MEM_GIB sets the ceiling in GiB (default 6). scripts/check-script-limits.sh fails
make ci for a script that runs a command and does not import this module.
"""
import atexit, os, shutil, signal, sys, tempfile, threading, time

CEILING_GIB = float(os.environ.get('HUNT_MEM_GIB', '6'))
_PAGE = os.sysconf('SC_PAGE_SIZE')

def resident_gib():
    with open('/proc/self/statm') as f:
        return int(f.read().split()[1]) * _PAGE / 2**30

def _watch():
    while True:
        used = resident_gib()
        if used > CEILING_GIB:
            sys.stderr.write(f"\n{os.path.basename(sys.argv[0])}: memory ceiling passed ({used:.1f} GiB > {CEILING_GIB:g} GiB, "
                             "HUNT_MEM_GIB); stopped before the machine runs out. Try it on fewer logs first.\n")
            sys.stderr.flush()
            _clean()
            os._exit(3)
        time.sleep(0.5)

# Every temporary file a script makes goes into one directory of its own run, removed when the
# process ends: normally, on an exception, on Ctrl-C, SIGTERM or SIGHUP, and at the memory ceiling.
# Copies of corpus logs left behind fill /tmp, which is memory (2026-12: 3,381 files, 1.9 GB).
RUN_TMP = tempfile.mkdtemp(prefix=f"lessence-{os.path.splitext(os.path.basename(sys.argv[0] or 'python'))[0]}-")
tempfile.tempdir = RUN_TMP

def _clean():
    shutil.rmtree(RUN_TMP, ignore_errors=True)

atexit.register(_clean)

def _stop(signum, _frame):
    sys.exit(128 + signum)   # runs atexit, so the run directory goes too

if threading.current_thread() is threading.main_thread():
    for _sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(_sig, _stop)

threading.Thread(target=_watch, name='memory-ceiling', daemon=True).start()

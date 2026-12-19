# SPDX-License-Identifier: GPL-2.0-only
"""Probe the one-page fixtures without letting a SIGBUS kill the mount harness."""

import errno
import mmap
import os
import resource
import signal
import socket


def touch(view, expected):
    """Fault a page in a child and distinguish denied faults from wrong bytes."""
    pid = os.fork()
    if pid == 0:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        signal.alarm(5)
        os._exit(0 if view[0] == expected else 1)
    result = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    if result == -signal.SIGBUS:
        return "SIGBUS"
    if result:
        raise RuntimeError(f"mapping reader failed with {result}")
    return "read"


def mapped(stack, stream, flags):
    """Keep mappings alive across closure and report kernel refusal separately."""
    try:
        view = mmap.mmap(stream.fileno(), 1, flags=flags, prot=mmap.PROT_READ)
    except OSError as error:
        if error.errno in (errno.ENODEV, errno.EACCES):
            return None
        raise
    return stack.enter_context(view)


def prepare(stack, first, second):
    """Warm the ledger only. Leave the recipe mapping untouched."""
    probes = []
    for flags in (mmap.MAP_SHARED, mmap.MAP_PRIVATE):
        warm = mapped(stack, first, flags)
        cold = mapped(stack, second, flags)
        if warm is not None and touch(warm, ord("B")) != "read":
            raise RuntimeError("initial ledger fault failed")
        probes.append((flags, warm, cold))
    view = probes[-1][1]
    return probes, resident_reader(stack, view) if view is not None else None


def check_resident(reader, live):
    """Report retained client data separately from new faults."""
    if reader is None:
        return
    parent, pid = reader
    parent.sendall(b"?")
    status = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
    retained = status.si_code == os.CLD_EXITED and status.si_status == 0
    fault = status.si_code in (os.CLD_KILLED, os.CLD_DUMPED)
    if not retained and not (live and fault and status.si_status == signal.SIGBUS):
        raise RuntimeError("unexpected resident reader failure")
    print("Previously faulted page readable:", retained)


def outcomes(views):
    """Read each mapped fixture once in a new child."""
    return [
        "refused" if view is None else touch(view, byte)
        for view, byte in zip(views, b"BABA", strict=True)
    ]


def inspect(stack, prepared, first, second, live):
    """Compare held and newly requested mappings on both open descriptors."""
    probes, reader = prepared
    check_resident(reader, live)
    for flags, warm, cold in probes:
        views = (warm, cold, mapped(stack, first, flags), mapped(stack, second, flags))
        results = outcomes(views)
        check_results(flags, results, live)


def check_results(flags, results, live):
    """Require successful controls and zero new page reads after closure."""
    print("shared" if flags == mmap.MAP_SHARED else "private", results)
    if live and "read" in results:
        raise RuntimeError("page fault returned bytes after closure")
    if not live and results != ["read"] * 4:
        raise RuntimeError("static mapping control failed")


def resident_reader(stack, view):
    """Keep the same reader alive across cutoff using a readiness handshake."""
    parent, child = socket.socketpair()
    pid = os.fork()
    if pid == 0:
        parent.close()
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        signal.alarm(90)
        child.sendall(view[:1])
        if child.recv(1) != b"?":
            os._exit(2)
        os._exit(0 if view[0] == ord("B") else 1)
    child.close()
    stack.callback(os.waitpid, pid, 0)
    stack.enter_context(parent)
    parent.settimeout(5)
    if parent.recv(1) != b"B":
        raise RuntimeError("resident reader failed to warm ledger")
    return parent, pid

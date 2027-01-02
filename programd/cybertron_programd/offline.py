"""Run one command without any network, and with few places to write to (the Code tab, SPEC "Deviations", Code tab).

    python3 -I -S offline.py [--cybertron-offline=FILE] POLICY -- /bin/bash -lc "make test"
    python3 -I -S offline.py [--cybertron-offline=FILE] POLICY --check     prints "offline-ok"

FILE says that something may be left of the command. programd makes it before, and this process removes it when nothing is
left, as the last thing it does. By the option itself programd finds this process again, whoever started it.

POLICY is JSON: ``{"home": folder, "write": [folders], "hide": [files and folders]}``, all of them real paths.

A command of the coding agent that nobody was asked about must not be able to send anything, whatever it
is called and however it hides what it does. So it runs under a seccomp filter that it cannot take off,
and neither can anything it starts:

* ``socket()`` fails for every kind of socket but netlink (which only talks to the kernel). That covers
  TCP, UDP and raw sockets, and unix sockets too: through those, the program's own tool daemon, its X
  server or D-Bus could be asked to do the sending. Pipes and ``socketpair()`` work, the latter not for
  datagrams: such a pair could still be pointed at a unix socket.
* ``io_uring`` is off (it can make sockets without the system call), and so is taking an open socket out
  of another process (``ptrace``, ``pidfd_getfd``, ``process_vm_writev``).
* Landlock keeps it out of ``/proc/<pid>/fd`` and ``/proc/<pid>/mem`` of everything that was not started by it. Without
  that it could write into the input of a process with network, such as an MCP server.
* Landlock also lets it change files only below the folders in ``write`` (and use a few devices), and not read those in
  ``hide``. So it cannot leave something in a start file of the shell that a later command with network would run, and it
  gets no passwords and keys. Names of files can still be seen. /dev/shm is not open to it either: nobody would look there
  for what it leaves.
* System calls of another architecture (32-bit code) fail, so the numbers below cannot be gone around.
* ``no_new_privs`` is set, which the filter needs. ``sudo`` and other setuid programs then do nothing.
* Nothing of it is left when it ends. This process stays, outside the filter, as the parent of whatever the command
  starts and leaves behind (a "child subreaper"), and ends all of that with it. So no process of a command without
  network can wait for a later one with network and change a file under its hands. The filter keeps signals away from
  this process and from every thread of programd, and Landlock does the same where it can (version 6). This process goes
  on until nothing is left, also when programd has ended, and as long as it is there programd runs nothing with network.
  If it cannot do its work, it ends itself with SIGKILL. FILE then stays, which programd takes for the same.

The price: a test that opens a port on localhost fails as well. The agent then asks to run it with the network,
which is an approval card.

    python3 -I -S offline.py --cybertron-network=FILE POLICY -- /bin/bash -c "git push"

A command *with* network gets less of this, and only to keep the secrets of the program's resources from it. POLICY is
``{"hide": [files], "ports": [numbers]}``, and this process becomes the command, so nothing stays. FILE is made when the command
was not started. Its name is gone once the command runs, so a command cannot claim that:

* Landlock keeps it from reading the files in ``hide``, and out of the memory and the environment of every process that was not
  started by it: the chat's shell has the secrets in there.
* It gets TCP, UDP and netlink sockets, and no others. Through a unix socket it could ask the program's own tool daemon to run
  a command in the chat's shell, or type into a terminal through the X server. ``io_uring`` is off for the same reason.
* It cannot connect to ``ports``: there the program's browser takes orders, and would open any file. This needs Landlock 4 (Linux
  6.7). With an older kernel that one way stays open. Kinds of TCP that Landlock does not look at (MPTCP, SMC, sending
  with the first packet) are refused.
* It cannot send signals to processes that it has not started: one of them opens the debugger of a Node process, which would
  hand out its variables. Landlock does that from version 6 on. With an older kernel the filter refuses this signal
  altogether, and every signal to programd. Nobody's limits but its own can be changed.
* ``no_new_privs`` is set, so ``sudo`` does nothing. It would undo all of this.

The filter is checked from inside before the command starts. If anything is not as expected, the command
does not run. Nothing but the standard library: this file is started on its own."""

from __future__ import annotations

import contextlib
import ctypes
import json
import os
import platform
import signal
import socket
import stat
import struct
import sys
import time

FAILED = 125                    # exit code when the command was not started because the filter is not in place
CHECK_OK = "offline-ok"
MARK = "--cybertron-offline="
NETWORK = "--cybertron-network="

_PR_SET_NO_NEW_PRIVS, _PR_GET_NO_NEW_PRIVS, _PR_SET_SECCOMP, _MODE_FILTER = 38, 39, 22, 2
_PR_SET_PDEATHSIG, _PR_SET_CHILD_SUBREAPER = 1, 36
_LD_ABS, _JEQ, _JGE, _JSET, _AND, _RET = 0x20, 0x15, 0x35, 0x45, 0x54, 0x06
_ALLOW, _ERRNO = 0x7FFF0000, 0x00050000
_EPERM, _EACCES, _ENOSYS, _EPROTONOSUPPORT, _EOPNOTSUPP, _ENETUNREACH = 1, 13, 38, 93, 95, 101         # Linux numbers
_AF_INET, _AF_INET6, _AF_NETLINK = 2, 10, 16
_NR, _ARCH, _ARG0, _ARG1, _ARG2, _ARG3 = 0, 4, 16, 24, 32, 40    # offsets in struct seccomp_data (little endian: the low half comes first)

# machine -> (audit architecture, socket(), socketpair(), calls that are refused)
ARCHES = {
    "x86_64": (0xC000003E, 41, 53, (101, 311, 438, 424)),    # ptrace, process_vm_writev, pidfd_getfd, pidfd_send_signal
    "aarch64": (0xC00000B7, 198, 199, (117, 271, 438, 424)),
}
# machine -> (calls that send a signal to the process in their first argument: kill, tkill, tgkill, rt_sigqueueinfo,
# rt_tgsigqueueinfo; prlimit64; fcntl; ioctl)
_SIGNALS = {"x86_64": ((62, 200, 234, 129, 297), 302, 72, 16), "aarch64": ((129, 130, 131, 138, 240), 261, 25, 29)}
_OWNER_FCNTL = (8, 10, 15)              # F_SETOWN, F_SETSIG, F_SETOWN_EX: a signal when something happens to an open file
_OWNER_IOCTL = (0x8901, 0x8902)         # FIOSETOWN, SIOCSPGRP: the same
_PIDFD_SIGNAL = 424             # pidfd_send_signal: the same everywhere
_GRACE_S = 0.7                          # for a command that is stopped; programd waits 1.5 s at least
_LANDLOCK_CREATE, _LANDLOCK_ADD, _LANDLOCK_RESTRICT = 444, 445, 446     # the same everywhere
_READ_FILE = 1 << 2
_REFER = 1 << 13                # move and link files between folders
_WRITE_FILE, _TRUNCATE = 1 << 1, 1 << 14
# Remove folders and files, make folders, files, sockets, pipes and links, and move between folders.
_CHANGE_FOLDER = 1 << 4 | 1 << 5 | 1 << 7 | 1 << 8 | 1 << 9 | 1 << 10 | 1 << 12 | 1 << 13
_MAKE_DEVICES = 1 << 6 | 1 << 11        # never allowed
_CHANGE = _WRITE_FILE | _TRUNCATE | _CHANGE_FOLDER
_HANDLED = _READ_FILE | _CHANGE | _MAKE_DEVICES
_LANDLOCK_VERSION = 3           # the first one that knows about shortening a file
_LANDLOCK_SCOPES = 6            # the first one that can keep signals in
_LANDLOCK_MOVES = 2             # the first one that can allow _REFER, which every domain refuses otherwise
_LANDLOCK_PORTS = 4             # the first one that knows about TCP
_CONNECT_TCP = 1 << 1
_SCOPE_SIGNAL = 1 << 1
_MAX_RULES = 20000
_MAX_TARGETS = 240              # a jump in the filter goes over 255 steps at most
# All that a command may write to in /dev. What is open already, such as its output, needs no permission.
_DEVICES = ("/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty", "/dev/ptmx", "/dev/pts")
IO_URING_SETUP = 425            # the same everywhere
# machine -> ((sendto, sendmsg, sendmmsg), each with where its flags are)
_SENDS = {"x86_64": ((44, _ARG3), (46, _ARG2), (307, _ARG3)), "aarch64": ((206, _ARG3), (211, _ARG2), (269, _ARG3))}
_USR1 = 10                      # SIGUSR1: a Node process then listens for a debugger
_FAST_OPEN = 0x20000000         # MSG_FASTOPEN: connects without connect()
_OTHER_TCP = 256                # from here on: IPPROTO_SMC, IPPROTO_MPTCP. Those below fit into the header of an IP packet
X32_BIT = 0x40000000


def _by_argument(number: int, offset: int, values: list[int], found: tuple, other: tuple) -> list[tuple[int, int, int, int]]:
    """One answer for this call when an argument is one of ``values``, and another when it is not."""
    n = len(values)
    return [(_JEQ, 0, n + 3, number), (_LD_ABS, 0, 0, offset), *((_JEQ, n - at, 0, value) for at, value in enumerate(values)), other, found]


def build_filter(machine: str, guard: tuple[int, ...] = (), tasks: tuple[int, ...] = ()) -> list[tuple[int, int, int, int]]:
    """The program as (code, jump if true, jump if false, k). ``guard``: processes and groups that get no signals.
    ``tasks``: the threads of those processes. A signal to one of them is one to its process."""
    arch, sock, pair, refused = ARCHES[machine]
    deny = lambda errno: (_RET, 0, 0, _ERRNO | errno)       # noqa: E731
    out = [(_LD_ABS, 0, 0, _ARCH), (_JEQ, 1, 0, arch), deny(_EPERM), (_LD_ABS, 0, 0, _NR)]
    if machine == "x86_64":
        out += [(_JGE, 0, 1, X32_BIT), deny(_EPERM)]
    for number in refused:
        out += [(_JEQ, 0, 1, number), deny(_EPERM)]
    out += [(_JEQ, 0, 1, IO_URING_SETUP), deny(_ENOSYS)]
    allow = (_RET, 0, 0, _ALLOW)
    calls, prlimit, fcntl, ioctl = _SIGNALS[machine]
    targets = sorted({0xFFFFFFFF, *guard, *tasks, *(2**32 - pid for pid in guard)})       # everybody, one process or thread, its group
    if len(targets) > _MAX_TARGETS:
        raise OSError("the tool daemon has too many threads to keep signals away from")
    for number in calls:
        out += _by_argument(number, _ARG0, targets, deny(_EPERM), allow)
    out += _by_argument(prlimit, _ARG0, [0], allow, deny(_EPERM))                  # only its own limits
    out += _by_argument(fcntl, _ARG1, list(_OWNER_FCNTL), deny(_EPERM), allow)
    out += _by_argument(ioctl, _ARG1, list(_OWNER_IOCTL), deny(_EPERM), allow)
    out += _pairs(pair)
    out += [(_JEQ, 0, 3, sock), (_LD_ABS, 0, 0, _ARG0), (_JEQ, 1, 0, _AF_NETLINK), deny(_ENETUNREACH)]
    out.append((_RET, 0, 0, _ALLOW))
    return out


def _pairs(number: int) -> list[tuple[int, int, int, int]]:
    """A pair of unix sockets, of the kinds that stay connected to each other (stream and seqpacket)."""
    return [(_JEQ, 0, 8, number), (_LD_ABS, 0, 0, _ARG0), (_JEQ, 0, 4, 1), (_LD_ABS, 0, 0, _ARG1), (_AND, 0, 0, 0xF),
            (_JEQ, 2, 0, 1), (_JEQ, 1, 0, 5), (_RET, 0, 0, _ERRNO | _EPERM), (_RET, 0, 0, _ALLOW)]


def _signal(number: int, at: int, targets: list[int], signals: tuple[int, ...]) -> list[tuple[int, int, int, int]]:
    """Refuse a call that sends a signal to one of ``targets``, or one of ``signals`` to anybody. ``at``: where the signal is."""
    n, m = len(targets), len(signals)
    return [(_JEQ, 0, n + m + 4, number), (_LD_ABS, 0, 0, _ARG0), *((_JEQ, n + m + 1 - i, 0, one) for i, one in enumerate(targets)),
            (_LD_ABS, 0, 0, at), *((_JEQ, m - i, 0, one) for i, one in enumerate(signals)), (_RET, 0, 0, _ALLOW), (_RET, 0, 0, _ERRNO | _EPERM)]


def build_network_filter(machine: str, guard: tuple[int, ...] = (), tasks: tuple[int, ...] = (), scoped: bool = False) -> list[tuple[int, int, int, int]]:
    """For a command with network: TCP, UDP and netlink, and nothing that leads to another program of this machine.
    ``guard`` and ``tasks``: as above. ``scoped``: Landlock keeps its signals in."""
    arch, sock, pair, _ = ARCHES[machine]
    deny = lambda errno: (_RET, 0, 0, _ERRNO | errno)       # noqa: E731
    allow = (_RET, 0, 0, _ALLOW)
    out = [(_LD_ABS, 0, 0, _ARCH), (_JEQ, 1, 0, arch), deny(_EPERM), (_LD_ABS, 0, 0, _NR)]
    if machine == "x86_64":
        out += [(_JGE, 0, 1, X32_BIT), deny(_EPERM)]
    out += [(_JEQ, 0, 1, IO_URING_SETUP), deny(_ENOSYS)]
    calls, prlimit, fcntl, ioctl = _SIGNALS[machine]
    targets = sorted({0xFFFFFFFF, *guard, *tasks, *(2**32 - pid for pid in guard)})
    if len(targets) > _MAX_TARGETS:
        raise OSError("the tool daemon has too many threads to keep signals away from")
    for number, at in zip(calls, (_ARG1, _ARG1, _ARG2, _ARG1, _ARG2)):
        out += _signal(number, at, targets, () if scoped else (_USR1,))
    out += _by_argument(prlimit, _ARG0, [0], allow, deny(_EPERM))
    if not scoped:
        out += _by_argument(fcntl, _ARG1, list(_OWNER_FCNTL), deny(_EPERM), allow)
        out += _by_argument(ioctl, _ARG1, list(_OWNER_IOCTL), deny(_EPERM), allow)
        out += [(_JEQ, 0, 1, _PIDFD_SIGNAL), deny(_ENOSYS)]         # whom it is for cannot be seen here; what wants it does without
    for number, flags in _SENDS[machine]:
        out += [(_JEQ, 0, 4, number), (_LD_ABS, 0, 0, flags), (_JSET, 0, 1, _FAST_OPEN), deny(_EOPNOTSUPP), allow]
    out += _pairs(pair)
    out += [(_JEQ, 0, 9, sock), (_LD_ABS, 0, 0, _ARG0), (_JEQ, 5, 0, _AF_NETLINK), (_JEQ, 1, 0, _AF_INET), (_JEQ, 0, 4, _AF_INET6),
            (_LD_ABS, 0, 0, _ARG2), (_JGE, 0, 1, _OTHER_TCP), deny(_EPROTONOSUPPORT), allow, deny(_EACCES)]
    return [*out, allow]


class _Fprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _prctl(*args: int) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
    libc.prctl.restype = ctypes.c_int
    full = list(args) + [0] * (5 - len(args))
    return libc.prctl(*full)


def _sees_parent() -> bool:
    """Can this process look into the one that started it? Reading this link takes the permission that memory and
    open files need as well. (Listing ``fd`` does not: that is allowed to every process of the same user.)"""
    try:
        os.readlink("/proc/%d/exe" % os.getppid())
    except (PermissionError, FileNotFoundError):        # the latter with hidepid, as programd's service has it
        return False
    return True


def _readable(path: str, hide: list[str]):
    """Everything but ``hide``, in as few pieces as possible. Landlock can only allow, so a folder that has something
    hidden in it is allowed entry by entry. Links are left out: what they lead to is allowed, or not, where it is."""
    if path in hide:
        return
    if not any(h.startswith(path.rstrip("/") + "/") for h in hide):
        yield path
        return
    try:
        with os.scandir(path) as it:
            entries = [e.path for e in it if not e.is_symlink()]
    except OSError:                     # not for us to list: then nothing in it is allowed
        return
    for entry in entries:
        yield from _readable(entry, hide)


def rules_for(policy: dict) -> list[tuple[str, int]]:
    """What is allowed, as (path, rights)."""
    out = [(path, _READ_FILE) for path in _readable("/", policy["hide"])]
    out += [(path, _CHANGE) for path in policy["write"]]
    out += [(path, _WRITE_FILE | _TRUNCATE) for path in _DEVICES]
    if len(out) > _MAX_RULES:
        raise OSError("there are too many files in the home folder itself")
    return out


def ruleset(version: int) -> bytes:
    """What the domain is about: files, and from version 6 on also signals, which then stay in it."""
    return struct.pack("=QQQ", _HANDLED, 0, _SCOPE_SIGNAL) if version >= _LANDLOCK_SCOPES else struct.pack("=Q", _HANDLED)


def _call(what: str, number: int, *args) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    got = libc.syscall(ctypes.c_long(number), *args)
    if got < 0:
        raise OSError(ctypes.get_errno(), "other processes could not be shut off (%s)" % what)
    return got


def _landlock_version() -> int:
    return _call("version", _LANDLOCK_CREATE, None, ctypes.c_size_t(0), ctypes.c_uint(1))


def _contain(policy: dict, guard: tuple[int, ...] = ()) -> None:
    """Enter a Landlock domain: no looking into, or writing to, processes outside it, and files only as the policy
    says. Raises OSError."""
    if not _sees_parent():              # then the same answer afterwards would say nothing
        raise OSError("it cannot be checked whether other processes are shut off")
    version = _landlock_version()
    if version < _LANDLOCK_VERSION:
        raise OSError("other processes could not be shut off (the kernel is too old)")
    _enter(ruleset(version), rules_for(policy))
    # Asked here, because later the filter answers first.
    if version >= _LANDLOCK_SCOPES and any(_reached(pid) for pid in guard):
        raise OSError("signals still leave the domain")


def _enter(what: bytes, files: list[tuple[str, int]], ports: tuple[int, ...] = ()) -> None:
    """``what``: of the domain. ``ports``: the only ones that can still be connected to, when it is about TCP."""
    rules = _call("create", _LANDLOCK_CREATE, ctypes.create_string_buffer(what, len(what)), ctypes.c_size_t(len(what)), ctypes.c_uint(0))
    try:
        for path, rights in files:
            try:
                place = os.open(path, getattr(os, "O_PATH", 0x200000) | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError:             # gone, or not to be reached: then it is not allowed
                continue
            try:
                mode = os.fstat(place).st_mode
                if stat.S_ISLNK(mode):
                    continue
                if not stat.S_ISDIR(mode):
                    rights &= ~_CHANGE_FOLDER       # the kernel refuses these for a file
                rule = ctypes.create_string_buffer(struct.pack("=Qi", rights, place), 12)
                _call("rule", _LANDLOCK_ADD, ctypes.c_int(rules), ctypes.c_int(1), rule, ctypes.c_uint(0))
            finally:
                os.close(place)
        if ports:
            _allow_ports(rules, ports)
        _call("restrict", _LANDLOCK_RESTRICT, ctypes.c_int(rules), ctypes.c_uint(0))
    finally:
        os.close(rules)


def _allow_ports(rules: int, ports: tuple[int, ...]) -> None:
    """One rule each, and nearly all there are: Landlock knows no other way to leave one out. About a tenth of a second."""
    libc = ctypes.CDLL(None, use_errno=True)
    add = libc.syscall
    add.restype = ctypes.c_long
    rule = ctypes.create_string_buffer(16)
    fixed = (ctypes.c_long(_LANDLOCK_ADD), ctypes.c_int(rules), ctypes.c_int(2), rule, ctypes.c_uint(0))
    for port in ports:
        struct.pack_into("=QQ", rule, 0, _CONNECT_TCP, port)
        if add(*fixed) < 0:
            raise OSError(ctypes.get_errno(), "the ports could not be shut off")


# -- a command with network ------------------------------------------------------------------------------
def read_network_policy(text: str) -> dict:
    """ValueError when it is not what code.py sends."""
    policy = json.loads(text)
    if not isinstance(policy, dict) or set(policy) != {"hide", "ports"} or not isinstance(policy["hide"], list) or not isinstance(policy["ports"], list):
        raise ValueError("not a policy")
    if any(type(port) is not int or not 0 < port < 65536 for port in policy["ports"]):
        raise ValueError("not a port")
    for path in policy["hide"]:
        _check_path(path)
    return policy


def network_rules(policy: dict, version: int) -> tuple[bytes, list[tuple[str, int]], tuple[int, ...]]:
    """(what the domain is about, the files that can be read, the ports that can be connected to)"""
    rights = _READ_FILE | _REFER if version >= _LANDLOCK_MOVES else _READ_FILE
    files = [(path, rights) for path in _readable("/", policy["hide"])]
    if len(files) > _MAX_RULES:
        raise OSError("there are too many files next to those with secrets")
    shut = version >= _LANDLOCK_PORTS and bool(policy["ports"])
    ports = tuple(port for port in range(1, 65536) if port not in policy["ports"]) if shut else ()
    if version >= _LANDLOCK_SCOPES:
        return struct.pack("=QQQ", rights, _CONNECT_TCP if shut else 0, _SCOPE_SIGNAL), files, ports
    return struct.pack("=QQ", rights, _CONNECT_TCP) if shut else struct.pack("=Q", rights), files, ports


def install_network(policy: dict) -> None:
    """Keep this process, and all that it starts, from the secrets. Raises OSError when that did not work."""
    machine, version, daemon = _machine(), _landlock_version(), os.getppid()
    scoped, tasks = version >= _LANDLOCK_SCOPES, tuple(_tasks(daemon))
    filter_ = build_network_filter(machine, tuple({daemon, os.getpgid(daemon)}), tasks, scoped)
    if daemon == 1 or not _sees_parent():
        raise OSError("it cannot be checked whether other processes are shut off")
    _set_no_new_privs()
    _enter(*network_rules(policy, version))
    if scoped and _reached(daemon):         # asked here, because later the filter answers first
        raise OSError("signals still leave the domain")
    _set_filter(filter_)
    verify_network(policy, version, tuple(dict.fromkeys((daemon, *tasks))))


def verify_network(policy: dict, version: int, guard: tuple[int, ...] = ()) -> None:
    """Asked of the kernel, like ``verify``."""
    if _prctl(_PR_GET_NO_NEW_PRIVS) != 1:
        raise OSError("no_new_privs is not set")
    for family, kind, number in ((socket.AF_UNIX, socket.SOCK_STREAM, 0), (socket.AF_UNIX, socket.SOCK_DGRAM, 0), (socket.AF_UNIX, socket.SOCK_SEQPACKET, 0),
                                 (socket.AF_INET, socket.SOCK_STREAM, 262)):
        try:
            made = socket.socket(family, kind, number)
        except OSError as exc:
            if exc.errno != (_EACCES if number == 0 else _EPROTONOSUPPORT):
                raise OSError("the system call filter is not in effect") from None
            continue
        made.close()
        raise OSError("other programs of this machine can still be reached")
    _no_loose_pair()
    if _sees_parent():
        raise OSError("other processes are still open to it")
    if any(_reached(pid) for pid in guard) or (version < _LANDLOCK_SCOPES and _sends_usr1()):
        raise OSError("signals still reach other processes")
    _hidden(policy["hide"])
    for port in policy["ports"] if version >= _LANDLOCK_PORTS else ():
        with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as made:
            made.settimeout(2)
            try:
                made.connect(("127.0.0.1", port))
            except PermissionError:
                continue
            except OSError:
                pass
        raise OSError("the browser of this program can still be reached")


def _sends_usr1() -> bool:
    """Tried with this process itself, which ignores it meanwhile."""
    before = signal.signal(signal.SIGUSR1, signal.SIG_IGN)
    try:
        os.kill(os.getpid(), signal.SIGUSR1)
    except PermissionError:
        return False
    finally:
        signal.signal(signal.SIGUSR1, before)
    return True


def read_policy(text: str) -> dict:
    """ValueError when it is not what code.py sends."""
    policy = json.loads(text)
    if not isinstance(policy, dict) or set(policy) != {"home", "write", "hide"}:
        raise ValueError("not a policy")
    for path in (policy["home"], *policy["write"], *policy["hide"]):
        _check_path(path)
    return policy


def _check_path(path: object) -> None:
    if not isinstance(path, str) or os.path.normpath(path) != path or not path.startswith("/") or path.startswith("//") or path == "/":
        raise ValueError("not a path: %r" % (path,))


def _machine() -> str:
    machine = platform.machine()
    if not sys.platform.startswith("linux") or machine not in ARCHES or sys.byteorder != "little":
        raise OSError("commands cannot be cut off from the network on this system (%s, %s)" % (sys.platform, machine))
    return machine


def _tasks(pid: int) -> list[int]:
    """The threads of a process. programd starts all that it will ever have before the first command (code.py)."""
    return [int(name) for name in os.listdir("/proc/%d/task" % pid)]


def _reached(pid: int) -> bool:
    """Do signals get to this process or thread? Nothing is sent: 0 only asks."""
    try:
        os.kill(pid, 0)
    except PermissionError:
        pass
    else:
        return True
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    tkill = _SIGNALS[_machine()][0][1]
    return libc.syscall(ctypes.c_long(tkill), ctypes.c_int(pid), ctypes.c_int(0)) == 0 or ctypes.get_errno() != _EPERM


def _set_no_new_privs() -> None:
    if _prctl(_PR_SET_NO_NEW_PRIVS, 1) != 0:
        raise OSError(ctypes.get_errno(), "no_new_privs could not be set")


def _set_filter(steps: list[tuple[int, int, int, int]]) -> None:
    program = b"".join(struct.pack("=HBBI", *step) for step in steps)
    buffer = ctypes.create_string_buffer(program, len(program))
    fprog = _Fprog(len(program) // 8, ctypes.cast(buffer, ctypes.c_void_p))
    if _prctl(_PR_SET_SECCOMP, _MODE_FILTER, ctypes.addressof(fprog)) != 0:
        raise OSError(ctypes.get_errno(), "the system call filter could not be set")


def install(policy: dict, guard: tuple[int, ...] = ()) -> None:
    """Cut this process off. Raises OSError when that did not work."""
    groups = {os.getpgid(pid) for pid in guard}
    tasks = tuple(sorted({task for pid in guard for task in _tasks(pid)}))
    steps = build_filter(_machine(), tuple({*guard, *groups}), tasks)
    _set_no_new_privs()
    everyone = tuple(dict.fromkeys((*guard, *tasks)))
    _contain(policy, everyone)
    _set_filter(steps)
    verify(policy, everyone)


def verify(policy: dict, guard: tuple[int, ...] = ()) -> None:
    """Does the filter do what it is there for? Asked of the kernel, not of the code above."""
    if _prctl(_PR_GET_NO_NEW_PRIVS) != 1:
        raise OSError("no_new_privs is not set")
    for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            try:
                made = socket.socket(family, kind)
            except OSError as exc:
                if exc.errno != _ENETUNREACH:
                    raise OSError("the system call filter is not in effect") from None
                continue
            made.close()
            raise OSError("a socket could still be made")
    _no_loose_pair()
    if any(_reached(pid) for pid in guard):
        raise OSError("signals still reach the processes that watch over it")
    if _sees_parent():
        raise OSError("other processes are still open to it")
    for folder in ("/dev/shm", policy["home"]):
        if folder in policy["write"]:
            continue
        path = os.path.join(folder, ".cybertron-check-%d" % os.getpid())
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except OSError:
            continue
        os.unlink(path)
        raise OSError("files in %s can still be changed" % ("the home folder" if folder == policy["home"] else folder))
    _hidden(policy["hide"])


def _no_loose_pair() -> None:
    try:
        for end in socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM):
            end.close()
    except PermissionError:
        return
    raise OSError("a pair of datagram sockets could still be made")


def _hidden(paths: list[str]) -> None:
    for path in paths:
        if os.path.isfile(path):
            try:
                os.close(os.open(path, os.O_RDONLY | os.O_NONBLOCK))
            except OSError:
                continue
            raise OSError("files with passwords and keys can still be read")


# -- the process that stays ----------------------------------------------------------------------------
def _children() -> list[int]:
    with open("/proc/self/task/%d/children" % os.getpid(), encoding="ascii") as fh:
        return [int(pid) for pid in fh.read().split()]


def supervise(start) -> int:
    """Run ``start`` in a child, and end everything that it leaves behind. Returns the exit code. Raises OSError when
    nothing was started."""
    me, parent = os.getpid(), os.getppid()
    if _prctl(_PR_SET_CHILD_SUBREAPER, 1) != 0 or _prctl(_PR_SET_PDEATHSIG, signal.SIGTERM) != 0:
        raise OSError("what a command leaves behind could not be kept together")
    _children()                         # can they be listed here at all?
    if os.getppid() != parent:          # it ended before the signal for that was set
        raise OSError("the tool daemon has ended")
    watched = {signal.SIGCHLD, signal.SIGTERM, signal.SIGINT, signal.SIGHUP}
    signal.signal(signal.SIGCHLD, lambda *_: None)      # without a handler some systems do not keep it for sigwait()
    before = signal.pthread_sigmask(signal.SIG_BLOCK, watched)
    pid = os.fork()
    if pid == 0:
        code = FAILED
        try:
            os.setsid()                 # "kill 0" then does not mean this process
            signal.signal(signal.SIGPIPE, signal.SIG_DFL)       # Python ignores it, and the command would inherit that
            signal.pthread_sigmask(signal.SIG_SETMASK, before)
            code = start((me, parent))
        finally:
            with contextlib.suppress(Exception):
                sys.stdout.flush()
                sys.stderr.flush()
            os._exit(code)
    try:
        return _wait(pid, watched)
    except BaseException:
        os.kill(me, signal.SIGKILL)
        raise


def _wait(pid: int, watched: set) -> int:
    status: int | None = None

    def reap() -> bool:
        """Is there anything left?"""
        nonlocal status
        while True:
            try:
                ended, how = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return False
            if ended == 0:
                return True
            if ended == pid:
                status = how
    while status is None:
        if signal.sigwait(watched) != signal.SIGCHLD:           # it is to stop
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(pid, signal.SIGTERM)
            end = time.monotonic() + _GRACE_S
            while reap() and status is None and time.monotonic() < end:
                time.sleep(0.01)
            break
        reap()
    while reap():                       # what a killed one had started comes to this process, until there is none
        for child in _children():
            with contextlib.suppress(ProcessLookupError):
                os.kill(child, signal.SIGKILL)
        time.sleep(0.002)
    code = os.waitstatus_to_exitcode(status) if status is not None else FAILED
    return code if code >= 0 else 128 - code


def _start(policy: dict, command: list[str], guard: tuple[int, ...]) -> int:
    """In the child: cut it off, and become the command. Without one: only say that it worked."""
    try:
        install(policy, guard)
        if not command:
            print(CHECK_OK)
            return 0
        os.execv(command[0], command)
    except Exception as exc:                        # noqa: BLE001 - whatever it is, the command must not run
        print("Not started: %s" % exc, file=sys.stderr)
    return FAILED


def _with_network(report: str, argv: list[str]) -> int:
    """Become the command, or do not run it, and then say so in ``report``."""
    try:
        if len(argv) < 3 or argv[1] != "--":
            raise ValueError("usage: offline.py %sFILE POLICY -- COMMAND [ARG...]" % NETWORK)
        install_network(read_network_policy(argv[0]))
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)       # Python ignores it, and the command would inherit that
        os.execv(argv[2], argv[2:])
    except Exception as exc:                        # noqa: BLE001 - whatever it is, the command must not run
        print("Not started: %s" % exc, file=sys.stderr)
        with contextlib.suppress(OSError):
            os.close(os.open(report, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    return FAILED


def main(argv: list[str]) -> int:
    if argv and argv[0].startswith(NETWORK):
        return _with_network(argv[0][len(NETWORK):], argv[1:])
    marker = argv[0][len(MARK):] if argv and argv[0].startswith(MARK) else None
    code = _main(argv if marker is None else argv[1:])
    if marker:                          # only here: whoever ends this process earlier leaves the file behind
        try:
            os.unlink(marker)
        except OSError as exc:
            print("The mark of this command could not be removed: %s" % exc, file=sys.stderr)
    return code


def _main(argv: list[str]) -> int:
    check = argv[1:] == ["--check"]
    if not check and (len(argv) < 3 or argv[1] != "--"):
        print("usage: offline.py POLICY --check | POLICY -- COMMAND [ARG...]", file=sys.stderr)
        return FAILED
    try:
        policy = read_policy(argv[0])
        _machine()
        return supervise(lambda guard: _start(policy, [] if check else argv[2:], guard))
    except Exception as exc:                        # noqa: BLE001 - whatever it is, the command must not run
        print("Not started: %s" % exc, file=sys.stderr)
    return FAILED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

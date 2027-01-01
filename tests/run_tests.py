#!/usr/bin/env python3
#
#  RNtrack regression tests for message attributes and ^AFLAGS handling
#  in JAM, Squish, *.MSG message bases and packets.
#
#  Usage: run_tests.py --rntrack <rntrack executable> --msgtool <msgtool>
#                      [-k <substring>] [-v]
#
#  Every test creates message bases in a fresh temporary directory, runs
#  RNtrack with a generated configuration and checks the resulting message
#  headers. JAM headers are parsed directly from the .jhr file, Squish
#  messages are read with msgtool (Squish stores XMSG attributes as is),
#  *.MSG files and packets are parsed directly.
#

import argparse
import glob
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

# XMSG attributes (smapi msgapi.h)
MSGPRIVATE = 0x0001
MSGCRASH = 0x0002
MSGSENT = 0x0008
MSGKILL = 0x0080
MSGLOCAL = 0x0100
MSGHOLD = 0x0200
MSGXX2 = 0x0400
MSGIMM = 0x00040000
MSGLOCKED = 0x40000000

# JAM attributes (jam.txt)
JMSG_LOCAL = 0x00000001
JMSG_PRIVATE = 0x00000004
JMSG_SENT = 0x00000010
JMSG_KILLSENT = 0x00000020
JMSG_HOLD = 0x00000080
JMSG_CRASH = 0x00000100
JMSG_IMMEDIATE = 0x00000200
JMSG_DIRECT = 0x00000400
JMSG_TYPENET = 0x02000000
JMSG_LOCKED = 0x40000000
JMSG_DELETED = 0x80000000

JAMSFLD_FLAGS = 2003

# *.MSG and packed message attributes (FTS-0001)
H_SENT = 0x0008
H_LOCAL = 0x0100
H_NOTUSED = 0x0400

ARGS = None


class TestFailure(Exception):
    pass


def check(cond, what):
    if not cond:
        raise TestFailure(what)


class Skip(Exception):
    """The test is not applicable to this build of RNtrack."""


# --------------------------------------------------------------------------
# Running RNtrack
# --------------------------------------------------------------------------

def is_win():
    """The tested executable is a Windows one; it is run with $WINE."""
    return ARGS.rntrack.lower().endswith(".exe")


def unix_only(why):
    if is_win():
        raise Skip(why)


def long_path(base, *names):
    """Extend `base` up to the longest directory which a Windows build can
    use (MAX_PATH is 260 characters with the names of files)."""
    return os.path.join(base, "l" * (190 - len(base)), *names)


def win_subjects(top, old, new):
    """Replace path delimiters in the subjects of file attaches."""
    for root, _, names in os.walk(top):
        for n in names:
            if not n.lower().endswith(".msg"):
                continue
            path = os.path.join(root, n)
            with open(path, "r+b") as f:
                hdr = f.read(190)
                if len(hdr) < 190 or not hdr[186] & 0x10:
                    continue
                f.seek(72)
                f.write(hdr[72:144].replace(old, new))


def win_text_files(top, old, new):
    """The same in ?LO and The Brake! .list files."""
    for root, _, names in os.walk(top):
        for n in names:
            if re.search(r"\.([a-z]lo|list)$", n.lower()):
                path = os.path.join(root, n)
                with open(path, "rb") as f:
                    data = f.read()
                if old in data:
                    with open(path, "r+b") as f:
                        f.write(data.replace(old, new))


def win_before():
    """Tests use '/' in paths, Windows builds of RNtrack need '\\'."""
    for name in os.listdir("."):
        if name.endswith((".cfg", ".inc")):
            with open(name, encoding="latin-1", newline="") as f:
                cfg = f.read()
            # except options of programs (cmd /c)
            cfg = re.sub(r'"[^"\n]*"',
                         lambda m: re.sub(r"(?<! )/|/(?!\w )", r"\\", m.group(0)),
                         cfg)
            with open(name, "w", encoding="latin-1", newline="") as f:
                f.write(cfg)
    win_subjects(".", b"/", b"\\")
    win_text_files(".", b"/", b"\\")


def win_after():
    """Convert the results back. Names of files written by a Windows build
    have upper case extensions (.MSG, .PKT, .PNT): the file system does not
    distinguish the case there."""
    for root, dirs, names in os.walk(".", topdown=False):
        for n in names + dirs:
            low = re.sub(r"\.(MSG|PKT|PNT)$", lambda m: m.group(0).lower(), n)
            if low != n:
                os.rename(os.path.join(root, n), os.path.join(root, low))
    win_subjects(".", b"\\", b"/")
    win_text_files(".", b"\\", b"/")
    win_text_files(".", b".PKT", b".pkt")
    if os.path.exists("rntrack.log"):
        with open("rntrack.log", "rb") as f:
            log = f.read()
        log = log.replace(b"\r\n", b"\n").replace(b"\\", b"/")
        with open("rntrack.log", "wb") as f:
            f.write(re.sub(rb"\.(MSG|PKT|PNT)\b",
                           lambda m: m.group(0).lower(), log))


def launch(**kw):
    """Run RNtrack with rntrack.cfg in the current directory."""
    cmd = [ARGS.rntrack, "-c", "rntrack.cfg"]
    # smapi leaks memory when reading JAM; that is not what is tested here
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")
    win = is_win()
    if win:
        cmd = os.environ.get("WINE", "wine").split() + cmd
        win_before()
    res = subprocess.run(cmd, env=env, capture_output=True, text=True,
                         errors="replace", timeout=60, **kw)
    if win:
        win_after()
    return res


# --------------------------------------------------------------------------
# Message base helpers
# --------------------------------------------------------------------------

def msgtool(*args):
    res = subprocess.run([ARGS.msgtool] + list(args), capture_output=True,
                         text=True)
    if res.returncode != 0:
        raise RuntimeError("msgtool %s failed: %s" % (args, res.stderr))
    return res.stdout


def create(btype, base, attr, subj, *kludges):
    """Create a netmail message 2:5030/1997.2 -> 2:5030/1997.2 using smapi.
    btype is 'jam' or 'squish', attr are XMSG attributes."""
    os.makedirs(os.path.dirname(base), exist_ok=True)
    msgtool("create", btype, base, "0x%x" % attr, subj, *kludges)


def squish_read(base):
    """Return a list of Squish messages: {'attr', 'subj', 'ctrl'}."""
    msgs = []
    for line in msgtool("dump", "squish", base).splitlines():
        num, rest = line.split(" ", 1)
        attr, rest = rest.split(" ", 1)
        subj, ctrl = rest.split(" ctrl=", 1)
        msgs.append({"attr": int(attr[len("attr="):], 16),
                     "subj": subj[len("subj="):],
                     "ctrl": ctrl.split("|") if ctrl else []})
    return msgs


def jam_read(base):
    """Parse a JAM base directly. Returns a list of active messages:
    {'attr', 'attr2', 'subj', 'flags', 'ctrl'} where 'flags' is the FLAGS
    subfield (or None) and 'ctrl' is the list of all FTSKLUDGE subfields."""
    with open(base + ".jhr", "rb") as f:
        hdr = f.read()
    with open(base + ".jdx", "rb") as f:
        idx = f.read()
    check(hdr[:4] == b"JAM\0", "JAM header signature")
    msgs = []
    for pos in range(0, len(idx), 8):
        _, off = struct.unpack_from("<II", idx, pos)
        if off == 0xFFFFFFFF:
            continue
        check(hdr[off:off + 4] == b"JAM\0", "JAM message header signature")
        (sublen,) = struct.unpack_from("<I", hdr, off + 8)
        attr, attr2 = struct.unpack_from("<II", hdr, off + 52)
        if attr & JMSG_DELETED:
            continue
        msg = {"attr": attr, "attr2": attr2, "flags": None, "subj": None,
               "ctrl": []}
        p = off + 76
        while p < off + 76 + sublen:
            loid, _, dlen = struct.unpack_from("<HHI", hdr, p)
            data = hdr[p + 8:p + 8 + dlen].decode("latin-1")
            if loid == JAMSFLD_FLAGS:
                check(msg["flags"] is None, "only one FLAGS subfield")
                msg["flags"] = data
            elif loid == 6:
                msg["subj"] = data
            elif loid == 2000:
                msg["ctrl"].append(data)
            p += 8 + dlen
        msgs.append(msg)
    return msgs


def msg_create(directory, num, attr, subj, *kludges):
    """Create <directory>/<num>.msg (FTS-0001 stored message)."""
    os.makedirs(directory, exist_ok=True)

    def fix(s, n):
        return s.encode("latin-1")[:n - 1].ljust(n, b"\0")

    hdr = (fix("Tester", 36) + fix("Tester", 36) + fix(subj, 72) +
           fix("05 Jan 24  20:01:00", 20) +
           struct.pack("<HHHHHH", 0, 1997, 1997, 0, 5030, 5030) +
           b"\0" * 8 + struct.pack("<HHH", 0, attr, 0))
    body = ("\x01INTL 2:5030/1997 2:5030/1997\r\x01FMPT 2\r\x01TOPT 2\r"
            "\x01MSGID: 2:5030/1997.2 12345678\r")
    for k in kludges:
        body += "\x01" + k + "\r"
    body += "Test message body.\r"
    with open(os.path.join(directory, "%d.msg" % num), "wb") as f:
        f.write(hdr + body.encode("latin-1") + b"\0")


def split_body(text):
    kludges = []
    for line in text.replace("\n", "\r").split("\r"):
        if line.startswith("\x01"):
            kludges.append(line[1:])
    return kludges


def msg_read(path):
    """Return {'attr', 'subj', 'ctrl'} of a *.MSG file."""
    with open(path, "rb") as f:
        data = f.read()
    (attr,) = struct.unpack_from("<H", data, 186)
    subj = data[72:144].split(b"\0")[0].decode("latin-1")
    body = data[190:].split(b"\0")[0].decode("latin-1")
    return {"attr": attr, "subj": subj, "ctrl": split_body(body)}


def pkt_read_dir(directory):
    """Return a list of messages {'attr', 'subj', 'ctrl'} from all packets
    (*.?ut and *.pkt) found in the directory tree."""
    msgs = []
    files = []
    for root, _, names in os.walk(directory):
        for n in names:
            if n.lower().endswith("ut") or n.lower().endswith(".pkt"):
                files.append(os.path.join(root, n))
    for path in sorted(files):
        with open(path, "rb") as f:
            data = f.read()
        p = 58
        while p + 2 <= len(data):
            (mtype,) = struct.unpack_from("<H", data, p)
            if mtype != 2:
                break
            attr = struct.unpack_from("<H", data, p + 10)[0]
            p += 14 + 20
            fields = []
            for _ in range(4):
                e = data.index(b"\0", p)
                fields.append(data[p:e].decode("latin-1"))
                p = e + 1
            msgs.append({"attr": attr, "subj": fields[2],
                         "ctrl": split_body(fields[3])})
    return msgs


def flags_of(ctrl):
    """Return the ^AFLAGS value from a kludge list, or None."""
    found = [k[len("FLAGS "):] for k in ctrl if k.startswith("FLAGS ")]
    check(len(found) <= 1, "only one ^AFLAGS kludge, got %s" % found)
    return found[0] if found else None


def by_subj(msgs, subj):
    found = [m for m in msgs if m["subj"] == subj]
    check(len(found) == 1, "exactly one message '%s', got %d" %
          (subj, len(found)))
    return found[0]


# --------------------------------------------------------------------------
# RNtrack runner
# --------------------------------------------------------------------------

CONFIG_HEAD = """Address: 2:5030/1997
SysopName: "Tester"
LogFile: "rntrack.log"
LogLevel: 2
Outbound: "out"
CreateMissingBase
"""


def run_rntrack(workdir, scandirs):
    for d in ("out", "jam", "sq"):
        os.makedirs(os.path.join(workdir, d), exist_ok=True)
    with open(os.path.join(workdir, "rntrack.cfg"), "w") as f:
        f.write(CONFIG_HEAD + scandirs)
    cwd = os.getcwd()
    os.chdir(workdir)
    try:
        res = launch()
    finally:
        os.chdir(cwd)
    with open(os.path.join(workdir, "rntrack.log"), errors="replace") as f:
        log = f.read()
    if ARGS.verbose:
        print(log)
    check(res.returncode == 0, "rntrack exit code %d\n%s" %
          (res.returncode, log))
    check("rror" not in log, "no errors in log\n%s" % log)
    return log


# --------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------

TESTS = []


def test(func):
    TESTS.append(func)
    return func


# ---- JAM -----------------------------------------------------------------

@test
def jam_rewrite_sent_does_not_set_direct(w):
    """JAM: Rewrite +s on a message read after one with native Direct must
    not set Direct (bug report, v2.0.55 regression)."""
    create("jam", "jam/net", MSGLOCAL | MSGXX2, "one")
    create("jam", "jam/net", MSGLOCAL, "two")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * "two" -s\n'
                   'Action: Rewrite * * * * * +s\n')
    msgs = jam_read("jam/net")
    two = by_subj(msgs, "two")
    check(two["attr"] == JMSG_LOCAL | JMSG_SENT | JMSG_TYPENET,
          "'two' attributes are Local Sent TypeNet, got 0x%08x" % two["attr"])
    check(two["flags"] is None, "'two' has no FLAGS, got %r" % two["flags"])
    one = by_subj(msgs, "one")
    check(one["attr"] & JMSG_DIRECT, "'one' keeps native Direct")


@test
def jam_rewrite_sent_single_message(w):
    """JAM: the literal bug report scenario on a single message."""
    create("jam", "jam/net", MSGLOCAL, "one")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * 2:5030/1997.2 "Tester" 2:5030/1997.2 * -s\n'
                   'Action: Rewrite * * * * * +s\n')
    m = jam_read("jam/net")[0]
    check(m["attr"] == JMSG_LOCAL | JMSG_SENT | JMSG_TYPENET,
          "attributes are Local Sent TypeNet, got 0x%08x" % m["attr"])
    check(m["flags"] is None, "no FLAGS, got %r" % m["flags"])


@test
def jam_rewrite_set_direct_is_native(w):
    """JAM: Rewrite +d sets the native Direct attribute, not ^AFLAGS DIR."""
    create("jam", "jam/net", MSGLOCAL, "one")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * -d\n'
                   'Action: Rewrite * * * * * +d\n')
    m = jam_read("jam/net")[0]
    check(m["attr"] & JMSG_DIRECT, "native Direct is set, attr 0x%08x" %
          m["attr"])
    check(m["flags"] is None, "no FLAGS, got %r" % m["flags"])


@test
def jam_native_direct_matches_mask(w):
    """JAM: a message with native Direct matches the +d mask."""
    create("jam", "jam/net", MSGLOCAL | MSGXX2, "one")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * +d-s\n'
                   'Action: Rewrite * * * * * +s\n')
    m = jam_read("jam/net")[0]
    check(m["attr"] & JMSG_SENT, "mask +d matched (Sent set), attr 0x%08x" %
          m["attr"])
    check(m["attr"] & JMSG_DIRECT, "native Direct is kept")
    check(m["flags"] is None, "no FLAGS, got %r" % m["flags"])


@test
def jam_rewrite_clear_native_direct(w):
    """JAM: Rewrite -d clears the native Direct attribute."""
    create("jam", "jam/net", MSGLOCAL | MSGXX2, "one")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * +d\n'
                   'Action: Rewrite * * * * * -d\n')
    m = jam_read("jam/net")[0]
    check(not m["attr"] & JMSG_DIRECT, "native Direct is cleared, attr "
          "0x%08x" % m["attr"])
    check(m["flags"] is None, "no FLAGS, got %r" % m["flags"])


@test
def jam_legacy_flags_dir_migrated(w):
    """JAM: ^AFLAGS DIR written by old RNtrack versions becomes native
    Direct when the message is rewritten."""
    create("jam", "jam/net", MSGLOCAL, "one", "FLAGS DIR")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * +d-s\n'
                   'Action: Rewrite * * * * * +s\n')
    m = jam_read("jam/net")[0]
    check(m["attr"] & JMSG_SENT, "mask +d matched (Sent set)")
    check(m["attr"] & JMSG_DIRECT, "native Direct is set, attr 0x%08x" %
          m["attr"])
    check(m["flags"] is None, "FLAGS DIR is removed, got %r" % m["flags"])


@test
def jam_clear_direct_both_native_and_legacy(w):
    """JAM: Rewrite -d clears both native Direct and ^AFLAGS DIR (reverse
    rule from the bug report)."""
    create("jam", "jam/net", MSGLOCAL | MSGXX2, "one", "FLAGS DIR")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * +d\n'
                   'Action: Rewrite * * * * * -d\n')
    m = jam_read("jam/net")[0]
    check(not m["attr"] & JMSG_DIRECT, "native Direct is cleared, attr "
          "0x%08x" % m["attr"])
    check(m["flags"] is None, "no FLAGS, got %r" % m["flags"])


@test
def jam_rewrite_set_immediate_is_native(w):
    """JAM: Rewrite +m sets the native Immediate attribute."""
    create("jam", "jam/net", MSGLOCAL, "one")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * -m\n'
                   'Action: Rewrite * * * * * +m\n')
    m = jam_read("jam/net")[0]
    check(m["attr"] & JMSG_IMMEDIATE, "native Immediate is set, attr "
          "0x%08x" % m["attr"])
    check(m["flags"] is None, "no FLAGS, got %r" % m["flags"])


@test
def jam_native_immediate_kept_and_matched(w):
    """JAM: native Immediate matches the +m mask and survives Rewrite."""
    create("jam", "jam/net", MSGLOCAL | MSGIMM, "one")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * +m-s\n'
                   'Action: Rewrite * * * * * +s\n')
    m = jam_read("jam/net")[0]
    check(m["attr"] & JMSG_SENT, "mask +m matched (Sent set), attr 0x%08x" %
          m["attr"])
    check(m["attr"] & JMSG_IMMEDIATE, "native Immediate is kept")
    check(m["flags"] is None, "no FLAGS, got %r" % m["flags"])


@test
def jam_rewrite_clear_immediate(w):
    """JAM: Rewrite -m clears native Immediate and ^AFLAGS IMM."""
    create("jam", "jam/net", MSGLOCAL | MSGIMM, "one", "FLAGS IMM")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * +m\n'
                   'Action: Rewrite * * * * * -m\n')
    m = jam_read("jam/net")[0]
    check(not m["attr"] & JMSG_IMMEDIATE, "native Immediate is cleared, "
          "attr 0x%08x" % m["attr"])
    check(m["flags"] is None, "no FLAGS, got %r" % m["flags"])


@test
def jam_rewrite_set_locked_is_native(w):
    """JAM: Rewrite +L sets native Locked without ^AFLAGS LOK."""
    create("jam", "jam/net", MSGLOCAL, "one")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * -L\n'
                   'Action: Rewrite * * * * * +L\n')
    m = jam_read("jam/net")[0]
    check(m["attr"] & JMSG_LOCKED, "native Locked is set, attr 0x%08x" %
          m["attr"])
    check(m["flags"] is None, "no FLAGS, got %r" % m["flags"])


@test
def jam_native_locked_matches_mask(w):
    """JAM: native Locked matches the +L mask (reading worked before)."""
    create("jam", "jam/net", MSGLOCAL | MSGLOCKED, "one")
    create("jam", "jam/net", MSGLOCAL, "two")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * +L\n'
                   'Action: Copy "@jam/locked"\n')
    msgs = jam_read("jam/locked")
    check(len(msgs) == 1 and msgs[0]["subj"] == "one",
          "only 'one' is copied")
    check(msgs[0]["attr"] & JMSG_LOCKED, "copy has native Locked")
    check(msgs[0]["flags"] is None, "no FLAGS, got %r" % msgs[0]["flags"])


@test
def jam_non_native_flags_stay_in_flags(w):
    """JAM: flags which smapi cannot store natively (CFM TFS KFS A/S) stay
    in the FLAGS subfield; DIR and IMM go to the header."""
    create("jam", "jam/net", MSGLOCAL, "one")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * -s\n'
                   'Action: Rewrite * * * * * +d+m+n+t+j+S\n')
    m = jam_read("jam/net")[0]
    check(m["attr"] & JMSG_DIRECT, "native Direct is set")
    check(m["attr"] & JMSG_IMMEDIATE, "native Immediate is set")
    check(m["flags"] == "CFM TFS KFS A/S",
          "FLAGS is 'CFM TFS KFS A/S', got %r" % m["flags"])


@test
def jam_other_attributes_preserved(w):
    """JAM: other native attributes survive Rewrite unchanged."""
    attr = MSGLOCAL | MSGPRIVATE | MSGCRASH | MSGHOLD | MSGKILL
    create("jam", "jam/net", attr, "one")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * -s\n'
                   'Action: Rewrite * * * * * +s\n')
    m = jam_read("jam/net")[0]
    want = (JMSG_LOCAL | JMSG_PRIVATE | JMSG_CRASH | JMSG_HOLD |
            JMSG_KILLSENT | JMSG_SENT | JMSG_TYPENET)
    check(m["attr"] == want, "attributes 0x%08x, got 0x%08x" %
          (want, m["attr"]))
    check(m["flags"] is None, "no FLAGS, got %r" % m["flags"])


@test
def jam_unrelated_kludges_preserved(w):
    """JAM: other kludges are kept when FLAGS is rewritten."""
    create("jam", "jam/net", MSGLOCAL, "one", "FLAGS DIR TFS", "PID: test")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * -s\n'
                   'Action: Rewrite * * * * * +s\n')
    m = jam_read("jam/net")[0]
    check(m["attr"] & JMSG_DIRECT, "native Direct is set")
    check(m["flags"] == "TFS", "FLAGS is 'TFS', got %r" % m["flags"])


# ---- Squish --------------------------------------------------------------

@test
def squish_rewrite_sent_does_not_set_xx2(w):
    """Squish: Rewrite +s on a message read after one with bit 0x0400 must
    not set that bit (v2.0.55 regression)."""
    create("squish", "sq/net", MSGLOCAL | MSGXX2, "one")
    create("squish", "sq/net", MSGLOCAL, "two")
    run_rntrack(w, 'ScanDir: "$sq/net"\n'
                   'Mask: * * * * "two" -s\n'
                   'Action: Rewrite * * * * * +s\n')
    msgs = squish_read("sq/net")
    two = by_subj(msgs, "two")
    check(not two["attr"] & MSGXX2, "'two' has no bit 0x0400, attr 0x%08x" %
          two["attr"])
    check(flags_of(two["ctrl"]) is None, "'two' has no ^AFLAGS")


@test
def squish_xx2_preserved_and_not_direct(w):
    """Squish: bit 0x0400 (reserved, not Direct in Squish) is preserved on
    Rewrite and is not treated as Direct."""
    create("squish", "sq/net", MSGLOCAL | MSGXX2, "one")
    run_rntrack(w, 'ScanDir: "$sq/net"\n'
                   'Mask: * * * * * -d-s\n'
                   'Action: Rewrite * * * * * +s\n')
    m = squish_read("sq/net")[0]
    check(m["attr"] & MSGSENT, "mask -d matched (Sent set), attr 0x%08x" %
          m["attr"])
    check(m["attr"] & MSGXX2, "bit 0x0400 is preserved")
    check(flags_of(m["ctrl"]) is None, "no ^AFLAGS, got %r" %
          flags_of(m["ctrl"]))


@test
def squish_direct_uses_flags(w):
    """Squish: Direct has no native attribute, ^AFLAGS DIR is used."""
    create("squish", "sq/net", MSGLOCAL, "one")
    run_rntrack(w, 'ScanDir: "$sq/net"\n'
                   'Mask: * * * * * -d\n'
                   'Action: Rewrite * * * * * +d\n')
    m = squish_read("sq/net")[0]
    check(not m["attr"] & MSGXX2, "no bit 0x0400, attr 0x%08x" % m["attr"])
    check(flags_of(m["ctrl"]) == "DIR", "^AFLAGS DIR, got %r" %
          flags_of(m["ctrl"]))


@test
def squish_immediate_uses_flags(w):
    """Squish: Immediate has no native attribute (MSGIMM is for JAM only),
    ^AFLAGS IMM is used."""
    create("squish", "sq/net", MSGLOCAL, "one")
    run_rntrack(w, 'ScanDir: "$sq/net"\n'
                   'Mask: * * * * * -m\n'
                   'Action: Rewrite * * * * * +m\n')
    m = squish_read("sq/net")[0]
    check(not m["attr"] & MSGIMM, "no MSGIMM, attr 0x%08x" % m["attr"])
    check(flags_of(m["ctrl"]) == "IMM", "^AFLAGS IMM, got %r" %
          flags_of(m["ctrl"]))


@test
def squish_rewrite_set_locked_is_native(w):
    """Squish: Rewrite +L sets native Locked (0x40000000) without
    ^AFLAGS LOK."""
    create("squish", "sq/net", MSGLOCAL, "one")
    run_rntrack(w, 'ScanDir: "$sq/net"\n'
                   'Mask: * * * * * -L\n'
                   'Action: Rewrite * * * * * +L\n')
    m = squish_read("sq/net")[0]
    check(m["attr"] & MSGLOCKED, "native Locked is set, attr 0x%08x" %
          m["attr"])
    check(flags_of(m["ctrl"]) is None, "no ^AFLAGS, got %r" %
          flags_of(m["ctrl"]))


# ---- *.MSG ---------------------------------------------------------------

@test
def msg_rewrite_sent_does_not_set_notused(w):
    """*.MSG: Rewrite +s on a message read after one with bit 0x0400 must
    not set that bit (v2.0.55 regression)."""
    msg_create("netmail", 1, H_LOCAL | H_NOTUSED, "one")
    msg_create("netmail", 2, H_LOCAL, "two")
    run_rntrack(w, 'ScanDir: "netmail"\n'
                   'Mask: * * * * "two" -s\n'
                   'Action: Rewrite * * * * * +s\n')
    two = msg_read("netmail/2.msg")
    check(two["attr"] == H_LOCAL | H_SENT, "'two' attributes are Local Sent, "
          "got 0x%04x" % two["attr"])
    one = msg_read("netmail/1.msg")
    check(one["attr"] == H_LOCAL | H_NOTUSED, "'one' is unchanged")


@test
def msg_notused_preserved(w):
    """*.MSG: bit 0x0400 is preserved on Rewrite (the intent of v2.0.55)."""
    msg_create("netmail", 1, H_LOCAL | H_NOTUSED, "one")
    run_rntrack(w, 'ScanDir: "netmail"\n'
                   'Mask: * * * * * -s\n'
                   'Action: Rewrite * * * * * +s\n')
    m = msg_read("netmail/1.msg")
    check(m["attr"] == H_LOCAL | H_NOTUSED | H_SENT,
          "attributes Local Sent 0x0400, got 0x%04x" % m["attr"])
    check(flags_of(m["ctrl"]) is None, "no ^AFLAGS")


@test
def msg_direct_and_locked_use_flags(w):
    """*.MSG: Direct and Locked have no native attributes, ^AFLAGS is used."""
    msg_create("netmail", 1, H_LOCAL, "one")
    run_rntrack(w, 'ScanDir: "netmail"\n'
                   'Mask: * * * * * -d\n'
                   'Action: Rewrite * * * * * +d+m+L\n')
    m = msg_read("netmail/1.msg")
    check(m["attr"] == H_LOCAL, "attributes are Local, got 0x%04x" %
          m["attr"])
    check(flags_of(m["ctrl"]) == "DIR IMM LOK", "^AFLAGS DIR IMM LOK, got %r"
          % flags_of(m["ctrl"]))


# ---- Between message bases -----------------------------------------------

@test
def copy_jam_direct_to_msg(w):
    """JAM -> *.MSG: native Direct/Immediate become ^AFLAGS DIR IMM,
    bit 0x0400 is not set."""
    create("jam", "jam/net", MSGLOCAL | MSGXX2 | MSGIMM, "one")
    os.makedirs("netmail")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * *\n'
                   'Action: Copy "netmail"\n')
    files = glob.glob("netmail/*.msg")
    check(len(files) == 1, "message is copied")
    m = msg_read(files[0])
    check(m["attr"] == H_LOCAL, "attributes are Local, got 0x%04x" %
          m["attr"])
    check(flags_of(m["ctrl"]) == "DIR IMM", "^AFLAGS DIR IMM, got %r" %
          flags_of(m["ctrl"]))


@test
def copy_jam_direct_to_squish(w):
    """JAM -> Squish: native Direct becomes ^AFLAGS DIR, bit 0x0400 is not
    set; native Locked stays native."""
    create("jam", "jam/net", MSGLOCAL | MSGXX2 | MSGLOCKED, "one")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * *\n'
                   'Action: Copy "$sq/net"\n')
    msgs = squish_read("sq/net")
    check(len(msgs) == 1, "message is copied")
    m = msgs[0]
    check(not m["attr"] & MSGXX2, "no bit 0x0400, attr 0x%08x" % m["attr"])
    check(m["attr"] & MSGLOCKED, "native Locked is set")
    check(flags_of(m["ctrl"]) == "DIR", "^AFLAGS DIR, got %r" %
          flags_of(m["ctrl"]))


@test
def copy_squish_xx2_to_jam(w):
    """Squish -> JAM: reserved bit 0x0400 must not become native Direct."""
    create("squish", "sq/net", MSGLOCAL | MSGXX2, "one")
    run_rntrack(w, 'ScanDir: "$sq/net"\n'
                   'Mask: * * * * * *\n'
                   'Action: Copy "@jam/net"\n')
    m = jam_read("jam/net")[0]
    check(not m["attr"] & JMSG_DIRECT, "no native Direct, attr 0x%08x" %
          m["attr"])
    check(m["flags"] is None, "no FLAGS, got %r" % m["flags"])


@test
def copy_squish_flags_to_jam(w):
    """Squish -> JAM: ^AFLAGS DIR IMM LOK become native attributes."""
    create("squish", "sq/net", MSGLOCAL, "one", "FLAGS DIR IMM TFS LOK")
    run_rntrack(w, 'ScanDir: "$sq/net"\n'
                   'Mask: * * * * * +d\n'
                   'Action: Copy "@jam/net"\n')
    m = jam_read("jam/net")[0]
    want = JMSG_DIRECT | JMSG_IMMEDIATE | JMSG_LOCKED
    check(m["attr"] & want == want, "native Direct Immediate Locked, attr "
          "0x%08x" % m["attr"])
    check(m["flags"] == "TFS", "FLAGS is 'TFS', got %r" % m["flags"])


@test
def copy_msg_after_notused_to_jam(w):
    """*.MSG -> JAM: a message read after one with bit 0x0400 is copied
    without Direct."""
    msg_create("netmail", 1, H_LOCAL | H_NOTUSED, "one")
    msg_create("netmail", 2, H_LOCAL, "two")
    run_rntrack(w, 'ScanDir: "netmail"\n'
                   'Mask: * * * * "two" *\n'
                   'Action: Copy "@jam/net"\n')
    m = jam_read("jam/net")[0]
    check(not m["attr"] & JMSG_DIRECT, "no native Direct, attr 0x%08x" %
          m["attr"])


@test
def copy_msg_flags_to_jam(w):
    """*.MSG -> JAM: ^AFLAGS DIR becomes native Direct, bit 0x0400 is not
    Direct."""
    msg_create("netmail", 1, H_LOCAL | H_NOTUSED, "one")
    msg_create("netmail", 2, H_LOCAL, "two", "FLAGS DIR")
    run_rntrack(w, 'ScanDir: "netmail"\n'
                   'Mask: * * * * * *\n'
                   'Action: Copy "@jam/net"\n')
    msgs = jam_read("jam/net")
    check(not by_subj(msgs, "one")["attr"] & JMSG_DIRECT,
          "'one' has no native Direct")
    two = by_subj(msgs, "two")
    check(two["attr"] & JMSG_DIRECT, "'two' has native Direct")
    check(two["flags"] is None, "'two' has no FLAGS, got %r" % two["flags"])


@test
def route_jam_direct_to_pkt(w):
    """JAM -> packet: native Direct becomes ^AFLAGS DIR, the packed message
    has no bit 0x0400."""
    create("jam", "jam/net", MSGLOCAL | MSGXX2, "one")
    run_rntrack(w, 'ScanDir: "@jam/net"\n'
                   'Mask: * * * * * *\n'
                   'Action: Route Normal 2:5030/1\n')
    msgs = pkt_read_dir("out")
    check(len(msgs) == 1, "one packed message, got %d" % len(msgs))
    check(not msgs[0]["attr"] & H_NOTUSED, "no bit 0x0400, attr 0x%04x" %
          msgs[0]["attr"])
    check(flags_of(msgs[0]["ctrl"]) == "DIR", "^AFLAGS DIR, got %r" %
          flags_of(msgs[0]["ctrl"]))


@test
def route_msg_after_notused_to_pkt(w):
    """*.MSG -> packet: a message read after one with bit 0x0400 is packed
    without that bit; the bit itself is packed as is."""
    msg_create("netmail", 1, H_LOCAL | H_NOTUSED, "one")
    msg_create("netmail", 2, H_LOCAL, "two")
    run_rntrack(w, 'ScanDir: "netmail"\n'
                   'Mask: * * * * * *\n'
                   'Action: Route Normal 2:5030/1\n')
    msgs = pkt_read_dir("out")
    check(len(msgs) == 2, "two packed messages, got %d" % len(msgs))
    check(by_subj(msgs, "one")["attr"] & H_NOTUSED, "'one' keeps bit 0x0400")
    check(not by_subj(msgs, "two")["attr"] & H_NOTUSED,
          "'two' has no bit 0x0400")


# --------------------------------------------------------------------------

def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--rntrack", required=True)
    ap.add_argument("--msgtool", required=True)
    ap.add_argument("-k", default="", help="run tests matching substring")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--keep", action="store_true",
                    help="keep temporary directories of failed tests")
    ARGS = ap.parse_args()
    ARGS.rntrack = os.path.abspath(ARGS.rntrack)
    ARGS.msgtool = os.path.abspath(ARGS.msgtool)

    failed = 0
    cwd = os.getcwd()
    for t in TESTS:
        if ARGS.k not in t.__name__:
            continue
        # Squish base names are limited to 80 characters, so the tests use
        # paths relative to the working directory
        w = tempfile.mkdtemp(prefix="rnt-")
        os.chdir(w)
        try:
            t(w)
            print("PASS  %s" % t.__name__)
            ok = True
        except Skip as e:
            print("SKIP  %s: %s" % (t.__name__, e))
            ok = True
        except TestFailure as e:
            print("FAIL  %s: %s" % (t.__name__, e))
            ok = False
        except Exception as e:
            print("ERROR %s: %r" % (t.__name__, e))
            ok = False
        finally:
            os.chdir(cwd)
        if ok or not ARGS.keep:
            shutil.rmtree(w, ignore_errors=True)
        else:
            print("      kept in %s" % w)
        failed += 0 if ok else 1

    print("%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

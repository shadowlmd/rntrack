#!/usr/bin/env python3
#
#  RNtrack regression tests for the outbound, file boxes and file attaches:
#  names of packets, ?LO, busy flags and file boxes for all outbound styles
#  and flavours, ?LO contents, attach actions, bad packets, unpacking the
#  outbound. Every test is also run with long paths (more than 1024
#  characters) where the path comes from the config.
#
#  Usage: run_outbound_tests.py --rntrack <rntrack> --msgtool <msgtool>
#                               [-k <substring>] [-v] [--keep]
#
#  Run it also against an AddressSanitizer build of RNtrack.
#

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile

import run_tests as rt
import run_pkt_tests as rp
from run_tests import TestFailure, check, msg_create, msg_read, split_body

ARGS = None
TESTS = []

H_FILE = 0x0010
H_LOCAL = 0x0100
FLAVOURS = ("Normal", "Hold", "Crash", "Direct", "Immediate")
BSO_EXT = {"Normal": "o", "Hold": "h", "Crash": "c", "Direct": "d",
           "Immediate": "i"}


def test(func):
    TESTS.append(func)
    return func


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def run(body, head="", rc=0, outbound="out"):
    """Run RNtrack in the current directory with the config head, the
    global statements `head` and the ScanDir part `body`. Returns the log."""
    for d in ("netmail", "files"):
        os.makedirs(d, exist_ok=True)
    os.makedirs(outbound, exist_ok=True)
    cfg = ('Address: 2:5030/1997\nSysopName: "Tester"\n'
           'LogFile: "rntrack.log"\nLogLevel: 2\nOutbound: "%s"\n'
           'BadMessages: Skip\n' % outbound)
    with open("rntrack.cfg", "w") as f:
        f.write(cfg + head + body)
    if os.path.exists("rntrack.log"):
        os.unlink("rntrack.log")
    res = rt.launch()
    log = ""
    if os.path.exists("rntrack.log"):
        with open("rntrack.log", errors="replace") as f:
            log = f.read()
    if ARGS.verbose:
        print(log + res.stdout + res.stderr)
    out = res.stdout + res.stderr
    check("AddressSanitizer" not in out and "buffer overflow" not in out and
          "double free" not in out, "no memory errors\n%s" % out[-3000:])
    check(not os.path.exists("RNtrack.err"), "no crash report\n%s" %
          (open("RNtrack.err").read() if os.path.exists("RNtrack.err")
           else ""))
    if rc == 0:
        check(res.returncode == 0, "rntrack exit code %d\n%s%s" %
              (res.returncode, log, out[-2000:]))
    else:
        check(res.returncode != 0, "rntrack exits with an error")
    return log


def scan(action, mask="* * * * * *", sd_head=""):
    return 'ScanDir: "netmail"\n%sMask: %s\nAction: %s\n' % (sd_head, mask,
                                                           action)


def files(top="."):
    """Relative names of all files under `top` except RNtrack's own."""
    r = []
    for root, _, names in os.walk(top):
        for n in names:
            p = os.path.relpath(os.path.join(root, n), top)
            if not p.startswith("rntrack.") and not p.startswith("netmail" +
                                                                   os.sep):
                r.append(p)
    return sorted(r)


def files_in(d):
    return sorted(os.path.relpath(os.path.join(r, n), d)
                  for r, _, ns in os.walk(d) for n in ns)


def read(path):
    with open(path, "rb") as f:
        return f.read()


def lo_lines(path):
    with open(path, "rb") as f:
        return f.read().decode("latin-1").splitlines()


def pkt_msgs(path):
    return rp.pkt_parse(path)


def pkt_password(path):
    return read(path)[26:34]


def attach_files(*names):
    """Create files to attach (relative to the current directory)."""
    for n in names:
        os.makedirs(os.path.dirname(n) or ".", exist_ok=True)
        with open(n, "w") as f:
            f.write(n)


def attach_msg(subj, *kludges, num=1):
    msg_create("netmail", num, H_LOCAL | H_FILE, subj, *kludges)


def long_dir(name):
    """An absolute directory path longer than 1024 characters (for a Windows
    build: as long as MAX_PATH allows)."""
    if rt.is_win():
        d = rt.long_path(os.getcwd(), name)
        os.makedirs(d, exist_ok=True)
        return d
    d = os.path.join(os.getcwd(), *(["l" * 200] * 5), name)
    os.makedirs(d, exist_ok=True)
    check(len(d) > 1024, "path is long enough")
    return d


def subj(num=1):
    return msg_read("netmail/%d.msg" % num)["subj"]


# --------------------------------------------------------------------------
# Packet names
# --------------------------------------------------------------------------

def check_route(outbound, head, addr, flavour, want):
    msg_create("netmail", 1, H_LOCAL, "hello")
    run(scan("Route %s %s" % (flavour, addr)), head=head, outbound=outbound)
    got = files_in(outbound)
    check(got == [want], "%s %s: packet %s, got %s" % (addr, flavour, want,
                                                       got))
    m = pkt_msgs(os.path.join(outbound, want))
    check(len(m) == 1 and m[0]["subj"] == b"hello", "message in the packet")
    shutil.rmtree(outbound)


def route_names(outbound):
    for fl in FLAVOURS:
        check_route(outbound, "", "2:5030/1", fl, "13a60001.%sut" %
                    BSO_EXT[fl])
    check_route(outbound, "", "2:5030/1.5", "Hold",
                "13a60001.pnt/00000005.hut")
    check_route(outbound, "", "2:5030/1.4660", "Crash",
                "13a60001.pnt/00001234.cut")
    for fl in FLAVOURS:
        check_route(outbound, "UseASO\n", "2:5030/1.5", fl,
                    "2.5030.1.5.%sut" % BSO_EXT[fl])
        check_route(outbound, "UseBrake\n", "2:5030/1.5", fl,
                    "fidonet.2.5030.1.5.%s.mail" % fl.lower())
    check_route(outbound, 'UseBrake\nDomain: "testnet" 2:*/*.*\n',
                "2:5030/1", "Hold", "testnet.2.5030.1.0.hold.mail")


@test
def route_packet_names(w):
    """Route: BSO, ASO and The Brake! packet names for all flavours, points
    and domains."""
    route_names("out")


@test
def route_packet_names_long(w):
    """Route: the same names under an outbound path longer than 1024
    characters."""
    route_names(long_dir("out"))


def other_zone(outbound):
    msg_create("netmail", 1, H_LOCAL, "hello")
    run(scan("Route Hold 1:100/2.5"), outbound=outbound)
    want = outbound + ".001/00640002.pnt/00000005.hut"
    check(os.path.exists(want), "packet in the zone directory, got %s" %
          files_in(os.path.dirname(outbound)))


@test
def route_other_zone(w):
    """Route: a packet for another zone goes to Outbound.zzz."""
    other_zone(os.path.join(w, "out"))


@test
def route_other_zone_long(w):
    """Route: Outbound.zzz under a long outbound path."""
    other_zone(long_dir("out"))


def append_and_password(outbound):
    for n, s in ((1, "first"), (2, "second")):
        msg_create("netmail", n, H_LOCAL, s)
    run(scan("Route Hold 2:5030/1"), outbound=outbound,
        head='Password: "SECRET" 2:5030/1\n')
    pkt = os.path.join(outbound, "13a60001.hut")
    check([m["subj"] for m in pkt_msgs(pkt)] == [b"first", b"second"],
          "both messages in one packet")
    check(pkt_password(pkt) == b"SECRET\0\0", "password in the packet "
          "header, got %r" % pkt_password(pkt))
    msg_create("netmail", 3, H_LOCAL, "third")
    run(scan("Route Hold 2:5030/1"), outbound=outbound)
    check([m["subj"] for m in pkt_msgs(pkt)] ==
          [b"first", b"second", b"third"], "message appended to the packet")


@test
def route_append_and_password(w):
    """Route: messages are appended to the existing packet; the password
    for the link is written to the packet header."""
    append_and_password("out")


@test
def route_append_and_password_long(w):
    append_and_password(long_dir("out"))


def busy(outbound, head, bsy, pkt):
    msg_create("netmail", 1, H_LOCAL, "hello")
    os.makedirs(os.path.dirname(os.path.join(outbound, bsy)), exist_ok=True)
    open(os.path.join(outbound, bsy), "w").close()
    run(scan("Route Hold 2:5030/1.5"), head=head, outbound=outbound)
    check(not os.path.exists(os.path.join(outbound, pkt)),
          "busy node: no packet")
    check(os.path.exists("netmail/1.msg"), "busy node: message kept")
    check(os.path.exists(os.path.join(outbound, bsy)),
          "foreign busy flag kept")
    os.unlink(os.path.join(outbound, bsy))
    run(scan("Route Hold 2:5030/1.5"), head=head, outbound=outbound)
    check(files_in(outbound) == [pkt], "routed, own busy flag removed, got "
          "%s" % files_in(outbound))


def busy_all(outbound):
    busy(outbound, "", "13a60001.pnt/00000005.bsy",
         "13a60001.pnt/00000005.hut")
    shutil.rmtree(outbound)
    busy(outbound, "UseASO\n", "2.5030.1.5.bsy", "2.5030.1.5.hut")
    shutil.rmtree(outbound)
    busy(outbound, "UseBrake\n", "fidonet.2.5030.1.5.busy",
         "fidonet.2.5030.1.5.hold.mail")


@test
def route_busy_flags(w):
    """Route: a node with a busy flag (.bsy, The Brake! .busy) is skipped,
    our own busy flag is removed after packing."""
    busy_all("out")


@test
def route_busy_flags_long(w):
    busy_all(long_dir("out"))


@test
def route_path_near_limit(w):
    """An Outbound so long that only the names of packets are over the limit
    of a path: no buffer is overrun."""
    rt.unix_only("longer than MAX_PATH")
    for size in (4040, 4060, 4075, 4090):
        d = "out/" + "/".join(["d" * 200] * 21)
        msg_create("netmail", 1, H_LOCAL, "hello")
        with open("rntrack.cfg", "w") as f:
            f.write('Address: 2:5030/1997\nSysopName: "T"\nLogFile: "l.log"\n'
                    'Outbound: "%s"\n' % (d[:size - 1] + "e") +
                    scan("Route Hold 2:5030/1.5"))
        res = rt.launch()
        check("AddressSanitizer" not in res.stderr and res.returncode >= 0,
              "%d: %s" % (size, res.stderr[-2000:]))
        check(os.path.exists("netmail/1.msg") !=
              any(f.endswith(".hut") for f in files_in("out")),
              "%d: the message is in the base or in the packet" % size)
        shutil.rmtree("out", ignore_errors=True)


@test
def route_ignore_bsy(w):
    """IgnoreBSY: the busy flag is neither checked nor created."""
    msg_create("netmail", 1, H_LOCAL, "hello")
    os.makedirs("out")
    open("out/13a60001.bsy", "w").close()
    run(scan("Route Hold 2:5030/1"), head="IgnoreBSY\n")
    check(files_in("out") == ["13a60001.bsy", "13a60001.hut"],
          "routed in spite of the busy flag")


# --------------------------------------------------------------------------
# Poll
# --------------------------------------------------------------------------

def poll(outbound):
    for head, name in (("", "13a60001.%slo"), ("UseASO\n", "2.5030.1.0.%slo"),
                       ("UseBrake\n", "fidonet.2.5030.1.0.%s.list")):
        for fl in FLAVOURS:
            ext = "f" if fl == "Normal" else BSO_EXT[fl]
            want = name % (fl.lower() if "%s.list" in name else ext)
            msg_create("netmail", 1, H_LOCAL, "hello")
            run(scan("Poll %s 2:5030/1" % fl), head=head, outbound=outbound)
            check(files_in(outbound) == [want], "poll %s %s, got %s" %
                  (head.strip(), fl, files_in(outbound)))
            check(read(os.path.join(outbound, want)) == b"",
                  "poll file is empty")
            shutil.rmtree(outbound)
    os.makedirs(outbound)
    with open(os.path.join(outbound, "13a60001.clo"), "w") as f:
        f.write("/some/file\n")
    run(scan("Poll Crash 2:5030/1"), outbound=outbound)
    check(read(os.path.join(outbound, "13a60001.clo")) == b"/some/file\n",
          "existing ?LO is not changed")


@test
def poll_names(w):
    """Poll: an empty ?LO (The Brake! .list) is created for every outbound
    style and flavour, no busy flag is left; an existing ?LO is kept."""
    poll("out")


@test
def poll_names_long(w):
    poll(long_dir("out"))


# --------------------------------------------------------------------------
# File attaches in ?LO
# --------------------------------------------------------------------------

@test
def attach_lo_entries(w):
    """Route of a file attach: the files are written to ?LO with '#' for
    TFS and '^' for KFS; entries already in the ?LO are kept."""
    attach_files("files/a.zip", "files/b.zip")
    os.makedirs("out")
    with open("out/13a60001.hlo", "w") as f:
        f.write("/old/entry\n")
    attach_msg("files/a.zip files/b.zip")
    run(scan("Route Hold 2:5030/1"))
    check(lo_lines("out/13a60001.hlo") ==
          ["/old/entry", "files/a.zip", "files/b.zip"], "?LO entries, got %r"
          % lo_lines("out/13a60001.hlo"))
    check(len(pkt_msgs("out/13a60001.hut")) == 1, "message packed")
    for kl, pref in (("FLAGS TFS", "#"), ("FLAGS KFS", "^")):
        shutil.rmtree("out")
        attach_msg("files/a.zip", kl)
        run(scan("Route Hold 2:5030/1"))
        check(lo_lines("out/13a60001.hlo") == [pref + "files/a.zip"],
              "%s: ?LO entry, got %r" % (kl, lo_lines("out/13a60001.hlo")))


def long_lo_entry(outbound):
    d = long_dir("files")
    name = os.path.join(d, "a.zip")
    attach_files(name)
    os.makedirs(outbound, exist_ok=True)
    lo = os.path.join(outbound, "13a60001.hlo")
    with open(lo, "w") as f:
        f.write(name + "\n")
    msg_create("netmail", 1, H_LOCAL, "hello")
    run(scan("Route Hold 2:5030/1"), outbound=outbound)
    check(lo_lines(lo) == [name], "long ?LO entry is kept as one line")


@test
def attach_lo_long_entry(w):
    """A ?LO entry longer than 1024 characters is read and written back as
    one line."""
    long_lo_entry("out")


def apkt(apktdir, outbound):
    attach_files("files/a.zip")
    os.makedirs(apktdir, exist_ok=True)
    attach_msg("files/a.zip")
    run(scan("Route Hold 2:5030/1"), head='APktDir: "%s"\n' % apktdir,
        outbound=outbound)
    pkts = files_in(apktdir)
    check(len(pkts) == 1 and pkts[0].endswith(".pkt"), "one APKT, got %s" %
          pkts)
    check(lo_lines(os.path.join(outbound, "13a60001.hlo")) ==
          ["files/a.zip", "^" + os.path.join(apktdir, pkts[0])],
          "?LO has the file and the APKT")
    check(not os.path.exists(os.path.join(outbound, "13a60001.hut")),
          "no ?UT")
    return os.path.join(apktdir, pkts[0])


@test
def attach_apkt(w):
    """APktDir: a file attach is packed into its own packet in APktDir, the
    packet is written to ?LO after the files."""
    apkt("apkt", "out")


@test
def attach_apkt_long(w):
    apkt(long_dir("apkt"), long_dir("out"))


def file_inbound(inb, sd):
    attach_files(os.path.join(inb, "a.zip"), os.path.join(inb, "b.zip"))
    attach_msg("a.zip b.zip")
    head = "" if sd else 'FileInbound: "%s"\n' % inb
    sd_head = 'FileInbound: "%s"\n' % inb if sd else ""
    run(scan("Route Hold 2:5030/1", sd_head=sd_head), head=head)
    sep = "" if inb.endswith("/") else "/"
    check(lo_lines("out/13a60001.hlo") ==
          [inb + sep + "a.zip", inb + sep + "b.zip"],
          "files are taken from the file inbound, got %r" %
          lo_lines("out/13a60001.hlo"))


@test
def attach_file_inbound(w):
    """FileInbound: files without a path are looked for in FileInbound."""
    file_inbound("inb", False)


@test
def attach_file_inbound_scandir(w):
    """FileInbound in a ScanDir without a global one (crashed before), with
    and without the trailing delimiter."""
    file_inbound("inb", True)
    shutil.rmtree("out")
    file_inbound("inb2/", True)


@test
def attach_file_inbound_long(w):
    file_inbound(long_dir("inb"), False)
    shutil.rmtree("out")
    file_inbound(long_dir("inb2"), True)


@test
def attach_ignore_path(w):
    """IgnoreAttachPath: the path in the subject is replaced with
    FileInbound."""
    attach_files("inb/a.zip")
    attach_msg("/x/y/a.zip")
    run(scan("Route Hold 2:5030/1"),
        head='FileInbound: "inb"\nIgnoreAttachPath\n')
    check(lo_lines("out/13a60001.hlo") == ["inb/a.zip"], "?LO entry, got %r"
          % lo_lines("out/13a60001.hlo"))


# --------------------------------------------------------------------------
# File boxes
# --------------------------------------------------------------------------

FBOX_NAMES = {
    ("Long", "Hold"): "2.5030.1.5",
    ("Long", "Normal"): "2.5030.1.5",
    ("Tmlong", "Hold"): "2.5030.1.5.h",
    ("Tmlong", "Normal"): "2.5030.1.5",
    ("Tmshort", "Hold"): "024t6001.05h",
    ("Tmshort", "Normal"): "024t6001.05",
}


def fbox_names(fbox):
    os.makedirs(fbox, exist_ok=True)
    cases = dict(FBOX_NAMES)
    for fl in FLAVOURS:
        cases[("Brake", fl)] = "fidonet.2.5030.1.5." + fl.lower()
    for (t, fl), box in sorted(cases.items()):
        msg_create("netmail", 1, H_LOCAL, "hello")
        run(scan("RouteFilebox %s 2:5030/1.5" % fl),
            head='FileBoxDir: "%s"\nFileBoxType: %s\n' % (fbox, t))
        got = files_in(fbox)
        check(len(got) == 1 and got[0].startswith(box + "/") and
              got[0].endswith(".pkt"), "%s %s: box %s, got %s" %
              (t, fl, box, got))
        check(pkt_msgs(os.path.join(fbox, got[0]))[0]["subj"] == b"hello",
              "message in the box")
        shutil.rmtree(fbox)
        os.makedirs(fbox)


@test
def fbox_route_names(w):
    """RouteFilebox: box names for all box types and flavours."""
    fbox_names("fbox")


@test
def fbox_route_names_long(w):
    fbox_names(long_dir("fbox"))


@test
def fbox_personal(w):
    """FileBox: a personal box for the address is used instead of
    FileBoxDir."""
    os.makedirs("fbox")
    os.makedirs("mybox")
    msg_create("netmail", 1, H_LOCAL, "hello")
    run(scan("RouteFilebox Hold 2:5030/1.5"),
        head='FileBoxDir: "fbox"\nFileBox: "mybox" 2:5030/1.5\n')
    check(files_in("fbox") == [] and len(files_in("mybox")) == 1,
          "packet in the personal box")


def fbox_attach(fbox, action, moved):
    os.makedirs(fbox, exist_ok=True)
    attach_files("files/a.zip", "files/b.zip")
    attach_msg("files/a.zip files/b.zip")
    log = run(scan(action), head='FileBoxDir: "%s"\n' % fbox)
    box = os.path.join(fbox, "2.5030.1.0")
    got = files_in(box)
    check("a.zip" in got and "b.zip" in got, "files in the box, got %s" % got)
    check(os.path.exists("files/a.zip") != moved, "source files %s" %
          ("moved" if moved else "kept"))
    want = [os.path.join(box, "a.zip"), os.path.join(box, "b.zip")]
    lo = lo_lines("out/13a60001.hlo")
    check(lo[:2] == want, "?LO entries point to the box, got %r" % lo)
    return box, lo, log


def fbox_attach_all(fbox):
    box, lo, _ = fbox_attach(fbox, "RouteFilebox Hold 2:5030/1", False)
    pkts = [f for f in files_in(box) if f.endswith(".pkt")]
    check(len(pkts) == 1 and lo[2:] == ["^" + os.path.join(box, pkts[0])],
          "the packet is in the box and in ?LO, got %r" % lo)
    for d in ("out", fbox, "files"):
        shutil.rmtree(d)
    fbox_attach(fbox, "CopyAttachFilebox Hold 2:5030/1", False)
    check(subj() == "files/a.zip files/b.zip", "subject is not changed")
    for d in ("out", fbox, "files"):
        shutil.rmtree(d)
    fbox_attach(fbox, "MoveAttachFilebox Hold 2:5030/1", True)
    check(subj() == "files/a.zip files/b.zip", "subject is not changed, got "
          "%r" % subj())


@test
def fbox_attach_actions(w):
    """RouteFilebox, CopyAttachFilebox, MoveAttachFilebox of a file
    attach: the files go to the box and to ?LO; the subject is not
    changed."""
    fbox_attach_all("fbox")


@test
def fbox_attach_actions_long(w):
    """The same with a FileBoxDir path longer than 1024 characters."""
    fbox = long_dir("fbox")
    fbox_attach(fbox, "RouteFilebox Hold 2:5030/1", False)
    for d in ("out", fbox, "files"):
        shutil.rmtree(d)
    fbox_attach(fbox, "CopyAttachFilebox Hold 2:5030/1", False)
    for d in ("out", fbox, "files"):
        shutil.rmtree(d)
    fbox_attach(fbox, "MoveAttachFilebox Hold 2:5030/1", True)
    check(subj() == "files/a.zip files/b.zip", "subject is not changed")


@test
def fbox_use_fileboxes(w):
    """UseFileBoxes: Route puts a file attach and its message into the
    file box."""
    os.makedirs("fbox")
    attach_files("files/a.zip")
    attach_msg("files/a.zip")
    run(scan("Route Hold 2:5030/1"),
        head='FileBoxDir: "fbox"\nUseFileBoxes\n')
    got = files_in("fbox/2.5030.1.0")
    check("a.zip" in got and len([f for f in got if f.endswith(".pkt")]) ==
          1, "file and packet in the box, got %s" % got)


# --------------------------------------------------------------------------
# Attach actions
# --------------------------------------------------------------------------

@test
def change_path(w):
    """ChangePath: the path of the files in the subject is replaced; ""
    removes it."""
    attach_msg("files/a.zip files/b.zip")
    run(scan('ChangePath "/new/dir"'))
    check(subj() == "/new/dir/a.zip /new/dir/b.zip", "new path, got %r" %
          subj())
    run(scan('ChangePath ""'))
    check(subj() == "a.zip b.zip", "path removed, got %r" % subj())


@test
def change_path_too_long(w):
    """ChangePath: when the new subject does not fit into 71 characters an
    error is logged and the subject is not changed (it was cut)."""
    attach_msg("files/a.zip files/b.zip")
    log = run(scan('ChangePath "/a/very/long/path/to/some/directory"'))
    check(subj() == "files/a.zip files/b.zip", "subject is not changed, got "
          "%r" % subj())
    check("too long" in log, "error in the log")


@test
def change_path_long_dir(w):
    """ChangePath with a directory longer than the subject field."""
    attach_msg("files/a.zip")
    log = run(scan('ChangePath "/%s"' % ("x" * 70)))
    check(subj() == "files/a.zip", "subject is not changed")
    check("too long" in log, "error in the log")


@test
def to_lower_upper_path_oem(w):
    """A Windows build changes the case of Russian letters in the OEM code
    page."""
    if not rt.is_win():
        raise rt.Skip("Windows only")
    name = "Files\\\u0424\u0430\u0439\u043b\u0440\u042f.zip"
    old = os.environ.get("LC_ALL")
    os.environ["LC_ALL"] = "ru_RU.UTF-8"
    try:
        for action, want in (("ToLowerPath", name.lower()),
                             ("ToUpperPath", name.upper())):
            msg_create("netmail", 1, H_LOCAL | H_FILE,
                       name.encode("cp866").decode("latin-1"))
            run(scan(action))
            raw = rp.msg_raw_fields("netmail/1.msg")["subj"].split(b"\0")[0]
            got = raw.decode("cp866").replace("/", "\\")
            check(got == want, "%s: got %r" % (action, got))
    finally:
        if old is None:
            del os.environ["LC_ALL"]
        else:
            os.environ["LC_ALL"] = old


@test
def to_lower_upper_path(w):
    """ToLowerPath, ToUpperPath change the case of ASCII letters only; bytes
    with the high bit set are kept."""
    rt.unix_only("the case depends on the code page")
    name = b"Files/A\x80b\xe0.ZIP"
    msg_create("netmail", 1, H_LOCAL | H_FILE, name.decode("latin-1"))
    run(scan("ToLowerPath"))
    raw = rp.msg_raw_fields("netmail/1.msg")["subj"].split(b"\0")[0]
    check(raw == b"files/a\x80b\xe0.zip", "lower case, got %r" % raw)
    run(scan("ToUpperPath"))
    raw = rp.msg_raw_fields("netmail/1.msg")["subj"].split(b"\0")[0]
    check(raw == b"FILES/A\x80B\xe0.ZIP", "upper case, got %r" % raw)


def move_copy(dest, action, moved):
    attach_files("files/a.zip", "files/b.zip")
    os.makedirs(dest, exist_ok=True)
    attach_msg("files/a.zip files/b.zip")
    log = run(scan('%s "%s"' % (action, dest)))
    check(files_in(dest) == ["a.zip", "b.zip"], "files in %s" % dest)
    check(os.path.exists("files/a.zip") != moved, "source files %s" %
          ("moved" if moved else "kept"))
    return log


@test
def move_copy_attach(w):
    """MoveAttach moves the files, CopyAttach copies them; the subject is
    not changed (ChangePath does it)."""
    move_copy("copied", "CopyAttach", False)
    check(subj() == "files/a.zip files/b.zip", "subject is not changed")
    shutil.rmtree("files")
    move_copy("moved", "MoveAttach", True)
    check(subj() == "files/a.zip files/b.zip", "subject is not changed, got "
          "%r" % subj())


@test
def move_copy_attach_max_dir(w):
    """MoveAttach to a directory of the maximum length allowed in the config
    (72 characters): the files are moved though the new path would not fit
    into the subject."""
    d = os.path.join(w, "d" * (71 - len(w)))
    move_copy(d, "MoveAttach", True)
    check(subj() == "files/a.zip files/b.zip", "subject is not changed")


@test
def skip_hidden_files(w):
    """SkipHiddenFiles: only a hidden file does not exist for the mask."""
    if not rt.is_win():
        raise rt.Skip("Windows only")
    attach_files("vis.zip", "hid.zip")
    subprocess.run(os.environ.get("WINE", "wine").split() +
                   ["attrib", "+h", "hid.zip"], check=True, timeout=60,
                   capture_output=True)
    attach_msg("vis.zip")
    attach_msg("hid.zip", num=2)
    log = run(scan('Display "Found: @Subject."', mask="* * * * * +x"),
              head="SkipHiddenFiles\n")
    check("Found: vis.zip." in log and "Found: hid.zip." not in log,
          "log:\n" + log)


@test
def delete_attach(w):
    """DeleteAttach removes the files, the message is kept."""
    attach_files("files/a.zip", "files/b.zip")
    attach_msg("files/a.zip files/b.zip")
    run(scan("DeleteAttach"))
    check(files_in("files") == [], "files removed")
    check(subj() == "files/a.zip files/b.zip", "message kept")


# --------------------------------------------------------------------------
# Bad packets
# --------------------------------------------------------------------------

def bad_packets(bad):
    os.makedirs("pktin", exist_ok=True)
    os.makedirs(bad, exist_ok=True)
    rp.pkt_write("pktin/1.pkt", [rp.pkt_msg("first")], tail=b"\x01")
    run('ScanDir: "#pktin"\nMask: * * * * * *\nAction: Copy "netmail"\n',
        head='BadPackets: Move "%s"\n' % bad)
    got = files_in(bad)
    check(len(got) == 1 and got[0].endswith(".pkt") and len(got[0]) == 12,
          "bad packet moved, got %s" % got)
    check(not os.path.exists("pktin/1.pkt"), "packet removed from inbound")


@test
def bad_packets_move(w):
    """BadPackets Move: a bad packet is moved to the directory under a new
    unique name."""
    bad_packets("bad")


@test
def bad_packets_move_long(w):
    bad_packets(long_dir("bad"))


# --------------------------------------------------------------------------
# Unpacking the outbound
# --------------------------------------------------------------------------

def unpack_run(head="", outbound="out"):
    return run('ScanDir: "netmail" Unpack\nMask: * * * * "nomatch" *\n'
               'Action: Ignore\n', head=head, outbound=outbound)


def route_all(routes, head="", outbound="out"):
    cfg = ""
    for i, addr in enumerate(routes, 1):
        msg_create("netmail", i, H_LOCAL, "m%d" % i)
        cfg += 'Mask: * * * * "m%d" *\nAction: Route Hold %s\n' % (i, addr)
    run('ScanDir: "netmail"\n' + cfg, head=head, outbound=outbound)
    check(rp.netmail() == [], "all messages routed")


def unpack_bso(outbound):
    route_all(["2:5030/1", "2:5030/1.5", "1:100/2"], outbound=outbound)
    unpack_run(outbound=outbound)
    check(sorted(m["subj"] for m in rp.netmail()) == ["m1", "m2", "m3"],
          "all messages unpacked, got %r" %
          [m["subj"] for m in rp.netmail()])
    check(files_in(outbound) == [] and
          files_in(outbound + ".001") == [], "packets removed, got %s %s" %
          (files_in(outbound), files_in(outbound + ".001")))


@test
def unpack_outbound(w):
    """Unpack: messages from ?UT of the outbound, its point directories and
    the directories of other zones are put back to the base."""
    unpack_bso(os.path.join(w, "out"))


@test
def unpack_outbound_relative(w):
    """Unpack with a relative Outbound path: other zones are unpacked too."""
    unpack_bso("out")


@test
def unpack_outbound_long(w):
    unpack_bso(long_dir("out"))


def check_unpack_attach(apktdir, outbound, head=""):
    """Attaches return to the base and their lines are deleted from ?LO; the
    next Route makes the same outbound."""
    subjs = ["files/a.zip", "files/2/a.zip files/b.zip"]
    attach_files("files/a.zip", "files/2/a.zip", "files/b.zip")
    attach_msg(subjs[0], "FLAGS KFS")
    attach_msg(subjs[1], num=2)
    if apktdir:
        head += 'APktDir: "%s"\n' % apktdir
        os.makedirs(apktdir, exist_ok=True)

    def outb():
        lo = lo_lines(outbound + "/13a60001.hlo")
        apkts = ["^" + os.path.join(apktdir, f)
                 for f in files_in(apktdir)] if apktdir else []
        check(sorted(x for x in lo if x.endswith(".pkt")) == sorted(apkts),
              "APKT in ?LO %r, files %r" % (lo, apkts))
        return files_in(outbound), len(apkts), [x for x in lo
                                                if not x.endswith(".pkt")]

    run(scan("Route Hold 2:5030/1"), head=head, outbound=outbound)
    before = outb()
    check(before[1:] == (2 if apktdir else 0,
                         ["^files/a.zip", "files/2/a.zip", "files/b.zip"]),
          "outbound %r" % (before,))
    unpack_run(head=head, outbound=outbound)
    check([m["subj"] for m in rp.netmail()] == subjs, "attaches are unpacked, "
          "got %r" % [m["subj"] for m in rp.netmail()])
    check(files_in(outbound) == [] and
          not (apktdir and files_in(apktdir)), "outbound is empty")
    run(scan("Route Hold 2:5030/1"), head=head, outbound=outbound)
    check(outb() == before, "the same outbound, got %r" % (outb(),))


@test
def unpack_attach(w):
    for strip in ("", "StripPathInPKT\n"):
        for apktdir in (None, "apkt", "apkt/"):
            for d in ("out", "files", "apkt", "netmail"):
                shutil.rmtree(d, ignore_errors=True)
            check_unpack_attach(apktdir, "out", strip)


@test
def unpack_attach_long(w):
    check_unpack_attach(None, long_dir("out"))
    for d in ("files", "netmail"):
        shutil.rmtree(d)
    check_unpack_attach(long_dir("apkt"), long_dir("out2"))


def unpack_attach_case(subjs, lo, want, want_lo=(), head="", sd_head="",
                       files=("files/a.zip",), body="Body"):
    """Unpack ?UT with attaches `subjs` and ?LO `lo`. want - subjects in the
    base."""
    for d in ("out", "netmail", "files", "inb"):
        shutil.rmtree(d, ignore_errors=True)
    os.makedirs("inb")
    attach_files(*files)
    rp.pkt_write("out/13a60001.hut", [
        pkt_attach(s.replace("/", "\\") if rt.is_win() else s,
                   body=body) for s in subjs])
    with open("out/13a60001.hlo", "w") as f:
        f.write("".join(x + "\n" for x in lo))
    log = run('ScanDir: "netmail" Unpack\n' + sd_head +
              'Mask: * * * * "nomatch" *\nAction: Ignore\n', head=head)
    what = "%r, ?LO %r, %s%s: " % (subjs, lo, head, sd_head)
    got = [m["subj"] for m in rp.netmail()]
    check(got == want, what + "unpacked %r\n%s" % (got, log))
    check(not os.path.exists("out/13a60001.hut"), what + "packet removed")
    left = (lo_lines("out/13a60001.hlo")
            if os.path.exists("out/13a60001.hlo") else [])
    check(left == list(want_lo), what + "?LO %r" % left)


@test
def unpack_attach_path(w):
    """Unpack: the file from ?LO has to be found by the subject. The path is
    changed only if it is necessary."""
    case = unpack_attach_case
    inb = 'FileInbound: "inb"\n'
    ign = inb + "IgnoreAttachPath\n"
    fa, ia = "files/a.zip", "inb/a.zip"
    # found as it is
    case([fa], [fa], [fa])
    case([fa], ["^" + fa, "other.zip"], [fa], ["other.zip"])
    case(["a.zip"], ["a.zip"], ["a.zip"], files=["a.zip"])
    case(["a.zip"], [ia], ["a.zip"], head=inb, files=[ia])
    case([ia], [ia], [ia], head=inb, files=[ia])
    case([fa], [ia], [fa], head=ign, files=[ia])
    # the path has to be written
    case(["a.zip"], ["^" + fa], [fa])
    case(["a.zip"], [fa], [fa], head=inb)
    case(["a.zip"], [fa], [fa], head=inb, files=[fa, ia])
    case(["a.zip b.zip"], ["files/b.zip", fa], ["files/a.zip files/b.zip"],
         files=[fa, "files/b.zip"])
    # the path is wrong
    case(["old/a.zip"], [fa], [fa])
    case(["old/a.zip"], [fa], [fa], files=[fa, "old/a.zip"])
    case(["old/a.zip"], [ia], ["a.zip"], head=inb, files=[ia])
    # FileInbound of the ScanDir
    case(["a.zip"], [ia], ["a.zip"], sd_head=inb, files=[ia])
    case(["a.zip"], [ia], [ia], files=[ia])
    # one file in two messages
    case(["a.zip", "a.zip"], [fa], [fa, fa])
    # files with the same name
    two = ["files/a.zip", "files/2/a.zip"]
    strip = "StripPathInPKT\n"
    case(two, two, two, files=two)
    case([two[1]], two, [two[1]], [two[0]], files=two)
    case(["a.zip", "a.zip"], two, two, head=strip, files=two)
    mix = ["inb/a.zip", "x/a.zip"]
    case(["a.zip", "x/a.zip"], mix, ["a.zip", "x/a.zip"], head=inb, files=mix)
    case(["a.zip", "a.zip"], mix[::-1], ["x/a.zip", "a.zip"],
         head=inb + strip, files=mix)
    # nothing in ?LO: the message is unpacked anyway
    case([fa, "b.zip"], ["~" + fa], [fa, "b.zip"])
    case(["", fa], [fa], ["", fa])


@test
def unpack_attach_flags(w):
    """Unpack: KFS and TFS of the message are as ?LO says, whatever flags the
    message in the packet has."""
    fa = "files/a.zip"
    two = ["files/a.zip", "files/b.zip"]
    for mark, flag in (("^", "KFS"), ("#", "TFS"), ("", None)):
        for klu in ("", "\x01FLAGS KFS\r", "\x01FLAGS TFS DIR\r"):
            for subj in ("a.zip", fa, " ".join(two)):
                lo = [mark + x for x in (two if " " in subj else two[:1])]
                unpack_attach_case([subj], lo, [subj if "/" in subj else fa],
                                   files=two, body=klu + "Body")
                ctrl = msg_read("netmail/1.msg")["ctrl"]
                flags = "".join(c for c in ctrl if "FLAGS" in c)
                what = "%r, %r, %r: %r" % (mark, klu, subj, ctrl)
                check([x for x in ("KFS", "TFS") if x in flags] ==
                      ([flag] if flag else []), what)
                check(("DIR" in flags) == ("DIR" in klu), "DIR " + what)
                run(scan("Route Hold 2:5030/1"))
                check(lo_lines("out/13a60001.hlo") == lo, "Route " + what)
    # one of the files is already sent
    for lo in (["~" + two[0], "^" + two[1]], ["^" + two[0]]):
        unpack_attach_case([" ".join(two)], lo, [" ".join(two)], files=two)
        check(any("KFS" in c for c in msg_read("netmail/1.msg")["ctrl"]),
              "%r: KFS" % lo)
    # one file in two messages with different flags
    unpack_attach_case([fa, fa], [fa, "^" + fa], [fa, fa])
    check([any("KFS" in c for c in m["ctrl"]) for m in rp.netmail()] ==
          [False, True], "KFS of the second message only")


@test
def unpack_attach_too_long(w):
    """Unpack: if the path does not fit into the subject, the message stays in
    the packet and its files in ?LO. Other messages are unpacked."""
    d = "files/" + "d" * 40
    names = [d + "/a.zip", d + "/b.zip"]
    for apkt in (False, True):
        for bad in ([1], [0, 3], [4], [0, 1, 2, 3, 4]):
            for x in ("out", "netmail", "files", "apkt"):
                shutil.rmtree(x, ignore_errors=True)
            os.makedirs("apkt")
            attach_files("files/c.zip", *names)
            long_msg = pkt_attach("a.zip b.zip", body="Long")
            msgs = [rp.pkt_msg("m1"), pkt_attach("c.zip"), rp.pkt_msg("m2"),
                    pkt_attach("  "), rp.pkt_msg("m3")]
            want = ["m1", "files/c.zip", "m2", "", "m3"]
            for n in bad:
                if len(bad) == 5:
                    msgs[n], want[n] = long_msg, None
                else:
                    msgs[n] = msgs[n] + long_msg
            want = [x for x in want if x is not None]
            pkt = "apkt/12345678.pkt" if apkt else "out/13a60001.hut"
            os.makedirs("out")
            rp.pkt_write(pkt, msgs)
            keep = ["^" + x for x in names]
            if apkt:
                keep.append("^" + pkt)
            lo = (["^files/c.zip"] if len(bad) < 5 else []) + keep
            with open("out/13a60001.hlo", "w") as f:
                f.write("\n".join(lo) + "\n")
            head = 'APktDir: "apkt"\n' if apkt else ""
            what = "apkt %s, %r: " % (apkt, bad)
            left = rp.pkt_header() + long_msg * len(bad) + b"\0\0"
            for _ in range(2):    # the second run changes nothing
                log = unpack_run(head)
                got = [m["subj"].strip() for m in rp.netmail()]
                check(got == want, what + "unpacked %r\n%s" % (got, log))
                check(read(pkt) == left, what + "message is kept")
                check(lo_lines("out/13a60001.hlo") == keep, what + "?LO %r" %
                      lo_lines("out/13a60001.hlo"))
                check("does not fit into the subject" in log, what + log)


LONG_DIR = "files/" + "d" * 40
LONG_LO = ["^" + LONG_DIR + "/a.zip", "^" + LONG_DIR + "/b.zip"]


def long_case(*msgs):
    """A packet: m1, an attach whose path does not fit into the subject,
    `msgs`. Returns the data of the packet."""
    for d in ("out", "netmail", "files", "bad"):
        shutil.rmtree(d, ignore_errors=True)
    os.makedirs("bad")
    attach_files("files/c.zip", *[x[1:] for x in LONG_LO])
    data = rp.pkt_write("out/13a60001.hut", [
        rp.pkt_msg("m1"), pkt_attach("a.zip b.zip", body="Long")] +
        list(msgs))
    with open("out/13a60001.hlo", "w") as f:
        f.write("^files/c.zip\n" + "\n".join(LONG_LO) + "\n")
    return data


def subjects():
    return [m["subj"] for m in rp.netmail()]


@test
def unpack_skipped_later(w):
    """A message left in the packet is complete: it is unpacked when its files
    can be found, and Route adds other messages to the same packet."""
    long_case(pkt_attach("c.zip"))
    unpack_run()
    check(subjects() == ["m1", "files/c.zip"], "unpacked %r" % subjects())
    run(scan("Route Hold 2:5030/1"))
    got = [m["subj"].replace(b"\\", b"/")
           for m in pkt_msgs("out/13a60001.hut")]
    check(got == [b"a.zip b.zip", b"m1", b"files/c.zip"], "packet %r" % got)
    check(sorted(x.lstrip("^") for x in lo_lines("out/13a60001.hlo")) ==
          sorted([x[1:] for x in LONG_LO] + ["files/c.zip"]),
          "?LO %r" % lo_lines("out/13a60001.hlo"))
    unpack_run(head='FileInbound: "%s"\n' % LONG_DIR)
    check(sorted(subjects()) == ["a.zip b.zip", "files/c.zip", "m1"],
          "unpacked later %r" % subjects())
    for m in rp.netmail():
        if m["subj"] == "a.zip b.zip":
            check(any("KFS" in c for c in m["ctrl"]), "KFS %r" % m["ctrl"])
    check(files_in("out") == [], "nothing is left: %r" % files_in("out"))


@test
def unpack_skipped_bad_packet(w):
    """A bad packet with a skipped message: BadPackets gets the original
    packet, ?LO is not changed."""
    for mode in ("Skip", 'Move "bad"'):
        data = long_case(pkt_attach("c.zip"),
                         rp.pkt_msg(None, raw=rp.BROKEN), rp.pkt_msg("m3"))
        lo = read("out/13a60001.hlo")
        unpack_run(head="BadPackets: %s\n" % mode)
        check(subjects()[:2] == ["m1", "files/c.zip"], "%s: unpacked %r" %
              (mode, subjects()))
        pkt = ("out/13a60001.hut" if mode == "Skip" else
               "bad/" + files_in("bad")[0])
        check(read(pkt) == data, mode + ": the whole packet")
        check(read("out/13a60001.hlo") == lo, mode + ": ?LO is kept")
    # the same in APktDir
    data = long_case(pkt_attach("c.zip"), rp.pkt_msg(None, raw=rp.BROKEN),
                     rp.pkt_msg("m3"))
    os.makedirs("apkt")
    os.rename("out/13a60001.hut", "apkt/12345678.pkt")
    with open("out/13a60001.hlo", "a") as f:
        f.write("^apkt/12345678.pkt\n")
    lo = lo_lines("out/13a60001.hlo")
    unpack_run(head='APktDir: "apkt"\n')
    check(subjects()[:2] == ["m1", "files/c.zip"], "APKT: unpacked %r" %
          subjects())
    check(read("apkt/12345678.pkt") == data, "APKT: the whole packet")
    check(lo_lines("out/13a60001.hlo") == lo, "APKT: ?LO %r" %
          lo_lines("out/13a60001.hlo"))


@test
def unpack_skipped_write_error(w):
    """The packet with a skipped message can not be written, or the base can
    not: the packet and ?LO are not changed."""
    rt.unix_only("permissions")
    if os.getuid() == 0:
        raise rt.Skip("root ignores permissions")
    for what, mode in (("out/13a60001.hut", 0o444), ("netmail", 0o555)):
        # the base fails after the skipped message too
        data = long_case(pkt_attach("c.zip"))
        if what == "netmail":
            data = rp.pkt_write("out/13a60001.hut", [
                pkt_attach("a.zip b.zip", body="Long"), pkt_attach("c.zip")])
        lo = read("out/13a60001.hlo")
        os.makedirs("netmail", exist_ok=True)
        os.chmod(what, mode)
        try:
            log = unpack_run()
        finally:
            os.chmod(what, 0o755)
        check(read("out/13a60001.hut") == data, what + ": packet is kept")
        check(read("out/13a60001.hlo") == lo, what + ": ?LO is kept")
        check(("Error writing" if what != "netmail" else
               "Unable to write message") in log, what + ": log:\n" + log)


@test
def unpack_attach_stripped(w):
    """StripPathInPKT: Route, Unpack and Route give the same outbound."""
    attach_files("files/a.zip", "files/b.zip")
    attach_msg("files/a.zip files/b.zip", "FLAGS KFS")
    head = "StripPathInPKT\n"
    for _ in range(2):
        run(scan("Route Hold 2:5030/1"), head=head)
        check([m["subj"] for m in pkt_msgs("out/13a60001.hut")] ==
              [b"a.zip b.zip"], "path is removed in the packet")
        check(lo_lines("out/13a60001.hlo") == ["^files/a.zip", "^files/b.zip"],
              "?LO")
        unpack_run(head=head)
        check([m["subj"] for m in rp.netmail()] == ["files/a.zip files/b.zip"],
              "path is restored")


def pkt_attach(subj, **kw):
    m = bytearray(rp.pkt_msg(subj, **kw))
    m[10] |= H_FILE
    return bytes(m)


@test
def unpack_mixed_packet(w):
    """Unpack of a packet with and without file attaches. An attach may be
    marked only with ^AFLAGS FIL."""
    attach_files("files/a.zip", "files/c.zip")
    rp.pkt_write("out/13a60001.hut", [
        rp.pkt_msg("m1"), pkt_attach("a.zip"), rp.pkt_msg("m2"),
        rp.pkt_msg("c.zip", body="\x01FLAGS FIL\rText"), rp.pkt_msg("m3")])
    with open("out/13a60001.hlo", "w") as f:
        f.write("files/a.zip\nother.zip\n^files/c.zip\n")
    unpack_run()
    check([m["subj"] for m in rp.netmail()] ==
          ["m1", "files/a.zip", "m2", "files/c.zip", "m3"], "all unpacked")
    check(files_in("out") == ["13a60001.hlo"], "packet is removed")
    check(lo_lines("out/13a60001.hlo") == ["other.zip"], "?LO")


@test
def unpack_immediate(w):
    """Unpack of Immediate packets."""
    rp.pkt_write("out/13a60001.iut", [rp.pkt_msg("m1")])
    unpack_run()
    check([m["subj"] for m in rp.netmail()] == ["m1"], "unpacked")
    check(files_in("out") == [], "packet and busy flag removed")


@test
def unpack_outbound_with_dot(w):
    """Unpack of an outbound with a dot in the name: only the directories of
    zones have to have a hex extension."""
    unpack_bso(os.path.join(w, "fido.outb"))


def unpack_bad(mode, rc=0):
    data = rp.pkt_write("out/13a60001.hut", [
        rp.pkt_msg("m1"), rp.pkt_msg(None, raw=rp.BROKEN), rp.pkt_msg("m3")])
    os.makedirs("bad", exist_ok=True)
    run('ScanDir: "netmail" Unpack\nMask: * * * * "nomatch" *\n'
        'Action: Ignore\n', head="BadPackets: %s\n" % mode if mode else "",
        rc=rc)
    check(not os.path.exists("out/13a60001.bsy"), "busy flag removed")
    return data


@test
def unpack_bad_packets(w):
    """BadPackets is applied to a bad packet of the outbound; with Exit the
    busy flag is not left."""
    for mode, rc in ((None, 0), ("Skip", 0), ("Exit", 1)):
        data = unpack_bad(mode, rc)
        check(read("out/13a60001.hut") == data, "%s: packet is kept" % mode)
    data = unpack_bad('Move "bad"')
    got = files_in("bad")
    check(len(got) == 1 and read("bad/" + got[0]) == data and
          files_in("out") == [], "Move: packet moved, got %s" % got)
    unpack_bad("Delete")
    check(files_in("out") == [], "Delete: packet deleted")


@test
def unpack_lo_packets(w):
    """Unpack: packets are found by ?LO wherever they are: APktDir may be
    changed or removed after they were made. ?LO without packets is not
    changed."""
    for d in ("apkt", "apkt" + os.sep, "other", None):
        for x in ("out", "netmail", "files", "apkt", "other"):
            shutil.rmtree(x, ignore_errors=True)
        os.makedirs("apkt")
        os.makedirs("other")
        attach_files("files/a.zip")
        attach_msg("files/a.zip", "FLAGS KFS")
        run(scan("Route Hold 2:5030/1"), head='APktDir: "apkt"\n')
        check(len(files_in("apkt")) == 1 and rp.netmail() == [], "routed")
        os.makedirs("out", exist_ok=True)
        keep = b"~sent.zip\nx.zip\n#apkt.pkt.zip\n"
        for n, data in (("13a60002.flo", b""), ("13a60003.clo", keep)):
            with open("out/" + n, "wb") as f:
                f.write(data)
        unpack_run(head='APktDir: "%s"\n' % d if d else "")
        what = "APktDir %r: " % d
        check(subjects() == ["files/a.zip"], what + "got %r" % subjects())
        check(any("KFS" in c for c in rp.netmail()[0]["ctrl"]), what + "KFS")
        check(files_in("apkt") == [], what + "packet removed")
        check(sorted(files_in("out")) == ["13a60002.flo", "13a60003.clo"],
              what + "outbound %r" % files_in("out"))
        check(read("out/13a60002.flo") == b"", what + "poll is kept")
        check(read("out/13a60003.clo") == keep, what + "?LO is not changed")


@test
def unpack_lo_marks(w):
    """Unpack: only lines with ^ are packets of RNtrack."""
    lo = ["pkts/1.pkt", "#pkts/2.pkt", "~pkts/3.pkt", "^pkts/4.PKT",
          "^pkts/5.zip"]
    data = {}
    for n in (1, 2, 3, 4):
        name = "pkts/%d.%s" % (n, "PKT" if n == 4 else "pkt")
        data[name] = rp.pkt_write(name, [rp.pkt_msg("m%d" % n)])
    attach_files("pkts/5.zip")
    os.makedirs("out")
    with open("out/13a60001.hlo", "w") as f:
        f.write("\n".join(lo) + "\n")
    unpack_run()
    check(subjects() == ["m4"], "got %r" % subjects())
    check(sorted(files_in("pkts")) == ["1.pkt", "2.pkt", "3.pkt", "5.zip"],
          "files %r" % files_in("pkts"))
    check(lo_lines("out/13a60001.hlo") == [lo[0], lo[1], lo[4]], "?LO %r" %
          lo_lines("out/13a60001.hlo"))


@test
def unpack_filebox(w):
    """Unpack: an attach from a file box is unpacked, its file is found in the
    box, and the next Route to the same box does not damage it."""
    head = 'FileBoxDir: "fbox"\nUseFileBoxes\n'
    box = "fbox/2.5030.1.0"
    for kfs in (False, True):
        for x in ("out", "netmail", "files", "fbox"):
            shutil.rmtree(x, ignore_errors=True)
        os.makedirs("fbox")
        attach_files("files/a.zip")
        attach_msg("files/a.zip", *(["FLAGS KFS"] if kfs else []))
        what = "KFS %s: " % kfs
        for _ in range(2):
            run(scan("Route Hold 2:5030/1"), head=head)
            got = files_in(box)
            check(rp.netmail() == [] and len(got) == 2 and "a.zip" in got,
                  what + "routed %r" % got)
            check(read(box + "/a.zip") == b"files/a.zip", what + "the file")
            unpack_run(head=head)
            check([x.replace("\\", "/") for x in subjects()] ==
                  [box + "/a.zip"], what + "got %r" % subjects())
            check(any("KFS" in c for c in rp.netmail()[0]["ctrl"]) == kfs,
                  what + "the flag")
            check(files_in(box) == ["a.zip"] and files_in("out") == [],
                  what + "left %r %r" % (files_in(box), files_in("out")))
            check(read(box + "/a.zip") == b"files/a.zip", what + "the file")


@test
def unpack_same_file(w):
    """Unpack: one file in two messages routed by RNtrack. Both get the path
    and KFS whether they are in one packet or in different ones."""
    apkt = 'APktDir: "apkt"\n'
    strip = "StripPathInPKT\n"
    fbox = 'FileBoxDir: "fbox"\nUseFileBoxes\n'
    bad = []
    for head in ("", strip, apkt, apkt + strip, fbox):
        for kfs in (False, True):
            for x in ("out", "netmail", "files", "apkt", "fbox"):
                shutil.rmtree(x, ignore_errors=True)
            os.makedirs("apkt")
            os.makedirs("fbox")
            attach_files("files/a.zip")
            for n in (1, 2):
                attach_msg("files/a.zip", *(["FLAGS KFS"] if kfs else []),
                           num=n)
            path = ("fbox/2.5030.1.0" if head == fbox else "files") + "/a.zip"
            run(scan("Route Hold 2:5030/1"), head=head)
            check(rp.netmail() == [], "routed")
            unpack_run(head=head)
            got = [(m["subj"].replace("\\", "/"),
                    any("KFS" in c for c in m["ctrl"])) for m in rp.netmail()]
            if got != [(path, kfs)] * 2 or files_in("out") or \
                    files_in("apkt"):
                bad.append("%r, KFS %s: %r %r" % (head, kfs, got,
                                                  files_in("out")))
    check(not bad, "\n".join(bad))


@test
def unpack_lo_bad_packet(w):
    """Unpack: a packet of ?LO which is bad or has a skipped message does not
    affect other packets of the same ?LO."""
    for first in (False, True):
        for skip in (False, True):
            data = long_case()
            os.unlink("out/13a60001.hut")
            shutil.rmtree("apkt", ignore_errors=True)
            good = rp.pkt_write("apkt/1.pkt", [pkt_attach("c.zip")])
            left = rp.pkt_write("apkt/2.pkt", [
                pkt_attach("a.zip b.zip", body="Long")] if skip else [
                pkt_attach("files/x.zip"), rp.pkt_msg(None, raw=rp.BROKEN),
                rp.pkt_msg("m3")])
            pkts = ["^apkt/1.pkt", "^apkt/2.pkt"]
            x = ["^files/x.zip"]
            with open("out/13a60001.hlo", "w") as f:
                f.write("\n".join(["^files/c.zip"] + LONG_LO + x +
                                  (pkts if first else pkts[::-1])) + "\n")
            unpack_run()
            what = "good first %s, skip %s: " % (first, skip)
            check("files/c.zip" in subjects(), what + "%r" % subjects())
            check(files_in("apkt") == ["2.pkt"] and
                  read("apkt/2.pkt") == left, what + "packets")
            check(lo_lines("out/13a60001.hlo") == LONG_LO + x + pkts[1:],
                  what + "?LO %r" % lo_lines("out/13a60001.hlo"))


@test
def attach_to_itself(w):
    """CopyAttach and MoveAttach to the directory where the file is."""
    for action in ("CopyAttach", "MoveAttach"):
        attach_files("files/a.zip")
        attach_msg("files/a.zip")
        run(scan(action + ' "files"'))
        check(os.path.exists("files/a.zip") and
              read("files/a.zip") == b"files/a.zip", action + ": file is kept")


@test
def unpack_keeps_files_in_apktdir(w):
    """An attached file which lies in APktDir is not a packet."""
    head = 'APktDir: "apkt"\nBadPackets: Delete\n'
    os.makedirs("apkt")
    attach_files("apkt/doc.zip")
    rp.pkt_write("out/13a60001.hut", [rp.pkt_msg("m1")])
    with open("out/13a60001.hlo", "w") as f:
        f.write("apkt/doc.zip\n")
    unpack_run(head=head)
    check(os.path.exists("apkt/doc.zip"), "the file is kept")
    check(lo_lines("out/13a60001.hlo") == ["apkt/doc.zip"], "?LO is kept")


@test
def unpack_write_error(w):
    """Unpack: when the base is read only, the packet is kept."""
    rt.unix_only("permissions")
    if os.getuid() == 0:
        raise rt.Skip("root ignores permissions")
    data = rp.pkt_write("out/13a60001.hut", [pkt_attach("files/a.zip")])
    with open("out/13a60001.hlo", "w") as f:
        f.write("files/a.zip\n^apkt/00000001.pkt\nfiles/b.zip\n")
    apkt = rp.pkt_write("apkt/00000001.pkt", [pkt_attach("files/b.zip")])
    lo = read("out/13a60001.hlo")
    attach_files("files/a.zip", "files/b.zip")
    os.makedirs("netmail")
    os.chmod("netmail", 0o555)
    try:
        unpack_run(head='APktDir: "apkt"\n')
    finally:
        os.chmod("netmail", 0o755)
    check(read("out/13a60001.hut") == data, "packet is kept")
    check(read("apkt/00000001.pkt") == apkt, "APKT is kept")
    check(read("out/13a60001.hlo") == lo, "?LO is kept")


@test
def unpack_brake(w):
    """The Brake! packets are not unpacked (as before)."""
    data = rp.pkt_write("out/fidonet.2.5030.1.0.hold.mail",
                        [rp.pkt_msg("m1")])
    unpack_run(head="UseBrake\n")
    check(read("out/fidonet.2.5030.1.0.hold.mail") == data, "not changed")


@test
def strip_path_in_pkt(w):
    """StripPathInPKT: the subject of a packed file attach has only the names
    of the files, ?LO has the full paths."""
    attach_files("files/a.zip", "files/b.zip")
    attach_msg("files/a.zip files/b.zip")
    msg_create("netmail", 2, H_LOCAL, "either/or")
    log = run(scan("Route Hold 2:5030/1") +
              'Action: Display "Subj: @Subject."\n', head="StripPathInPKT\n")
    check("Subj: files/a.zip files/b.zip." in log, "the message itself is not "
          "changed\n" + log)
    check([m["subj"] for m in pkt_msgs("out/13a60001.hut")] ==
          [b"a.zip b.zip", b"either/or"], "path removed from attach only, got "
          "%r" % [m["subj"] for m in pkt_msgs("out/13a60001.hut")])
    check(lo_lines("out/13a60001.hlo") == ["files/a.zip", "files/b.zip"],
          "?LO entries")


@test
def files_respect_umask(w):
    """Created files follow the umask of the process."""
    rt.unix_only("umask")
    attach_files("files/a.zip")
    attach_msg("files/a.zip")
    old = os.umask(0o027)
    try:
        run(scan("Route Hold 2:5030/1"))
    finally:
        os.umask(old)
    for n in ("13a60001.hut", "13a60001.hlo"):
        check(os.stat("out/" + n).st_mode & 0o777 == 0o640, "%s has mode %o" %
              (n, os.stat("out/" + n).st_mode & 0o777))


@test
def file_inbound_restored_after_locked(w):
    """A Locked message of a ScanDir with its own FileInbound does not change
    FileInbound of the next ScanDirs."""
    attach_files("inb1/a.zip", "inb2/a.zip")
    msg_create("net1", 1, H_LOCAL | H_FILE, "a.zip", "FLAGS LOK")
    attach_msg("a.zip")
    act = 'Mask: * * * * * *\nAction: Route Hold 2:5030/1\n'
    run('ScanDir: "net1"\nFileInbound: "inb1"\n' + act +
        'ScanDir: "netmail"\n' + act, head='FileInbound: "inb2"\n')
    check(lo_lines("out/13a60001.hlo") == ["inb2/a.zip"], "global inbound, "
          "got %r" % lo_lines("out/13a60001.hlo"))


@test
def unpack_aso(w):
    """Unpack of an ASO outbound."""
    route_all(["2:5030/1", "2:5030/1.5"], head="UseASO\n")
    unpack_run(head="UseASO\n")
    check(sorted(m["subj"] for m in rp.netmail()) == ["m1", "m2"],
          "all messages unpacked")


# --------------------------------------------------------------------------
# Kludges and templates
# --------------------------------------------------------------------------

@test
def add_kludge(w):
    """AddKludge adds the kludge with the name and the value."""
    msg_create("netmail", 1, H_LOCAL, "hello")
    run(scan('AddKludge "XKLUDGE" "value 1"\nAction: Rewrite * * * * * *'))
    check("XKLUDGE value 1" in msg_read("netmail/1.msg")["ctrl"],
          "kludge added, got %r" % msg_read("netmail/1.msg")["ctrl"])


@test
def add_kludge_long(w):
    """AddKludge with a name and a value of the maximum config length."""
    msg_create("netmail", 1, H_LOCAL, "hello")
    name, value = "N" * 600, "V" * 2000
    run(scan('AddKludge "%s" "%s"\nAction: Rewrite * * * * * *' %
             (name, value)))
    ctrl = msg_read("netmail/1.msg")["ctrl"]
    check(any(k.startswith(name) and k.endswith(value) for k in ctrl),
          "long kludge added")


@test
def add_note(w):
    """AddNote prepends the template to the message text."""
    with open("note.tpl", "w") as f:
        f.write("Note line\n")
    msg_create("netmail", 1, H_LOCAL, "hello")
    run(scan('AddNote "note.tpl"'))
    body = read("netmail/1.msg")[190:].split(b"\0")[0]
    check(b"Note line\r" in body and b"Test message body." in body and
          body.index(b"Note line") < body.index(b"Test message body."),
          "note prepended, got %r" % body)


# --------------------------------------------------------------------------

def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--rntrack", required=True)
    ap.add_argument("--msgtool", required=True)
    ap.add_argument("-k", default="")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--keep", action="store_true")
    ARGS = ap.parse_args()
    ARGS.rntrack = os.path.abspath(ARGS.rntrack)
    ARGS.msgtool = os.path.abspath(ARGS.msgtool)
    rt.ARGS = ARGS
    rp.ARGS = ARGS

    failed = 0
    cwd = os.getcwd()
    for t in TESTS:
        if ARGS.k not in t.__name__:
            continue
        w = tempfile.mkdtemp(prefix="rnt-")
        os.chdir(w)
        try:
            t(w)
            print("PASS  %s" % t.__name__)
            ok = True
        except rt.Skip as e:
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

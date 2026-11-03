#!/usr/bin/env python3
#
#  RNtrack regression tests for too long and broken string fields
#  (toUserName, fromUserName, subject) of packed messages and messages read
#  from JAM, Squish and *.MSG bases.
#
#  Usage: run_pkt_tests.py --rntrack <rntrack> --msgtool <msgtool>
#                          [-k <substring>] [-v] [--keep]
#
#  Run it also against an AddressSanitizer build of RNtrack: any ASan or
#  glibc "buffer overflow detected" report fails the test.
#

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile

import run_tests as rt
from run_tests import TestFailure, check, create, squish_read, jam_read, \
    msg_create, msg_read, flags_of

ARGS = None

# --------------------------------------------------------------------------
# Packets
# --------------------------------------------------------------------------


def pkt_header():
    """FSC-0048 type 2+ packet header 2:5030/1 -> 2:5030/1997, 58 bytes."""
    h = struct.pack("<12H", 1, 1997, 2024, 0, 5, 20, 1, 0, 0, 2, 5030, 5030)
    h += bytes([0xfe, 0]) + b"\0" * 8 + struct.pack("<HH", 2, 2)
    h += struct.pack("<HH", 0, 0x0100) + bytes([0, 0])
    h += struct.pack("<5H", 0x0001, 2, 2, 0, 0) + b"\0" * 4
    assert len(h) == 58
    return h


def pkt_msg(subj, to="Tester", frm="Sender", body="Body", raw=None):
    """A packed message. If raw is given, it replaces the strings and the
    text (to build broken messages)."""
    m = struct.pack("<7H", 2, 1, 1997, 5030, 5030, 0x0001, 0)
    m += b"05 Jan 24  20:01:00\0"
    if raw is not None:
        return m + raw
    text = ("\x01INTL 2:5030/1997 2:5030/1 \r\x01MSGID: 2:5030/1 1234\r" +
            body + "\r").encode("latin-1")
    return (m + to.encode("latin-1") + b"\0" + frm.encode("latin-1") + b"\0" +
            subj.encode("latin-1") + b"\0" + text + b"\0")


def pkt_write(path, msgs, tail=b"\0\0"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    data = pkt_header() + b"".join(msgs) + tail
    with open(path, "wb") as f:
        f.write(data)
    return data


def pkt_parse(path):
    """Parse a packet: list of {'to', 'from', 'subj', 'text'} (bytes)."""
    with open(path, "rb") as f:
        data = f.read()
    msgs = []
    p = 58
    while p + 2 <= len(data) and struct.unpack_from("<H", data, p)[0] == 2:
        p += 34
        fields = []
        for _ in range(4):
            e = data.index(b"\0", p)
            fields.append(data[p:e])
            p = e + 1
        msgs.append(dict(zip(("to", "from", "subj", "text"), fields)))
    return msgs


def out_pkts():
    """Packed messages of all packets created in the outbound."""
    msgs = []
    for root, _, names in os.walk("out"):
        for n in sorted(names):
            if n.lower().endswith("ut"):
                msgs += pkt_parse(os.path.join(root, n))
    return msgs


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


def run(scandirs, bad_messages="Skip", rc=0):
    """Run RNtrack in the current directory. Returns the log."""
    for d in ("out", "jam", "sq", "netmail"):
        os.makedirs(d, exist_ok=True)
    cfg = CONFIG_HEAD
    if bad_messages is not None:
        cfg += "BadMessages: %s\n" % bad_messages
    with open("rntrack.cfg", "w") as f:
        f.write(cfg + scandirs)
    # smapi leaks memory when reading JAM; that is not what is tested here
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")
    res = subprocess.run([ARGS.rntrack, "-c", "rntrack.cfg"], env=env,
                         capture_output=True, text=True, errors="replace")
    log = ""
    if os.path.exists("rntrack.log"):
        with open("rntrack.log", errors="replace") as f:
            log = f.read()
    if ARGS.verbose:
        print(log + res.stdout + res.stderr)
    out = res.stdout + res.stderr
    check("AddressSanitizer" not in out and "buffer overflow" not in out,
          "no memory errors\n%s" % out[-3000:])
    if rc == 0:
        check(res.returncode == 0, "rntrack exit code %d\n%s" %
              (res.returncode, log))
    else:
        check(res.returncode != 0, "rntrack exits with an error")
    return log


def netmail():
    """Messages in the netmail directory ordered by number."""
    names = sorted((f for f in os.listdir("netmail") if f.endswith(".msg")),
                   key=lambda f: int(f[:-4]))
    return [msg_read(os.path.join("netmail", f)) for f in names]


def msg_raw_fields(path):
    """Raw fixed size header fields of a *.MSG file."""
    with open(path, "rb") as f:
        d = f.read()
    return {"from": d[0:36], "to": d[36:72], "subj": d[72:144]}


def check_terminated(path):
    raw = msg_raw_fields(path)
    for k, v in raw.items():
        check(b"\0" in v, "%s of %s is null terminated" % (k, path))


# --------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------

TESTS = []


def test(func):
    TESTS.append(func)
    return func


S100 = "S" * 100
BROKEN = (b"Tester\0Sender\0Broken subject\x01INTL 2:5030/1997 2:5030/1 \r"
          b"Lost body\r\0")


# ---- Reading packets (ScanDir: "#dir") -----------------------------------

@test
def pkt_long_subject_truncated(w):
    """A null terminated subject longer than 71 characters is truncated with
    a warning; the other fields and messages are not affected."""
    pkt_write("pktin/1.pkt", [pkt_msg(S100, body="One"),
                              pkt_msg("second", body="Two")])
    log = run('ScanDir: "#pktin"\nMask: * * * * * *\n'
              'Action: Copy "netmail"\n')
    m = netmail()
    check(len(m) == 2, "two messages copied, got %d" % len(m))
    check(m[0]["subj"] == "S" * 71, "subject truncated to 71 characters")
    check(m[0]["ctrl"] and "One" in open("netmail/1.msg", "rb").read()
          .decode("latin-1"), "first body is kept")
    check(m[1]["subj"] == "second", "second message is intact")
    check_terminated("netmail/1.msg")
    check("Subject of message #pktin/1.pkt:1 is too long (100 characters, "
          "71 allowed)" in log, "warning in log")


@test
def pkt_long_names_truncated(w):
    """Too long toUserName and fromUserName do not shift the other
    fields."""
    pkt_write("pktin/1.pkt", [pkt_msg("first", to="T" * 50, frm="F" * 40),
                              pkt_msg("second")])
    log = run('ScanDir: "#pktin"\nMask: * * * * * *\n'
              'Action: Copy "netmail"\n')
    m = netmail()
    check(len(m) == 2, "two messages copied, got %d" % len(m))
    raw = msg_raw_fields("netmail/1.msg")
    check(raw["to"].split(b"\0")[0] == b"T" * 35, "to truncated to 35")
    check(raw["from"].split(b"\0")[0] == b"F" * 35, "from truncated to 35")
    check(m[0]["subj"] == "first", "subject not shifted, got %r" %
          m[0]["subj"])
    check(m[1]["subj"] == "second", "second message is intact")
    check("ToName of message" in log and "FromName of message" in log,
          "warnings in log")


@test
def pkt_subject_limits(w):
    """71 characters is the maximum; 72 characters is too long."""
    pkt_write("pktin/1.pkt", [pkt_msg("A" * 71), pkt_msg("B" * 72)])
    log = run('ScanDir: "#pktin"\nMask: * * * * * *\n'
              'Action: Copy "netmail"\n')
    m = netmail()
    check(m[0]["subj"] == "A" * 71, "71 characters are kept")
    check(m[1]["subj"] == "B" * 71, "72 characters are truncated to 71")
    check(log.count("is too long") == 1, "one warning only")


@test
def pkt_missing_null_bad_packet(w):
    """A subject whose null was not written swallows the text; the strings
    are still read strictly up to the null, then the next message signature
    does not match and the packet is bad (BadPackets, Skip by default)."""
    data = pkt_write("pktin/1.pkt", [pkt_msg("first"),
                                     pkt_msg(None, raw=BROKEN),
                                     pkt_msg("third")])
    log = run('ScanDir: "#pktin"\nMask: * * * * * *\n'
              'Action: Copy "netmail"\n')
    m = netmail()
    check(m[0]["subj"] == "first", "first message copied")
    check("Wrong signature in PKT 'pktin/1.pkt'" in log and
          "PKT 'pktin/1.pkt' skipped" in log, "packet is bad and skipped")
    with open("pktin/1.pkt", "rb") as f:
        check(f.read() == data, "packet is not changed")


@test
def pkt_missing_null_in_name(w):
    """toUserName without the null: the strings shift, the packet turns out
    to be bad."""
    raw = (b"Tester" + b"Sender\0Subject\0\x01INTL 2:5030/1997 2:5030/1 \r"
           b"Body\r\0")
    pkt_write("pktin/1.pkt", [pkt_msg(None, raw=raw), pkt_msg("second")])
    log = run('ScanDir: "#pktin"\nMask: * * * * * *\n'
              'Action: Copy "netmail"\n')
    check("Wrong signature in PKT 'pktin/1.pkt'" in log, "packet is bad")


@test
def pkt_rebuild_keeps_long_fields(w):
    """Deleting a message rebuilds the packet: other messages, including the
    one with too long fields, are copied as is."""
    long_msg = pkt_msg("X" * 300, to="T" * 50)
    third = pkt_msg("third")
    pkt_write("pktin/1.pkt", [long_msg, pkt_msg("second"), third])
    run('ScanDir: "#pktin"\nMask: * * * * "second" *\nAction: Delete\n')
    with open("pktin/1.pkt", "rb") as f:
        data = f.read()
    check(data == pkt_header() + long_msg + third + b"\0\0",
          "packet is rebuilt byte by byte without 'second'")


@test
def pkt_rebuild_normal_packet(w):
    """Rebuilding a normal packet gives the same packet without the deleted
    message (regression)."""
    msgs = [pkt_msg("first"), pkt_msg("second"), pkt_msg("third")]
    pkt_write("pktin/1.pkt", msgs)
    run('ScanDir: "#pktin"\nMask: * * * * "second" *\nAction: Delete\n')
    with open("pktin/1.pkt", "rb") as f:
        check(f.read() == pkt_header() + msgs[0] + msgs[2] + b"\0\0",
              "packet rebuilt correctly")


@test
def pkt_move_all(w):
    """Moving all messages removes the packet (regression)."""
    pkt_write("pktin/1.pkt", [pkt_msg(S100), pkt_msg("second")])
    run('ScanDir: "#pktin"\nMask: * * * * * *\nAction: Move "netmail"\n')
    check(not os.path.exists("pktin/1.pkt"), "packet removed")
    check(len(netmail()) == 2, "two messages moved")


# ---- Recode action and its char map table --------------------------------

def recode_run(table, rc=0):
    with open("table.txt", "w") as f:
        f.write(table)
    return run('ScanDir: "netmail"\nMask: * * * * * *\n'
               'Action: Recode "table.txt"\n', rc=rc)


@test
def recode_message(w):
    """Recode converts the names, the subject and the text (regression)."""
    msg_create("netmail", 1, 0x0100, "ABC")
    recode_run("65 97\n84 116\n")
    raw = msg_raw_fields("netmail/1.msg")
    check(raw["subj"].split(b"\0")[0] == b"aBC", "subject recoded, got %r" %
          raw["subj"].split(b"\0")[0])
    check(raw["from"].split(b"\0")[0] == b"tester", "from recoded")
    check(raw["to"].split(b"\0")[0] == b"tester", "to recoded")
    with open("netmail/1.msg", "rb") as f:
        check(b"test message body." in f.read(), "text recoded")
    check_terminated("netmail/1.msg")


@test
def recode_full_length_subject(w):
    """A subject of the full field length (71 characters) is recoded and
    keeps its terminating zero."""
    msg_create("netmail", 1, 0x0100, "A" * 71)
    recode_run("65 97\n")
    raw = msg_raw_fields("netmail/1.msg")
    check(raw["subj"] == b"a" * 71 + b"\0", "subject recoded, got %r" %
          raw["subj"])


@test
def recode_table_bad_values(w):
    """Char codes outside 0..255 in the char map table are a config error:
    a negative code is not used as an index before the table, a too big one
    is not truncated."""
    for line in ("-1 65", "-200 65", "4294967295 65", "4294967296 65",
                 "65 256", "65 -1", "65 4294967361"):
        msg_create("netmail", 1, 0x0100, "ABC")
        log = recode_run("66 98\n%s\n" % line, rc=1)
        check("table.txt: Error in line 2." in log,
              "%r: error in the log\n%s" % (line, log))
        raw = msg_raw_fields("netmail/1.msg")
        check(raw["subj"].split(b"\0")[0] == b"ABC",
              "%r: message is not changed" % line)


# ---- Packets without the terminating zero word ---------------------------

NO_TERMINATOR = ((b"\0", "one zero byte"), (b"", "nothing"))
TERM_WARNING = "missing or incomplete terminator in PKT 'pktin/1.pkt'"


@test
def pkt_no_terminator_move(w):
    """A packet which ends with one zero byte or without the zero word (e.g.
    D'Bridge 4) is not bad: a moved message is removed from it, the packet is
    rebuilt with the zero word, and the next run does not move it again."""
    for tail, what in NO_TERMINATOR:
        shutil.rmtree("pktin", ignore_errors=True)
        shutil.rmtree("netmail", ignore_errors=True)
        first = pkt_msg("first")
        pkt_write("pktin/1.pkt", [first, pkt_msg("second")], tail=tail)
        cfg = ('ScanDir: "#pktin"\nMask: * * * * "second" *\n'
               'Action: Move "netmail"\n')
        log = run(cfg)
        check(TERM_WARNING in log, "%s: warning in log" % what)
        check("Error" not in log and "skipped" not in log,
              "%s: packet is not bad\n%s" % (what, log))
        check([m["subj"] for m in netmail()] == ["second"],
              "%s: message moved" % what)
        with open("pktin/1.pkt", "rb") as f:
            check(f.read() == pkt_header() + first + b"\0\0",
                  "%s: packet rebuilt with the zero word" % what)
        run(cfg)
        check(len(netmail()) == 1, "%s: not moved again" % what)


@test
def pkt_no_terminator_unchanged(w):
    """A packet without the zero word whose messages are all kept is not
    changed and is not reported bad."""
    for tail, what in NO_TERMINATOR:
        shutil.rmtree("pktin", ignore_errors=True)
        shutil.rmtree("netmail", ignore_errors=True)
        data = pkt_write("pktin/1.pkt", [pkt_msg("first"),
                                         pkt_msg("second")], tail=tail)
        log = run('ScanDir: "#pktin"\nMask: * * * * * *\n'
                  'Action: Copy "netmail"\n')
        check(TERM_WARNING in log, "%s: warning in log" % what)
        check("Error" not in log and "skipped" not in log,
              "%s: packet is not bad\n%s" % (what, log))
        check(len(netmail()) == 2, "%s: two messages copied" % what)
        with open("pktin/1.pkt", "rb") as f:
            check(f.read() == data, "%s: packet is not changed" % what)


@test
def pkt_no_terminator_move_all(w):
    """Moving all messages from a packet without the zero word removes the
    packet."""
    for tail, what in NO_TERMINATOR:
        shutil.rmtree("pktin", ignore_errors=True)
        shutil.rmtree("netmail", ignore_errors=True)
        pkt_write("pktin/1.pkt", [pkt_msg("first"), pkt_msg("second")],
                  tail=tail)
        run('ScanDir: "#pktin"\nMask: * * * * * *\n'
            'Action: Move "netmail"\n')
        check(not os.path.exists("pktin/1.pkt"), "%s: packet removed" % what)
        check(len(netmail()) == 2, "%s: two messages moved" % what)


@test
def pkt_one_garbage_byte_is_bad(w):
    """One non-zero byte after the last message is garbage: the packet is
    bad as before."""
    data = pkt_write("pktin/1.pkt", [pkt_msg("first")], tail=b"\x01")
    log = run('ScanDir: "#pktin"\nMask: * * * * * *\n'
              'Action: Copy "netmail"\n')
    check("Unable to read signature from PKT 'pktin/1.pkt'" in log and
          "PKT 'pktin/1.pkt' skipped" in log, "packet is bad and skipped")
    check(TERM_WARNING not in log, "no warning about the terminator")
    with open("pktin/1.pkt", "rb") as f:
        check(f.read() == data, "packet is not changed")


# ---- Unpacking outbound (ScanDir: ... Unpack) ----------------------------

def unpack_run():
    return run('ScanDir: "netmail" Unpack\nMask: * * * * "nomatch" *\n'
               'Action: Ignore\n')


@test
def unpack_long_fields(w):
    """Unpacking outbound: too long fields are truncated with a warning and
    do not overwrite the neighbouring fields."""
    pkt_write("out/13a60001.out", [pkt_msg("S" * 72, frm="F" * 40),
                                   pkt_msg("second")])
    log = unpack_run()
    m = netmail()
    check(len(m) == 2, "two messages unpacked, got %d" % len(m))
    raw = msg_raw_fields("netmail/1.msg")
    check(raw["to"].split(b"\0")[0] == b"Tester", "to is kept, got %r" %
          raw["to"].split(b"\0")[0])
    check(raw["from"].split(b"\0")[0] == b"F" * 35, "from truncated to 35")
    check(m[0]["subj"] == "S" * 71, "subject truncated to 71")
    check_terminated("netmail/1.msg")
    check("FromName" in log and "Subject" in log, "warnings in log")


@test
def unpack_missing_null(w):
    """Unpacking outbound: a string which lost its null breaks the message
    structure; the packet is reported destroyed and kept."""
    pkt_write("out/13a60001.out", [pkt_msg("first"),
                                   pkt_msg(None, raw=BROKEN),
                                   pkt_msg("third")])
    log = unpack_run()
    check("Destroyed packet" in log, "error in log")
    check(os.path.exists("out/13a60001.out"), "packet is kept")


@test
def unpack_no_trailer(w):
    """Unpacking outbound: complete messages without the final two nulls are
    unpacked and the packet is removed (as before)."""
    pkt_write("out/13a60001.out", [pkt_msg("first"), pkt_msg("second")],
              tail=b"")
    log = unpack_run()
    check(len(netmail()) == 2, "two messages unpacked")
    check(not os.path.exists("out/13a60001.out"), "packet removed")
    check("Destroyed" not in log, "no errors")


@test
def unpack_truncated_packet(w):
    """Unpacking outbound: a packet cut in the middle of a string does not
    make RNtrack read past the end of the data."""
    pkt_write("out/13a60001.out", [pkt_msg("first")[:40]], tail=b"")
    log = unpack_run()
    check("Destroyed packet" in log, "error in log")
    check(os.path.exists("out/13a60001.out"), "packet is kept")


# ---- Reading bases and packing -------------------------------------------

@test
def msg_base_unterminated_fields(w):
    """*.MSG fields filling the whole field without the null are read with
    a warning and packed within the FTS-0001 limits."""
    msg_create("netmail", 1, 0x0100, "S" * 72)
    with open("netmail/1.msg", "r+b") as f:
        f.write(b"F" * 36 + b"T" * 36 + b"S" * 72)
    log = run('ScanDir: "netmail"\nMask: * * * * * *\n'
              'Action: Route Normal 2:5030/1\n')
    msgs = out_pkts()
    check(len(msgs) == 1, "one packed message, got %d" % len(msgs))
    check(msgs[0]["subj"] == b"S" * 71, "subject 71 characters")
    check(msgs[0]["from"] == b"F" * 35 and msgs[0]["to"] == b"T" * 35,
          "names 35 characters")
    check(log.count("is too long") == 3, "three warnings in log")


@test
def squish_unterminated_fields(w):
    """Squish fields without the null are read with a warning and packed
    within the FTS-0001 limits."""
    os.environ["MSGTOOL_FROM"] = "F" * 36
    os.environ["MSGTOOL_TO"] = "T" * 36
    try:
        create("squish", "sq/net", 0x0100, "S" * 72)
    finally:
        del os.environ["MSGTOOL_FROM"]
        del os.environ["MSGTOOL_TO"]
    log = run('ScanDir: "$sq/net"\nMask: * * * * * *\n'
              'Action: Route Normal 2:5030/1\n')
    msgs = out_pkts()
    check(len(msgs) == 1, "one packed message, got %d" % len(msgs))
    check(msgs[0]["subj"] == b"S" * 71, "subject 71 characters, got %d" %
          len(msgs[0]["subj"]))
    check(msgs[0]["from"] == b"F" * 35 and msgs[0]["to"] == b"T" * 35,
          "names 35 characters")
    check(log.count("is too long") == 3, "three warnings in log")


@test
def squish_copy_to_jam_limits(w):
    """Squish -> JAM: truncated fields are written terminated."""
    os.environ["MSGTOOL_FROM"] = "F" * 36
    try:
        create("squish", "sq/net", 0x0100, "S" * 72)
    finally:
        del os.environ["MSGTOOL_FROM"]
    run('ScanDir: "$sq/net"\nMask: * * * * * *\nAction: Copy "@jam/net"\n')
    m = jam_read("jam/net")[0]
    check(m["subj"] == "S" * 71, "subject 71 characters")


@test
def jam_to_pkt_normal(w):
    """JAM -> packet with normal fields (regression)."""
    create("jam", "jam/net", 0x0100, "Hello")
    run('ScanDir: "@jam/net"\nMask: * * * * * *\n'
        'Action: Route Normal 2:5030/1\n')
    msgs = out_pkts()
    check(len(msgs) == 1 and msgs[0]["subj"] == b"Hello" and
          msgs[0]["to"] == b"Tester", "message packed correctly")


# ---- Fields set by actions -----------------------------------------------

@test
def rewrite_long_names_from_action(w):
    """Rewrite with too long names and subject in the action: truncated with
    a warning, no buffer overflow."""
    msg_create("netmail", 1, 0x0100, "first")
    log = run('ScanDir: "netmail"\nMask: * * * * * *\n'
              'Action: Rewrite "%s" * "%s" * "%s" *\n' %
              ("F" * 50, "T" * 50, "S" * 100))
    raw = msg_raw_fields("netmail/1.msg")
    check(raw["from"].split(b"\0")[0] == b"F" * 35, "from truncated")
    check(raw["to"].split(b"\0")[0] == b"T" * 35, "to truncated")
    check(raw["subj"].split(b"\0")[0] == b"S" * 71, "subject truncated")
    check_terminated("netmail/1.msg")
    check(log.count("is too long") >= 3, "warnings in log")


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

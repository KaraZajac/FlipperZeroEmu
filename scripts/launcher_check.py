#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Check the launcher's and the tools' own functions: no firmware, no emulator.

    scripts/launcher_check.py

What a run on a firmware does not come to by itself: a file that is cut
short, a command that is killed at a bad moment, an answer that comes late.
The launcher is loaded as a module here, with a folder of its own for its
devices, and what it would ask an emulator is answered by stand-ins.  Every
check is of something that went wrong once.  Exit status 0 = pass.
"""
import argparse
import contextlib
import errno
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import types

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from files_check import ROOT, check, results                # noqa: E402
import check_limit  # noqa: E402

FLASH = 1 << 20


def launcher(work):
    """The launcher as a module, with its devices in a folder of ours"""
    loader = importlib.machinery.SourceFileLoader("launcher",
                                                  str(ROOT / "flipperemu"))
    spec = importlib.util.spec_from_loader("launcher", loader)
    mod = importlib.util.module_from_spec(spec)
    was, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = was
    mod.DEVICES = work / "devices"
    return mod


def said(fn, *args, **kw):
    """(what it gave, or the exception that it ended with; all it printed)"""
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            got = fn(*args, **kw)
    except (SystemExit, KeyboardInterrupt, Exception) as e:  # noqa: BLE001
        got = e
    return got, out.getvalue()


@contextlib.contextmanager
def instead(thing, **names):
    """Something else in a module's or an object's names for a while"""
    had = {k: getattr(thing, k) for k in names}
    for k, v in names.items():
        setattr(thing, k, v)
    try:
        yield
    finally:
        for k, v in had.items():
            setattr(thing, k, v)


def command(L, *words):
    """A launcher command, in this process: (its exit status or what it
    ended with, all it printed)"""
    with instead(sys, argv=["flipperemu", *map(str, words)]):
        return said(L.main)


def ends(got, *words):
    """It ended with a sentence of its own (and no traceback) that has these
    words"""
    return isinstance(got, SystemExit) and isinstance(got.code, str) \
        and all(w in got.code for w in words)


def new_device(L, name, **files):
    """A device's folder with these files: flash="x" is an x in flash.img"""
    dev = L.Device(name)
    shutil.rmtree(dev.dir, ignore_errors=True)
    dev.dir.mkdir(parents=True)
    for attr, text in files.items():
        getattr(dev, attr).write_bytes(text)
    return dev


# ------------------------------------------------------- firmware, the flash

def dfu(*elements):
    body = b"".join(struct.pack("<II", a, len(x)) + x for a, x in elements)
    head = b"Target" + bytes(260) + struct.pack("<II", len(body), len(elements))
    return (b"DfuSe\x01" + struct.pack("<IB", 11 + len(head) + len(body), 1)
            + head + body)


def elf(addr, data):
    head = b"\x7fELF\x01\x01\x01" + bytes(9) + struct.pack(
        "<HHIIIIIHHHHHH", 2, 40, 1, addr, 52, 0, 0, 52, 32, 1, 0, 0, 0)
    return head + struct.pack("<IIIIIIII", 1, 84, addr, addr, len(data),
                              len(data), 5, 4) + data


def firmware(L, work):
    old = b"\x11" * FLASH
    fw = work / "firmware"
    fw.mkdir()
    base = 0x08000000

    parts = (base, b"\xaa" * 4096), (base + 0x8000, b"\x55" * 200000)
    made = {"cut.dfu": dfu(*parts)[:-150000], "cut.elf": elf(*parts[1])[:-9],
            "empty.bin": b"", "far.dfu": dfu((base + 0xD7000, b"\x55" * 4096)),
            "good.dfu": dfu(*parts)}
    for name, data in made.items():
        (fw / name).write_bytes(data)
    with tarfile.open(fw / "whole.tgz", "w:gz") as tar:
        info = tarfile.TarInfo("f7-update-x/firmware.dfu")
        noise = dfu((base, os.urandom(100000)))
        info.size = len(noise)
        tar.addfile(info, io.BytesIO(noise))
    (fw / "cut.tgz").write_bytes((fw / "whole.tgz").read_bytes()[:-50000])

    for name, why in (("cut.dfu", "ends early: 50000 of the 200000 bytes"),
                      ("cut.elf", "ends early: 199991 of the 200000 bytes"),
                      ("cut.tgz", "ends early"), ("empty.bin", "empty")):
        dev = new_device(L, "flash", flash=old)
        got, _ = command(L, "-d", "flash", "flash", fw / name)
        check(f"flash of a firmware file that was cut short ({name}): refused, "
              "and the flash is as it was",
              ends(got, why) and dev.flash.read_bytes() == old, repr(got))
    dev = new_device(L, "flash", flash=old)
    got, _ = command(L, "-d", "flash", "flash", "--erase-all", fw / "far.dfu")
    check("flash --erase-all of an image that does not fit: refused before "
          "anything is erased",
          ends(got, "not flashed", "0x80d7000") and
          dev.flash.read_bytes() == old, repr(got))
    dev.save_info(resources="/of/the/one/before.tgz")
    got, out = command(L, "-d", "flash", "flash", fw / "good.dfu")
    flash = dev.flash.read_bytes()
    check("... and a whole one: flashed, with the rest of the flash as it was "
          "and no resources of the firmware before it",
          got == 0 and flash[:4096] == parts[0][1] and
          flash[0x8000:0x8000 + 200000] == parts[1][1] and
          flash[4096:0x8000] == old[4096:0x8000] and len(flash) == FLASH and
          dev.info().get("resources") is None and
          dev.info()["firmware"] == "good.dfu", f"{got!r}\n{out}")

    dev = new_device(L, "print", flash=old)
    dev.save_info(firmware="the old one")
    with instead(L, QEMU=pathlib.Path(sys.executable)):
        got, out = command(L, "-d", "print", "run", "--headless",
                           "--print-cmd", "-f", fw / "good.dfu")
        new, more = command(L, "-d", "print-new", "run", "--headless",
                            "--print-cmd", "-f", fw / "good.dfu")
    check("run --print-cmd -f FIRMWARE prints the emulator's command and "
          "flashes nothing, and says so",
          got == 0 and "-M flipper-zero" in out and "is not flashed" in out and
          dev.flash.read_bytes() == old and
          dev.info()["firmware"] == "the old one", f"{got!r}\n{out}")
    check("... on a new device too, which it does not make",
          new == 0 and "-M flipper-zero" in more and
          not L.Device("print-new").flash.exists(), f"{new!r}\n{more}")


# ------------------------------------------------------------------- the card

def cards(L, work):
    if not all(map(shutil.which, ("mkfs.vfat", "mcopy", "mdir"))):
        print("  (no dosfstools and mtools here: the card's checks are left "
              "out)")
        return
    res = work / "resources"
    res.mkdir()
    with tarfile.open(res / "good.tgz", "w:gz") as tar:
        folder = tarfile.TarInfo("resources")
        folder.type = tarfile.DIRTYPE
        tar.addfile(folder)             # (as fbt's archives have it)
        noise = os.urandom(50000)
        info = tarfile.TarInfo("resources/apps/a.fap")
        info.size = len(noise)
        tar.addfile(info, io.BytesIO(noise))
    (res / "cut.tgz").write_bytes((res / "good.tgz").read_bytes()[:-20000])
    (res / "text.tgz").write_text("not an archive\n")

    def on_card(dev):
        return subprocess.run(["mdir", "-b", "-i", str(dev.sd), "::/"],
                              capture_output=True, text=True).stdout.split()

    def sd(*words):
        # (the card is made by a program of its own: its words are not ours)
        r = subprocess.run([sys.executable, "-c",
                            "import sys; sys.path.insert(0, sys.argv.pop(1))\n"
                            "import pathlib, launcher_check as c\n"
                            "L = c.launcher(pathlib.Path(sys.argv.pop(1)))\n"
                            "sys.exit(L.main())", str(ROOT / "scripts"),
                            str(work), "-d", "card", "sd", "--size", "64M",
                            *map(str, words)], capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    dev = new_device(L, "card")
    code, out = sd()
    (work / "mine.txt").write_text("mine\n")
    subprocess.run(["mcopy", "-i", str(dev.sd), str(work / "mine.txt"), "::/"],
                   check=True)
    had = on_card(dev)
    check("sd makes a card, with the emulator's own keystores on it",
          code == 0 and had == ["::/subghz/", "::/mine.txt"], f"{had}\n{out}")
    for name, why in (("gone.tgz", "No such file"), ("cut.tgz", "ended before"),
                      ("text.tgz", "no resources for a card")):
        code, out = sd("--resources", res / name)
        check(f"sd --resources with a file that is no resources ({name}): the "
              "card it has stays as it was",
              code and why in out and "is as it was" in out and
              "Traceback" not in out and on_card(dev) == had, out)
    code, out = sd("--resources", res / "good.tgz")
    check("... and with good ones: a new card, with no empty folder "
          "`resources` on it and nothing left beside it",
          code == 0 and on_card(dev) == ["::/apps/", "::/subghz/"] and
          sorted(p.name for p in dev.dir.iterdir()) == ["sd.img"],
          f"{on_card(dev)}\n{out}")


# ----------------------------------------- a snapshot's load that was cut off

class Cut(KeyboardInterrupt):
    """Where a stand-in cuts a command off"""


def killed_load(L, name):
    """A device whose snapshot load was killed: its own files aside, and the
    snapshot's in their places; one of them the device had no file for"""
    own = {"flash.img": b"own flash", "sd.img": b"own card",
           "nvram.bin": b"own nvram", "enclave.keys": b"own keys"}
    dev = new_device(L, name)
    aside = dev.dir / L.SNAP_ASIDE
    aside.mkdir()
    for file, data in own.items():
        (aside / file).write_bytes(data)
        (dev.dir / file).write_bytes(b"the snapshot's")
    (dev.dir / "spi-PA4.bin").write_bytes(b"the snapshot's")
    (aside / "load.json").write_text(json.dumps(
        {"snapshot": "s", "files": [*own, "spi-PA4.bin"]}) + "\n")
    return dev, own


def files_of(dev):
    return {p.name: p.read_bytes() for p in dev.dir.iterdir() if p.is_file()}


def undo(L, work):
    # every call that changes the folder is where it may be cut off
    left, wrong, cuts = [0], [], 0

    def count(real):
        def call(*args, **kw):
            left[0] -= 1
            if left[0] == 0:
                raise Cut
            return real(*args, **kw)
        return call
    while True:
        dev, own = killed_load(L, "undo")
        cuts += 1
        left[0] = cuts
        with instead(os, replace=count(os.replace), unlink=count(os.unlink),
                     rmdir=count(os.rmdir)):
            got, _ = said(L.snap_undo, dev)
        if not isinstance(got, Cut):
            break
        got, _ = said(L.snap_undo, dev)
        if got is not None or files_of(dev) != own or \
                (dev.dir / L.SNAP_ASIDE).exists():
            wrong.append((cuts, got, files_of(dev)))
    check("the undo of a load that was cut off can be cut off itself, at any "
          f"of its {cuts - 1} steps, and the next one has the device's own "
          "files back, and nothing of the snapshot's",
          cuts > 6 and not wrong and files_of(dev) == own, wrong)

    dev, own = killed_load(L, "after")
    fw = work / "firmware" / "good.dfu"
    got, out = command(L, "-d", "after", "flash", fw)
    L.snap_undo(dev)                    # (what the next `run` begins with)
    check("flash after a load that was cut off: the device's own files are "
          "back first, and the firmware stays at the next start",
          got == 0 and "did not come to its end" in out and
          dev.flash.read_bytes()[:16] == b"\xaa" * 16 and
          dev.nvram.read_bytes() == own["nvram.bin"], f"{got!r}\n{out}")
    dev, own = killed_load(L, "after")
    got, _ = command(L, "-d", "after", "enclave", "reset")
    keys = dev.enclave.read_bytes()
    L.snap_undo(dev)
    check("... and so do the keys of `enclave reset`",
          got == 0 and dev.enclave.read_bytes() == keys != own["enclave.keys"],
          repr(got))
    dev, own = killed_load(L, "after")
    said(L.open_card, dev)
    check("... and `push`, `pull`, `ls` have the device's own card, not the "
          "snapshot's", dev.sd.read_bytes() == own["sd.img"],
          dev.sd.read_bytes())

    dev, own = killed_load(L, "loading")
    aside = dev.dir / L.SNAP_ASIDE
    had, hold = files_of(dev), L.snap_hold(aside)
    got, _ = said(L.snap_undo, dev)
    kept = files_of(dev) == had and sorted(
        p.name for p in aside.iterdir()) == sorted([*own, "load.json"])
    os.close(hold)
    again, _ = said(L.snap_undo, dev)
    check("a load that is under way is not undone by another command, which "
          "says so; one whose launcher is gone is",
          ends(got, "is being loaded") and kept and again is None and
          files_of(dev) == own, f"{got!r} {again!r}")


def copies(L, work):
    """copy_file(): a snapshot's copies, on file systems of three kinds"""
    import fcntl
    src = work / "sparse"
    with open(src, "wb") as f:
        f.write(os.urandom(70000))
        f.seek(3 << 20)
        f.write(os.urandom(5000))
        f.truncate(8 << 20)
    data, lseek = src.read_bytes(), os.lseek

    def no_clone(*_):
        raise OSError(errno.EOPNOTSUPP, "not here")

    def no_holes(fd, at, how):
        if how in (os.SEEK_DATA, os.SEEK_HOLE):
            raise OSError(errno.EINVAL, "Invalid argument")
        return lseek(fd, at, how)

    def copy(name):
        got, _ = said(L.copy_file, src, work / name)
        return got is None and (work / name).read_bytes() == data
    with instead(fcntl, ioctl=no_clone):
        whole = copy("copy1")
        small = (work / "copy1").stat().st_blocks * 512
        with instead(os, lseek=no_holes):
            plain = copy("copy2")
    check("a snapshot's copy of a file is the file, on a file system that "
          "clones", copy("copy3"))
    check("... on one that does not, where its holes stay holes "
          f"({small >> 10} KiB of {len(data) >> 10})",
          whole and small < len(data) // 4, small)
    check("... and on one that knows of no holes (it was all zeros there)",
          plain)


# --------------------------------------------- an emulator that is a stand-in

class Asked:
    """A monitor that is told things and has no objections"""

    def __init__(self):
        self.lines = []

    def cmd(self, line):
        self.lines.append(line)
        return ""

    def close(self):
        pass


def stop(L, work):
    """`stop`, to an emulator that does not go"""
    name = f"s{os.getpid()}"            # (a socket's path is a short one)
    with tempfile.TemporaryDirectory(prefix="fe-", dir="/tmp") as short, \
            instead(L, DEVICES=pathlib.Path(short)):
        dev = new_device(L, name)
        with socket.socket(socket.AF_UNIX) as s:
            s.bind(str(dev.monitor))
            s.listen(8)

            def serve():
                with contextlib.suppress(OSError):
                    while True:
                        c, _ = s.accept()
                        kept.append(c)
                        with contextlib.suppress(OSError):  # (only a look)
                            c.sendall(b"QEMU monitor\r\n(qemu) ")
            kept = []
            threading.Thread(target=serve, daemon=True).start()
            quick = types.SimpleNamespace(**{k: getattr(L.time, k) for k in
                                             ("time", "monotonic", "strftime")},
                                          sleep=lambda s: None)
            with instead(L, time=quick):
                got, _ = command(L, "-d", name, "stop")
            for c in kept:
                c.close()
    check("stop, when the emulator is still there after 10 s: said, with an "
          "exit status, and not \"stopped\"",
          ends(got, "still runs"), repr(got))


def pins(L, work):
    """`gpio watch`, with a pin that pulses, beside a record of the user's"""
    dev = new_device(L, "pins")
    pin = [{"pin": "PA7", "label": "A7", "number": 2}]

    def record(path, edges):
        path.write_text("$var wire 1 a PA7 $end\n$dumpvars\n0a\n$end\n" + "".join(
            f"#{(i + 1) * 1000000}\n{(i + 1) % 2}a\n" for i in range(edges)))
    mine, own, runs, m = work / "mine.vcd", dev.dir / "gpio-watch.vcd", [], Asked()

    def begin(_, value):
        runs.append(value)
        record(own, 40)
    with instead(L, open_monitor=lambda d: m, watch_ends=lambda: None,
                 set_header_record=begin,
                 header_record=lambda _: (9, 0, str(mine)) if mine.exists()
                 else (40, 0, str(own)) if runs else None):
        L.Device.running, had = lambda self: True, L.Device.running
        try:
            for edges in (9, 40):       # (said once, and said again)
                record(mine, edges)
                said(L.gpio_watch, dev, pin, "PA7", 0.2)
                check(f"gpio watch beside a record of the user's, of a pin "
                      f"that pulses ({edges} edges): the record is there, and "
                      "goes on", mine.exists() and not m.lines, m.lines)
                m.lines.clear()
            mine.unlink(missing_ok=True)
            _, out = said(L.gpio_watch, dev, pin, "PA7", 0.2)
        finally:
            L.Device.running = had
    check("... and with none, its own record ends with it, and is gone",
          "a PWM's edges" in out and not own.exists() and
          m.lines == ["qom-set /machine header-record off"], (m.lines, out))


# ------------------------------------------- what an emulator is told and says

@contextlib.contextmanager
def monitor(talk):
    """A monitor's socket: talk(connection) is each client's other end, from
    after the greeting"""
    with tempfile.TemporaryDirectory(prefix="fe-", dir="/tmp") as short, \
            socket.socket(socket.AF_UNIX) as s:
        path = f"{short}/monitor.sock"
        s.bind(path)
        s.listen(8)

        def serve():
            with contextlib.suppress(OSError):
                while True:
                    c, _ = s.accept()
                    with contextlib.suppress(OSError), c:
                        c.sendall(b"QEMU monitor\r\n(qemu) ")
                        talk(c)
        threading.Thread(target=serve, daemon=True).start()
        yield path


def heard(c):
    """A line that a client sent"""
    line = b""
    while not line.endswith(b"\n"):
        part = c.recv(1)
        if not part:
            raise OSError("gone")
        line += part
    return line.strip().decode()


def talking(L, work):
    import fe_monitor
    lines = []

    def talk(c):
        while True:
            line = heard(c)
            lines.append(line)
            if line == "quit":
                return
            if line == "slow":
                time.sleep(0.6)         # (longer than its client waits)
            text = '"file:/home/Zo\\u00EB/card.txt"' \
                if line.startswith("qom-get") else f"answer to {line}."
            c.sendall(f"{line}\r\n{text}\r\n(qemu) ".encode())
    with monitor(talk) as path:
        m = fe_monitor.Monitor(path, timeout=0.1)
        first, _ = said(m.cmd, "slow")
        time.sleep(0.6)
        second, _ = said(m.cmd, "second")
        check("the monitor's answer that comes too late: said, and not taken "
              "for the answer to the next command",
              isinstance(first, TimeoutError) and "slow" in str(first) and
              isinstance(second, OSError), f"{first!r} {second!r}")
        m = fe_monitor.Monitor(path)
        got = [m.cmd("info status"), m.get("/machine/nfc", "card")]
        check("... and one in time is its own; a path in a property has its "
              "letters, ASCII's or not",
              got == ["answer to info status.", "file:/home/Zo\u00eb/card.txt"],
              got)
        lines.clear()
        long = [said(m.cmd, line)[0] for line in
                ("x" * 4096, "a\nmigrate file:x", "a\rmigrate file:x")]
        check("a line that the monitor would cut, or take for two: not sent",
              all(isinstance(e, ValueError) for e in long) and not lines,
              f"{long} {lines}")
        gone = [said(m.cmd, "quit")[0], said(m.cmd, "more")[0]]
        check("`quit` ends the emulator, with no complaint; a command after "
              "it has one",
              gone[0] == "" and isinstance(gone[1], OSError), gone)

    class Screen(fe_monitor.Monitor):
        def __init__(self):
            pass

        def cmd(self, line):
            pathlib.Path(line.split()[1]).write_bytes(b"P6 1 1 255 abc")

    def elsewhere(*_):
        raise OSError(errno.EXDEV, "Invalid cross-device link")
    with instead(os, replace=elsewhere):
        got, _ = said(Screen().screenshot, str(work / "shot.ppm"))
    check("a screenshot as .ppm goes to another file system than /tmp's",
          got == str(work / "shot.ppm") and
          (work / "shot.ppm").read_bytes().startswith(b"P6"), repr(got))


def signals(L, work):
    """Infrared and Sub-GHz, to the emulator's line"""
    import fe_monitor
    dev = new_device(L, "air")
    told, says = [], [""]

    class Ear:
        def __init__(self, path):
            pass

        def cmd(self, line):
            told.append(line)
            return says[0] if len(line) <= fe_monitor.LINE_MOST else "?" * 9999

        def close(self):
            pass
    with instead(L.Device, running=lambda self: True), \
            instead(fe_monitor, Monitor=Ear):
        got, out = command(L, "-d", "air", "ir", "NEC", "4", "8")
        short = told.pop()
        check("a short infrared signal goes to the emulator in its line",
              got == 0 and short.startswith("qom-set /machine/ir rx 9000,4500,"),
              short[:80])
        got, out = command(L, "-d", "air", "ir", "NEC", "4", "8", "--repeat",
                           "30")
        long = told.pop()
        air = dev.dir / "ir-air.txt"
        check("... and one that its line would not hold from a file, whole",
              got == 0 and long == f"qom-set /machine/ir rx file:{air}" and
              air.read_text().count(",") == 2038 and len(out) < 200,
              f"{long[:80]} {out[:200]}")
        says[0] = ("Error: ir rx: expected up to 4096 durations in µs (1..10 "
                   "s), got 'file:/x'")
        got, _ = command(L, "-d", "air", "ir", "NEC", "4", "8", "--repeat",
                         "30")
        check("... which an emulator from before that is told to be",
              ends(got, "setup_qemu.sh --build"), repr(got))
        told.clear()
        bad = [command(L, "-d", "air", "subghz", *words)[0] for words in
               (("princeton", "0x1234", "--freq", "abc"),
                ("princeton", "0x1234", "--freq", "nan"),
                ("princeton", "0x1234", "--freq=-1"), ("raw",), ("raw", "0"))]
        check("subghz with a frequency that is none, or with no signal: a "
              "sentence, and nothing goes on the air",
              all(ends(e, "frequency is as") for e in bad[:3]) and
              all(ends(e, "empty signal") for e in bad[3:]) and not told,
              f"{bad} {told}")
        says[0] = ""
        for word in ("433.92", "433920000"):
            command(L, "-d", "air", "subghz", "princeton", "0x1234", "--freq",
                    word)
            check(f"... and --freq {word} is 433.92 MHz",
                  (dev.dir / "subghz-air.txt").read_text().startswith(
                      "@433920000\n"), told)


def port(L, work):
    """The USB serial port, after a command that failed on it"""
    import fe_cli
    with tempfile.TemporaryDirectory(prefix="fe-", dir="/tmp") as short, \
            instead(L, DEVICES=pathlib.Path(short), firmware_halt=lambda d: None), \
            socket.socket(socket.AF_UNIX) as s:
        dev = new_device(L, "port")
        path, lock = f"{short}/usb.sock", dev.dir / "usb.lock"
        s.bind(path)
        s.listen(8)

        def serve():
            with contextlib.suppress(OSError):
                while True:
                    s.accept()[0].close()       # (its USB is gone at once)
        threading.Thread(target=serve, daemon=True).start()
        why = []
        for where in (path, f"{short}/nobody.sock"):
            with instead(L, usb_serial=lambda d: (("unix", where), None)):
                got, _ = said(L.open_cli, dev)
            left = fe_cli.take_port(lock, wait=0.0)
            why.append((type(got).__name__, isinstance(got, OSError), left.left))
            fe_cli.leave_port(left)
        check("a command that finds the Flipper's serial port gone leaves it to "
              "the next one, which does not take it for one that was cut off",
              [w[1:] for w in why] == [(True, "")] * 2, why)


# --------------------------------------------------- the card's slot, updates

def slot(L, work):
    import fe_files
    dev = new_device(L, "slot")
    for error in (TimeoutError("no answer"), KeyboardInterrupt()):
        told = []

        class Card(L.card_out):
            def slot(self, card_in=None):
                if card_in is not None:
                    told.append(card_in)
                return True

            def mounted(self):
                if told:
                    raise error
                return True

        def use():
            with Card(dev, None, "the files are", "how"):
                pass
        with instead(fe_files, ImageFiles=lambda path: None):
            got, _ = said(use)
        check(f"push --card, when the firmware does not answer as the card is "
              f"pulled ({type(error).__name__}): the card is in its slot "
              "again", got is error and told == [False, True],
              f"{got!r} {told}")


class Update:
    """`update` with stand-ins for all but itself"""

    def __init__(self, L, work, level, after, interrupt=False, trouble=None):
        import fe_files
        self.level, self.levels, self.started = level, [], False
        dev = new_device(L, "update", uart=b"")
        pkg = work / "f7-update-x"
        pkg.mkdir(exist_ok=True)
        (pkg / "update.fuf").write_text("x")

        def push(*_, **__):
            if interrupt:               # (Ctrl-C at the last file)
                os.kill(os.getpid(), signal.SIGINT)
            return 1, 0

        def log_level(_, new=None):
            if new:
                self.level = new
                self.levels.append(new)
            return self.level

        def start(cli, manifest):
            self.started = True

        def wait(*_):
            if after:
                self.level = after
            if isinstance(trouble, Exception) and str(trouble) == "waiting":
                raise trouble
            return "back", 4

        def cli(*_, **__):
            if trouble:
                raise trouble
            return types.SimpleNamespace(run=lambda c: "", close=lambda: None)
        with instead(L.Device, running=lambda self: True), \
                instead(fe_files, push=push), \
                instead(L, device_stack=lambda d: None,
                        unpack_update=lambda *a: (pkg, "x", None),
                        radio_words=lambda radio: "",
                        open_card=lambda d: (types.SimpleNamespace(cli=None),
                                             lambda: None),
                        card_out=lambda *a: contextlib.nullcontext(),
                        firmware_log_level=log_level, start_update=start,
                        await_update=wait, open_cli=cli,
                        rekeyed_keystores=lambda *a: None,
                        rekeyed_said=lambda *a: None):
            self.got, self.out = said(L.send_update, dev, pkg)


def update(L, work):
    u = Update(L, work, "none", None, interrupt=True)
    check("update, with Ctrl-C at the package's last file: it ends there, and "
          "nothing is installed",
          isinstance(u.got, KeyboardInterrupt) and "not installed" in str(u.got)
          and not u.started, f"{u.got!r}\n{u.out}")
    u = Update(L, work, "none", None)
    check("the log level that is lent to an updater (info) is given back when "
          "that does not change it",
          u.got == 0 and u.levels == ["info", "none"] and "none again" in u.out
          and "its updater left" not in u.out, f"{u.got!r} {u.levels}\n{u.out}")
    u = Update(L, work, "none", "default")
    check("... and one that it sets is left, and said",
          u.got == 0 and u.levels == ["info"] and
          "its updater left the firmware's log level" in u.out,
          f"{u.got!r} {u.levels}\n{u.out}")
    for trouble in (TimeoutError("no CLI"), ConnectionError("waiting")):
        u = Update(L, work, "none", None, trouble=trouble)
        check(f"... and when it goes wrong after that ({trouble}), it is given "
              "back too", u.got is trouble and u.level == "none",
              f"{u.got!r} {u.levels}\n{u.out}")


# ----------------------------------------------------------------------- apps

def apps(L, work):
    import fe_apps
    dev = new_device(L, "apps", uart=b"")
    args = argparse.Namespace(list=False, app="X", close=False, no_start=False,
                              args=[], wait=1, to=None)
    cli = types.SimpleNamespace(gone=None)

    def taken(_):                       # (the loader has answered already)
        cli.gone()
        raise ConnectionError("USB CDC connection closed")

    def crashed(report):
        def call(_):
            with open(dev.uart, "ab") as f:
                f.write(report)
            raise fe_apps.Restarted("the firmware started again meanwhile")
        return call

    def app(running, usb=None, fault=None):
        with instead(L, app_close=lambda d, c: [], firmware_halt=lambda d: None,
                     firmware_fault=lambda d: fault, usb_taken=lambda d: usb), \
                instead(L.time, sleep=lambda s: None), \
                instead(fe_apps, start=lambda *a, **k: ("", False),
                        running=running):
            return said(L.app_session, dev, cli, args, None, None)
    got, out = app(taken, usb="a USB keyboard")
    check("app, for one that takes the USB port just after it was started: it "
          "runs, and has the port",
          got == 0 and "the computer sees a USB keyboard" in out, f"{got!r} {out}")
    got, out = app(crashed(b"\r\n\x1b[0;31m[CRASH][X] furi_check failed\r\n"))
    check("app, for one that the firmware crashes with just then: the reason, "
          "from its log",
          got == 1 and "crashed with it" in out and "furi_check" in out,
          f"{got!r} {out}")
    got, out = app(crashed(b""), fault="MPU fault")
    check("... or, with no report there, from the emulator's note of it",
          got == 1 and "crashed with it" in out and "MPU fault" in out,
          f"{got!r} {out}")
    got, out = app(crashed(b""))
    check("... and with neither, that it started again",
          got == 1 and "started again meanwhile" in out and "does not say why"
          in out, f"{got!r} {out}")


def back(L, work):
    """The fuzzer's wait for a firmware that crashed"""
    dev = new_device(L, "back")
    ways = [ConnectionError("closed"), OSError(errno.EIO, "I/O"),
            TimeoutError("late"), SystemExit("no CLI"),
            types.SimpleNamespace(close=lambda: None)]

    def cli(*_, **__):
        way = ways.pop(0)
        if isinstance(way, BaseException):
            raise way
        return way
    with instead(L.Device, running=lambda self: True), \
            instead(L, open_cli=cli, firmware_halt=lambda d: None), \
            instead(L.time, sleep=lambda s: None):
        got, _ = said(L.firmware_back, dev)
    check("a firmware that is on its way back after a crash is waited for, "
          "whatever its serial port says meanwhile",
          got is True and not ways, f"{got!r} {ways}")


PARTS = {"firmware": firmware, "cards": cards, "undo": undo, "copies": copies,
         "stop": stop, "pins": pins, "monitor": talking, "signals": signals,
         "port": port, "slot": slot, "update": update, "apps": apps,
         "back": back}


def main():
    check_limit.arm(300)
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("parts", nargs="*", metavar="PART",
                    help="only these: " + ", ".join(PARTS))
    args = ap.parse_args()
    if wrong := set(args.parts) - set(PARTS):
        ap.error(f"no such part: {', '.join(sorted(wrong))}")
    work = pathlib.Path(tempfile.mkdtemp(prefix="fe-launcher-check-"))
    try:
        for name, part in PARTS.items():
            if not args.parts or name in args.parts or \
                    (name == "firmware" and "undo" in args.parts):
                L = launcher(work)      # (each part its own)
                part(L, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    bad = [label for label, ok in results if not ok]
    print(f"{len(results) - len(bad)} of {len(results)} checks passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

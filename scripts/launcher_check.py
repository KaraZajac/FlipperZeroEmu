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


@contextlib.contextmanager
def little_memory(megabytes=400):
    """A file that asks for all the memory there is has this much more, and
    then a MemoryError (which is no sentence, and fails the check)"""
    import resource
    try:
        with open("/proc/self/statm") as f:
            now = int(f.read().split()[0]) * resource.getpagesize()
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        resource.setrlimit(resource.RLIMIT_AS,
                           (now + (megabytes << 20), hard))
    except (OSError, ValueError):       # (not on a Mac)
        yield
        return
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_AS, (soft, hard))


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

    _, out = command(L, "-d", "flash", "info")
    check("... which `info` does not name: there are none",
          "good.dfu" in out and "resources" not in out, out)

    dev, made = new_device(L, "gone", flash=old), []
    dev.save_info(firmware="x", resources=str(work / "gone.tgz"))

    class Session:
        def __init__(self, *_):
            pass
        start = signals = front = lambda self, **_: 0
    with instead(L, QEMU=pathlib.Path(sys.executable), Session=Session), \
            instead(L.Device, make_sd=lambda self, r=None, **_: made.append(r)):
        got, out = command(L, "-d", "gone", "run", "--headless", "--serial",
                           "null")
    check("run of a device whose card and whose firmware's resources are gone: "
          "a card without them, and how to have them on it",
          got == 0 and made == [None] and "sd --resources" in out,
          f"{got!r} {made} {out}")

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


def killed_load(L, name, before=False):
    """A device whose snapshot load was killed: its own files aside, and the
    snapshot's in their places; one of them the device had no file for, and
    the load's note has that one's name (before: a launcher from before
    2026-12-23 noted all of them)"""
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
        {"snapshot": "s", **({"files": [*own, "spi-PA4.bin"]} if before else
                             {"extra": ["spi-PA4.bin"]})}) + "\n")
    return dev, own


def files_of(dev):
    return {p.name: p.read_bytes() for p in dev.dir.iterdir() if p.is_file()}


def undo(L, work):
    # every call that changes the folder is where it may be cut off
    left = [0]

    def count(real):
        def call(*args, **kw):
            left[0] -= 1
            if left[0] == 0:
                raise Cut
            return real(*args, **kw)
        return call
    for before in (False, True):
        wrong, cuts = [], 0
        while True:
            dev, own = killed_load(L, "undo", before)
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
        check("the undo of a load that was cut off can be cut off itself, at "
              f"any of its {cuts - 1} steps, and the next one has the "
              "device's own files back, and nothing of the snapshot's"
              + (" (with an older launcher's note)" if before else ""),
              cuts > 6 and not wrong and files_of(dev) == own, wrong)

    def full(*_, **__):
        raise OSError(errno.ENOSPC, "No space left on device")
    for before in (False, True):
        dev, own = killed_load(L, "full", before)
        with instead(pathlib.Path, write_text=full, write_bytes=full), \
                instead(L, snap_note=full):
            got, _ = said(L.snap_undo, dev)
        check("... and it does on a disk that is full, which is what a load "
              "may end with" + (" (with an older launcher's note)" if before
                                else ""),
              got is None and files_of(dev) == own, f"{got!r} {files_of(dev)}")

    # the older launcher's undo removed all that its note has, and then moved
    # the device's own back: cut off there, after so many of them
    wrong = []
    for moved in range(5):
        dev, own = killed_load(L, "older", True)
        aside = dev.dir / L.SNAP_ASIDE
        for name in (*own, "spi-PA4.bin"):
            (dev.dir / name).unlink()
        for name in list(own)[:moved]:
            os.replace(aside / name, dev.dir / name)
        got, _ = said(L.snap_undo, dev)
        if got is not None or files_of(dev) != own:
            wrong.append((moved, got, files_of(dev)))
    # (one of 2026-12-23 made the note the extra files' alone, first)
    dev, own = killed_load(L, "older", True)
    (dev.dir / L.SNAP_ASIDE / "load.json").write_text(
        '{"snapshot": "s", "files": ["spi-PA4.bin"]}\n')
    got, _ = said(L.snap_undo, dev)
    if got is not None or files_of(dev) != own:
        wrong.append(("between", got, files_of(dev)))
    check("the undo of an older launcher that was cut off is ended by this "
          "one, with none of the files lost that were back already", not wrong,
          wrong)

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


def load(L, work):
    """`snapshot load`, where it goes wrong at one point or another, and an
    emulator that is a stand-in"""
    import hashlib
    kept = ("flash.img", "sd.img", "nvram.bin", "enclave.keys")

    def device():
        dev = new_device(L, "load")
        for name in kept:
            (dev.dir / name).write_bytes(b"own " + name.encode())
        dev.save_info(firmware="own")
        snap = dev.snapshots / "s"
        snap.mkdir(parents=True)
        for name in (*kept, "firmware.elf", "device.json"):
            (snap / name).write_bytes(b"{}" if name == "device.json" else
                                      b"the snapshot's")
        (snap / "state").write_bytes(b"state")
        (snap / "snapshot.json").write_text(json.dumps(
            {"name": "s", "at": 1, "machine": {}, "emulator": {"sha256": "x"},
             "state": hashlib.sha256(b"state").hexdigest()}))
        return dev, files_of(dev)

    class Session:
        wrong, alive = {}, [False]

        def __init__(self, dev, run, window):
            def gone(*_):
                # (what QEMU writes as it goes, by its name)
                if self.alive[0]:
                    dev.nvram.write_bytes(b"the loaded machine's")
                self.alive[0] = False
            self.args, self.snapshot = run, None
            self.proc = types.SimpleNamespace(
                pid=1, poll=lambda: None if self.alive[0] else 0,
                kill=lambda: self.alive.__setitem__(0, False), wait=gone)

        def do(name):
            def method(self, **_):
                if name in self.wrong:
                    raise self.wrong[name]
                return 0
            return method
        start, stop, tidy, signals, front = map(
            do, ("start", "stop", "tidy", "signals", "front"))

    note, copy = L.snap_note, L.copy_file
    full = OSError(errno.ENOSPC, "No space left on device")
    copied = []

    def fails_third(src, dst):
        copied.append(dst)
        if len(copied) == 3:
            raise full
        copy(src, dst)

    def never(aside, load):
        raise full
    ways = {
        "its emulator does not start, and does not stop": (
            {"start": L.SnapshotError("refused"), "stop": RuntimeError("stuck")},
            {}),
        "its emulator refuses the state": (
            {"signals": L.SnapshotError("refused its state")}, {}),
        "the disk is full after two of its files": (
            {}, {"copy_file": fails_third}),
        "the disk is full before the first": ({}, {"snap_note": never}),
    }
    stand = dict(QEMU=pathlib.Path(sys.executable), Session=Session,
                 emulator_build=lambda *a: {"sha256": "x", "built": ""},
                 snap_enter=lambda *a: None, run_note=lambda *a, **k: None,
                 usb_helpers=lambda *a: None, pick_window=lambda args: "none")
    words = ("-d", "load", "snapshot", "load", "s", "--headless")
    for what, (wrong, more) in ways.items():
        dev, had = device()
        Session.wrong, Session.alive[0] = wrong, True
        with instead(L, **stand), instead(L, **more):
            got, out = command(L, *words)
        lock, _ = said(L.snap_undo, dev)
        check(f"a load that goes wrong ({what}): the device is as it was, and "
              "nothing keeps the next command out",
              isinstance(got, (SystemExit, RuntimeError)) and
              files_of(dev) == had and lock is None and
              not (dev.dir / L.SNAP_ASIDE).exists() and
              (what[:3] == "its" or ends(got, "No space left", "as it was")),
              f"{got!r} {lock!r} {files_of(dev)}")
    # Ctrl-C, and another one while the emulator is on its way out
    dev, had = device()
    Session.wrong = {"signals": KeyboardInterrupt(), "stop": KeyboardInterrupt()}
    Session.alive[0] = True
    with instead(L, **stand):
        got, out = command(L, *words)
        # (it is told to go already, and writes the NVRAM as it does)
        if Session.alive[0]:
            dev.nvram.write_bytes(b"the loaded machine's")
    check("... and Ctrl-C twice: the emulator is gone before the device's own "
          "files are back, and writes into none of them",
          got == 130 and files_of(dev) == had and not Session.alive[0],
          f"{got!r} {files_of(dev)}")

    def stuck(*_, ignore_errors=False, **__):
        if not ignore_errors:
            raise OSError(errno.EROFS, "Read-only file system")
    dev, had = device()
    Session.wrong = {"start": L.SnapshotError("refused")}
    with instead(L, **stand), instead(shutil, rmtree=stuck):
        got, out = command(L, *words)
    check("... and where the device's own files do not go back, that is said, "
          "and where they are",
          ends(got, "not loaded: refused", "do not go back", L.SNAP_ASIDE,
               "Read-only"), repr(got))
    shutil.rmtree(dev.dir / L.SNAP_ASIDE, ignore_errors=True)
    with instead(L, **stand), instead(pathlib.Path, mkdir=stuck):
        got, _ = said(L.snapshot_load, *loading(L, words, dev))
    check("... and where there is no room for the folder aside: a sentence, "
          "and the device is as it was",
          ends(got, "not loaded", "Read-only", "as it was") and
          files_of(dev) == had, repr(got))

    Session.wrong, Session.alive[0] = {}, True
    dev, had = device()
    with instead(L, **stand):
        got, out = command(L, *words)
    now = files_of(dev)
    check("... and one that goes right has the snapshot's files in their "
          "places, and nothing aside",
          got == 0 and all(now.get(n) == b"the snapshot's" for n in
                           (*kept, "firmware.elf")) and
          [p.name for p in dev.dir.iterdir() if p.is_dir()] == ["snapshots"],
          f"{got!r} {out} {now}")


def loading(L, words, dev):
    """What `flipperemu WORDS` calls its command with: (the arguments, the
    device)"""
    kept = []
    with instead(L, cmd_snapshot=lambda args: kept.append(args) or 0):
        command(L, *words)
    return kept[0], dev


def save(L, work):
    """`snapshot save`, of an emulator that gives no answer in the middle"""
    dev = new_device(L, "save", flash=b"flash", sd=b"card")
    paused, opened = [False], []

    class Line(Asked):
        def __init__(self):
            super().__init__()
            self.open = True
            self.s = types.SimpleNamespace(
                fileno=lambda: 3 if self.open else -1)
            opened.append(self)

        def cmd(self, line):
            if not self.open:
                raise ConnectionError("closed")
            super().cmd(line)
            if "paused" in line:
                paused[0] = line.endswith("true")
            if line.startswith("migrate -d"):
                self.open = False
                raise TimeoutError("the emulator has not answered in 20 s")
            return ""
    with instead(L.Device, running=lambda self: True), \
            instead(L, open_monitor=lambda d: Line(), gdb_stub=lambda m: None,
                    run_noted=lambda *a: {"pid": 1, "machine": {}},
                    qom_get=lambda *a: "", emulator_build=lambda *a: {},
                    stopped=lambda m: "paused" if paused[0] else ""):
        got, _ = command(L, "-d", "save", "snapshot", "save", "s")
    check("a save whose emulator gives no answer: said, the Flipper goes on, "
          "and nothing of the save is left",
          ends(got, "no snapshot", "not answered") and not paused[0] and
          len(opened) == 2 and not list(dev.snapshots.iterdir()) and
          # (what QEMU still writes of it is broken off first)
          [w.split()[0] for w in opened[1].lines] == [
              "migrate_cancel", "info", "qom-set"],
          f"{got!r} {paused} {[o.lines for o in opened]}")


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
        real = m.s

        class Cut:
            """Its socket, where Ctrl-C comes as the answer is waited for"""
            def __getattr__(self, name):
                return getattr(real, name)

            def recv(self, n):
                raise KeyboardInterrupt
        m.s = Cut()
        ends_there = [said(m.cmd, "info status")[0], said(m.cmd, "more")[0]]
        check("Ctrl-C while an answer is waited for: the next command does not "
              "take that answer for its own",
              isinstance(ends_there[0], KeyboardInterrupt) and
              isinstance(ends_there[1], ConnectionError), ends_there)
        m = fe_monitor.Monitor(path)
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
        import fe_nfc_link
        with instead(fe_nfc_link, run=lambda *a: 0), \
                instead(Ear, cmd=lambda self, line: (_ for _ in ()).throw(
                    TimeoutError("no answer"))):
            got, _ = command(L, "-d", "air", "nfc", "--link", "log")
        check("a card on the NFC link does not wait for a word on the card "
              "that may be there already", got == 0, repr(got))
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


    def late(*_, **__):
        with open(dev.uart, "ab") as f:
            f.write(b"\r\n\x1b[0;31m[CRASH][NfcWorker] furi_check failed\r\n")
        raise TimeoutError("the CLI was not done with `loader close`")
    with instead(L, firmware_halt=lambda d: None), \
            instead(fe_apps, close=late):
        got, _ = said(L.app_close, dev, cli)
    check("app --close, where the firmware crashes and takes longer than the "
          "CLI is waited for to start again: the reason, not that it is late",
          isinstance(got, fe_apps.AppError) and "furi_check failed" in str(got)
          and "has started again" in str(got), repr(got))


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


# -------------------------------------------------- files that people share

def remotes(L, work):
    """Flipper .ir and .sub files"""
    import fe_ir
    import fe_subghz

    def signal_of(name, command, more=""):
        return (f"name: {name}\n{more}type: parsed\nprotocol: NEC\n"
                f"address: 04 00 00 00\ncommand: {command:02X} 00 00 00\n")
    head, path = "Filetype: IR signals file\nVersion: 1\n", work / "x.ir"

    def reads(body, name=None):
        path.write_bytes(body if isinstance(body, bytes) else body.encode())
        return said(fe_ir.parse_ir_file, path, name)[0]
    one = [("A", fe_ir.encode("NEC", 4, 8)), ("B", fe_ir.encode("NEC", 4, 9))]
    ways = {"with nothing between them": signal_of("A", 8) + signal_of("B", 9),
            "with a comment inside one": signal_of("A", 8, "# mine\n\n") + "#\n"
            + signal_of("B", 9)}
    for what, body in ways.items():
        got = [reads(head + body, n) for n in ("A", "B")] + [reads(head + body)]
        check(f"a remote's signals {what}: each has its own name and data, as "
              "the firmware reads them", got == [*one, one[0]], got)
    got = reads((head + "# T\xe9l\xe9\n" + signal_of("A", 8)).encode("latin-1"))
    check("... and a letter in a comment that is no UTF-8 does not end the "
          "file", got == one[0], got)
    got = [reads(head), reads(head + "name: A\ntype: raw\n"),
           reads(head + "name: A\ntype: parsed\nprotocol: XYZ\naddress: 04\n"
                 "command: 08\n")]
    check("a remote with no signal, or half of one, or a protocol that is "
          "none: said",
          all(isinstance(e, ValueError) for e in got) and "no `data`" in
          str(got[1]) and "unknown protocol" in str(got[2]), got)

    path = work / "x.sub"

    def sub(**lines):
        text = {"Filetype": "Flipper SubGhz Key File", "Version": 1,
                "Frequency": 433920000, "Protocol": "Princeton", "Bit": 24,
                "Key": "00 00 00 00 00 95 D5 D4", "TE": 400, **lines}
        path.write_text("".join(f"{k}: {v}\n" for k, v in text.items()
                                if v is not None))
        return said(fe_subghz.parse_sub, path)[0]
    pauses = [sub(Guard_time=g)[1][49] for g in (0, 14, 15, 72, 73)] + \
        [sub()[1][49]]
    check("a Princeton key's guard time out of 15 to 72 is 30, as in the "
          "firmware", pauses == [-12000, -12000, -6000, -28800, -12000,
                                 -12000], pauses)
    got = [sub(Bit=2000000000), sub(Bit=0), sub(TE=0), sub(Protocol="CAME",
                                                           Bit=2000000000),
           sub(Key=None), sub(Protocol="XYZ")]
    check("a key of two thousand million bits, or of none, or with a line "
          "that is missing: said, and nothing is made of it",
          all(isinstance(e, ValueError) for e in got), got)


def nfc(L, work):
    """Flipper .nfc files and a Proxmark3's dumps"""
    import fe_nfc
    uid = bytes.fromhex("04A1B2C3D4E5F6")
    path, dump = work / "x.nfc", work / "x.json"

    def reads(text):
        path.write_text(text)
        return said(lambda: fe_nfc.describe(fe_nfc.parse_nfc(path)))[0]
    good = {kind: make(bytes.fromhex(u)) for kind, make, u in (
        ("ulc", fe_nfc.sample_ulc, uid.hex()),
        ("desfire", fe_nfc.sample_desfire, uid.hex()),
        ("classic", fe_nfc.sample_classic, "01020304"),
        ("st25tb", fe_nfc.sample_st25tb, "D0021C0011223344"),
        ("slix", fe_nfc.sample_slix, "E004010811223344"),
        ("felica", fe_nfc.sample_felica, "0102030405060708"),
        ("iso14443b", fe_nfc.sample_iso14443b, "01020304"),
        ("emv", fe_nfc.sample_emv, uid.hex()),
        ("t4t", fe_nfc.sample_t4t, uid.hex()))}
    lines = {k: len(str(reads(text)).splitlines()) for k, text in good.items()}
    check("a Flipper's file of each kind of card is read",
          all(n > 5 for n in lines.values()), lines)

    # every line of a file, one at a time, gone or with something else in it
    wrong, tried = [], 0
    for kind, text in good.items():
        rows = text.splitlines()
        for i, row in enumerate(rows):
            if row.startswith("Filetype") or (row.startswith(("Block", "Page"))
                                              and i % 16):
                continue
            key = row.partition(":")[0]
            for new in (None, f"{key}:", f"{key}: -1", f"{key}: 99999999999999",
                        f"{key}: zz", f"{key}: FF FF", f"{key}: \x1b[31m"):
                got = reads("\n".join(rows[:i] + ([new] if new else [])
                                      + rows[i + 1:]) + "\n")
                tried += 1
                if not isinstance(got, (str, ValueError)) or len(str(got)) > \
                        1 << 20 or "\x1b" in str(got):
                    wrong.append((kind, new or f"no {key}", repr(got)[:90]))
    check(f"... and one with a line that is gone or damaged ({tried} files) is "
          "a card or a sentence, of no more than a card's size, and has "
          "nothing in it for the terminal", not wrong, wrong[:8])
    got = reads(good["ulc"].replace("Pages total: 48", "Pages total: 3000000"))
    many = reads(good["slix"].replace("Block Count: 80", "Block Count: 900000000")
                 .replace("Block Size: 04", "Block Size: 00"))
    check("a tag of three million pages, and one of 900 million blocks of no "
          "bytes: said, and nothing is made of them",
          isinstance(got, ValueError) and "510 at most" in str(got) and
          isinstance(many, ValueError), f"{got!r} {str(many)[:200]}")

    def pm3(d):
        dump.write_text(d if isinstance(d, str) else json.dumps(d))
        return said(fe_nfc.describe_pm3, dump)[0]
    pages = {str(i): f"{i:08X}" for i in range(48)}
    card = {"UID": uid.hex(), "Version": "00" * 8}
    got = pm3({"FileType": "mfu", "Card": card, "blocks": pages})
    check("a Proxmark3's dump of a MIFARE Ultralight C is one: 48 pages and "
          "its authentication", "\nulc 1\n" in str(got) and
          str(got).count("\nmem ") == 48, got)
    short = {k: v for k, v in pages.items() if int(k) < 44}
    got = pm3({"FileType": "mfu", "Card": card, "blocks": short})
    file = fe_nfc.nfc_file(str(got))
    check("... without its key too (44 pages: the key is zeros then), and as "
          "a Flipper's file", str(got).count("\nmem ") == 48 and
          "type: Mifare Ultralight C\n" in file and "Pages total: 48" in file,
          got)
    small = pm3({"FileType": "mfu", "Card": card,
                 "blocks": {k: v for k, v in pages.items() if int(k) < 16}})
    check("... and an Ultralight of 16 pages is none",
          str(small).count("\nmem ") == 16 and "ulc" not in str(small), small)
    bad = [pm3(d) for d in (
        "[]", "3", "{", "[" * 100000, {}, {"blocks": 5}, {"blocks": {"x": ""}},
        {"FileType": "mfu", "Card": card, "blocks": {"0": "00", "2": "11"}},
        {"FileType": "mfu", "Card": card, "blocks": {"0": "00"}},
        {"FileType": "mfu", "Card": [], "blocks": pages},
        {"FileType": "mfc v2", "Card": card, "blocks": pages},
        {"FileType": "mfcard", "Card": {**card, "SAK": 8, "ATQA": None},
         "blocks": {str(i): "00" * 16 for i in range(64)}})]
    check("a dump that is none, or is damaged, or lacks a page: said",
          all(isinstance(e, ValueError) for e in bad),
          [repr(e)[:90] for e in bad])
    got = pm3({"FileType": "iclass", "Card": {}, "blocks": {"0": "00" * 8}})
    check("... and one of a card that is not done here says which are",
          isinstance(got, ValueError) and "'iclass' is not supported" in
          str(got) and "mfcard" in str(got), got)


def keys(L, work):
    """125 kHz tags, iButton keys, and names on the terminal"""
    import fe_ibutton
    import fe_rfid
    import fe_text
    make = lambda *a: said(fe_ibutton.describe_new, *a)[0]
    serial = bytes.fromhex("23456789ABCD")
    crc = fe_ibutton.maxim_crc8(b"\x01" + serial)
    rom = "\nrom " + (b"\x01" + serial + bytes([crc])).hex(" ") + "\n"
    got = [make("ds1990", d) for d in (
        serial, serial + bytes([crc]), b"\x01" + serial,
        b"\x01" + serial + bytes([crc]))]
    check("an iButton key by its serial, with or without its family and CRC: "
          "the same key", all(rom in str(d) for d in got), got)
    got = make("ds1990", b"\x02" + serial)
    check("... and seven bytes of another family are refused, not made into "
          "another key", isinstance(got, ValueError) and "family code 01" in
          str(got), got)

    path = work / "x.txt"
    path.write_text("Filetype: FlipperEmu RFID capture\nCycles: 2000000000 -5\n")
    got, _ = said(fe_rfid.parse_capture, path)
    check("a 125 kHz capture of four hours in a line: said, and nothing is "
          "made of it", isinstance(got, ValueError), got)
    path = work / "x.rfid"
    path.write_text("Filetype: Flipper RFID key\nKey type: EM4100\n")
    got, _ = said(fe_rfid.parse_rfid, path)
    check("a .rfid file without its data: said",
          isinstance(got, ValueError) and "`Data`" in str(got), got)

    name = "T\u00e9l\u00e9 \u4e2d \U0001f4fa\x1b]0;x\x07\x9b2J\r\n\u202eabc"
    got = fe_text.shown(name)
    check("a name out of a file has nothing in it that the terminal takes for "
          "a command, and all of its letters",
          got == "T\u00e9l\u00e9 \u4e2d \U0001f4fa?]0;x??2J???abc", repr(got))
    dev = new_device(L, "names")
    (work / "n.ir").write_text("Filetype: IR signals file\nVersion: 1\nname: "
                               "\x1b]0;mine\x07TV\ntype: raw\ndata: 500 500\n")
    import fe_monitor
    with instead(L.Device, running=lambda self: True), \
            instead(fe_monitor, Monitor=lambda path: Asked()):
        got, out = command(L, "-d", "names", "ir", work / "n.ir")
        _, held = command(L, "-d", "names", "rfid", "EM4100", "DC69660F12")
    check("... as `ir` prints it", got == 0 and "\x1b" not in out and
          "?]0;mine?TV" in out and "EM4100" in held and
          "EM4100" in dev.held()["rfid"], (got, out, held))


def recordings(L, work):
    """An IQ recording for the Sub-GHz radio, without the radio"""
    import fe_nfc_link
    import fe_sdr
    got, _ = said(fe_nfc_link.make_card, "script", argparse.Namespace(uid=None))
    check("nfc --link script, without its file: said",
          isinstance(got, ValueError) and "which file" in str(got), repr(got))
    try:
        import numpy as np
    except ImportError:
        print("  (no numpy here: the recordings' checks are left out)")
        return
    path, rate = work / "x.cs8", 250000
    with instead(fe_sdr, np=np):
        def stream(data, loop=True):
            path.write_bytes(data)
            src = fe_sdr.IqStream(str(path), "cs8", rate, 433.92e6, loop)
            src.t0 = -1e9                       # (as fast as it can)
            return src
        got = [said(stream, data)[0] for data in (b"", b"\x01")]
        check("a recording with nothing in it: said (--loop went round in it "
              "for ever)", all(isinstance(e, ValueError) and "empty" in str(e)
                               for e in got), got)
        src = stream(bytes([10, 20] * 500 + [10]))
        x = np.concatenate([src.read(700) for _ in range(5)]) * 128
        check("... and one that ends in half a sample goes round with I and Q "
              "in their places", len(x) == 3500 and set(x.tolist()) == {10 + 20j},
              set(x.tolist()))

        # 20 marks and one that is on for longer, and noise after it
        def heard(silence):
            bits = np.concatenate([np.repeat(
                [0.0] * 60 + [1.0, 0.0] * 20 + [1.0] * 4, 250), np.zeros(silence)])
            rng = np.random.default_rng(1)
            tone = np.exp(-2j * np.pi * 20000 * np.arange(len(bits)) / rate)
            iq = 0.6 * bits * tone + 0.012 * (
                rng.standard_normal(len(bits)) + 1j * rng.standard_normal(
                    len(bits)))
            both = np.column_stack([iq.real, iq.imag]) * 127
            src, sent = stream(both.astype(np.int8).tobytes(), loop=False), []
            src.skip = 0
            args = argparse.Namespace(squelch=12.0, rssi_offset=0.0, quiet=True,
                                      follow=False)

            def listen(c):
                while c.recv(4096):
                    pass
            with monitor(listen) as link:
                bridge = fe_sdr.Bridge(link, src, args)
                bridge.poll_link = lambda: None
                bridge.send = sent.append
                bridge.cfg = {"state": "rx", "mod": "ook", "epoch": "1",
                              "freq": "433900000", "bw": "58000",
                              "rate": "1000", "dev": "0"}
                got, _ = said(bridge.run)
            return got, [int(d) for line in sent if line.startswith("rx ")
                         for d in line.split()[2:]], sent[-1]
        got, levels, last = heard(0)
        marks = [d for d in levels if d > 0]
        check("a recording is heard to its end: the mark in its last filter's "
              "length too",
              got == 0 and len(marks) == 21 and abs(marks[-1] - 4000) < 60 and
              last == "air end\n", f"{got!r} {marks} {last!r}")
        ends = {}
        for silence in (500, 2500, 3 * rate):
            levels = heard(silence)[1]
            low = 0                     # (µs since the last mark)
            while levels[-1] < 0:
                low -= levels.pop()
            ends[silence] = levels[-1], low
        check("... and one that ends in noise, 2 ms, 10 ms or 3 s of it: that "
              "long a low, with no pulse at its end",
              all(abs(ends[n][0] - 4000) < 60 and abs(ends[n][1] - 4 * n) < 60
                  for n in (500, 2500)) and ends[3 * rate][1] > 2500000, ends)


def old_python(L, work):
    """Python before 3.12 refuses an f-string with a backslash, a comment or
    its own quote in an expression"""
    import tokenize
    if sys.version_info < (3, 12):
        return                          # (it reads the files itself)
    kind = tokenize.tok_name
    found, files = [], [ROOT / "flipperemu", *(ROOT / "scripts").glob("*.py")]
    for path in files:
        quotes = []
        with open(path, "rb") as f:
            for t in tokenize.tokenize(f.readline):
                name, text = kind[t.type], t.string.lstrip("rRbBuUfF")
                if quotes and name != "FSTRING_MIDDLE" and (
                        "\\" in t.string or name == "COMMENT" or
                        (name in ("STRING", "FSTRING_START") and
                         len(quotes[-1]) == 1 and text[:1] == quotes[-1])):
                    found.append(f"{path.name}:{t.start[0]}")
                if name == "FSTRING_START":
                    quotes.append(text)
                elif name == "FSTRING_END":
                    quotes.pop()
    check(f"nothing in the {len(files)} programs that only Python 3.12 and "
          "later reads", not found, found)


# ------------------------------------------------------------ the other tools

def fuzz(L, work):
    """The fuzzer, on a firmware that is a stand-in"""
    import fe_fuzz
    import fe_monitor
    out = work / "fuzz"
    told, tries = [], []

    class Port:
        """A CLI where an RPC session starts, and says nothing more"""
        buf = b""

        def write(self, data):
            if b"start_rpc_session" in data:
                self.buf = b"\r\n"

        def _fill(self, timeout):
            time.sleep(min(timeout, 0.01))

        def close(self):
            pass

    def open_cli():
        tries.append(1)
        if len(tries) in (2, 3):        # (its USB is gone, twice)
            raise [SystemExit("no CLI: it has crashed"),
                   ConnectionError("closed")][len(tries) - 2]
        return Port()
    env = types.SimpleNamespace(
        log_new=lambda: b"", fault=lambda: None, news=lambda forget=False: None,
        halted=lambda: None, say=told.append, recover=lambda: True,
        open_cli=open_cli, close_app=lambda cli: None, dir=work,
        mon=lambda line: told.append(line) or "")
    f = fe_fuzz.Fuzzer(fe_fuzz.Rpc(env, {}), env, out, 1)
    got, _ = said(f.run, inputs=[b"\x05hello"])
    kept = list((out / "crashes").glob("*/input.bin"))
    check("the fuzzer, when the firmware's serial port goes with an input: "
          "the input is kept, and the run goes on",
          got is None and f.hangs == 1 and len(kept) == 1 and
          kept[0].read_bytes() == b"\x05hello", f"{got!r} {told} {tries}")

    class Quiet(fe_fuzz.Target):
        name = "quiet"

        def seeds(self):
            return [b"a", b"bb", b"ccc"]

        def open(self):
            pass

        def feed(self, data):
            pass
    f = fe_fuzz.Fuzzer(Quiet(env, {}), env, work / "fuzz2", 1)
    with instead(f, settle=lambda: setattr(f, "guided", False)):
        said(f.run, runs=3)
    check("... and without coverage it begins from each of its seeds, not "
          "from the first alone", f.corpus == [b"a", b"bb", b"ccc"], f.corpus)
    told.clear()
    air = fe_fuzz.Ir(env, {})
    air.play([500] * 2000)
    air.play([500] * 20)
    check("... and a long signal goes to the emulator from a file",
          told[0] == f"qom-set /machine/ir rx file:{work / 'fuzz-air.txt'}" and
          (work / "fuzz-air.txt").read_text().count("500") == 2000 and
          told[1].endswith("rx " + ",".join(["500"] * 20)) and
          all(len(t) <= fe_monitor.LINE_MOST for t in told), told[:1])


def tools(L, work):
    import fe_cov
    import fe_expansion as x
    import fe_msc
    import fe_usbip
    import usbip_attach

    def module(*pieces):
        pieces = list(pieces)

        def receive(seconds):
            time.sleep(min(seconds, 0.01))
            return pieces.pop(0) if pieces else b""
        return x.Module(lambda data: None, receive, patience=0.2)
    beat = x.frame(x.HEARTBEAT)
    got = [said(m._frame, 0.02, must=False)[0] for m in (
        module(beat[:1], b"", b"", b"", b"", beat[1:]), module(),
        module(beat[:1]))]
    check("a frame of the Flipper's that has begun as the time is up is waited "
          "for; none is none; a half is said",
          got[0] == beat and got[1] is None and isinstance(got[2], x.Lost), got)

    class Short(fe_msc.Drive):
        """A drive that gives, or takes, half of a transfer, and says GOOD"""

        def __init__(self, half=True):
            self.block, self.half = 512, half

        def command(self, cdb, data_in=0, data_out=b""):
            n = (data_in or len(data_out)) // (2 if self.half else 1)
            return fe_msc.GOOD, bytes(n) if data_in else b"", \
                (data_in or len(data_out)) - n
    got = [said(d.read, 0, 4)[0] for d in (Short(), Short(False))] + [
        said(d.write, 0, bytes(2048))[0] for d in (Short(), Short(False))]
    check("a USB drive that sends or takes a part of the blocks: said, and no "
          "image with a hole in it",
          isinstance(got[0], OSError) and "1024 of 2048" in str(got[0]) and
          got[1] == bytes(2048) and isinstance(got[2], OSError) and
          got[3] is None, [repr(g)[:80] for g in got])
    size = said(Short().capacity)[0]
    check("... and one that does not say its size", isinstance(size, OSError),
          size)

    vhci = work / "vhci_hcd.0"
    vhci.mkdir()
    (vhci / "status").write_text(
        "hub port sta spd dev      sockfd local_busid\n" + "".join(
            f"hs  {i:04} {state} 002 00010002 000003 0-0\n"
            for i, state in enumerate(("004", "005", "006", "007"))))
    with instead(fe_usbip, _vhci_paths=lambda: [str(vhci)]):
        ports = [port for _, port in usbip_attach.attached_ports()]
    check("USB/IP's --watch: a device that Linux has not given its address yet "
          "is attached too", ports == [1, 2], ports)

    cc = shutil.which("arm-none-eabi-gcc") or shutil.which("gcc")
    if not cc or not fe_cov.readelf():
        print("  (no gcc here: the line table's check is left out)")
        return
    (work / "a.c").write_text("int first(int a)\n{\n    return a * 7;\n}\n")
    subprocess.run([cc, "-g", "-Os", "-c", "a.c", "-o", "a.o"], cwd=work,
                   check=True)
    text = subprocess.run([fe_cov.readelf(), "--debug-dump=decodedline", "-W",
                           str(work / "a.o")], capture_output=True,
                          text=True).stdout
    size = subprocess.run([fe_cov.readelf(), "-S", "-W", str(work / "a.o")],
                          capture_output=True, text=True).stdout
    size = int(size.split(" .text ")[1].split()[3], 16)
    elf = types.SimpleNamespace(path=work / "a.o",
                                code=lambda: [("", ".text", 0, size)])
    rows = fe_cov.lines_of(elf)
    check("an app's line table begins at its first byte, which is address 0",
          rows and min(r[0] for r in rows) == 0, f"{rows}\n{text}")


# ----------------------------------------------------------------- the window

COMMAND = """import os, sys, time
words = sys.argv[3:]
with open(os.path.join(os.path.dirname(sys.argv[0]), "commands"), "a") as f:
    f.write(f"begin {' '.join(words)}\\n")
    f.flush()
    time.sleep(0.15)
    f.write(f"end {' '.join(words)}\\n")
sys.exit("no such file" if "bad.nfc" in words else 0)
"""


def window(L, work):
    """The window, off the screen, with no emulator behind it and a launcher
    that only notes what it is asked"""
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    try:
        from PySide6 import QtCore, QtGui, QtWidgets
    except ImportError:
        print("  (no PySide6 here: the window's checks are left out)")
        return
    import fe_gui
    import fe_gui_ble
    import fe_gui_widgets
    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    home = work / "window"
    home.mkdir()
    program, notes = home / "launcher.py", home / "commands"
    program.write_text(COMMAND)

    def spin(until, seconds=20.0):
        end = time.monotonic() + seconds
        while not until() and time.monotonic() < end:
            app.processEvents(QtCore.QEventLoop.AllEvents, 50)
        return until()

    def noted():
        return notes.read_text().splitlines() if notes.exists() else []

    # the commands, one at a time
    runner, came = fe_gui_widgets.Runner(program, "x"), []

    def first(code, text):
        came.append("one")
        runner.run("two", then=lambda c, t: came.append("two"))
    runner.run("one", then=first)
    runner.run("three", then=lambda c, t: came.append("three"))
    spin(lambda: len(came) == 3, 10.0)
    check("a command that is asked for as another is done: one at a time, and "
          "each has its answer",
          sorted(came) == ["one", "three", "two"] and
          [s.split()[0] for s in noted()] == ["begin", "end"] * 3,
          f"{came} {noted()}")

    dev = new_device(L, "window", sd=b"card")
    stops = []
    session = types.SimpleNamespace(
        args=argparse.Namespace(no_sd=False), proc=None, snapshot=None,
        poll=lambda: None, stop=lambda: stops.append(1), tidy=lambda: None)
    win = fe_gui.MainWindow("window", dev.dir, program, session, scale=1,
                            settings=fe_gui.Settings(home / "settings.json"))
    try:
        win.poll.stop()
        win.set_state("on")
        notes.unlink()
        yes = QtWidgets.QMessageBox.Yes
        with instead(QtWidgets.QMessageBox, question=lambda *a, **k: yes):
            # while its updater works
            def on():
                return [k for k in ("sd", "battery", "nfc", "rfid", "ibutton",
                                    "ir", "subghz", "usb")
                        if win.tiles[k].primary.isEnabled()]
            before = on()
            with instead(win.runner, run=lambda *a, **k: None):
                win.update_with("x.tgz", remember=False)
            during = on()
            with instead(win.view, pressed=lambda key: True):
                win.combo_fired()
            win.reboot()
            win.hold("nfc", ["x.nfc"])
            win.start_app(str(home / "x.fap"), remember=False)
            app.processEvents()
            check("while the updater works, the bench's buttons, Left + Back, a "
                  "drop: none is kept to act when that is over",
                  not during and not win.resetting and not win.runner.busy()
                  and not win.runner.queue and not noted(),
                  f"{during} {win.resetting} {win.runner.queue} {noted()}")
            win.update_done(0, "updated in 80 s: it runs 1.5.1")
            check("... and they are back once it is done",
                  len(before) == 8 and on() == before, f"{before} {on()}")
            win.halt_timer.stop()
            # while a snapshot is loaded
            win.loading = "a snapshot"
            win.set_state("loading")
            win.dropped_firmware(str(home / "x.dfu"))
            win.install(str(home / "x.dfu"))
            check("a firmware dropped on the window while a snapshot loads: not "
                  "taken, now or later", not stops and win.installing is None and
                  not noted(), f"{stops} {win.installing}")
        session.args.no_sd = True
        with instead(win.link, start=lambda: None):
            win.on_loaded(True, "")
            none = win.sd_none
            session.args.no_sd = False
            win.loading = "another"
            win.on_loaded(True, "")
        check("a snapshot of a run without a card, and one with: the window "
              "knows, after each", none and not win.sd_none,
              (none, win.sd_none))

        win.set_state("on")
        win.props[("/machine", "sd-card")] = True
        win.refresh_tiles()
        win.update_actions()
        have = {n: getattr(win, n).isEnabled() for n in (
            "a_sd_in", "a_sd_out", "a_nfc_away", "a_rfid_away",
            "a_ibutton_away")}
        check("the menus offer what can be done: no card to push in that is in, "
              "nothing to take away that is not there",
              have == {"a_sd_in": False, "a_sd_out": True, "a_nfc_away": False,
                       "a_rfid_away": False, "a_ibutton_away": False}, have)
        for name in ("bad.nfc", "good.nfc"):
            win.hold("nfc", [name])
            spin(lambda: not win.runner.busy())
            kept = win.held_args.get("nfc")
            check(f"a card that is {'not ' if name[0] == 'b' else ''}taken "
                  f"({name}) is {'not ' if name[0] == 'b' else ''}held again "
                  "when the Flipper is switched on",
                  kept == (None if name[0] == "b" else [name]), kept)

        win.props[("/machine/soc/ipcc", "ble")] = json.dumps(
            {"runs": "hardfault", "stack": "1.20.0"})
        win.refresh_tiles()
        says = win.tiles["bluetooth"].line1.full
        check("CPU2 after a crash: the Bluetooth tile says so",
              "crashed" in says, says)

        picture = QtGui.QImage(8, 8, QtGui.QImage.Format_RGB32)
        picture.fill(0)
        with instead(QtWidgets.QFileDialog, getSaveFileName=lambda *a, **k: (
                str(home / "picture"), "")):
            win.save_image(picture, "screen")
        check("a picture saved under a name without .png is one",
              (home / "picture.png").exists(), sorted(os.listdir(home)))
        before, asked = (home / "picture.png").read_bytes(), []
        picture = picture.scaled(16, 16)
        kept = []
        for answer in (QtWidgets.QMessageBox.No, yes):
            names = [str(home / "picture"), str(home / "other")]
            with instead(QtWidgets.QFileDialog, getSaveFileName=lambda *a, **k: (
                    names.pop(0), "")), \
                    instead(QtWidgets.QMessageBox, question=lambda *a, **k: (
                        asked.append(a[2]), answer)[1]):
                win.save_image(picture, "screen")
            kept.append((home / "picture.png").read_bytes() == before)
        check("... and one that is there under that name is replaced only when "
              "the answer is yes; a no is for another name",
              kept == [True, False] and len(asked) == 2 and
              "is there already" in asked[0] and
              (home / "other.png").exists(), f"{kept} {asked}")

        remote = home / "tv.ir"

        def buttons(names):
            remote.write_text("Filetype: IR signals file\nVersion: 1\n" + "".join(
                f"name: {n}\ntype: raw\ndata: 500 500\n" for n in names))
            win.open_remote(str(remote))
            return [b.text() for b in win.remotes[str(remote)].findChildren(
                QtWidgets.QPushButton)]
        shown = [buttons(["On & off"]), buttons(["Up", "Down"])]
        check("a remote that was edited shows its new buttons when it is opened "
              "again", shown == [["On && off"], ["Up", "Down"]], shown)
    finally:
        win.closing = True              # (no emulator to stop)
        win.phone.close()
        win.close()

    phone, told = fe_gui_ble.Phone(home / "none.sock", home / "bonds.json"), []
    phone.said.connect(lambda text, kind: told.append(text),
                       QtCore.Qt.DirectConnection)
    errors = [KeyError("no characteristic 1234"), RuntimeError("RPC status 3"),
              ValueError("half a message")]
    for e in errors:
        def ping(e=e):
            raise e
        phone._ping = ping
        phone.ping()
        spin(lambda: len(told) > errors.index(e), 5.0)
    check("the window's phone, after an answer that is none or a service that "
          "is not there: said, and it is there for the next request",
          len(told) == 3 and "no characteristic 1234" in told[0] and
          "RPC status 3" in told[1] and "half a message" in told[2], told)
    phone.close()


PARTS = {"firmware": firmware, "cards": cards, "undo": undo, "load": load,
         "save": save, "copies": copies, "stop": stop, "pins": pins,
         "monitor": talking, "signals": signals, "port": port, "slot": slot,
         "update": update, "apps": apps, "back": back, "remotes": remotes,
         "nfc": nfc, "keys": keys, "recordings": recordings,
         "python": old_python, "fuzz": fuzz, "tools": tools, "window": window}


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
                with little_memory() if part in (remotes, nfc, keys) else \
                        contextlib.nullcontext():
                    part(L, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    bad = [label for label, ok in results if not ok]
    print(f"{len(results) - len(bad)} of {len(results)} checks passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

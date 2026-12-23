#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Drive a running FlipperEmu instance through QEMU's HMP monitor socket.

    fe_monitor.py SOCK screenshot out.png      # LCD -> PNG (needs Pillow for PNG)
    fe_monitor.py SOCK press ok|back|up|down|left|right [ms]
    fe_monitor.py SOCK hmp "info registers"    # any monitor command

Start the emulator with:  -monitor unix:SOCK,server=on,wait=off
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

# Linux has a client wait (EAGAIN) while the listening socket's backlog is
# full, the monitor busy with another; macOS refuses it (ECONNREFUSED), as
# both do at a socket that an emulator which is gone has left behind.
BUSY = (ConnectionRefusedError,) if sys.platform == "darwin" else ()

KEYS = {"ok": "ret", "back": "backspace", "up": "up", "down": "down",
        "left": "left", "right": "right"}

# QEMU's monitor takes a line of this many bytes.  It drops what is past them
# without a word, and carries out the rest.
LINE_MOST = 4095


def emulator_alive(folder):
    """Is the QEMU that a device's run.json names still running, and is it a
    QEMU?  None: nothing in the folder says which it is (it was started by
    hand, or is only just starting)"""
    try:
        with open(os.path.join(folder, "run.json")) as f:
            pid = int(json.load(f)["pid"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    try:
        os.kill(pid, 0)
    except (OSError, OverflowError):
        return False
    out = subprocess.run(["ps", "-o", "comm=", "-p", str(pid)],
                         capture_output=True, text=True).stdout
    return "qemu-system-arm" in out


class Monitor:
    """timeout: how long to wait for our turn (s); a command's answer has
    four times that"""

    def __init__(self, path, timeout=5.0):
        self.path, self.timeout = path, timeout
        end = time.time() + timeout
        while True:
            # a new socket each time: on macOS one whose connect failed
            # cannot connect again
            self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.s.settimeout(timeout)
            try:
                self.s.connect(path)
                break
            except (BlockingIOError, *BUSY) as e:   # others wait for it already
                self.s.close()
                if isinstance(e, ConnectionRefusedError) and (
                        not os.path.exists(path) or
                        emulator_alive(os.path.dirname(path)) is False):
                    raise               # nobody is there, as Linux says it
                if time.time() > end:
                    raise ConnectionError(
                        f"{path}: the monitor is busy; another client has it "
                        "(it takes one at a time)") from None
                time.sleep(0.05)
        try:
            self._read(timeout)
        except OSError:
            raise ConnectionError(f"{path}: the monitor did not answer; is another "
                                  "client connected? (it takes one at a time)") from None

    def close(self):
        self.s.close()

    def _read(self, seconds):
        """What it says up to its next prompt.  An OSError when that does not
        come, and the connection is closed then: what comes late would be
        taken for the answer to the command after this one."""
        buf, end = b"", time.monotonic() + seconds
        try:
            while not buf.rstrip().endswith(b"(qemu)"):
                self.s.settimeout(max(end - time.monotonic(), 0.001))
                chunk = self.s.recv(65536)
                if not chunk:
                    raise ConnectionError(f"{self.path}: the emulator is gone")
                buf += chunk
        except BaseException:           # (Ctrl-C too)
            self.s.close()
            raise
        return buf.decode(errors="replace")

    def cmd(self, line):
        """A command's answer ('': it has none, and no objection)"""
        if len(line.encode()) > LINE_MOST or "\n" in line or "\r" in line:
            raise ValueError("a command for the monitor is one line of "
                             f"{LINE_MOST} bytes at most: {line[:60]!r}...")
        if self.s.fileno() < 0:
            raise ConnectionError(f"{self.path}: the connection to the "
                                  "emulator is closed")
        try:
            self.s.sendall(line.encode() + b"\n")
            said = self._read(4 * self.timeout)
        except TimeoutError:
            raise TimeoutError(f"{self.path}: the emulator has not answered "
                               f"`{line[:60]}` in {4 * self.timeout:g} s") from None
        except ConnectionError:
            if line.strip() in ("quit", "q"):
                return ""               # (as it was asked to)
            raise
        out = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", said)
        # strip the echoed command and the trailing prompt
        lines = [l for l in out.replace("\r", "").split("\n")
                 if not l.startswith("(qemu)") and not l.rstrip().endswith(line.strip())]
        return "\n".join(lines).strip()

    def get(self, path, prop):
        """A QOM property (the monitor prints it as JSON, where a letter that
        is not ASCII's is an escape); None: there is none"""
        try:
            return json.loads(self.cmd(f"qom-get {path} {prop}"))
        except json.JSONDecodeError:
            return None

    def screenshot(self, png_path):
        fd, ppm = tempfile.mkstemp(suffix=".ppm")
        os.close(fd)
        try:
            self.cmd(f"screendump {ppm}")
            last = -1                    # written asynchronously: wait for
            for _ in range(100):         # the size to settle
                size = os.path.getsize(ppm)
                if size > 0 and size == last:
                    break
                last = size
                time.sleep(0.05)
            if png_path.endswith(".ppm"):
                shutil.copyfile(ppm, png_path)  # (it may be on another disk)
                return png_path
            from PIL import Image
            for attempt in range(20):    # ... and for the whole image
                try:
                    with Image.open(ppm) as im:
                        im.load()
                        im.save(png_path)
                    break
                except (OSError, SyntaxError):
                    if attempt == 19:
                        raise
                    time.sleep(0.1)
        finally:
            os.unlink(ppm)
        return png_path

    def press(self, key, hold_ms=120):
        self.cmd(f"sendkey {KEYS.get(key, key)} {hold_ms}")
        time.sleep(hold_ms / 1000 + 0.05)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    m = Monitor(sys.argv[1])
    op = sys.argv[2]
    if op == "screenshot":
        print(m.screenshot(sys.argv[3]))
    elif op == "press":
        m.press(sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 120)
    elif op == "hmp":
        print(m.cmd(" ".join(sys.argv[3:])))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

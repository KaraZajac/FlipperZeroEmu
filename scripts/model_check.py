#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Check the device models themselves, with no firmware.

    scripts/model_check.py

What a firmware of today never does is still the models' to get right: an app
can send any frame, write any register, and a saved state is a file that
somebody gave you.  Two ways to it, in some twenty seconds.

The machine without a firmware (QEMU's qtest), its registers written and read
from here: a GPIO port's registers a byte and two bytes at a time, as the
chip allows, and the low-power timer after a run of more than 2^32 ticks; and
an infrared signal that is longer than a line of QEMU's monitor, from a file,
on the receiver's pin.

The models' own source, built into small programs (scripts/model_check/) with
the compiler's memory checker, which sees every access outside of an array:
MIFARE Classic's access conditions, all of the data sheet's, and its session
with frames of any length; an NTAG's password, changed; a DESFire answer too
long for a frame; 60000 random frames for each kind of card there is; every
configuration of a T5577; Bluetooth services that come and go in the stack's
database, and a pairing whose connection ends; loaded states whose sizes and
places are none.

Needs QEMU built (scripts/setup_qemu.sh).  The second part needs a compiler
whose memory checker (AddressSanitizer) is installed: clang's, or gcc's with
libasan; without one the programs run without it, which is said, and on macOS
that part is skipped.  Exit status 0 = pass.
"""
import concurrent.futures
import json
import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from enclave_check import QEMU, Failure, QTest              # noqa: E402
from files_check import ROOT, check, results                # noqa: E402
import check_limit  # noqa: E402
import fe_monitor  # noqa: E402
import fe_nfc  # noqa: E402

SKIPPED = 77
MODELS = ROOT / "qemu" / "hw" / "arm" / "flipper"
HERE = ROOT / "scripts" / "model_check"
COMMANDS = ROOT / "build" / "qemu" / "compile_commands.json"
CHECKER = ["-fsanitize=address,bounds", "-fno-sanitize-recover=bounds"]

# ------------------------------------------------------------ by registers

GPIOA, GPIOB, LPTIM2 = 0x48000000, 0x48000400, 0x40009400
MODER, IDR, ODR, BSRR, AFRL, BRR = 0x00, 0x10, 0x14, 0x18, 0x20, 0x28
ICR, CR, CMP, ARR, CNT, ISR = 0x04, 0x10, 0x14, 0x18, 0x1C, 0x00
CMPM, ARRM = 1, 2


def gpio_checks(qt):
    def rd(reg, size="l"):
        return int(qt.cmd(f"read{size} {GPIOB + reg:#x}"), 16)

    def wr(reg, value, size="l"):
        qt.cmd(f"write{size} {GPIOB + reg:#x} {value:#x}")

    got = []
    wr(ODR, 0x1234)
    wr(ODR + 1, 0xAB, "b")              # one byte of the two
    got.append(rd(ODR))
    wr(ODR, 0x5678, "w")
    got.append(rd(ODR))
    wr(MODER, 0xFFFFFEBF)
    wr(MODER + 2, 0x5555, "w")          # PB8 to PB15: outputs
    got.append(rd(MODER))
    wr(AFRL, 0x11223344)
    wr(AFRL + 3, 0x77, "b")
    got.append(rd(AFRL))
    check("GPIO: a byte or two written to ODR, MODER and AFRL, the rest of "
          "the register as it was",
          got == [0xAB34, 0x5678, 0x5555FEBF, 0x77223344],
          [f"{v:#x}" for v in got])

    got = []
    wr(ODR, 0x00F0)
    wr(BSRR, 0x0003, "w")               # set PB0 and PB1
    got.append(rd(ODR))
    wr(BSRR + 2, 0x0030, "w")           # reset PB4 and PB5
    got.append(rd(ODR))
    wr(BRR, 0x40, "b")
    got.append(rd(ODR))
    check("GPIO: BSRR's halves set and reset pins, and BRR a byte wide, no "
          "other pin with them", got == [0xF3, 0xC3, 0x83],
          [f"{v:#x}" for v in got])
    wr(MODER, 0xFFFF5555)               # PB0 to PB7: outputs
    wr(ODR, 0x5A, "b")
    got = [rd(IDR) & 0xFF, rd(IDR, "b"), rd(IDR, "w") & 0xFF, rd(ODR, "b")]
    check("GPIO: ... and the pins follow, read a byte, two and four wide",
          got == [0x5A] * 4, [f"{v:#x}" for v in got])


def lptim_checks(qt):
    def rd(reg):
        return qt.readl(LPTIM2 + reg)

    def wr(reg, value):
        qt.writel(LPTIM2 + reg, value)

    def step(ticks):
        if ticks:
            qt.cmd(f"clock_step {round(ticks * tick)}")

    def flags():
        """what has happened since the last time (and it is cleared)"""
        got = rd(ISR) & (CMPM | ARRM)
        wr(ICR, CMPM | ARRM)
        return got

    wr(CR, 1)
    wr(ARR, 0xFFFF)
    wr(CMP, 0x8000)
    wr(CR, 5)                           # it runs on and on
    qt.cmd("clock_step 1000000")
    tick = 1000000 / rd(CNT)            # (ns: the clock is the chip's reset's)
    seen = []
    for ticks in (0, 1 << 32, 1 << 33):
        step(ticks)
        step((0x10000 - rd(CNT)) % 0x10000 + 0x1000)    # a new round's start
        flags()
        now = []
        for part in (0x100, 0x100, 0x8000, 0x100, 0x7000):
            step(part)
            now.append(flags())
        seen.append(now)
    check("LPTIM: its compare and reload flags come once a round, and still "
          "do after 2^32 ticks and more", seen == [[0, 0, CMPM, 0, ARRM]] * 3,
          seen)


def ir_checks(qt, monitor, work):
    m = fe_monitor.Monitor(str(monitor))
    try:
        none = m.cmd("qom-set /machine/ir rx file:/nowhere/at.all")
        air = work / "air.txt"
        air.write_text(",".join(["500"] * 1999) + "\n")
        said = m.cmd(f"qom-set /machine/ir rx file:{air}")
        busy = m.get("/machine/ir", "rx")
        moder = int(qt.cmd(f"readl {GPIOA + MODER:#x}"), 16)
        qt.cmd(f"writel {GPIOA + MODER:#x} {moder & ~3:#x}")    # PA0: an input
        qt.cmd("clock_step 2250000")    # (2 ms before it, half of a mark)
        levels = []
        for _ in range(2001):
            levels.append(int(qt.cmd(f"readl {GPIOA + IDR:#x}"), 16) & 1)
            qt.cmd("clock_step 500000")
        done = m.get("/machine/ir", "rx")
    finally:
        m.close()
    check("IR: a signal from a file, longer than a line of QEMU's monitor, on "
          "the receiver's pin edge for edge; a file that is not there: said",
          "No such file" in none and not said and busy == "busy" and
          done == "" and levels == [0, 1] * 999 + [0, 1, 1],
          f"{none!r} {said!r} {busy!r} {done!r} {levels[:6]} {levels[-6:]}")


def register_part(work):
    monitor = work / "monitor.sock"
    qt = QTest(monitor=monitor)
    try:
        gpio_checks(qt)
        lptim_checks(qt)
        ir_checks(qt, monitor, work)
    except (Failure, OSError) as e:
        check("the machine without a firmware answers", False, e)
    finally:
        qt.close()


# --------------------------------------------------------------- by source

def flags_of(model):
    """What the build compiles a model with: (its folder, the flags that say
    where headers are and what is defined, QEMU's source tree)"""
    entry = next(e for e in json.loads(COMMANDS.read_text())
                 if e["file"].endswith(f"hw/arm/flipper/{model}"))
    tree = pathlib.Path(os.path.normpath(
        os.path.join(entry["directory"], entry["file"]))).parents[3]
    args = entry.get("arguments") or shlex.split(entry["command"])
    keep, i = [], 1
    while i < len(args):
        a = args[i]
        if a in ("-iquote", "-isystem", "-I", "-include", "-D"):
            keep += [a, args[i + 1]]
            i += 1
        elif a.startswith(("-I", "-D", "-std", "-m")) or \
                a in ("-fwrapv", "-fno-strict-aliasing", "-fno-common"):
            keep.append(a)
        i += 1
    return entry["directory"], keep, tree


def compiler(work):
    """A compiler whose memory checker is there: (its name, the options);
    if none has it, the first that there is and no options"""
    there = [cc for cc in (os.environ.get("CC"), "clang", "gcc", "cc")
             if cc and shutil.which(cc)]
    (work / "none.c").write_text("int main(void) { return 0; }\n")
    for cc in there:
        if not subprocess.run([cc, *CHECKER, "-o", str(work / "none"),
                               str(work / "none.c")],
                              capture_output=True).returncode:
            return cc, CHECKER
    return (there[0] if there else None), []


def build(work, cc, checker, name, model, sources, more=()):
    """A program of a model's: None, or what the compiler said"""
    folder, flags, _ = flags_of(model)
    r = subprocess.run(
        [cc, *flags, *checker, *more, "-I", str(MODELS), "-I", str(HERE),
         "-w", "-O1", "-g", "-fno-omit-frame-pointer", "-no-pie",
         "-o", str(work / name), *map(str, sources),
         # (of QEMU there is stubs.c, and what nothing here calls)
         "-Wl,--unresolved-symbols=ignore-all", "-lglib-2.0", "-lm"],
        cwd=folder, capture_output=True, text=True)
    return r.stdout + r.stderr if r.returncode else None


def run(work, name, *args):
    """The program's checks as it says them, and one for how it ended"""
    r = subprocess.run([str(work / name), *map(str, args)], capture_output=True,
                       text=True, timeout=120, errors="replace",
                       env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0"))
    said = [(line[3:], line.startswith("ok ")) for line in r.stdout.splitlines()
            if line[:3] in ("ok ", "no ")]
    return said, r.returncode, r.stderr


def cards(work):
    """A description of a card of every kind, as the emulator is given one"""
    uid = bytes.fromhex("04A1B2C3D4E5F6")
    others = {"iso14443b": "1A2B3C4D", "st25tb": "D0021C1122334455",
              "felica": "0123456789ABCDEF", "felica-standard": "0123456789ABCDEF",
              "slix": "E0040150A1B2C3D4"}
    made = {kind: fe_nfc.blank(kind, uid, "https://flipperzero.one")
            for kind in ("ntag213", "ntag215", "ntag216")}
    made |= {f"mfc{size}": fe_nfc.blank_mfc(size, uid[:4])
             for size in ("1k", "4k")}
    for name, (sample, _) in fe_nfc.SAMPLES.items():
        text = sample(bytes.fromhex(others[name]) if name in others else uid)
        made[name] = fe_nfc.describe(fe_nfc.parse_nfc_text(text))
    paths = []
    for name, text in made.items():
        paths.append(work / name)
        paths[-1].write_text(text)
    return paths


def source_part():
    if sys.platform == "darwin":
        print("  SKIP  the models' source with a memory checker: Linux's "
              "linker makes these programs", flush=True)
        return
    work = pathlib.Path(tempfile.mkdtemp(prefix="fe-models-"))
    try:
        cc, checker = compiler(work)
        if not cc:
            print("  SKIP  the models' source: no C compiler", flush=True)
            return
        if not checker:
            print("  (no compiler here has its memory checker, clang's or "
                  "gcc's libasan: accesses outside of an array are not seen)",
                  flush=True)
        aes = flags_of("nfc_card.c")[2] / "crypto" / "aes.c"
        stubs = HERE / "stubs.c"
        programs = {                    # name: the model, its sources, more
            "cards": ("nfc_card.c", [HERE / "cards.c", stubs, aes,
                                     MODELS / "st25r3916.c"], []),
            "tag": ("t5577.c", [HERE / "tag.c", stubs], []),
            "gatt": ("stm32wb55_ble.c", [HERE / "gatt.c", stubs], []),
        }
        for what, model in (("AES", "aes"), ("SPI", "spi"), ("USB", "usb"),
                            ("IPCC", "ipcc")):
            programs[model] = (f"stm32wb55_{model}.c", [HERE / "states.c", stubs],
                               [f"-D{what}"])
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(8, os.cpu_count() or 1)) as pool:
            built = {name: pool.submit(build, work, cc, checker, name, *spec)
                     for name, spec in programs.items()}
            broken = {name: f.result() for name, f in built.items() if f.result()}
            for name, words in broken.items():
                check(f"scripts/model_check: {name} is built", False,
                      words[:900])
            runs = [(name, ()) for name in programs if name not in broken]
            if "cards" not in broken:
                runs += [("cards", (path,)) for path in cards(work)]
            done = [(name, args, pool.submit(run, work, name, *args))
                    for name, args in runs]
            for name, args, f in done:
                said, code, err = f.result()
                for what, ok in said:
                    check(what, ok)
                if code:
                    check(f"{name} {' '.join(a.name for a in args)}: ends with "
                          "no access outside of an array", False,
                          "\n".join(err.strip().splitlines()[:14]))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    check_limit.arm(240)
    if not QEMU.exists() or not COMMANDS.exists():
        print("skipped: QEMU is not built here (scripts/setup_qemu.sh)")
        return SKIPPED
    with tempfile.TemporaryDirectory(prefix="fe-model-") as work:
        register_part(pathlib.Path(work))
    source_part()
    bad = [label for label, ok in results if not ok]
    print(f"{len(results) - len(bad)} of {len(results)} checks passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The text files that people share (.nfc, .ir, .sub, .rfid, .ibtn): how they
are read, and how a name out of one is shown."""
import pathlib
import unicodedata


def read(path):
    """A file's text.  The firmware takes its bytes as they are, and so does
    this: one that is no UTF-8 (a name typed in an older editor) is a
    replacement character here, and not the end of the file."""
    return pathlib.Path(path).read_text(encoding="utf-8", errors="replace")


def shown(text):
    """Text out of a file (or a file's name) for the terminal: on one line,
    with a ? for what the terminal would take for a command of its own, or
    would hide"""
    return "".join("?" if unicodedata.category(c)[0] == "C" or c in "\u2028\u2029"
                   else c for c in str(text))

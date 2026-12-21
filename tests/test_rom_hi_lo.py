"""A %hi/%lo pair the splitter shows as raw numbers still names its address in the diff.

With no symbol at the address, spimdisasm prints the pair's halves raw (`lui $1, 0x59` … `lw $2, -0x4ea0($1)`), so
the target recorded no relocation there — while the candidate's own reference renders symbolically. The two sides of
the diff then disagreed about bytes that matched, an operand penalty per row, and a PS2 crew's guard leaf sat at
91.6% on nothing (DECO-8's queue: func_003BCD10, .bss D_0058B160). The target now reads the address the pair names:
the lui's immediate against the next base use with its signed offset, before that register is rewritten. The
consumer must dereference — a lui plus an `addiu` can as well be a constant build, and a constant is only a constant.
"""

import struct
from pathlib import Path

from decompnet import consoles, scoring
from decompnet.elfobj import FunctionObj, Reloc
from decompnet.rom import match
from decompnet.rom.split import AsmLine, RomFunction
from decompnet.rom.symbols import SymbolTable

LUI_RAW = (0x0F << 26) | (1 << 16) | 0x59  # lui $1, 0x59
LW_RAW = (0x23 << 26) | (1 << 21) | (2 << 16) | 0xB160  # lw $2, -0x4ea0($1) -> 0x58B160


def _function(*words):
    lines = [AsmLine(i * 4, 0x100000 + i * 4, w, "", "") for i, w in enumerate(words)]
    return RomFunction("f", 0x100000, 0, "main", lines, Path("f.asm"))


def test_an_unnamed_hi_lo_pair_still_names_its_address():
    target = match.target_from_split(_function(LUI_RAW, LW_RAW), lambda name: None, big_endian=False)
    assert target.relocs == [(0, match.R_MIPS_HI16, 0x58B160), (4, match.R_MIPS_LO16, 0x58B160)]
    obj = match.canonical_target(target, SymbolTable())  # no table entry: the automatic name spells the address
    insns = scoring.disassemble(obj)
    assert insns[0].text == "lui $at, %hi(D_0058B160)"
    assert insns[1].text == "lw $v0, %lo(D_0058B160)($at)"


def test_the_candidate_side_renders_the_same_row():
    target = match.target_from_split(_function(LUI_RAW, LW_RAW), lambda name: None, big_endian=False)
    theirs = scoring.disassemble(match.canonical_target(target, SymbolTable()))
    cand = FunctionObj("f", "mips", False, struct.pack("<II", LUI_RAW, LW_RAW),
                       [Reloc(0, match.R_MIPS_HI16, "D_0058B160", match.encode(match.R_MIPS_HI16, 0)),
                        Reloc(4, match.R_MIPS_LO16, "D_0058B160", match.encode(match.R_MIPS_LO16, 0))])
    assert [i.text for i in scoring.disassemble(cand)] == [i.text for i in theirs]


def test_a_constant_build_gets_no_pair():
    # lui $1, 0x59 ; addiu $2, $1, -0x4ea0: no dereference, no relocation
    target = match.target_from_split(_function(LUI_RAW, (0x09 << 26) | (1 << 21) | (2 << 16) | 0xB160),
                                     lambda name: None, big_endian=False)
    assert target.relocs == []


def test_a_rewritten_register_breaks_the_pair():
    # the register is redefined before the base use: no pair the lui could stand for
    target = match.target_from_split(_function(LUI_RAW, (0x09 << 26) | (0 << 21) | (1 << 16) | 0x1234, LW_RAW),
                                     lambda name: None, big_endian=False)
    assert target.relocs == []

def test_a_row_stored_before_the_recording_still_names_its_pair_addresses():
    """A project imported before the app read unnamed pairs off the code has no reloc on its stored rows: reading the
    row back must synthesize them from the pair, or the target still shows the raw numbers the candidate's symbolized
    reference disagrees with (a PS2 crew's guard leaf sat at 91.6%)."""
    row = {"name": "f", "vram": 0x100000, "target": struct.pack("<II", LUI_RAW, LW_RAW), "relocs": "[]"}
    target = consoles.get("ps2").target_from_row(row, {"big_endian": False, "gp": 0})
    assert target.relocs == [(0, match.R_MIPS_HI16, 0x58B160), (4, match.R_MIPS_LO16, 0x58B160)]
    insns = scoring.disassemble(match.canonical_target(target, SymbolTable()))
    assert insns[0].text == "lui $at, %hi(D_0058B160)"
    assert insns[1].text == "lw $v0, %lo(D_0058B160)($at)"

"""A $gp-relative load or store the splitter shows as a bare number still names its address in the diff.

spimdisasm writes `lbu $v1, -0x7d5c($gp)` when it can't symbolize a small-data address, so the target recorded no
relocation there — while a candidate's own `%gp_rel(D_00554B14)` renders symbolically. The two sides of the diff then
disagreed about bytes that matched, an operand penalty per row, and eight copy-pasted flag leaves of a PS2 game sat
at 78.3% for rounds. The target now records the address the instruction itself names ($gp plus its signed offset),
and `canonical_target`'s automatic-name fallback spells it the way the candidate's extern resolves.
"""

import json
import struct
from pathlib import Path

from decompnet import consoles, scoring
from decompnet.arch import mips
from decompnet.elfobj import FunctionObj, Reloc
from decompnet.rom import match
from decompnet.rom.split import AsmLine, RomFunction
from decompnet.rom.symbols import SymbolTable

GP = 0x55C870
FLAG = 0x554B14  # GP - 0x7D5C: the small-data byte the flag leaves read and write
LBU_GP = (0x24 << 26) | (28 << 21) | (3 << 16) | 0x82A4  # lbu $v1, -0x7d5c($gp)
SB_GP = (0x28 << 26) | (28 << 21) | (3 << 16) | 0x82A4  # sb $v1, -0x7d5c($gp)


def _function(*words):
    lines = [AsmLine(i * 4, 0x100000 + i * 4, w, "", "") for i, w in enumerate(words)]
    return RomFunction("f", 0x100000, 0, "main", lines, Path("f.asm"))


def test_a_gp_relative_load_the_splitter_couldnt_symbolize_still_names_its_address():
    target = match.target_from_split(_function(LBU_GP, SB_GP), lambda name: None, big_endian=False, gp=GP)
    assert target.relocs == [(0, mips.R_MIPS_GPREL16, FLAG), (4, mips.R_MIPS_GPREL16, FLAG)]
    obj = match.canonical_target(target, SymbolTable())  # no table entry: the automatic name spells the address
    insns = scoring.disassemble(obj)
    assert insns[0].text == "lbu $v1, %gp_rel(D_00554B14)($gp)"
    assert insns[1].text == "sb $v1, %gp_rel(D_00554B14)($gp)"


def test_the_candidate_side_renders_the_same_row():
    target = match.target_from_split(_function(LBU_GP), lambda name: None, big_endian=False, gp=GP)
    theirs = scoring.disassemble(match.canonical_target(target, SymbolTable()))[0].text
    cand = FunctionObj("f", "mips", False, struct.pack("<I", LBU_GP),
                       [Reloc(0, mips.R_MIPS_GPREL16, "D_00554B14", 0x82A4)])
    assert scoring.disassemble(cand)[0].text == theirs


def test_a_annotated_gp_reference_is_not_recorded_twice():
    lines = [AsmLine(0, 0x100000, LBU_GP, "lbu", "%gp_rel(D_00554B14)($gp)")]
    fn = RomFunction("f", 0x100000, 0, "main", lines, Path("f.asm"))
    target = match.target_from_split(fn, {"D_00554B14": FLAG}.get, big_endian=False, gp=GP)
    assert target.relocs == [(0, mips.R_MIPS_GPREL16, FLAG)]


def test_a_game_without_gp_records_nothing():
    target = match.target_from_split(_function(LBU_GP), lambda name: None, big_endian=False, gp=0)
    assert target.relocs == []


def test_a_row_stored_before_the_recording_still_names_its_gp_addresses():
    """A project imported before the app read $gp-relative addresses off the code has no reloc on its stored rows:
    reading the row back must synthesize them from the instruction, or the target still shows the bare number the
    candidate's %gp_rel reference disagrees with (a PS2 crew's retest of the twin pair stayed at 78.3%)."""
    row = {"name": "f", "vram": 0x100000, "target": struct.pack("<II", LBU_GP, SB_GP), "relocs": "[]"}
    target = consoles.get("ps2").target_from_row(row, {"big_endian": False, "gp": GP})
    assert target.relocs == [(0, mips.R_MIPS_GPREL16, FLAG), (4, mips.R_MIPS_GPREL16, FLAG)]
    insns = scoring.disassemble(match.canonical_target(target, SymbolTable()))
    assert insns[0].text == "lbu $v1, %gp_rel(D_00554B14)($gp)"
    assert insns[1].text == "sb $v1, %gp_rel(D_00554B14)($gp)"


def test_a_row_that_already_records_the_reference_is_not_changed():
    row = {"name": "f", "vram": 0x100000, "target": struct.pack("<I", LBU_GP),
           "relocs": json.dumps([[0, mips.R_MIPS_GPREL16, FLAG]])}
    target = consoles.get("ps2").target_from_row(row, {"big_endian": False, "gp": GP})
    assert target.relocs == [(0, mips.R_MIPS_GPREL16, FLAG)]

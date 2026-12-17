"""The PS2's processor, the Emotion Engine (arch/mips.py, a console's `cpu_variant`): its 16-byte loads and stores
(lq, sq) share their encodings with MIPS32r2's SPECIAL3 space, so capstone rendered the game's saves as rows no
compiler makes (`ext $s0,$sp,0,1`, `.byte`) on both sides of a diff, and agents probed them as if they were code
(a PS2 crew's mimicry-item and sq-save decodes). Every other MIPS console keeps capstone, unchanged."""

import struct

import capstone

from decompnet import scoring
from decompnet.arch import mips
from decompnet.elfobj import FunctionObj, Reloc

SQ, LQ = 0x7FB00000, 0x7BB00000  # sq $s0, 0x0($sp); lq $s0, 0x0($sp) — the words the differ rendered as ext/xori.b
ADDIU_SP, SD_RA, LD_RA, JR_RA, NOP = 0x27BDFFE0, 0xFFBF0020, 0xDFBF0020, 0x03E00008, 0
LW, SW, JAL, BNEZ, WORD = 0x8FA40004, 0xAFA40004, 0x0C000000, 0x14800002, 0x48000000


def le(*words: int) -> bytes:
    return struct.pack(f"<{len(words)}I", *words)


def function(*words: int, cpu: str = "", relocs=()) -> FunctionObj:
    return FunctionObj("f", "mips", False, le(*words), list(relocs), cpu=cpu)


BODY = (ADDIU_SP, SQ, SD_RA, LQ, LD_RA, JR_RA, NOP)


def test_ee_words_read_as_the_ee_has_them():
    insns = scoring.disassemble(function(*BODY, cpu=mips.R5900))
    assert [i.mnemonic for i in insns] == ["addiu", "sq", "sd", "lq", "ld", "jr", "nop"]
    assert insns[1].text == "sq $s0, 0x0($sp)" and insns[3].text == "lq $s0, 0x0($sp)"
    assert insns[4].text == "ld $ra, 0x20($sp)"
    assert insns[5].text == "jr $ra"


def test_ee_ordinary_mips_reads_like_the_capstone_path():
    """The reader is the whole function's, so its conventions must be the diff's own: a jump names its target
    (relocated), a branch stays position-relative, and a word nobody reads stays a word."""
    insns = scoring.disassemble(function(LW, SW, JAL, BNEZ, WORD, cpu=mips.R5900,
                                         relocs=[Reloc(8, mips.R_MIPS_26, "draw", 0)]))
    assert insns[0].text == "lw $a0, 0x4($sp)" and insns[1].text == "sw $a0, 0x4($sp)"
    assert insns[2].text == "jal draw" and insns[3].text == "bnez $a0, .L18"
    assert insns[4].text.startswith(".word 0x48000000")  # a word nobody reads stays a word


def test_other_mips_consoles_keep_capstone():
    reader = capstone.Cs(*mips.CAPSTONE[False])
    reader.skipdata = True
    before = [ins.mnemonic for ins in reader.disasm(le(*BODY), 0)]  # what capstone made of these words, still
    assert [i.mnemonic for i in scoring.disassemble(function(*BODY))] == before
    assert "sq" not in before and "lq" not in before  # the EE's 16-byte saves are exactly what capstone misses


def test_a_diff_sees_one_ee_instruction_changed():
    target = function(ADDIU_SP, SQ, JR_RA, NOP, cpu=mips.R5900)
    candidate = FunctionObj("f", "mips", False, le(ADDIU_SP, SD_RA, JR_RA, NOP))  # (a compiled object: no cpu)
    result = scoring.diff(target, candidate)
    assert not result.bytes_match and result.score > 0
    assert ("|", "sq $s0, 0x0($sp)", "sd $ra, 0x20($sp)") in result.rows
    assert scoring.diff(target, FunctionObj("f", "mips", False, target.code)).bytes_match


def test_the_ps2_console_names_its_variant():
    from decompnet import consoles

    assert consoles.get("ps2").cpu_variant == mips.R5900

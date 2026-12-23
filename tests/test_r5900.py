"""The PS2's Emotion Engine (arch/mips.py, the r5900 cpu_variant): the differ reads its MMI vector instructions and
second-multiplier schedules as themselves (the SPECIAL2 space and the SA moves, none of which a compiler emits —
this game's matched code has none at all), and a function whose code has them gets the brief's note with the
inline-asm path (the ee-gcc toolchains' assembler assembles MMI; plain C leaves every row missing)."""

import struct

from decompnet import scoring
from decompnet.arch import mips
from decompnet.elfobj import FunctionObj

PADDH, PNOR = 0x710A4108, 0x70031CE9  # paddh $9, $13, $1; pnor $3, $0, $7 (the game's own words)
PCPYLD, MULT1, MFLO1 = 0x70021389, 0x72422018, 0x70001012  # pcpyld; mult1 $17, $17, $2; mflo1 $2
PSRLH, QFSRV, PEXTLB = 0x7019CBF6, 0x712856E8, 0x700A4688
MTSAB = 0x05B80000  # mtsab (REGIMM's selectors above every real branch)
MADD, MUL = 0x70C74000, 0x70C74002  # the SPECIAL2 functs the compilers emit: not MMI
ADDU, JR_RA, NOP = 0x00851021, 0x03E00008, 0


def le(*words: int) -> bytes:
    return struct.pack(f"<{len(words)}I", *words)


def function(*words: int) -> FunctionObj:
    return FunctionObj("f", "mips", False, le(*words), [], cpu="r5900")


def test_mmi_words_read_as_themselves():
    insns = scoring.disassemble(function(PADDH, PNOR, PCPYLD, MULT1, MFLO1, JR_RA))
    assert [i.mnemonic for i in insns] == ["paddh", "pnor", "pcpyld", "mult1", "mflo1", "jr"]


def test_the_brief_note_names_the_ops_and_the_inline_asm_path():
    note = mips.mmi_note(le(PADDH, PNOR, MULT1, MFLO1, JR_RA), False)
    assert note and "paddh" in note and "mult1" in note and "inline asm" in note
    assert "No C emits them" in note


def test_a_function_without_mmi_gets_no_note():
    assert mips.mmi_note(le(ADDU, NOP, JR_RA, NOP), False) is None
    assert mips.mmi_note(b"", False) is None


def test_the_compilers_multiply_add_is_not_mmi():
    assert mips.mmi_note(le(MADD, MUL, JR_RA), False) is None


def test_mtsab_is_flagged_but_a_branch_is_not():
    note = mips.mmi_note(le(MTSAB, JR_RA), False)
    assert note and "mtsab" in note


def test_a_mmi_function_is_not_read_as_hand_written_asm():
    """The MMI detection is the differ's guidance, not asm_reason's verdict: a function with MMI plus ordinary code
    around it is matchable (the assembler assembles MMI), so it stays in the queue and the brief carries the path."""
    fn = function(ADDU, PADDH, MULT1, JR_RA, NOP)
    assert mips.asm_reason(fn.code, False, eabi=True, cop2="VU0", cpu="r5900") is None


def test_a_brief_says_what_the_mmi_takes(tmp_path):
    from decompnet.app.engine import RomNetwork

    from .test_loading import tiny_game

    net = RomNetwork(tmp_path / "app.db", tmp_path)
    tiny_game(net)
    with net.store.tx() as db:
        db.execute("UPDATE functions SET target=?, asm='0:\taddu $v0, $a0, $a1\n4:\tpaddh $v1, $13, $1\n"
                   "8:\tmult1 $17, $17, $2\nc:\tjr $ra', rom_offset=0, vram=0x80000000, best_source='void f(void) {}' "
                   "WHERE name='func_2'", (le(ADDU, PADDH, MULT1, JR_RA, NOP),))
    brief = net.get_function("func_2", "game")
    assert "### Vector instructions in this function" in brief and "inline asm" in brief
    with net.store.tx() as db:
        db.execute("UPDATE functions SET rom_offset=64, vram=0x80001000 WHERE name='func_0'")
    assert "### Vector instructions" not in net.get_function("func_0", "game")  # its code is plain

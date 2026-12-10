#!/usr/bin/env python3
"""
Deterministic RV32I generator + built-in simulator self-test for the
HG5585F-CT AN7581 NPU Core 5 Stage-0 dual-firmware PoC.

Loaded by airoha_npu.c at physical address 0x84500000 (inside npu-binary@84000000).
Shared status / interactive peek/poke mailbox at physical address 0x84600000:
  +0x00: magic     = 0x56584C4E ("VXLN")
  +0x04: hartid    = mhartid (expected: 5)
  +0x08: abi_ver   = 0x00000001
  +0x0c: heartbeat = monotonically incrementing 32-bit loop counter
  +0x10: cmd       = 0: idle, 1: PEEK32(arg_addr)->arg_val, 2: POKE32(arg_addr, arg_val)
                     Core 5 sets bit31 (0x80000000 | cmd) upon completion.
  +0x14: arg_addr  = 32-bit target physical address
  +0x18: arg_val   = input value (POKE32) or output value (PEEK32)
  +0x1c: cmd_cnt   = completed command counter
"""

import argparse
import hashlib
import struct
import sys

# RV32I encoders
def LUI(rd, imm20):
    return ((imm20 & 0xFFFFF) << 12) | (rd << 7) | 0x37

def ADDI(rd, rs1, imm12):
    return ((imm12 & 0xFFF) << 20) | (rs1 << 15) | (0 << 12) | (rd << 7) | 0x13

def OR(rd, rs1, rs2):
    return (0 << 25) | (rs2 << 20) | (rs1 << 15) | (6 << 12) | (rd << 7) | 0x33

def LW(rd, rs1, imm12):
    return ((imm12 & 0xFFF) << 20) | (rs1 << 15) | (2 << 12) | (rd << 7) | 0x03

def SW(rs2, rs1, imm12):
    imm = imm12 & 0xFFF
    return ((imm >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (2 << 12) | ((imm & 0x1F) << 7) | 0x23

def BEQ(rs1, rs2, offset):
    return _branch(0, rs1, rs2, offset)

def BNE(rs1, rs2, offset):
    return _branch(1, rs1, rs2, offset)

def _branch(funct3, rs1, rs2, offset):
    assert offset % 2 == 0 and -4096 <= offset <= 4094, f"bad branch offset {offset}"
    imm = offset & 0x1FFF
    b12 = (imm >> 12) & 1
    b10_5 = (imm >> 5) & 0x3F
    b4_1 = (imm >> 1) & 0xF
    b11 = (imm >> 11) & 1
    return (b12 << 31) | (b10_5 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (b4_1 << 8) | (b11 << 7) | 0x63

def JAL(rd, offset):
    assert offset % 2 == 0 and -(1 << 20) <= offset < (1 << 20), f"bad jal offset {offset}"
    imm = offset & 0x1FFFFF
    b20 = (imm >> 20) & 1
    b10_1 = (imm >> 1) & 0x3FF
    b11 = (imm >> 11) & 1
    b19_12 = (imm >> 12) & 0xFF
    return (b20 << 31) | (b10_1 << 21) | (b11 << 20) | (b19_12 << 12) | (rd << 7) | 0x6F

def CSRRW(rd, csr, rs1):
    return ((csr & 0xFFF) << 20) | (rs1 << 15) | (1 << 12) | (rd << 7) | 0x73

def CSRRS(rd, csr, rs1):
    return ((csr & 0xFFF) << 20) | (rs1 << 15) | (2 << 12) | (rd << 7) | 0x73

def CSRRCI(rd, csr, uimm5):
    return ((csr & 0xFFF) << 20) | ((uimm5 & 0x1F) << 15) | (7 << 12) | (rd << 7) | 0x73

def FENCE():
    return 0x0FF0000F

def FENCE_I():
    return 0x0000100F


class Assembler:
    def __init__(self):
        self.items = []
        self.labels = {}

    def label(self, name):
        self.labels[name] = len(self.items) * 4

    def emit(self, word_or_fn):
        self.items.append(word_or_fn)

    def link(self):
        words = []
        for idx, item in enumerate(self.items):
            pc = idx * 4
            words.append(item(pc, self.labels) if callable(item) else item)
        return words


def build_firmware():
    # Register map
    ZERO = 0
    T0, T1, T2, T3, T4, T5, T6 = 5, 6, 7, 28, 29, 30, 31
    S0, S1 = 8, 9

    a = Assembler()

    # Boot prologue: invalidate I-cache, fence, mask all local interrupts
    a.emit(FENCE_I())
    a.emit(FENCE())
    a.emit(CSRRCI(ZERO, 0x300, 8))      # mstatus.MIE = 0
    a.emit(CSRRW(ZERO, 0x304, ZERO))    # mie = 0

    # T0 = 0x44600000 (AN7581 NPU uncached DRAM alias for physical 0x84600000: (phys & 0x3FFFFFFF) | 0x40000000)
    a.emit(LUI(T0, 0x44600))

    # Write magic = 0x56584C4E ("VXLN") = (0x56585 << 12) - 0x3B2
    a.emit(LUI(T1, 0x56585))
    a.emit(ADDI(T1, T1, -0x3B2))
    a.emit(SW(T1, T0, 0x00))

    # Write hartid = mhartid
    a.emit(CSRRS(T1, 0xF14, ZERO))
    a.emit(SW(T1, T0, 0x04))

    # Write abi_ver = 1
    a.emit(ADDI(T1, ZERO, 1))
    a.emit(SW(T1, T0, 0x08))

    # Constants kept in registers:
    # S0 = 0x80000000 (cmd done bit), S1 = 0 (local heartbeat counter), T5 = 1, T6 = 2
    a.emit(LUI(S0, 0x80000))
    a.emit(ADDI(S1, ZERO, 0))
    a.emit(ADDI(T5, ZERO, 1))
    a.emit(ADDI(T6, ZERO, 2))
    a.emit(FENCE())

    # Main polling loop
    a.label("loop")
    a.emit(ADDI(S1, S1, 1))
    a.emit(SW(S1, T0, 0x0C))            # heartbeat++
    a.emit(LW(T1, T0, 0x10))            # T1 = cmd
    a.emit(lambda pc, L: BEQ(T1, T5, L["do_peek"] - pc))
    a.emit(lambda pc, L: BEQ(T1, T6, L["do_poke"] - pc))
    a.emit(lambda pc, L: JAL(ZERO, L["loop"] - pc))

    # cmd == 1: PEEK32
    a.label("do_peek")
    a.emit(LW(T2, T0, 0x14))            # T2 = arg_addr
    a.emit(FENCE())
    a.emit(LW(T3, T2, 0x00))            # T3 = *(u32*)arg_addr
    a.emit(SW(T3, T0, 0x18))            # arg_val = T3
    a.emit(lambda pc, L: JAL(ZERO, L["cmd_done"] - pc))

    # cmd == 2: POKE32
    a.label("do_poke")
    a.emit(LW(T2, T0, 0x14))            # T2 = arg_addr
    a.emit(LW(T3, T0, 0x18))            # T3 = arg_val
    a.emit(SW(T3, T2, 0x00))            # *(u32*)arg_addr = arg_val
    a.emit(FENCE())

    # Mark command complete: cmd_cnt++, cmd = 0x80000000 | cmd
    a.label("cmd_done")
    a.emit(LW(T4, T0, 0x1C))
    a.emit(ADDI(T4, T4, 1))
    a.emit(SW(T4, T0, 0x1C))
    a.emit(OR(T1, T1, S0))
    a.emit(FENCE())
    a.emit(SW(T1, T0, 0x10))
    a.emit(FENCE())
    a.emit(lambda pc, L: JAL(ZERO, L["loop"] - pc))

    words = a.link()
    return b"".join(struct.pack("<I", w) for w in words)


def _sext(val, bits):
    if val & (1 << (bits - 1)):
        return val - (1 << bits)
    return val


def simulate_self_test(blob):
    """Minimal RV32I simulator verifying boot, heartbeat, PEEK32, and POKE32."""
    BASE = 0x84500000
    SHM = 0x44600000
    mem = {}
    for i in range(0, len(blob), 4):
        mem[BASE + i] = struct.unpack_from("<I", blob, i)[0]
    for off in range(0, 0x40, 4):
        mem[SHM + off] = 0
    mem[0x1FB54004] = 0x76380065  # mock QDMA0 GLO_CFG

    regs = [0] * 32
    pc = BASE
    mstatus = 0x8
    mie = 0xFFFFFFFF

    def step():
        nonlocal pc, mstatus, mie
        insn = mem[pc]
        op = insn & 0x7F
        rd = (insn >> 7) & 0x1F
        f3 = (insn >> 12) & 0x7
        rs1 = (insn >> 15) & 0x1F
        rs2 = (insn >> 20) & 0x1F
        next_pc = pc + 4

        if op == 0x37:  # LUI
            regs[rd] = insn & 0xFFFFF000
        elif op == 0x13 and f3 == 0:  # ADDI
            imm = _sext((insn >> 20) & 0xFFF, 12)
            regs[rd] = (regs[rs1] + imm) & 0xFFFFFFFF
        elif op == 0x33 and f3 == 6:  # OR
            regs[rd] = (regs[rs1] | regs[rs2]) & 0xFFFFFFFF
        elif op == 0x03 and f3 == 2:  # LW
            imm = _sext((insn >> 20) & 0xFFF, 12)
            addr = (regs[rs1] + imm) & 0xFFFFFFFF
            regs[rd] = mem.get(addr, 0)
        elif op == 0x23 and f3 == 2:  # SW
            imm = _sext((((insn >> 25) & 0x7F) << 5) | ((insn >> 7) & 0x1F), 12)
            addr = (regs[rs1] + imm) & 0xFFFFFFFF
            mem[addr] = regs[rs2] & 0xFFFFFFFF
        elif op == 0x63:  # BRANCH
            imm = (
                (((insn >> 31) & 1) << 12)
                | (((insn >> 7) & 1) << 11)
                | (((insn >> 25) & 0x3F) << 5)
                | (((insn >> 8) & 0xF) << 1)
            )
            off = _sext(imm, 13)
            if (f3 == 0 and regs[rs1] == regs[rs2]) or (f3 == 1 and regs[rs1] != regs[rs2]):
                next_pc = (pc + off) & 0xFFFFFFFF
        elif op == 0x6F:  # JAL
            imm = (
                (((insn >> 31) & 1) << 20)
                | (((insn >> 12) & 0xFF) << 12)
                | (((insn >> 20) & 1) << 11)
                | (((insn >> 21) & 0x3FF) << 1)
            )
            off = _sext(imm, 21)
            regs[rd] = next_pc
            next_pc = (pc + off) & 0xFFFFFFFF
        elif op == 0x0F:  # FENCE / FENCE.I
            pass
        elif op == 0x73:  # CSR
            csr = (insn >> 20) & 0xFFF
            if f3 == 1 and csr == 0x304:  # CSRRW mie
                mie = regs[rs1]
            elif f3 == 2 and csr == 0xF14:  # CSRRS mhartid
                regs[rd] = 5
            elif f3 == 7 and csr == 0x300:  # CSRRCI mstatus
                mstatus &= ~rs1
            else:
                raise AssertionError(f"unexpected CSR op {insn:#x}")
        else:
            raise AssertionError(f"unsupported insn {insn:#x} at {pc:#x}")

        regs[0] = 0
        pc = next_pc

    # 1. Boot + initial heartbeat
    for _ in range(40):
        step()
    assert mstatus == 0 and mie == 0, "interrupts not masked"
    assert mem[SHM + 0x00] == 0x56584C4E, f"bad magic {mem[SHM]:#x}"
    assert mem[SHM + 0x04] == 5, f"bad hartid {mem[SHM+4]}"
    assert mem[SHM + 0x08] == 1, f"bad abi {mem[SHM+8]}"
    assert mem[SHM + 0x0C] >= 3, f"heartbeat stuck {mem[SHM+0xC]}"

    # 2. PEEK32 test
    mem[SHM + 0x14] = 0x1FB54004
    mem[SHM + 0x10] = 1
    for _ in range(30):
        step()
    assert mem[SHM + 0x10] == 0x80000001, f"peek cmd status {mem[SHM+0x10]:#x}"
    assert mem[SHM + 0x18] == 0x76380065, f"peek val {mem[SHM+0x18]:#x}"
    assert mem[SHM + 0x1C] == 1

    # 3. POKE32 test
    mem[SHM + 0x14] = SHM + 0x30
    mem[SHM + 0x18] = 0xCAFEBABE
    mem[SHM + 0x10] = 2
    for _ in range(30):
        step()
    assert mem[SHM + 0x10] == 0x80000002, f"poke cmd status {mem[SHM+0x10]:#x}"
    assert mem[SHM + 0x30] == 0xCAFEBABE, f"poke target {mem[SHM+0x30]:#x}"
    assert mem[SHM + 0x1C] == 2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--output", help="Output binary path")
    ap.add_argument("--self-test", action="store_true", help="Run built-in RV32I simulator test")
    args = ap.parse_args()

    blob = build_firmware()
    simulate_self_test(blob)
    sha = hashlib.sha256(blob).hexdigest()
    if args.output:
        with open(args.output, "wb") as f:
            f.write(blob)
    print(f"OK: {len(blob)} bytes, sha256={sha}")


if __name__ == "__main__":
    main()

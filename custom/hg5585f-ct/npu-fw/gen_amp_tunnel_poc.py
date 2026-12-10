#!/usr/bin/env python3
"""
Deterministic RV32I generator + built-in simulator self-test for the
HG5585F-CT AN7581 NPU AMP hot-loadable Tunnel PoC payload.

Invoked by the AMP stub (0x84400000) via:
    echo "run 6 0x84700000 0x44800000" > /sys/kernel/debug/airoha_npu_aux/ctrl

Calling convention (AMP stub +0x0dc..+0x0e4):
    a0 = mhartid (4, 5, or 6)
    a1 = arg_addr (uncached SHM base, e.g. 0x44800000 for tunnel_shm;
         if 0, defaults to 0x44800000)
    a2 = uncached &slot (0x44401000 + (hart - 4) * 0x40)
    ra = return address into AMP stub (+0x0e4)

Strictly preserves all callee-saved registers (sp, s0-s11) by using only
caller-saved registers (a0-a6, t0-t3). Polls slot->cmd (+0x14(a2)) for
NPU_AUX_CMD_STOP (2) and returns cleanly (a0 = 0) back to the AMP stub.

Shared status / interactive peek/poke mailbox layout at arg_addr (tunnel_shm):
    +0x00: magic     = 0x56584C4E ("VXLN")
    +0x04: hartid    = mhartid (a0)
    +0x08: abi_ver   = 0x00000002 (AMP hot-loadable ABI v2)
    +0x0c: heartbeat = monotonically incrementing 32-bit loop counter
    +0x10: cmd       = 0: idle, 1: PEEK32(arg_addr)->arg_val, 2: POKE32(arg_addr, arg_val)
                       Payload sets bit31 (0x80000000 | cmd) upon completion.
    +0x14: arg_addr  = 32-bit target address (MMIO or NPU uncached DRAM 0x4xxxxxxx)
    +0x18: arg_val   = input value (POKE32) or output value (PEEK32)
    +0x1c: cmd_cnt   = completed command counter
"""

import argparse
import hashlib
import struct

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

def _branch(funct3, rs1, rs2, offset):
    assert offset % 2 == 0 and -4096 <= offset <= 4094, f"bad branch offset {offset}"
    imm = offset & 0x1FFF
    b12 = (imm >> 12) & 1
    b10_5 = (imm >> 5) & 0x3F
    b4_1 = (imm >> 1) & 0xF
    b11 = (imm >> 11) & 1
    return (b12 << 31) | (b10_5 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (b4_1 << 8) | (b11 << 7) | 0x63

def BEQ(rs1, rs2, offset):
    return _branch(0, rs1, rs2, offset)

def BNE(rs1, rs2, offset):
    return _branch(1, rs1, rs2, offset)

def JAL(rd, offset):
    assert offset % 2 == 0 and -(1 << 20) <= offset < (1 << 20), f"bad jal offset {offset}"
    imm = offset & 0x1FFFFF
    b20 = (imm >> 20) & 1
    b10_1 = (imm >> 1) & 0x3FF
    b11 = (imm >> 11) & 1
    b19_12 = (imm >> 12) & 0xFF
    return (b20 << 31) | (b10_1 << 21) | (b11 << 20) | (b19_12 << 12) | (rd << 7) | 0x6F

def JALR(rd, rs1, imm12=0):
    return ((imm12 & 0xFFF) << 20) | (rs1 << 15) | (0 << 12) | (rd << 7) | 0x67

def FENCE():
    return 0x0FF0000F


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
    # Strictly caller-saved registers only (preserves sp and s0-s11 for AMP stub)
    ZERO, RA = 0, 1
    T0, T1, T2, T3 = 5, 6, 7, 28
    A0, A1, A2, A3, A4, A5, A6 = 10, 11, 12, 13, 14, 15, 16

    a = Assembler()

    # If a1 (arg_addr) == 0, default to uncached tunnel_shm (0x44800000)
    a.emit(lambda pc, L: BNE(A1, ZERO, L["has_shm"] - pc))
    a.emit(LUI(A1, 0x44800))

    a.label("has_shm")
    # Write magic = 0x56584C4E ("VXLN") = (0x56585 << 12) - 0x3B2
    a.emit(LUI(T0, 0x56585))
    a.emit(ADDI(T0, T0, -0x3B2))
    a.emit(SW(T0, A1, 0x00))

    # Write hartid = a0 (passed by AMP stub)
    a.emit(SW(A0, A1, 0x04))

    # Write abi_ver = 2 (AMP hot-loadable PoC)
    a.emit(ADDI(T0, ZERO, 2))
    a.emit(SW(T0, A1, 0x08))

    # Clear stale mailbox cmd on start
    a.emit(SW(ZERO, A1, 0x10))

    # Constants kept in caller-saved registers:
    # A3 = 0x80000000 (cmd done bit), A4 = 0 (heartbeat), A5 = 1 (PEEK32), A6 = 2 (POKE32/STOP)
    a.emit(LUI(A3, 0x80000))
    a.emit(ADDI(A4, ZERO, 0))
    a.emit(ADDI(A5, ZERO, 1))
    a.emit(ADDI(A6, ZERO, 2))
    a.emit(FENCE())

    # Main polling loop
    a.label("loop")
    a.emit(ADDI(A4, A4, 1))
    a.emit(SW(A4, A1, 0x0C))            # shm->heartbeat++
    a.emit(LW(T0, A2, 0x14))            # T0 = slot->cmd (offset 20)
    a.emit(lambda pc, L: BEQ(T0, A6, L["do_stop"] - pc))
    a.emit(LW(T0, A1, 0x10))            # T0 = shm->cmd
    a.emit(lambda pc, L: BEQ(T0, A5, L["do_peek"] - pc))
    a.emit(lambda pc, L: BEQ(T0, A6, L["do_poke"] - pc))
    a.emit(lambda pc, L: JAL(ZERO, L["loop"] - pc))

    # cmd == 1: PEEK32
    a.label("do_peek")
    a.emit(LW(T1, A1, 0x14))            # T1 = arg_addr
    a.emit(FENCE())
    a.emit(LW(T2, T1, 0x00))            # T2 = *(u32*)arg_addr
    a.emit(SW(T2, A1, 0x18))            # arg_val = T2
    a.emit(lambda pc, L: JAL(ZERO, L["cmd_done"] - pc))

    # cmd == 2: POKE32
    a.label("do_poke")
    a.emit(LW(T1, A1, 0x14))            # T1 = arg_addr
    a.emit(LW(T2, A1, 0x18))            # T2 = arg_val
    a.emit(SW(T2, T1, 0x00))            # *(u32*)arg_addr = arg_val
    a.emit(FENCE())

    # Mark mailbox command complete: cmd_cnt++, cmd = 0x80000000 | cmd
    a.label("cmd_done")
    a.emit(LW(T3, A1, 0x1C))
    a.emit(ADDI(T3, T3, 1))
    a.emit(SW(T3, A1, 0x1C))
    a.emit(OR(T0, T0, A3))
    a.emit(FENCE())
    a.emit(SW(T0, A1, 0x10))
    a.emit(FENCE())
    a.emit(lambda pc, L: JAL(ZERO, L["loop"] - pc))

    # Graceful STOP from AMP stub: return 0 to ra
    a.label("do_stop")
    a.emit(FENCE())
    a.emit(ADDI(A0, ZERO, 0))
    a.emit(JALR(ZERO, RA, 0))

    words = a.link()
    return b"".join(struct.pack("<I", w) for w in words)


def _sext(val, bits):
    if val & (1 << (bits - 1)):
        return val - (1 << bits)
    return val


def simulate_self_test(blob, arg_shm=0x44800000):
    """RV32I simulator verifying AMP entry, heartbeat, PEEK32, POKE32, STOP->ret, and callee-saved ABI."""
    BASE = 0x84700000
    SHM = arg_shm if arg_shm else 0x44800000
    SLOT = 0x44401080
    RET_PC = 0x844000E4

    mem = {}
    for i in range(0, len(blob), 4):
        mem[BASE + i] = struct.unpack_from("<I", blob, i)[0]
    for off in range(0, 0x40, 4):
        mem[SHM + off] = 0
        mem[SLOT + off] = 0
    mem[SHM + 0x10] = 0x12345678  # stale cmd must be cleared on start
    mem[0x1FB54004] = 0x76380065  # mock QDMA0 GLO_CFG

    callee_saved = [2, 8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27]
    regs = [0] * 32
    for r in callee_saved:
        regs[r] = 0xDEAD0000 | r
    regs[1] = RET_PC       # ra
    regs[10] = 6           # a0 = hart 6
    regs[11] = arg_shm     # a1 = arg_addr
    regs[12] = SLOT        # a2 = &slot
    pc = BASE

    def step():
        nonlocal pc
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
        elif op == 0x67 and f3 == 0:  # JALR
            imm = _sext((insn >> 20) & 0xFFF, 12)
            target = (regs[rs1] + imm) & 0xFFFFFFFE
            regs[rd] = next_pc
            next_pc = target
        elif op == 0x0F:  # FENCE
            pass
        else:
            raise AssertionError(f"unsupported insn {insn:#x} at {pc:#x}")

        regs[0] = 0
        pc = next_pc

    # 1. Start + heartbeat
    for _ in range(40):
        step()
    assert mem[SHM + 0x00] == 0x56584C4E, f"bad magic {mem[SHM]:#x}"
    assert mem[SHM + 0x04] == 6, f"bad hartid {mem[SHM+4]}"
    assert mem[SHM + 0x08] == 2, f"bad abi {mem[SHM+8]}"
    assert mem[SHM + 0x0C] >= 2, f"heartbeat stuck {mem[SHM+0xC]}"
    assert mem[SHM + 0x10] == 0, f"stale cmd not cleared {mem[SHM+0x10]:#x}"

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

    # 4. Graceful STOP from AMP stub (slot->cmd = 2)
    mem[SLOT + 0x14] = 2
    for _ in range(30):
        if pc == RET_PC:
            break
        step()
    assert pc == RET_PC, f"did not return to AMP stub, pc={pc:#x}"
    assert regs[10] == 0, f"expected return 0, got {regs[10]:#x}"
    for r in callee_saved:
        assert regs[r] == (0xDEAD0000 | r), f"callee-saved reg x{r} clobbered!"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--output", help="Output binary path")
    ap.add_argument("--self-test", action="store_true", help="Run built-in RV32I simulator test")
    args = ap.parse_args()

    blob = build_firmware()
    simulate_self_test(blob, 0x44800000)
    simulate_self_test(blob, 0)  # verify arg_addr=0 default fallback
    sha = hashlib.sha256(blob).hexdigest()
    if args.output:
        with open(args.output, "wb") as f:
            f.write(blob)
    print(f"OK: {len(blob)} bytes, sha256={sha}")


if __name__ == "__main__":
    main()

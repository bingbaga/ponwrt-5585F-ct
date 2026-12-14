#!/usr/bin/env python3
"""Generates the classic BPF prefilter array of src/tap.c.

Classic BPF has no labels: jump arguments are instruction counts, backward
jumps are rejected by the kernel and some opcode combinations do not exist
(LDX with an index, ALU SUB from scratch memory). This assembler resolves
labels, enforces forward jumps only and expands those two idioms.
tests/test_tap.py requires src/tap.c to contain the array this prints.
"""
J, S = "BPF_JUMP", "BPF_STMT"
prog = []
labels = {}
fixups = []

def emit(kind, *args, label=None):
    if label:
        assert label not in labels, label
        labels[label] = len(prog)
    prog.append((kind, list(args)))

def jmp(op, k, target, jf=None):
    fixups.append((len(prog), target, True))
    if jf is None:
        emit(J, op, k, 0, 0)
    else:
        fixups.append((len(prog), jf, False))
        emit(J, op, k, 0, 0)

emit(S, "BPF_LDX|BPF_W|BPF_IMM", 0)
# Scratch word 3 holds the TCP data offset. Only the TCP paths write
# it, but the kernel refuses a classic program that reads a scratch
# word which some path leaves unwritten, so clear it for every path.
emit(S, "BPF_LD|BPF_W|BPF_IMM", 0)
emit(S, "BPF_ST", 3)
emit(S, "BPF_LD|BPF_H|BPF_IND", 12, label="ETH1")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0x8100, "VLAN1")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0x88a8, "VLAN1")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0x0800, "IP4")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0x86dd, "IP6")
emit(S, "BPF_RET|BPF_K", 0)
emit(S, "BPF_MISC|BPF_TXA", 0, label="VLAN1")
emit(S, "BPF_ALU|BPF_ADD|BPF_K", 4)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_LD|BPF_H|BPF_IND", 12, label="ETH2")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0x8100, "VLAN2")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0x88a8, "VLAN2")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0x0800, "IP4")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0x86dd, "IP6")
emit(S, "BPF_RET|BPF_K", 0)
emit(S, "BPF_MISC|BPF_TXA", 0, label="VLAN2")
emit(S, "BPF_ALU|BPF_ADD|BPF_K", 4)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_LD|BPF_H|BPF_IND", 12, label="ETH3")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0x0800, "IP4")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0x86dd, "IP6")
emit(S, "BPF_RET|BPF_K", 0)
emit(S, "BPF_MISC|BPF_TXA", 0, label="IP4")
emit(S, "BPF_ST", 1)
emit(S, "BPF_LD|BPF_B|BPF_IND", 23)
emit(S, "BPF_ST", 4)
emit(S, "BPF_LD|BPF_B|BPF_IND", 14)
emit(S, "BPF_ALU|BPF_AND|BPF_K", 0x0f)
emit(S, "BPF_ALU|BPF_LSH|BPF_K", 2)
emit(S, "BPF_ST", 0)
emit(S, "BPF_LD|BPF_W|BPF_MEM", 1)
emit(S, "BPF_ALU|BPF_ADD|BPF_K", 14)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_LD|BPF_W|BPF_MEM", 0)
emit(S, "BPF_ALU|BPF_ADD|BPF_X", 0)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_LD|BPF_W|BPF_MEM", 4)
jmp("BPF_JMP|BPF_JEQ|BPF_K", 6, "TCP4")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 17, "UDP4")
emit(S, "BPF_RET|BPF_K", 0)
emit(S, "BPF_MISC|BPF_TXA", 0, label="TCP4")
emit(S, "BPF_ST", 2)
emit(S, "BPF_LD|BPF_B|BPF_IND", 12)
emit(S, "BPF_ALU|BPF_RSH|BPF_K", 4)
emit(S, "BPF_ALU|BPF_LSH|BPF_K", 2)
emit(S, "BPF_ST", 3)
emit(S, "BPF_LD|BPF_W|BPF_MEM", 1)
emit(S, "BPF_ALU|BPF_ADD|BPF_K", 16)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_LD|BPF_H|BPF_IND", 0)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_LD|BPF_W|BPF_MEM", 0)
emit(S, "BPF_ALU|BPF_NEG", 0)
emit(S, "BPF_ALU|BPF_ADD|BPF_X", 0)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_LD|BPF_W|BPF_MEM", 3)
emit(S, "BPF_ALU|BPF_NEG", 0)
emit(S, "BPF_ALU|BPF_ADD|BPF_X", 0)
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0, None, jf="TCP4_LEN_OK")
emit(S, "BPF_RET|BPF_K", 0)
emit(S, "BPF_LD|BPF_W|BPF_MEM", 2, label="TCP4_LEN_OK")
emit(S, "BPF_MISC|BPF_TAX", 0)
fixups.append((len(prog), "PORT", True))
emit(J, "BPF_JMP|BPF_JA", 0)
emit(S, "BPF_LD|BPF_W|BPF_MEM", 1, label="UDP4")
emit(S, "BPF_ALU|BPF_ADD|BPF_K", 14)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_LD|BPF_W|BPF_MEM", 0)
emit(S, "BPF_ALU|BPF_ADD|BPF_X", 0)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_LD|BPF_H|BPF_IND", 4)
jmp("BPF_JMP|BPF_JGT|BPF_K", 8, "PORT")
emit(S, "BPF_RET|BPF_K", 0)
emit(S, "BPF_LD|BPF_B|BPF_IND", 20, label="IP6")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 6, "TCP6")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 17, "UDP6")
emit(S, "BPF_RET|BPF_K", 0)
emit(S, "BPF_MISC|BPF_TXA", 0, label="TCP6")
emit(S, "BPF_ST", 1)
emit(S, "BPF_ALU|BPF_ADD|BPF_K", 54)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_MISC|BPF_TXA", 0)
emit(S, "BPF_ST", 2)
emit(S, "BPF_LD|BPF_B|BPF_IND", 12)
emit(S, "BPF_ALU|BPF_RSH|BPF_K", 4)
emit(S, "BPF_ALU|BPF_LSH|BPF_K", 2)
emit(S, "BPF_ST", 3)
emit(S, "BPF_LD|BPF_W|BPF_MEM", 1)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_LD|BPF_H|BPF_IND", 18)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_LD|BPF_W|BPF_MEM", 3)
emit(S, "BPF_ALU|BPF_NEG", 0)
emit(S, "BPF_ALU|BPF_ADD|BPF_X", 0)
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0, None, jf="TCP6_LEN_OK")
emit(S, "BPF_RET|BPF_K", 0)
emit(S, "BPF_LD|BPF_W|BPF_MEM", 2, label="TCP6_LEN_OK")
emit(S, "BPF_MISC|BPF_TAX", 0)
fixups.append((len(prog), "PORT", True))
emit(J, "BPF_JMP|BPF_JA", 0)
emit(S, "BPF_MISC|BPF_TXA", 0, label="UDP6")
emit(S, "BPF_ALU|BPF_ADD|BPF_K", 54)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_LD|BPF_H|BPF_IND", 4)
jmp("BPF_JMP|BPF_JGT|BPF_K", 8, "PORT")
emit(S, "BPF_RET|BPF_K", 0)
# M3 is zero on UDP and contains the header length on TCP. Never
# filter TCP request bytes: a split ClientHello can resume with any byte.
emit(S, "BPF_LD|BPF_W|BPF_MEM", 3, label="PORT")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0, "UDP_PORT")
emit(S, "BPF_LD|BPF_H|BPF_IND", 2)
for port in (53, 80, 443, 8080, 8443):
    jmp("BPF_JMP|BPF_JEQ|BPF_K", port, "ACCEPT")
# Replies from an audited port only when they start a TLS handshake record,
# where the certificate of TLS 1.2 is plaintext, or with "HT", the start of
# an HTTP response. Application data and downloads start with 0x17 and never
# reach the tap. Jump shapes follow the destination port chain above: the
# kernel converts a classic program wrongly for some other shapes.
emit(S, "BPF_LD|BPF_H|BPF_IND", 0, label="SPORT")
for port in (80, 443, 8080, 8443):
    jmp("BPF_JMP|BPF_JEQ|BPF_K", port, "REPLY")
emit(S, "BPF_RET|BPF_K", 0)
emit(S, "BPF_LD|BPF_W|BPF_MEM", 3, label="REPLY")
emit(S, "BPF_ALU|BPF_ADD|BPF_X", 0)
emit(S, "BPF_MISC|BPF_TAX", 0)
emit(S, "BPF_LD|BPF_B|BPF_IND", 0)
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0x16, "ACCEPT")
emit(S, "BPF_LD|BPF_H|BPF_IND", 0)
emit(S, "BPF_ALU|BPF_XOR|BPF_K", 0x4854)
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0, "ACCEPT", jf="DROP")
# Core 5's software ring emits UDP events only for DNS and QUIC.
# Match parse_quic_initial_sni's minimum size and long header bits.
emit(S, "BPF_LD|BPF_H|BPF_IND", 2, label="UDP_PORT")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 53, "ACCEPT")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 443, "QUIC")
jmp("BPF_JMP|BPF_JEQ|BPF_K", 8443, "QUIC", jf="DROP")
emit(S, "BPF_LD|BPF_H|BPF_IND", 4, label="QUIC")
jmp("BPF_JMP|BPF_JGT|BPF_K", 14, None, jf="DROP")
emit(S, "BPF_LD|BPF_B|BPF_IND", 8)
emit(S, "BPF_ALU|BPF_AND|BPF_K", 0xc0)
jmp("BPF_JMP|BPF_JEQ|BPF_K", 0xc0, "ACCEPT", jf="DROP")
# Reject oversized GRO/GSO copies before queueing, never truncate them.
emit(S, "BPF_LD|BPF_W|BPF_LEN", 0, label="ACCEPT")
jmp("BPF_JMP|BPF_JGT|BPF_K", "NPU_AUDIT_SW_FRAME_MAX", "DROP")
emit(S, "BPF_RET|BPF_K", "TAP_BPF_ACCEPT")
emit(S, "BPF_RET|BPF_K", 0, label="DROP")


for index, target, is_true in fixups:
    if target is None:
        continue
    assert target in labels, target
    offset = labels[target] - index - 1
    assert offset >= 0, ("backward jump", index, target)
    kind, args = prog[index]
    if len(args) == 2:
        args[1] = offset
    elif is_true:
        args[2] = offset
    else:
        args[3] = offset

ETHERTYPES = (0x8100, 0x88a8, 0x0800, 0x86dd)


def render(argument):
    if argument in ETHERTYPES:
        return "0x%04x" % argument
    return str(argument)


out = []
for index, (kind, args) in enumerate(prog):
    if len(args) == 2:
        # JA takes its target in k and has no jt/jf fields.
        line = "BPF_STMT(%s, %s)" % tuple(render(a) for a in args)
    else:
        line = "BPF_%s(%s)" % ("STMT" if kind == S else "JUMP", ", ".join(render(a) for a in args))
    out.append(chr(9) + "/* %3d */ %s," % (index, line))
print(chr(10).join(out))
print("TOTAL", len(prog), file=__import__("sys").stderr)

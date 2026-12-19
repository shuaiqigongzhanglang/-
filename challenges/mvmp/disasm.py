import sys

REGS = ['r0','r1','r2','r3','r4','r5']

# type 0 (imm24) ops, case -> name
T0 = {
    0x24: 'sub sp, imm*4',
    0x25: 'add sp, imm*4',
    0x29: 'jmp rel',
    0x2a: 'jz rel',
    0x2b: 'jg rel',
    0x2c: 'jl rel',
    0x2d: 'jge rel',
    0x2e: 'jle rel',
    0x2f: 'jnz rel',
    0x30: 'call rel',
    0x33: 'syscall(regs r0..r5)',
    0x34: 'syscall(mem[r0],r1..r5)',
    0x35: 'syscall(r0,mem[r1],r2..r5)',
    0x36: 'syscall(r0,r1,mem[r2],r3..r5)',
    0x37: 'syscall(mem[r0],mem[r1],r2..r5)',
    0x38: 'syscall(mem[r0],r1,mem[r2],r3..r5)',
    0x39: 'syscall(r0,mem[r1],mem[r2],r3..r5)',
    0x3a: 'syscall(mem[r0],mem[r1],mem[r2],r3..r5)',
    0x3b: 'ret imm',
}

T1 = {
    0x1f: 'push reg',
    0x20: 'pop reg',
    0x21: 'inc reg',
    0x22: 'dec reg',
    0x23: 'mov reg, sp',
    0x29: 'jmp reg',
    0x2a: 'jz reg',
    0x2b: 'jg reg',
    0x2c: 'jl reg',
    0x2d: 'jge reg',
    0x2e: 'jle reg',
    0x2f: 'jnz reg',
    0x30: 'call (imm=operand1)',
}

T2 = {
    1:'cmp reg,reg', 2:'cmp reg,reg', 3:'mov reg,reg', 4:'xor reg,reg',
    5:'or reg,reg', 6:'and reg,reg', 7:'shl reg,reg', 8:'shr reg,reg',
    9:'swap reg,reg', 10:'add reg,reg', 11:'sub reg,reg',
    12:'loadb reg,[reg]', 13:'loadw reg,[reg]', 14:'loadd reg,[reg]',
    15:'storeb [reg],reg', 16:'storew [reg],reg', 17:'stored [reg],reg',
}

T3 = {
    1:'cmp reg,imm', 2:'cmp reg,imm', 3:'mov reg,imm', 4:'xor reg,imm',
    5:'or reg,imm', 6:'and reg,imm', 7:'shl reg,imm', 8:'shr reg,imm',
    10:'add reg,imm', 11:'sub reg,imm',
    12:'loadb reg,[imm]', 13:'loadw reg,[imm]', 14:'loadd reg,[imm]',
    15:'storeb [reg],imm', 16:'storew [reg],imm', 17:'stored [reg],imm',
}

def disasm(code, base=0):
    ip = 0
    n = len(code)
    out = []
    while ip < n:
        start = ip
        op = code[ip]; ip += 1
        typ = op & 3
        case = op >> 2
        if op == 0:
            out.append((start, 'halt'))
            break
        if typ == 0:
            imm = (code[ip]<<16) | (code[ip+1]<<8) | code[ip+2]
            ip += 3
            name = T0.get(case, f'UNK t0 case {case}')
            if case in (0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,0x30):
                mag = imm & 0x7FFFFF
                if imm & 0x800000:
                    target = start + 4 - mag
                else:
                    target = start + 4 + mag
                out.append((start, f'{name}  #{imm:x}  (mag={mag})  -> code 0x{target:x}'))
            else:
                out.append((start, f'{name}  #{imm}(0x{imm:x})'))
        elif typ == 1:
            op1 = code[ip]; ip += 1
            name = T1.get(case, f'UNK t1 case {case}')
            out.append((start, f'{name}  {REGS[op1] if op1 < 6 else op1}'))
        elif typ == 2:
            op1 = code[ip]; op2 = code[ip+1]; ip += 2
            name = T2.get(case, f'UNK t2 case {case}')
            a = REGS[op1] if op1 < 6 else op1
            b = REGS[op2] if op2 < 6 else op2
            out.append((start, f'{name}  {a}, {b}'))
        elif typ == 3:
            op1 = code[ip]; ip += 1
            imm = code[ip] | (code[ip+1]<<8) | (code[ip+2]<<16) | (code[ip+3]<<24)
            ip += 4
            name = T3.get(case, f'UNK t3 case {case}')
            a = REGS[op1] if op1 < 6 else op1
            out.append((start, f'{name}  {a}, #0x{imm:x}({imm})'))
    return out

def main():
    data = open(sys.argv[1], 'rb').read()
    print(f'file size = {len(data)} bytes')
    print('first 4 bytes (consumed as IP init):', data[:4].hex())
    code = data[4:]
    print(f'code length = {len(code)} bytes\n')
    lines = disasm(code)
    for addr, line in lines:
        print(f'{addr+4:04x}: {line}')

if __name__ == '__main__':
    main()

#!/usr/bin/env python3
# Emulate ANE OOB write site: intercept bl memset @0x8c64638, perform it,
# show dst = table + symbolIndex*0x200 escaping the table.
import struct, json
from unicorn import *
from unicorn.arm64_const import *

SITE=0xfffffff008c64624
BL  =0xfffffff008c64638   # bl memset(dst=x0, val=x1, size=x2)
TEXT_EXEC=0xfffffff008c13460
STACK=0x70000000
IDX_CELL=0x60000000
TABLE   =0x60200000
MAXREC  =8                # pretend kernel table has 8 x 0x200 records

mu=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
segs=json.load(open('ane_segs.json'))
n2f={'__TEXT_EXEC':'TEXT_EXEC.bin','__TEXT':'TEXT.bin','__DATA':'DATA.bin','__DATA_CONST':'DATA_CONST.bin'}
for name,vmaddr,vmsz,fo,fs in segs:
    fn=n2f.get(name)
    if not fn: continue
    data=open('ane_segs/'+fn,'rb').read()
    base=vmaddr&~0xfff; size=((vmaddr+vmsz+0xfff)&~0xfff)-base
    mu.mem_map(base,size); mu.mem_write(vmaddr,data[:fs])
mu.mem_map(STACK-0x100000,0x100000)
mu.mem_map(0x60000000,0x8000000)

SP=STACK-0x1000
results=[]
def hook_code(uc,address,size,user):
    if address==BL:
        dst=uc.reg_read(UC_ARM64_REG_X0)
        val=uc.reg_read(UC_ARM64_REG_X1)&0xff
        n  =uc.reg_read(UC_ARM64_REG_X2)
        rel=dst-TABLE
        inb = 0<=rel<MAXREC*0x200
        results.append((dst,n,inb))
        # perform memset if mapped
        try:
            uc.mem_write(dst, bytes([val])*n)
        except UcError as e:
            results[-1]+=('UNMAPPED-WRITE',)
        uc.reg_write(UC_ARM64_REG_PC, BL+4)  # skip call
mu.hook_add(UC_HOOK_CODE,hook_code)

def run(idxval,label):
    results.clear()
    mu.mem_write(0x60200000, b'\x41'*0x800000)
    mu.mem_write(IDX_CELL, struct.pack('<I',idxval))
    mu.mem_write(SP+0x160, struct.pack('<Q',IDX_CELL))
    mu.mem_write(SP+0xe8,  struct.pack('<Q',TABLE))
    mu.reg_write(UC_ARM64_REG_SP,SP)
    mu.reg_write(UC_ARM64_REG_LR,0xdead0000)
    try:
        mu.emu_start(SITE,0xdead0000,count=30)
    except UcError as e:
        pass
    for r in results:
        dst,n,inb=r[0],r[1],r[2]
        tag='IN-BOUNDS' if inb else '*** OOB WRITE ***'
        print('%s idx=%-10s dst=%#x size=%#x rec#=%s %s'%(label,hex(idxval),dst,n,(dst-TABLE)//0x200,tag))

run(3,'valid   ')
run(8,'edge    ')
run(0x40,'OOB     ')
run(0x1000,'OOB far ')
run(0xffffffff,'OOB -1  ')

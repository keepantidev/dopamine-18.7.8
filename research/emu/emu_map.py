#!/usr/bin/env python3
# Emulate H11ANEIn processInputBufferMappingInfo func 0xfffffff008c70614
import struct, sys, json
from unicorn import *
from unicorn.arm64_const import *
from capstone import *

FUNC=0xfffffff008c70614
HEAP=0x60000000
STACK_TOP=0x71000000
RET=0x50000000
SENT=0xdead0000
SELF=0x62000000   # x0/x24 ANEIn object
REQ =0x63000000   # x1/x21 request object
FAKE=0x64000000   # generic fake object for allocs

segs=json.load(open('ane_segs.json'))
name2file={'__TEXT_EXEC':'TEXT_EXEC.bin','__TEXT':'TEXT.bin','__DATA':'DATA.bin','__DATA_CONST':'DATA_CONST.bin'}
mu=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
for name,vmaddr,vmsz,fo,fs in segs:
    fn=name2file.get(name)
    if not fn: continue
    data=open('ane_segs/'+fn,'rb').read()
    base=vmaddr&~0xfff
    size=((vmaddr+vmsz+0xfff)&~0xfff)-base
    mu.mem_map(base,size); mu.mem_write(vmaddr,data[:fs])
    print('map %-14s %x +%x'%(name,vmaddr,vmsz))
mu.mem_map(HEAP,0x8000000)
mu.mem_map(STACK_TOP-0x100000,0x100000)
mu.mem_map(RET,0x1000); mu.mem_write(RET,struct.pack('<I',0xd65f03c0)*1024)

# patch LSE+PAC in TEXT_EXEC
NOP=0xd503201f; RETI=0xd65f03c0
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
LSE=('ldadd','ldadda','ldaddal','ldaddl','stadd','staddl','ldclr','ldeor','ldset','ldsmax','ldsmin','ldumax','ldumin','swp','swpa','swpal','swpl','stclr','steor','stset')
PAC_NOP=('paciasp','pacibsp','autiasp','autibsp','pacia','pacib','autia','autib','xpaci','xpaclri','paciza','pacizb','pacda','pacdb','autiza','autizb','autda','autdb','braa','braaz','brab','brabz','blraa','blrab','blraaz','blrabz','eretaa','eretab')
data=open('ane_segs/TEXT_EXEC.bin','rb').read(); texec_vm=0xfffffff008c13460
patched=0; pos=0; CH=0x1000
while pos<len(data):
    chunk=data[pos:pos+CH]; last=pos
    for ins in md.disasm(chunk,texec_vm+pos):
        last=ins.address-texec_vm+4
        if ins.mnemonic in LSE or ins.mnemonic in PAC_NOP:
            try: mu.mem_write(ins.address,struct.pack('<I',NOP)); patched+=1
            except UcError: pass
        elif ins.mnemonic in ('retab','retaa'):
            try: mu.mem_write(ins.address,struct.pack('<I',RETI)); patched+=1
            except UcError: pass
    pos=last if last>pos else pos+CH
print('patched %d'%patched)

stats={'insns':0,'oob':[]}
def hook_mem(uc,access,address,size,value,user):
    if access==UC_MEM_FETCH_UNMAPPED:
        if address==SENT: uc.emu_stop(); return False
        page=address&~0xfff
        try:
            uc.mem_map(page,0x1000); uc.mem_write(page,struct.pack('<I',0xd65f03c0)*1024)
        except UcError: pass
        uc.reg_write(UC_ARM64_REG_X0,0)
        return True
    page=address&~0xfff
    try: uc.mem_map(page,0x1000)
    except UcError: return False
    if address>=0xfffffff000000000:
        stats['oob'].append((uc.reg_read(UC_ARM64_REG_PC),access,address,size))
    return True
mu.hook_add(UC_HOOK_MEM_UNMAPPED|UC_HOOK_MEM_PROT,hook_mem)

# fixups: when PC==addr, write reg=val (after a call returns)
fixups={0xfffffff008c706a8:('X0',FAKE),      # after alloc(4) -> x19=fake obj
        0xfffffff008c7069c:('X0',FAKE+0x3000),  # after lookup -> x20=fake obj
        0xfffffff008c707c8:('X0',0)}            # force cbz -> cold mapping block
from collections import deque
trace=deque(maxlen=2000)
lastpc=[0]
def hook_code(uc,address,size,user):
    stats['insns']+=1
    if address in fixups:
        r,v=fixups[address]
        uc.reg_write(globals()['UC_ARM64_REG_'+r],v)
        print('fixup @%x %s=%x'%(address,r,v))
    lastpc[0]=address
    trace.append(address)
    if stats['insns']%1000000==0: print('...%d pc=%x'%(stats['insns'],address))
mu.hook_add(UC_HOOK_CODE,hook_code)

# craft REQ object (x21): fields seen: +0x1830,+0x1838 ptrs; +0x1818 count; +0x30e1 flag; +0x30e8,+0x30f0 ptrs; +0x1840, +0x1848
mu.mem_write(REQ+0x1830,struct.pack('<Q',HEAP+0x40000))
mu.mem_write(REQ+0x1838,struct.pack('<Q',HEAP+0x50000))
mu.mem_write(REQ+0x1818,struct.pack('<I',4))      # count of something
mu.mem_write(REQ+0x1840,struct.pack('<i',-1))     # cmn w8,#1 -> eq if -1
# SELF x24: +0x4a0 -> fake vtable obj? it's ldr x0,[x24,#0x4a0] then vcall on x0
mu.mem_write(SELF+0x4a0,struct.pack('<Q',FAKE+0x1000))
# FAKE+0x1000: fake object whose [0] -> vtable; vtable+0x88 -> func ptr (external->sled ret 0)
mu.mem_write(FAKE+0x1000,struct.pack('<Q',FAKE+0x2000))
mu.mem_write(FAKE+0x2000+0x88,struct.pack('<Q',RET))  # vtable slot -> ret sled (ret 0)
mu.mem_write(FAKE+0x2000+0x90,struct.pack('<Q',RET))
mu.mem_write(FAKE+0x2000+0x108,struct.pack('<Q',RET))
mu.mem_write(FAKE+0x2000+0x110,struct.pack('<Q',RET))
mu.mem_write(FAKE+0x2000+0x118,struct.pack('<Q',RET))
# second fake object at FAKE+0x3000 with own vtable at FAKE+0x4000
mu.mem_write(FAKE+0x3000,struct.pack('<Q',FAKE+0x4000))
for off in (0x88,0x90,0xe8,0x108,0x110,0x118):
    mu.mem_write(FAKE+0x4000+off,struct.pack('<Q',RET))

mu.reg_write(UC_ARM64_REG_X0,SELF)
mu.reg_write(UC_ARM64_REG_X1,REQ)
mu.reg_write(UC_ARM64_REG_X2,HEAP+0x60000)
mu.reg_write(UC_ARM64_REG_X3,0)
mu.reg_write(UC_ARM64_REG_X4,0)
mu.reg_write(UC_ARM64_REG_X5,0)
mu.reg_write(UC_ARM64_REG_SP,STACK_TOP-0x1000)
mu.reg_write(UC_ARM64_REG_LR,SENT)
print('start %x'%FUNC)
try:
    mu.emu_start(FUNC,SENT,count=20000000)
except UcError as e:
    print('err %s pc=%x'%(e,mu.reg_read(UC_ARM64_REG_PC)))
    for r in ('X0','X1','X8','X19','X20','X21','X22','X23','X24','X25','X26','X27','X28'):
        print(' %s=%x'%(r,mu.reg_read(globals()['UC_ARM64_REG_'+r])))
print('done insns=%d oob=%d lastpc=%x'%(stats['insns'],len(stats['oob']),lastpc[0]))
tr=list(trace)
open('trace.txt','w').write(chr(10).join('%x'%a for a in tr))
print('trace %d pcs'%len(tr))
for pc,acc,a,sz in stats['oob'][:30]: print('OOB pc=%x acc=%d a=%x sz=%d'%(pc,acc,a,sz))

"""Execute the bounded x86 patch and the game's real vector/string erase helpers.
Owned input stays local; no game process is modified. Heap delete is observed,
not executed against the host. Includes the original 385 nonempty-name catalogue.
"""
import hashlib,json,struct,sys
from pathlib import Path
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
ORIGINAL='dd3648fe99ee2853ea90729c10c1867288e4ceca2314d07d9342d54d98237b9b'
START,END=0xab9e50,0xab9f46

def run(original,patch):
    assert hashlib.sha256(original).hexdigest()==ORIGINAL
    assert len(patch)==END-START
    pe=pefile.PE(data=original);image=pe.get_memory_mapped_image()
    cpu=Uc(UC_ARCH_X86,UC_MODE_32);cpu.mem_map(0x400000,(len(image)+4095)&~4095);cpu.mem_write(0x400000,image);cpu.mem_write(START,patch)
    cpu.mem_map(0,4096);cpu.mem_map(0x2000000,0x400000)
    allocated={};frees=[];nextheap=0x2100000
    def u32(a):return struct.unpack('<I',cpu.mem_read(a,4))[0]
    def put(a,*values):cpu.mem_write(a,struct.pack('<'+'I'*len(values),*values))
    def allocate(size):
        nonlocal nextheap
        address=nextheap;nextheap+=((size+15)//16)*16+16;assert nextheap<0x2300000;allocated[address]=size;return address
    def string(a,value):
        b=value.encode('utf-8');cpu.mem_write(a,b'\0'*24)
        if len(b)<16:cpu.mem_write(a,b+b'\0');cap=15
        else:
            p=allocate(len(b)+1);cpu.mem_write(p,b+b'\0');put(a,p);cap=len(b)
        put(a+16,len(b),cap)
    def readstring(a):
        size=u32(a+16);address=u32(a) if u32(a+20)>=16 else a
        return bytes(cpu.mem_read(address,size)).decode('utf-8')
    def hook(c,address,size,user):
        sp=c.reg_read(UC_X86_REG_ESP)
        if address==0x450d20:
            p=u32(sp+4);assert p in allocated and p not in frees, ('invalid delete',hex(p));frees.append(p)
            c.reg_write(UC_X86_REG_EIP,u32(sp));c.reg_write(UC_X86_REG_ESP,sp+4)
        elif address==0x931f20:
            c.reg_write(UC_X86_REG_EAX,allocate(u32(sp+4)));c.reg_write(UC_X86_REG_EIP,u32(sp));c.reg_write(UC_X86_REG_ESP,sp+4)
    cpu.hook_add(UC_HOOK_CODE,hook)
    count=0
    def test(pool,players):
        nonlocal count
        vec=0x2001000;start=0x2002000;frame=0x23f8000;stack=frame-0x400
        for i,name in enumerate(pool):string(start+24*i,name)
        put(vec,start,start+24*len(pool),start+24*len(pool));put(frame-0x3c,vec)
        for name in players:
            raw=name.encode('utf-8');cpu.mem_write(0x2000000,raw+b'\0')
            # Original stringstream and temporary string remain owned by the
            # surrounding code. This patch must not touch their storage.
            cpu.mem_write(frame-0x28,b'\0'*16+struct.pack('<II',0,15));sentinel=bytes(cpu.mem_read(frame-0x28,24))
            for register,value in [(UC_X86_REG_EBP,frame),(UC_X86_REG_ESP,stack),(UC_X86_REG_ESI,0x2000000)]:cpu.reg_write(register,value)
            cpu.emu_start(START,END,count=1000000)
            assert cpu.reg_read(UC_X86_REG_EIP)==END
            assert cpu.reg_read(UC_X86_REG_ESP)==stack
            assert bytes(cpu.mem_read(frame-0x28,24))==sentinel
        result=[readstring(a) for a in range(start,u32(vec+4),24)]
        fold=lambda s:s.translate(str.maketrans('abcdefghijklmnopqrstuvwxyz','ABCDEFGHIJKLMNOPQRSTUVWXYZ'))
        expected=[x for x in pool if fold(x) not in {fold(p) for p in players}]
        assert result==expected,(pool,players,result,expected)
        count+=1
    for pool,players in [([],['George White']),(['George White','Clint'],['George White']),(['Viper','Clint','Viper','VIPER'],['Viper']),(['Max','Max Smith','Handsome Max'],['Max Smith']),(['Clint','George White','Max'],['clint','George White','MAX']),(['A very long name for a bot','George White','A very long name for a bot'],['A very long name for a bot']),(['équipe Bot','George White','George White '],['équipe Bot','George White ']),(['Viper']*6,['Viper']),(['George White','George'],['George']),(['George White'],['George White(bot)'])]:test(pool,players)
    b=Path('.local/decoded-settings/All.settings').read_bytes();s=b.decode('utf-16') if b[:2] in (b'\xff\xfe',b'\xfe\xff') else b.decode('utf-8-sig')
    pool=next(l.split('=',1)[1].strip() for l in s.splitlines() if l.startswith('botNames')).split('#');pool=[n for n in pool if n]
    for name in pool:test(pool,[name])
    test(pool,['George White','Viper','Handsome Max','Dr. DaBot','Wyzyrd ','Miasthmic '])
    return dict(cases=count,originalNames=len(pool),x86PatchExecuted=True,nativeStringAndVectorHelpers=True,stackAndTemporaryLifetimePreserved=True,heapDeletesObserved=len(frees),heapOperationsEmulated=True)
if __name__=='__main__':print(json.dumps(run(Path(sys.argv[1]).read_bytes(),Path(sys.argv[2]).read_bytes()[:END-START])))

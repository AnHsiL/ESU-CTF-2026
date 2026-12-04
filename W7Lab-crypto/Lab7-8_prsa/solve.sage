from Crypto.Util.number import *
# from sage import *

E = 0x10001

R.<x> = GF(2)[]

with open("./output.txt", "r") as f:
    content = f.read().strip().split("\n")
    Nx = R(content[0].split("=")[1])
    Cx = R(content[1].split("=")[1])

fac = Nx.factor()

Px = fac[0][0]
Qx = fac[1][0]

phi = (2^Px.degree() - 1) * (2^Qx.degree() - 1)
d = inverse_mod(E, phi)
Mx = pow(Cx, d, Nx)

msg = sum(Integer(Mx[i]) << i for i in range(Mx.degree() + 1))
print(long_to_bytes(msg))

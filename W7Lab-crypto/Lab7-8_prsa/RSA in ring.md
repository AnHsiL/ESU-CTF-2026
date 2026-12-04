#Crypto 

## 題目

**prsa**

RSA 只是一個概念，在多項式環下還是成立歐 XD

並附了 output.txt 和 source code，簡化後：
```python
R.<x> = GF(2)[]

def bytes_to_poly(data):
    b_val = int.from_bytes(data, 'big')
    bits = [(b_val >> i) & 1 for i in range(b_val.bit_length())]
    return R(bits)

def get_random_irreducible(deg):
    while True:
        p = R.random_element(degree=deg)
        if p.degree() == deg and p.is_irreducible():
            return p

E = 0x10001
FLAG = b"FLAG{TEST_ME}"

Px = get_random_irreducible(1023)
Qx = get_random_irreducible(1025)
Nx = Px * Qx

Mx = bytes_to_poly(FLAG)
Cx = pow(Mx, E, Nx)
print(f"{Nx=}\n{Cx=}")
```

## 解題
1. 觀察題目，為多項式環下的 RSA，解法跟一般 RSA 很像，但多項式在有限域上可以有效率地 分解因式，所以先把 `Nx` 分解回 `Px` * `Qx`
   ```python
   fac = Nx.factor()

	Px = fac[0][0]
	Qx = fac[1][0]
   ```
2. 在 GF(2) 上，degree 為 `n` 的不可約分多項式所形成的有限域 $GF(2^n)$ 
   -> 對應 RSA 的 $\varphi(N) = (2^{\mathsf{degree}(P)}-1)(2^{\mathsf{degree}(Q)}-1)$ 
   ```python
   phi = (2^Px.degree() - 1) * (2^Qx.degree() - 1)
	d = inverse_mod(E, phi)
	Mx = pow(Cx, d, Nx)
   ```
3. 把題目的 `bytes_to_poly()` 反推回原本的訊息
   原本的：
   ```python
   b_val = int.from_bytes(data, 'big')
	bits = [(b_val >> i) & 1 for i in range(b_val.bit_length())]
   ```
   反推：
   ```python
   msg = sum(Integer(Mx[i]) << i for i in range(Mx.degree() + 1))
   ```
4. flag = `FLAG{who_told_you_rsa_only_under_interger_ring_hehe_owo}`
   

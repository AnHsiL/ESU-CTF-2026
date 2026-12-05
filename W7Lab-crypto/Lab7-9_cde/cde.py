from sympy import divisors, isprime

c = 7063913932285578643172511900009032124001972208370411003818621171622160064409
d = 51735704885603843416945386958232857512952729255890836774044073066240591242913
e = 65537

ed_1 = e * d - 1

def is_valid(msg):
    return (
        len(msg) == 16 and
        all(
            chr(x).isdigit() or chr(x).isalpha()
            for x in msg
        )
    )

for k in divisors(ed_1):
    if k < e:
        phi = ed_1 // k
        for p_1 in divisors(phi):
            q_1 = phi // p_1
            if p_1 > q_1:
                break

            p = p_1 + 1
            q = q_1 + 1
            if isprime(p) and isprime(q):
                n = p * q
                m = pow(c, d, n)
                
                if m.bit_length() <= 16 * 8:
                    plaintext = m.to_bytes(16, byteorder="big")
                    if is_valid(plaintext):
                        print(plaintext.decode())


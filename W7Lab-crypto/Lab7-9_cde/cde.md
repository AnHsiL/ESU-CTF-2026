#Crypto 

## 題目

**cde**

明文為十六個大小寫字母與數字。
Plaintext contains 16 alphanumeric characters.

並附了檔案：
```txt
c = 7063913932285578643172511900009032124001972208370411003818621171622160064409
d = 51735704885603843416945386958232857512952729255890836774044073066240591242913
e = 65537
```

## 解題
1. 觀察題目，只提供了 `c`、`d`、`e`，沒有提供 `N` -> 無法直接解 -> 暴力解?
2. RSA 裡 $ed ≡ 1 \mod \phi(N)\;$   =>   $\;ed − 1 = k\phi(N)\;,\; k \in \mathbb{N}$ 
   已知 $d$ 一定小於 $\phi(N)\;$ => $\;ed − 1 < e\phi(N)\;$ => $\;k = \frac{ed − 1}{\phi(n)} < e$ 
   -> $k<65537\;$ 且 $k$ 是 $ed − 1$ 的因數 -> 枚舉！
3. 枚舉 $k$，解密，並判斷是否符合題目 "明文為十六個大小寫字母與數字"
   ```python
   ed_1 = e * d - 1
	
	def is_valid(msg):
	    return (
	        len(msg) == 16 and 
	        all(chr(x).isdigit() or chr(x).isalpha()for x in msg)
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
   ```
4. flag = `PwqOxDOw0SA4p2iW`
   

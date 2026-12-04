#Crypto 

## 題目

**pell**

MEOW!

並附了 output 和 source code，簡化後：
```python
# define some stuffs about point
Point=namedtuple("Point", "x y")
def Point_Addition(P, Q):
    X=(P.x*Q.x+d*P.y*Q.y)%p
    Y=(Q.x*P.y+P.x*Q.y)%p
    return Point(X, Y)

def Point_Power(P, x):
    Q=Point(1, 0)
    while(x>0):
        if x%2==1:
            Q=Point_Addition(Q, P)
        x>>=1
        P=Point_Addition(P, P)
    return Q

# encryption
key=os.urandom(16)
m=bytes_to_long(key)
cipher = AES.new(key, AES.MODE_ECB)

p=22954440473064692367638020521915192869513867655951252438024058919141
d=1008016
G=Point(1997945712322124204937815965902875623145811005630602636960422269513, 252985428778294107560116770944951015145970075431259613311231816)
C=Point_Power(G, m)
print(f"{C=}\n{p=}\n{d=}")
secret=bytes_to_long(cipher.encrypt(flag))
print(f"{secret=}")
```
 
## 解題
1. 觀察 source code，題目用類似橢圓曲線乘法的群運算隱藏 AES key，已知：
   - `G`：基底點 / generator
   - `C`：公開結果 / ciphertext-like point，$C = G^m$
   - `p`：模數
   - `d`：定義點群運算的參數，值為 1008016，是特殊值，為 $1004^2$
1. Source code 的 `Point_Addition()` 表現出數字系統為 $\mathbb F_p[\sqrt d]$ 
   -> 裡面的元素可用二維形式表示成 $x+y\sqrt d$ 
   >[!abstract] 數字系統判斷
   >`Point_Addition()` 的結構
   >```python
   >(x1, y1) * (x2, y2) = (
   >	x1*x2 + d*y1*y2,
   >	x1*y2 + x2*y1
>)
   >```
   >
   >等價於 $(x_1+y_1\sqrt d)(x_2+y_2\sqrt d)$ 
   >= $x_1x_2+x_1y_2\sqrt d+x_2y_1\sqrt d+y_1y_2(\sqrt d)^2$ 
   >= $(x_1x_2+d\,y_1y_2)\; +\; (x_1y_2+x_2y_1)\sqrt d$
   
   ```python
   root_d = 1004
	def point_to_field(point):
	    x, y = point
	    return (x + root_d * y) % p
	g = point_to_field(G)
	c = point_to_field(C)
   ```
   
1.  解 $g^m ≡ c\; (mod \;p)$ : 參考 [[baby_dlp]] 用離散對數解出共同金鑰 
	   ```python
	   m = int(discrete_log(p, c, g)).to_bytes(16, "big")
	   ```
   
2. 得到 key 後解密
   ```python
   enc = long_to_bytes(secret, 16)
	cipher = AES.new(m, AES.MODE_ECB)
	print(cipher.decrypt(enc))
   ```
3. flag = `FLAG{the_one_solved_this_challenge_was_replaced_by_llm_qq}`
   

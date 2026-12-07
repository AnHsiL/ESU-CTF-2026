#Crypto 

## 題目

**kirby**

ECC DLP Problem

並附了source code，簡化後：
```python
def xor(b1: bytes, b2: bytes):
    return bytes([x ^^ y for x, y in zip(b1, b2)])

p = 2557088666494490131660800000000000001
a = 1323879184140127113148715489137793
b = 1413453335371254304533447979395016
E = EllipticCurve(GF(p), [a, b])
G = E.gens()[0]
kirby_secret, system_secret = randint(1, E.order()-1), randint(1, E.order()-1)
kirby_public, system_public = G*kirby_secret, G*system_secret
print(f">> System: {G.xy()}")
print(f">> Kirby: {kirby_public.xy()}")
print(f">> System: {system_public.xy()}")
key = system_secret*kirby_public.xy()[0]
key = sha256(str(key).encode()).digest()
print(f">> Kirby: {xor(key, FLAG).hex()}")

'''
>> System: (641747663469961782999122163178770355, 1089889755501076444972858180314593563)
>> Kirby: (758959419335830375195380373138541878, 1519088632765340280491220856568511255)
>> System: (2092611384277986804207595009723692543, 1074363320747067198658898006283242194)
>> Kirby: 262b810a9674462059433c94274c0196e2c97b9ce6b1495461dacff50d786e76
'''
```

### ECC
有限體上的橢圓曲線（Elliptic Curve over a Finite Field）標準式：
$$y^2=x^3+ax+b \pmod p$$
##### 加密流程
建立橢圓曲線 $E$ -> 取得生成點 $G$ -> 選擇私鑰 $sk$ 並計算公鑰 $pk=sk \cdot G$
-> 交換公鑰，計算共同金鑰 $sk_A·pk_B$  對稱加密訊息

---
## 解題
1. 觀察題目，題目把共同金鑰用 sha256 雜湊後，與 FLAG xor 來加密，並且公開 kirby 和 system 的公鑰：
   ```python
   print(f">> Kirby: {kirby_public.xy()}")
	print(f">> System: {system_public.xy()}")
   ```
    -> 可以嘗試解離散對數：找出 System 私鑰，使得 System 私鑰 * G =System 公鑰
    > 也可以反過來找 Kirby 私鑰
    
2. 先把公開的座標轉到曲線上，再解離散對數
   ```python
   Kirby_pub = E(758959419335830375195380373138541878, 1519088632765340280491220856568511255)
	System_pub = E(2092611384277986804207595009723692543, 1074363320747067198658898006283242194)
	
	system_pri = G.discrete_log(System_pub)   
   ```
3. 算共同金鑰並解密
   ```python
   key = GF(p)(system_pri) * Kirby_pub.xy()[0]  # 先轉 GF(p) 裡的元素再算共同金鑰
	key = sha256(str(key).encode()).digest()
	ct = bytes.fromhex("262b810a9674462059433c94274c0196e2c97b9ce6b1495461dacff50d786e76")
	print(xor(key, ct))
   ```
4. flag = `NCKUCTF{chummy==kirby}`
   

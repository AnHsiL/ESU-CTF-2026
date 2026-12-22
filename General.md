快速連結：[[#Docker]]、[[#tmux]]、[[#Libc]]、[[#objdump]]、

# Docker 
### 基本
1. 開 docker
   ```bash
   sudo docker compose up --build
   ```
	or 放背景跑
	```bash
	sudo docker compose up -d --build
	```
2. 關掉並移除 container：
   ```bash
   sudo docker compose down
   ```
   or
   停止+刪除：
   ```bash
   sudo docker stop <容器ID或名稱>
   sudo docker rm <容器ID或名稱>
   ```
3. 查看所有 docker
   ```bash
   sudo docker ps
   ```
4. 進入 docker 容器 `<容器名稱>`內部 (容器名稱可以在 `docker-compose.yml` 中得知)
   ```bash
   sudo docker compose exec -u root <容器名稱> bash
   ```
   安裝 python3 / pwntools	   
   ```bash
   apt-get update && apt-get install -qy python3-pip
   pip3 install pwntools --break-system-packages
   ```
### 可選安裝
#### vim
```bash
apt update && apt install vim -y
```
- 保存離開：`wq`
- 強制離開：`qa!`
#### GDB
```bash
apt update && apt install gdb -y
```
#### seccomp-tools
```bash
apt update && apt install -y gcc ruby-dev make
gem install seccomp-tools
```
用法
```bash
python3 -c 'import sys; sys.stdout.buffer.write(b"\xc3" * 0x100)' > input.bin
seccomp-tools dump -c "<檔案名稱]>< input.bin"
```
如果 "bash: input.bin: Read-only file system"
```bash
python3 -c 'import sys; sys.stdout.buffer.write(b"\xc3" * 0x100)' > /tmp/input.bin
seccomp-tools dump -c "<檔案名稱> < /tmp/input.bin"
```

# tmux
1. 安裝
   ```bash
   apt update && apt install tmux -y
   ```
2. 開新會話
   ```bash
   tmux new -s <名稱>
   ```
   or 放背景跑
   ```bash
   tmux new -d -s <名稱>
   ```
3. 列出所有會話：`tmux ls`
4. 暫時離開：`Ctrl + b`後按 `d` （分頁也一樣）
5. 重新接回
   ```bash
   tmux a -t <名稱>
   ```

#### 功能
1. 分割畫面：`Ctrl + b` 後按 %（左右）或 "（上下）
   切換窗格：`Ctrl + b` 後按 `←` / `→` / `↑` / `↓`
2. 滑鼠滾輪支援
   ```bash
   echo 'set -g mouse on' >> ~/.tmux.conf && tmux source-file ~/.tmux.conf
   ```
3. 


# Libc
#### 版本號
```bash
ldd <檔案名稱>
```
#### One gadget
```bash
one_gadget <libc 檔案: .../libc.so.6>
```
#### offset
##### 特定 function 
```bash
objdump -T <libc 檔案> | grep <function名稱>
```
#####  Global Offset Table
```bash
objdump -R <檔案名稱>
```

# objdump
分析 binary 檔案
1. 反組譯可執行區段，並 切換成 Intel 組語語法
   ```bash
   objdump -d -M intel <檔案名稱>
   ```
2. 查看符號表 (-t) / 動態符號表(-T)：
   ```bash
   objdump -t <檔案名稱> 
   ```
3. Global Offset Table
	```bash
	objdump -R <檔案名稱>
	```
	or 在 pwndbg 裡 `got`

# pwndbg
pwndbg[^1] 常用指令
可以直接呼叫 `gdb <檔案>` 或在欲執行程式裡加上 `gdb.attach(r)` 
>r 是 `process()` or `remote(HOST, PORT)`

```
apt install git -y
git clone https://github.com/pwndbg/pwndbg
cd pwndbg
./setup.sh
```
#### 一般
`q` ：離開 gdb
#### 跑 binary
- `b *<addr>`：在 `<addr>` 處設定斷點，當 RIP 指向 `<addr>` 時暫停執行
- `start`：有 main 這個 symbol 就斷在 main，否則斷在 `_start`
- `ni`：執行一條 instruction，遇到 call 會跑完整個 function 再停
- `si`：執行一條 instruction，遇到 call 會跟進 function，停在第一條 instruction
- `fin`：跑完當前的 function
- `r`：除非遇到斷點否則不會停
- `c`：繼續執行打斷的流程，除非再次遇到斷點否則不會停
#### 顯示
- `x/[number][g][s/i/x] <address>`：用不同的格式印出 address 上指定大小的資料
- `disass <func>`：印指定的 `<func>` 的 assembly 
- `ctx`：整理 screen
- `tele <addr>`
- `shell clear`：清空畫面

# VM
```bash
ssh <user name>@<vm ip addr>
```




[^1]: [pwndbg](https://hk.x-cmd.com/install/pwndbg)

## Docker 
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
3. 查看所有 docker
   ```bash
   sudo docker ps
   ```
4. 進入 docker 容器 `[容器名稱]`內部 (容器名稱可以在 `docker-compose.yml` 中得知)
   ```bash
   sudo docker compose exec -u root [容器名稱] bash
   ```
   安裝 python3 / pwntools	   
   ```bash
   apt-get update && apt-get install -qy python3-pip
   pip3 install pwntools --break-system-packages
   ```
### 可選
#### 版本號
```bash
ldd [檔案名稱]
```
#### vim
```bash
apt update && apt install vim
```
- 保存離開：`wq`
- 強制離開：`qa!`
#### GDB
```bash
apt update && apt install gdb
```
#### seccomp-tools
```bash
apt update && apt install -y gcc ruby-dev make
gem install seccomp-tools
```
用法
```bash
python3 -c 'import sys; sys.stdout.buffer.write(b"\xc3" * 0x100)' > input.bin
seccomp-tools dump -c "[檔案名稱] < input.bin"
```
如果 "bash: input.bin: Read-only file system"
```bash
python3 -c 'import sys; sys.stdout.buffer.write(b"\xc3" * 0x100)' > /tmp/input.bin
seccomp-tools dump -c "[檔案名稱] < /tmp/input.bin"
```


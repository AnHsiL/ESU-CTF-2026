#Reverse 

## 題目

**super_angry**

並附了解析用的 binary 檔案 `super_angry`

### angr
一款以 Python 編寫的開源跨平台二進位分析框架，結合靜態分析與動態符號執行，常用於漏洞挖掘、惡意程式分析與 CTF 逆向解題
#### 核心功能
- **Symbolic Execution**：用符號代替輸入值探索程式路徑，求解滿足特定條件的輸入
	- `SimulationManager`：通過 Strategy 走訪程式邏輯，可以下參數，像是想走到的位置、不想碰到的位置
	- `Program State`：當前程式的狀態，可以填入記憶體狀態或預先定義好的符號，包含執行時的上下文（Memory, registers）
- **靜態與控制流分析**：提供控制流圖（CFG）還原、資料相依性分析與值集分析
- **反組譯**

##### 實作&範例
`claripy`：angr 的 Solver Engine，根據探索到的東西建立、操作與求解符號運算式（抽象語法樹，AST）及限制條件

```python
import angr

proj = angr.Project("./target_bin")  # 定義一個 project
state = proj.factory.entry_state()   # 定義一個 state 代表模擬開始的狀態
simgr = proj.factory.simulation_manager(state)  # 負責管理模擬狀態

sym_arg = claripy.BVS('sym_arg', 8)  # 定義 Symbol
state.add_constraints(sym_arg >= 1)  # 定義找出答案的限制

# 執行 Simulation Manager，可以指定希望走到的位址、避開的位址
simgr.explore(find=find_addr, avoid=avoid_addr)    
if simgr.found:   # 成功走到的 State
    print(    # 從 State 裡面 Evaluate Symbolic Variables
	    simgr.found[0].solver.eval(
		    sym_arg, 
		    cast_to=bytes
		)
	)   

```

#### Angr: Hooking
angr 中用來在指定記憶體位址攔截程式執行，用於
- 跳過耗時或造成路徑爆炸的函式
- 模擬外部函式庫
- 執行過程中動態印出暫存器與記憶體狀態
**做法**：
- 用 Decorator 宣告 Hook Handler，ex: 
  ```python
  # 攔截 0x1234，執行完後跳過 5 bytes（例如跳過一整條 call 指令）
  @project.hook(0x1234, length=5) 
	def set_rax(state):
		state.regs.rax = 1
  ```
- 寫一整個 SimProcedure Class
  以下為模板，有些東西不能刪，但原因不明
  ```python
  class LinuxLoader(angr.SimProcedure):
		NO_RET = True
		IS_FUNCTION = True
		local_vars = ('initializers',)   # 跟著 State 一起帶著走的 Variable
		
		def run(self):  # 主要 Hook 踩到會執行的 code
			self.initializers = self.project.loader.initializers
			self.run_initializer()
			
		def run_initializer(self):
			if len(self.initializers) == 0:
				self.project._simos.set_entry_register_values(self.state)
				self.jump(self.project.entry)
			else:
				addr = self.initializers[0]
				self.initializers = self.initializers[1:]
				self.call(addr, (self.state.posix.argc,
		self.state.posix.argv, self.state.posix.environ), 'run_initializer')
  ```
有可能跑很久

---
## 解題
1. 安裝符合題目版本的 angr
   ```shell
   pip install unicorn
   pip install angr==9.3.4
   ```
2. IDA 檢查
   ```c
   __int64 __fastcall main(int a1, char **a2, char **a3){
		...
	    sub_11C9(a1: v8, a2: s1, a3: 32);
	    ...
	}
   ```
   查看 `sub_11C9`
   ```c
   unsigned __int64 __fastcall sub_11C9(__int64 a1, void *a2, unsigned __int64 a3)	{
		for ( i = 0; ; ++i ){
			result = i;
			if ( i >= a3 )
				break;
			...
		}
	}
   ```
   -> 題的 `argv[1]` 會被 `sub_11C9` 當成 32 個 byte 來處理
3. 用 angr 分析，定義 project 和 symbol manager
   ```python
   proj = angr.Project(f'{PATH}./super_angry', auto_load_libs=False)

	sym_argv = claripy.BVS('sym_argv', 8 * 32)   # 32-byte 的未知 argv[1]
	state = proj.factory.entry_state(
	    args=[proj.filename, sym_argv]
	)
	simgr = proj.factory.simulation_manager(state)
   ``` 
4. 執行 Simulation Manager，探索程式執行路徑，直到找到 stdout 裡出現 `b'Correct!'` 的狀態
   ```python
   simgr.explore(
	    find=lambda s: b'Correct!' in s.posix.dumps(1)
	)
   ```
5. 如果 angr 有找到成功路徑，就把對應的 symbolic 輸入解出來
   ```python
   if simgr.found:
	    print(
	        simgr.found[0].solver.eval(
	            sym_argv,
	            cast_to=bytes
	        )
	    )
   ```
6. flag = `FLAG{knowing_how_2_angr!}`
   

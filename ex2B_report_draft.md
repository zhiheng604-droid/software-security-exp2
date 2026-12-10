# 实验 2B：glibc ptmalloc2 堆机制剖析、magicheap 案例审计与原创堆安全靶标设计

**姓名：**张之恒  
**学号：**202628015059034  
**课程：**《软件与系统安全》  
**实验题目：**Unsorted Bin / Large Bin 机理分析、HITCON magicheap 复现审计与自研 SecVault 赛题设计  
**Git 仓库：**https://github.com/zhiheng604-droid/software-security-exp2  
**完成日期：**2026 年 12 月 10 日

## 摘要

本实验围绕课程实验 2B（Linux glibc `ptmalloc2` 堆内存分配与堆安全漏洞）展开，系统完成两项核心任务：其一，面向课程指定的经典 `Unsorted Bin Attack` 赛题 `HITCON-Training lab14 (magicheap)` 开展静态二进制保护审计、关键函数反汇编解析、`how2heap` 机制源码对照以及 Unicorn 处理器级执行追踪，并在模型层完整复现 `glibc 2.23` 与 `glibc >= 2.29` 在双向链表脱链校验及 `Double Free` 检查上的演化差异；其二，面向高版本运行时特性自主命制教学兼竞赛风格的 C 语言堆安全靶标 `SecVault (heapvault)` 及其完全加固版 `heapvault_fixed`，设计跨越 `tcache` 边界（`0x20 .. 0x600`）的容量/长度混淆与悬垂指针（UAF Read）双缺陷场景，并结合 Clang `AddressSanitizer + UBSan` 运行时检测与 `x86_64` 目标汇编对比验证修复效果。报告贯彻“条件前置—多解对比（How vs What）—工程 Best Practice”分析框架，清晰区分 macOS 宿主实测边界与 Linux 原生编译复测步骤。

**关键词：**`ptmalloc2`；堆溢出；Unsorted Bin；Large Bin；Use-After-Free；Double Free；ASan

# 1 实验目标、环境与可信验证边界

## 1.1 实验要求对应关系

根据《实验 2A & 2B 讲解》第 76–77 页及第 115 页的要求，本实验交付内容对标如下：

| 课程要求项 | 本实验对应交付内容 | 验证与证据落盘位置 |
|---|---|---|
| 理解 `ptmalloc2` 动态分配器与虚拟内存 heap 布局（第 76、78 页） | 梳理 `brk/mmap`、`malloc_chunk` 布局与 5 类 bin 管理及 `glibc 2.23–2.35` 校验演化 | 第 2 节、`ptmalloc2_lab.py` |
| 理解 UAF、Double Free 等常见堆漏洞（第 76 页） | 剖析 Heap Overflow、UAF 与 Double Free 触发前提，对比 `Fastbin` 与 `tcache key` 防护 | 第 2.4 节、`ptmalloc2_lab.py` |
| 复现 `Unsorted Bin / Large Bin Attack` 经典赛题（第 77 页） | 提取原题 `HITCON magicheap` 并附 `how2heap` 参考，结合讲义第 108–113 页对比分析 | 第 3 节、`ex2B_src/unsorted_bin_magicheap/` |
| 自主出一道与堆利用相关的 CTF 赛题并详析（第 77 页） | 命制原创题目 `SecVault (heapvault)`、题面规范、双思路理论剖析及加固补丁 | 第 4 节、`ex2B_src/custom_heapvault/` |
| 多思路比较与 Best Practice 总结（第 115 页） | 对比 `Unsorted Bin`、`Large Bin bk_nextsize`、指针表劫持与 UAF 信息泄露；凝练五条防护原则 | 第 3.3、4.3、5 节 |

## 1.2 双层验证架构与目录组织

实验主机为 Apple Silicon (`arm64` macOS)，本地无法直接运行 Linux `x86_64` 动态链接 ELF。因此本实验将全部工作拆分为“本机静态/汇编/仿真/ASan 实测”与“Linux 原生复测脚本”两层，确保报告引用的每项结果均有脚本与日志支撑，绝不将跨平台模拟与真实内核运行混为一谈：

1. **静态与反汇编证据层（`analyze_magicheap.py`、`gen_evidence_2b.py`、`static_verify_2b.py`）**：直接读取 `magicheap` ELF 解析 checksec、`.bss` 与 `.got` 符号并用 Capstone 导出反汇编；同时调用 `clang -arch x86_64 -Wall -Wextra -Werror -c` 对自研靶标生成无警告 `x86_64` 目标代码并提取机器指令差异。
2. **动态仿真与 Sanitizer 实测层（`ptmalloc2_lab.py`、`compile_check.sh`）**：一方面用 Unicorn 64 位引擎加载真实 `magicheap` 机器码并驱动正常分配与门禁路径；另一方面用 `AddressSanitizer + UBSan` 在 macOS 本机编译 `heapvault_asan` 与 `heapvault_fixed_asan`，通过真实进程执行验证两类堆漏洞的实时捕获与补丁阻断效果。
3. **可选 Linux 原生复跑层（`setup_ubuntu.sh`、`run_all.sh`、`custom_heapvault/Makefile`）**：在 Ubuntu/Debian x86_64 环境下直接编译原始未强化 ELF `heapvault` 与全加固 ELF `heapvault_fixed` 并运行回归。

`ex2B_src/` 目录完整结构如下：

```text
ex2B_src/
├── requirements.txt                  # Python 依赖（pwntools/unicorn/capstone）
├── setup_ubuntu.sh                   # Ubuntu 依赖与 Linux ELF 编译安装脚本
├── run_emulation_2b.sh               # macOS 一键静态审计、编译检验、ASan 与 Unicorn 复核入口
├── run_all.sh                        # Linux 环境下编译与端到端回归测试脚本
├── gen_evidence_2b.py                # 自动生成 magicheap 与 heapvault 反汇编及符号证据
├── ptmalloc2_lab.py                  # Unicorn ELF 追踪、ptmalloc2 跨版本不变量与 ASan 回归套件
├── static_verify_2b.py               # 静态 ELF 符号、汇编与补丁防线自动化断言
├── evidence/
│   ├── magicheap.txt                 # magicheap checksec、符号、GOT 及关键函数反汇编
│   └── heapvault_objects.txt         # heapvault.o 与 heapvault_fixed.o 符号与机器指令对比
├── results_mac/                      # 本机自动化验证日志留存
├── how2heap_ref/
│   └── unsorted_bin_attack.c         # glibc Unsorted Bin 机理标准教学参考源码
├── unsorted_bin_magicheap/           # 经典 CTF 赛题复现材料
│   ├── magicheap                     # HITCON-Training lab14 原始 x86_64 ELF
│   ├── magicheap.c
│   ├── Makefile
│   ├── flag
│   └── analyze_magicheap.py
└── custom_heapvault/                 # 原创 CTF / 审计靶标源码与构建系统
    ├── heapvault.c                   # 漏洞基准版（长度混淆 + 悬垂预览指针）
    ├── heapvault_fixed.c             # 完全加固版（容量严格校验 + 安全深拷贝归档）
    ├── Makefile                      # Linux ELF 与 ASan 构建配置
    └── compile_check.sh              # macOS x86_64 对象编译与 ASan 构建验证脚本
```

# 2 glibc ptmalloc2 堆分配原理、Bin 机制与安全演进

## 2.1 进程虚拟内存中的堆组织（`brk` 与 `mmap`）

如讲义第 78 与 114 页所述，Linux 用户态进程的堆并不直接由操作系统核内逐字节管理，而是由内核提供粗粒度页映射原语，再交由用户态动态库（如 glibc `ptmalloc2`）进行细分与回收：

1. **小中等内存与 `brk` / `sbrk` 扩展**：进程 `.bss` 段结束处上方为 `start_brk`，即堆区起点；`ptmalloc2` 首次申请较小的动态内存时通过 `brk` 向高地址推进堆顶，向系统申请连续的读写内存页（如 `0x21000` 字节 arena 预留），并将暂时未分配的末尾大块统称为 `Top Chunk`。
2. **超大块内存与 `mmap` 匿名映射**：当单次 `malloc` 请求达到阈值（x86_64 默认动态阈值起始 `mp_.mmap_threshold = 128 KB`）时，`ptmalloc2` 直接调用匿名 `mmap` 在共享库与堆栈之间的随机映射区分配带 `M (IS_MMAPPED)` 标志的独立内存页，`free` 时直接通过 `munmap` 归还内核而不进入常规 bin。

与栈帧自高向低生长不同，**堆内 chunk 从低地址向高地址顺序排列**。因此当低地址堆块发生线性写越界时，溢出字节将直接覆盖高地址相邻 chunk 的头部字段（`prev_size`、`size`、`fd`、`bk`），这正是堆溢出破坏分配器元数据的空间几何基础。

## 2.2 `malloc_chunk` 二进制布局与隐式合并

在 64 位 Linux (`amd64`, `SIZE_SZ = 8`) 下，所有堆块均按 `2 * SIZE_SZ = 16 (0x10)` 字节对齐，最小 chunk 为 `0x20` 字节。`size` 字段低 3 比特恒定用于保存标志位（掩码 `~0x7` 才是真实 chunk 大小）：
- `A (0x4, NON_MAIN_ARENA)`：标记是否属于线程非主分配区（thread arena）；
- `M (0x2, IS_MMAPPED)`：标记是否由 `mmap` 单独分配；
- `P (0x1, PREV_INUSE)`：标记**物理紧邻的前一个低地址 chunk**是否处于使用状态。一旦前块被释放且未进入 fastbin/tcache，当前块的 `P` 位清零，`prev_size` 随之变为有效的前块总字节数，供 `free()` 时向低地址执行**前向物理合并（Backward Consolidation）**并从双向链表 `unlink` 旧空闲块。

| 偏移 (64 位) | 已分配 Chunk（In-Use） | 空闲 Chunk（Unsorted / Small） | 空闲 Chunk（Large Bin） |
|---|---|---|---|
| `+0x00` | `prev_size`（仅当 `P==0` 时有意义，否则属前块末尾复用区） | `prev_size` | `prev_size` |
| `+0x08` | `size \| A \| M \| P` | `size \| A \| M \| P` | `size \| A \| M \| P` |
| `+0x10` | **用户数据区起点**（`malloc` 返回值） | `fd`（指向后继空闲块或 bin 头） | `fd`（同尺寸子链指针） |
| `+0x18` | 用户数据区续 | `bk`（指向前驱空闲块或 bin 头） | `bk`（同尺寸子链指针） |
| `+0x20` | 用户数据区续 | 残留历史数据 | `fd_nextsize`（指向下一更小尺寸链首块） |
| `+0x28` | 用户数据区续 | 残留历史数据 | `bk_nextsize`（指向上一更大尺寸链首块） |

## 2.3 五类 Bin 的调度路径与版本防护演化

| Bin / Cache 类型 | 64 位触发尺寸（Chunk 大小） | 组织形式与分配顺序 | 关键版本演化与防护机制 |
|---|---|---|---|
| `Tcache` | `0x20 .. 0x410`（每槽最多 7 块） | 单向链表 LIFO（无头部伪块，直接指向用户数据区 `+0x10`） | glibc 2.26 引入加速并发；**2.29 增加 `entry->key` 防 Double Free**；**2.32 引入 Safe-Linking (`(ptr >> 12) ^ fd`)** |
| `Fastbin` | `0x20 .. 0x80`（默认 `global_max_fast`） | 单向链表 LIFO；释放时**不清除下一块的 `PREV_INUSE` 位** | 分配时校验块索引与 `size` 一致；2.32 同样受 Safe-Linking 掩码保护 |
| `Unsorted Bin` | 非 fast/tcache 释放后的暂存统一入口 | 双向循环链表 FIFO（新释放挂链头，分配优先从链尾检查） | glibc 2.23 未验证 `bck->fd == victim`；**2.29 新增双向完整性校验，否则报错 `corrupted unsorted chunks 3` 并中止** |
| `Small Bin` | `0x20 .. 0x3f0`（共 62 条等差桶） | 双向循环链表 FIFO，同一桶内所有 chunk 大小相等 | 精确匹配优先分配；现代 glibc 脱链均执行 `fd/bk` 双向一致性校验 |
| `Large Bin` | `>= 0x400`（绕过 tcache 需 `>= 0x420`） | 63 条指数分桶；内部同时维护尺寸降序跳表 `fd_nextsize / bk_nextsize` | glibc 2.30 起常规插入补充 `bk->fd == fwd` 等检验；但插入**小于现有块**的分支对 `fwd->bk_nextsize` 指针影响仍高度敏感 |

## 2.4 核心堆漏洞机理剖析：Heap Overflow、UAF 与 Double Free

针对讲义第 76 页要求重点掌握的三类堆安全漏洞，可从“状态破坏原语—分配器行为—版本阻断边界”三层对比分析：

1. **Heap Overflow（线性堆溢出）**：程序在向动态缓冲区写入数据时未校验实际申请容量 `cap`（或发生整数溢出导致 `malloc` 分配过小块后按原长度拷贝），造成数据覆盖紧邻高地址块头。若目标邻块处于已分配状态，篡改其 `size` 的 `PREV_INUSE` 位和 `prev_size` 可诱发跨块合并重叠（Chunk Overlap）；若目标邻块已释放进入 `Unsorted/Large/Tcache Bin`，则可直接污染其 `fd`、`bk` 或 `bk_nextsize`。
2. **Use-After-Free（释放后复用，UAF）**：在 `free(ptr)` 释放堆块内存后，程序未将指针及所有别名指针同步置 `NULL`，致使后续业务仍可对悬垂指针执行读取或写入：
   - **UAF Read（信息泄露）**：由于 `Unsorted Bin` 中唯一空闲块的 `fd`/`bk` 会被分配器立刻填写入 `main_arena` 地址（位于 `libc` 数据段固定偏移），而 `Tcache/Fastbin` 释放块的 `fd` 指向堆内其他地址，读取刚释放未清零的缓冲区即可直接泄露出 `libc` 或堆基址，从而击破 ASLR（正如讲义第 108–111 页 `0CTF babyheap` 利用的核心第一步）。
   - **UAF Write（链表污染）**：对空闲块写入相当于直接篡改 bin 中的 `fd`/`bk` 元数据或重新激活旧对象的虚函数表/结构体指针（Type Confusion）。
3. **Double Free（双重释放）**：同一堆地址被连续释放两次进入链表后，会导致后续两次 `malloc` 返回同一块内存，从而人工构造出两个指向相同缓冲区的别名指针。
   - **在 `glibc 2.23 Fastbin` 下**：`_int_free` 仅比对当前欲释放的块是否为链表首节点（`old == p`）。直接 `free(A) -> free(A)` 会立刻触发 `double free or corruption (fasttop)`；但只要中间插入一次 `free(B)`（即 `free(A) -> free(B) -> free(A)`），链表头变为 `B`，即可绕过检查使 `A` 两次入链。
   - **在 `glibc >= 2.29 Tcache` 下**：`tcache_entry` 新增 `key` 字段存放所属 `tcache_perthread_struct` 地址，`free()` 时只要检测到 `e->key == tcache` 便遍历该桶全部节点检查重复指针，彻底阻断 `A -> B -> A` 形式的高危双重释放。`ptmalloc2_lab.py` 中的 `simulate_double_free_checks()` 已对这两种行为差距进行了精确断言。

# 3 经典 CTF 赛题分析：HITCON Training lab14 (`magicheap`)

## 3.1 题目条件与二进制静态/反汇编审计

依照讲义第 77 页指定的经典题库列表，本实验从 `ctf-wiki/ctf-challenges` 提取 `HITCON-Training lab14 (magicheap)` 原始题目材料至 `ex2B_src/unsorted_bin_magicheap/`。通过 `analyze_magicheap.py` 与 `gen_evidence_2b.py` 对 `magicheap` ELF 执行静态分析，获取的题目环境与安全约束如下（完整输出见 `ex2B_src/evidence/magicheap.txt`）：

| 审计维度 | 实测结果 | 安全语义与可利用影响 |
|---|---|---|
| 架构与重定位 | `amd64` 64 位、`No PIE (0x400000)`、`Partial RELRO` | 代码段、`.bss` 与 `.got.plt` 均固定可预测；GOT 延迟绑定区在加载后仍可写 |
| 栈与执行保护 | `Stack Canary found`、`NX enabled`、`Stripped: No` | 常规栈缓冲区返回地址覆盖与直接执行栈上代码被阻断，攻击面集中于堆元数据与 `.bss` |
| `.bss` 全局关键符号 | `magic = 0x6020c0`、`heaparray = 0x6020e0` | `magic` 初始值为 `0`；`heaparray[10]` 紧邻 `magic` 高地址 `0x20` 字节处 |
| 目标控制流门禁 | `l33t() = 0x400c23`；`main()` `case 0x1305` (`4869`) | 当用户选择 `4869` 且 `magic > 4869` 时进入 `l33t()` 执行 `system("cat ./flag")` |

对 `edit_heap()`（起始地址 `0x400a47`，结束于 `0x400b52`）使用 Capstone 反汇编，可清晰看到漏洞触发指令链路：

```text
0x400ab7: mov  rax, qword ptr [rax*8 + 0x6020e0] ; 检查 heaparray[idx] != NULL
...
0x400ae4: call 0x400720                           ; read(0, buf, 8) 读取新的编辑长度字符串
0x400af0: call 0x400760                           ; atoi(buf) 转换为带符号整型并 cdqe 扩展
0x400af7: mov  qword ptr [rbp - 0x18], rax        ; 保存用户可控长度 size
...
0x400b0f: mov  rax, qword ptr [rax*8 + 0x6020e0]  ; rdi = heaparray[idx]
0x400b17: mov  rdx, qword ptr [rbp - 0x18]        ; rsi = 未作任何边界核对的用户长度
0x400b21: call 0x400886                           ; 调用 read_input(heaparray[idx], rdx)
```

程序在 `create_heap()`（`0x400931`）申请内存后没有在任何结构中记录申请尺寸；后续 `edit_heap()` 直接信任用户输入长度喂给 `read_input()`，从而提供了任意字节数的线性堆溢出原语。

## 3.2 `Unsorted Bin Attack` 机理剖析（对照 `how2heap` 源码）

参考 `ex2B_src/how2heap_ref/unsorted_bin_attack.c` 中的标准 glibc 演示逻辑，`Unsorted Bin` 在 `_int_malloc` 中按 FIFO 遍历空闲块并执行如下脱链更新：

```c
/* 从 unsorted bin 链表尾摘除 victim（目标尺寸不匹配或整理分支） */
bck = victim->bk;
unsorted_chunks(av)->bk = bck;
bck->fd = unsorted_chunks(av);
```

注意上述代码的指针解引用副作用：当 `glibc 2.23` 未校验 `bck->fd == victim` 时，攻击者只要改写已释放进入 `unsorted bin` 的 `victim` 块中的 `bk` 字段为 `target_addr - 0x10`（x86_64 中 `fd` 处于 chunk 起始偏移 `+0x10`），那么下一次 `malloc` 遍历 `victim` 执行 `bck->fd = unsorted_chunks(av)` 时，就会把属于 `main_arena` 的全局链表头指针（高地址 `0x7f...` 大整数）强行写入 `target_addr`。

对应到 `magicheap` 赛题中，实现该状态迁移的条件布局为：
1. 申请 `slot0`（`0x20` 字节，用作写越界跳板）、`slot1`（`0x80` 字节，释放后实际 chunk 尺寸 `0x90`，在 glibc 2.23 中避开 `<= 0x80` 的 fastbin 而进入 `unsorted bin`）与 `slot2`（`0x20` 字节，作为防合并隔离屏障，防止释放 `slot1` 时被 `Top Chunk` 吞并）。
2. 释放 `slot1`，使 `chunk1` 落入 `unsorted bin`，此时 `chunk1->fd == chunk1->bk == &main_arena_unsorted`。
3. 通过 `edit_heap(0, ...)` 溢出覆盖 `chunk1` 的元数据：保持合法 `prev_size = 0`、`size = 0x91` 与原始 `fd`，仅将 `chunk1->bk` 改写为 `magic - 0x10`（`0x6020b0`）。
4. 再次调用 `create_heap(0x80, ...)` 触发 `_int_malloc` 取出 `chunk1`，`bck->fd`（`0x6020b0 + 0x10 = 0x6020c0`）随即被改写为 `main_arena` 地址（远大于 `4869`），再输入菜单选项 `4869` 即绕过校验进入 `l33t()`。

## 3.3 多解题视角与课堂案例横向比较（How vs What）

依据讲义第 115 页建议，本节将 `magicheap` 在不同 `glibc` 版本与防御条件下的可替代路径，以及与讲义第 108–113 页现场剖析的 `0CTF 2017 babyheap` 和 `Large Bin Attack` 进行横向对照：

| 对比维度 | 路径 A：`magicheap` Unsorted Bin 攻击 | 路径 B：高版本下指针数组 / GOT 攻击视角 | 课堂案例对比：`0CTF babyheap`（讲义 108–113 页） |
|---|---|---|---|
| 适用 glibc 边界 | `glibc <= 2.28`（`2.23` 经典环境） | `glibc >= 2.29` 下 Unsorted Bin 检验报错，需转向指针数组/tcache | 依赖 `Unsorted Bin` `fd` 泄露 `libc` 基址 + `Fastbin` `__malloc_hook` |
| 核心原语性质 | **非控制数据攻击**：仅改写逻辑阈值变量 `magic`，无需泄露 `libc` 也不改写代码指针 | 借助 `No PIE + Partial RELRO`，通过污染相邻 `.bss` `heaparray (0x6020e0)` 或 GOT 劫持 `free`/`atoi` 为 `system` | **信息泄露 + 控制流劫持**：借 chunk 重叠打印 `unsorted_chunks`，再把 `fastbin->fd` 伪造至 `main_arena - 0x33` 覆盖 `__malloc_hook` 为 `one_gadget` |
| 高版本阻断原因 | glibc 2.26 `tcache` 截留 `0x90` 块；**2.29 新增 `bck->fd != victim` 直接中止** | 若编译器开启 `Full RELRO + PIE` 且高版本开启 `Safe-Linking`，固定 `.bss` 与单向链表均失效 | 讲义第 113 页指出：老赛题自带 libc 与 Ubuntu 20.04+ 不一致，硬编码 `main_arena` 与 `one_gadget` 偏移会直接崩溃 |

## 3.4 Unicorn ELF 追踪与 `ptmalloc2` 模型实测结果

在 macOS 上运行 `bash ex2B_src/run_emulation_2b.sh` 与 `python3 ex2B_src/static_verify_2b.py`，实测日志 `results_mac/ptmalloc2_lab.log` 验证如下结论：

1. **真实 `magicheap` ELF 机器码追踪**：Unicorn 64 位模拟器映射 `magicheap` 全部 `PT_LOAD` 段、栈及 `%fs:0x28` 金丝雀槽位后，喂入正常操作流（创建 `48B` 块、查询隐藏门禁 `4869`、选项 `4` 退出），实测记录 `slot0=0x603010`、`magic=0`、`outputs=['SuccessFul', 'So sad !', 'EXIT:exit']`，证明程序原始二进制指令状态机还原准确。
2. **Unsorted Bin 跨版本不变量对比**：`simulate_unsorted_bin_check()` 实测显示，在 `glibc 2.23` 模型下修改 `bk` 指针会在脱链后向目标槽写入 `0x7ffff7dd1b78`（满足 `> 4869`）；而在 `glibc 2.29` 校验模型下准确抛出异常 `glibc 2.29 abort: corrupted unsorted chunks (bck->fd=0x0 != victim=0x603030)`。
3. **Double Free 与 Large Bin 四指针对比**：`simulate_double_free_checks()` 验证 `glibc 2.23 Fastbin` 在交替释放 `A -> B -> A` 下被绕过，而 `glibc 2.31 tcache` 通过 `entry->key` 拦截；`simulate_large_bin_insertion()` 明确追踪 `P1 (0x440)` 与较小块 `P2 (0x430)` 的 `fd`/`bk`/`fd_nextsize`/`bk_nextsize` 链接变化。

# 4 自主出题设计：`SecVault (heapvault)` 原创堆安全赛题与解析

## 4.1 赛题规格说明书（CTF Challenge Spec）

为将 `tcache` 边界跨越、`Large Bin` 元数据特性、UAF 信息泄露与现代防护修复融入同一套可复现案例，本实验自主命制了一道原创堆安全题目 **`SecVault`**（源码与编译工具位于 `ex2B_src/custom_heapvault/`）：

| 赛题属性 | 规格定义 | 出题人意图说明 |
|---|---|---|
| 题目名称 | `SecVault`（源码 `heapvault.c` / 修复版 `heapvault_fixed.c`） | 模拟多槽位加密笔记与审计归档管理系统 |
| 考点与难度 | Medium：堆长度混淆、Dangling Pointer (UAF Read) 与 Large Bin 机制研究 | 训练选手识别“全局元信息与堆操作脱节”及“多尺寸 Bin 路由差异” |
| 编译与运行配置 | 题目基准 target：`gcc -O0 -fno-stack-protector -no-pie` (`Partial RELRO`, `NX`)；加固 target：全防护开启 | 基准版保留无 PIE 与可写 GOT 供理论分析对比；加固版演示工程级完全防御 |
| 申请尺寸约束 | `MIN_NOTE_SIZE = 32 (0x20)`，`MAX_NOTE_SIZE = 1536 (0x600)`，共 `MAX_SLOTS = 12` 个槽位 | 故意覆盖 **`0x20..0x408` (tcache/fastbin)** 与 **`0x420..0x600` (unsorted/large bin)** 两段区间 |
| 交互接口协议 | `1. Create` / `2. Update` / `3. Archive & free` / `4. Inspect archived preview` / `5. Check audit gate` / `6. Exit` | 菜单驱动架构，包含逻辑门禁变量 `g_audit_gate > 0x400000` 与 `16B` 归档预览 |

## 4.2 漏洞源码审计与双缺陷耦合分析

`SecVault` 基准版 `heapvault.c` 在看似严谨的槽位索引检查背后隐藏了两处高度贴近真实工程缺陷的漏洞：

1. **缺陷一 — 信任重传长度引发的容量混淆（`update_entry()`）**：
   `VaultSlot` 结构体明明在 `create_entry()` 时保存了真实分配尺寸 `g_slots[i].cap = req_size`，然而 `update_entry()` 仅校验了全局上限 `new_len <= MAX_NOTE_SIZE (0x600)`，并未执行 `new_len <= g_slots[idx].cap` 比对，即直接调用 `read_payload(g_slots[idx].buf, (size_t)new_len)`。因此任何 `0x20` 字节的小槽位均可向下溢出高地址相邻堆块，最高可达 `0x600` 字节。
2. **缺陷二 — 释放后残留别名指针造成的 UAF 信息泄露（`archive_entry()` + `inspect_archive()`）**：
   `archive_entry()` 释放并清空了 `g_slots[idx]` 自身结构体，但在释放之前把裸指针赋给了全局静态指针 `g_archived_preview = g_slots[idx].buf` 且释放后未清除该副本。一旦该释放块进入 `Unsorted Bin` 或 `Tcache`，分配器会在其用户区前 `16` 字节覆盖写入 `main_arena` 指针或下一空闲块地址；随后调用 `inspect_archive()` 中的 `fwrite(g_archived_preview, 1, 16, stdout)` 即可直接把动态指针原样泄漏出来。

## 4.3 多解法理论对比：Large Bin 路径与 UAF+Overflow 联动（How vs What）

在现代 Linux（如 Ubuntu 20.04/22.04，glibc `2.31` / `2.35`）中，由于经典 `Unsorted Bin Attack` 已失效，`SecVault` 的设计刻意提供了两条极具研究价值的对比分析思路：

| 分析维度 | 思路一：现代 Large Bin `bk_nextsize` 机制路径 | 思路二：UAF Read 信息泄露联动边界溢出路径 |
|---|---|---|
| 前置堆布局与尺寸要求 | 利用 `0x20..0x600` 跨越 `0x410` 上限的特性，依次申请 `P1 (0x440)` 与较小块 `P2 (0x430)`（均穿插隔离小块防合并），确保均绕过 `tcache` | 任意申请一个大块（如 `0x420`）并归档释放使其进入 `unsorted bin`；再申请小块测试 `tcache` |
| 核心原理与触发区别 | 将 `P1` 释放后再申请更大块把 `P1` 推入 `Large Bin` 成为 `fwd` 链首；再释放 `P2`。在 glibc `2.31–2.35` 下，当插入**尺寸小于当前桶内块**的 `P2` 时，`fwd->bk_nextsize->fd_nextsize = P2` 分支与早期版本的 `bck->fd` 检查约束不同（需配合尺寸链遍历方向理解）；相比 `magicheap`，该机制不再受限于 `bck->fd != victim` | 先调用 `inspect_archive()` 触发缺陷二，直接读出已释放 `unsorted bin` 块前 16 字节里的 `main_arena` 指针以绕过 ASLR 并推算 `libc_base`；再结合缺陷一在释放小块边界改写单链表指针或结构字段（若 glibc `>= 2.32` 开启 Safe-Linking，还需先借 `tcache` 块泄露 `heap >> 12` 的掩码密钥） |
| 设计启示 | 说明为何“仅修补旧版 `Unsorted Bin` 校验”或“仅放开大尺寸限制”仍无法替代严格的业务边界检查 | 说明信息泄露（UAF Read）往往与写入漏洞（Heap Overflow）形成放大器；即使堆溢出本身被 PIE/ASLR 制约，一次悬垂指针读泄露就能直接使整个随机化防线归零 |

## 4.4 加固补丁、汇编级防线对比与 ASan 动态实机验证

针对上述问题，`ex2B_src/custom_heapvault/heapvault_fixed.c` 在代码逻辑与编译链接参数两层实施完全修复：

1. **源码层加固对比**：
   - **修复 Length Confusion**：`update_entry()` 改为 `if (new_len <= 0 || (size_t)new_len > g_slots[idx].cap)`，并打印 `Rejected: length exceeds allocated slot capacity.` 直接拒止超长输入。
   - **彻底根除 UAF 与敏感残留**：用 `calloc` 零初始化分配；删除裸指针 `g_archived_preview`，在 `archive_entry()` 释放前仅将至多 `64` 字节内容深拷贝至全局定长缓冲 `g_archived_copy[64]`，随后对原堆内存执行 `memset(..., 0, cap)` 清零再 `free()` 并立即 `NULL` 化全部索引槽位。
   - **修复阻塞式 `read_long()` 换行边界**：将原先 `read(STDIN_FILENO, tmp, sizeof(tmp) - 1)` 升级为逐字节读取直至 `\n`，避免管道/脚本批量投喂测试输入时跨提示吞并字节。
2. **机器指令级对比证据（`ex2B_src/evidence/heapvault_objects.txt`）**：
   在 `clang -arch x86_64 -O2 -Wall -Wextra -Werror` 下编译 `heapvault_fixed.o`，可见 `_update_entry` 多出明确的容量上限比对与拒绝跳转（`0x3f0: cmpq (%r15), %rax; ja 0x43b` 跳向拒止消息），而漏洞基准版 `heapvault.o` 中对应位置只比对常数 `$0x600`。
3. **Clang AddressSanitizer + UBSan 实测回归结果**：
   运行 `bash ex2B_src/run_emulation_2b.sh` 自动编译并执行 `heapvault_asan` 与 `heapvault_fixed_asan` 对照测试（见 `results_mac/ptmalloc2_lab.log`）：
   - 对 `heapvault_asan` 传入“32B 槽位写入 64B”用例时，ASan 运行时立即报错 **`heap-buffer-overflow`** 并异常终止；
   - 对 `heapvault_asan` 传入“释放归档后调用 `inspect_archive()`”用例时，ASan 运行时立即报错 **`heap-use-after-free`** 并异常终止；
   - 对 `heapvault_fixed`（宿主优化版与 ASan 监测版双目标）连续投入“128B 越界更新 + 安全归档 + 重复释放槽位 0 + 查看归档预览 + 检查门禁 `g_audit_gate`”组合回归，程序均正常返回退出码 `0`，输出 `Rejected: length exceeds allocated slot capacity.`、`Archived safely.`、`Invalid slot.`、`Archive preview bytes: AAAAAAAAAAAAAAAA` 与 `[AUDIT-LOCKED] audit_gate=0x0`，零 Sanitizer 警告。

# 5 堆安全工程方法论与 Best Practice 总结（讲义第 115 页）

总结实验 2A 与 2B 的漏洞复现、仿真审计及靶标修复经验，面向实际 Linux C/C++ 工程提出五条可落地的防堆破坏最佳实践：

1. **分配容量与业务长度同体维护、写入前必做上界校验**：任何动态对象封装结构体都应把 `cap` 作为不可被外部编辑报文直接覆盖的只读不变量，所有 `read`/`memcpy`/`update` 接口必须严格校验 `write_len <= obj->cap`，从根源断绝邻块元数据破坏。
2. **明确内存所有权生命周期、严禁保留悬垂别名指针**：释放堆内存前先清零残留数据（防止信息泄露或残余指针误解析），`free()` 后即刻置空主指针与外部缓存引用；对审计日志或预览需求应使用受长度限制的值拷贝。
3. **默认开启编译与链接期纵深硬化开关**：生产发布二进制应统一配置 `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now`，以极低开销组合阻断固定 `.bss`/`.got` 目标定位及延迟绑定表篡改。
4. **保持系统运行时分配器与内核缓解处于受支持现代版本**：借助 `glibc >= 2.29` 的 `unsorted bin` 双向校验与 `tcache key` 检查，配合 `glibc >= 2.32` 的 Safe-Linking 指针掩码与现代内核 W^X 策略，将单个内存破坏原语转化为全面利用的难度指数级抬升。
5. **将 Sanitizer 与静态指令断言纳入 CI 回归门禁**：在构建阶段保留类似 `compile_check.sh` 与 `static_verify_2b.py` 的“-Werror + 关键汇编边界断言”检查，并在测试流水线强制跑 `-fsanitize=address,undefined` 负向测试用例，确保越界写与 UAF 在上线前即刻暴露。

# 6 全量验证矩阵与参考文献

## 6.1 本机实测验证汇总

| 检验命令 / 模块 | 运行环境 | 实测结果摘要 | 产物日志 |
|---|---|---|---|
| `python3 unsorted_bin_magicheap/analyze_magicheap.py` | macOS `arm64` (`.venv`) | 锁定 `magic=0x6020c0`、`heaparray=0x6020e0`、`l33t=0x400c23` 及 `edit_heap` 溢出反汇编链路 | `results_mac/magicheap_audit.log` |
| `python3 gen_evidence_2b.py` | macOS + Apple Clang 21 | 零警告交叉编译 `x86_64` 对象与 ASan 二进制，输出 `magicheap` 与 `heapvault` 汇编对照 | `results_mac/evidence_2b.log` |
| `python3 ptmalloc2_lab.py` | macOS + Unicorn + ASan | 完成 `magicheap` ELF 仿真、`glibc 2.23 vs >=2.29` Unsorted/Large/Double-Free 模型对比及 ASan 漏洞/补丁双向实测 | `results_mac/ptmalloc2_lab.log` |
| `python3 static_verify_2b.py` | macOS `arm64` | 校验 `magicheap` 符号反汇编及 `heapvault_fixed.c/.o` 补丁条件全部通过（退出码 `0`） | 终端实测通过 |

## 6.2 参考文献

1. CTF Wiki, *Unsorted Bin Attack — ptmalloc2 Heap Exploitation*: https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/unsorted-bin-attack/
2. CTF Wiki, *Large Bin Attack — ptmalloc2 Heap Exploitation*: https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/large-bin-attack/
3. shellphish / *how2heap* (`unsorted_bin_attack.c`, `large_bin_attack.c`): https://github.com/shellphish/how2heap
4. 刘鹏：《软件与系统安全》实验 2A & 2B 讲解，UCAS，2026 年 11 月，第 76–116 页
5. GNU C Library (`malloc/malloc.c`) `_int_malloc` / `_int_free` 双向链表与 `tcache` 完整性校验源码

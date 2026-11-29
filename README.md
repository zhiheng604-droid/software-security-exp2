# 实验 2A：基于栈溢出的 ROP 利用

《软件与系统安全》实验 2A 的源码与报告。复现 6 个课堂 ROP 案例，并完成 CTF-wiki 中级 ROP 中的 ret2csu（HITCON level5）拓展。

## 目录结构

```
ex2A_src/
  classroom/        课堂例题：ret2text、ret2shellcode、ret2syscall、ret2libc1/2/3
  ret2csu/          中级拓展：HITCON level5 与三段 CSU 链
  emulate_all.py    Unicorn CPU 级动态验证（macOS 可运行）
  gen_evidence.py   从二进制重新解析并生成 checksec／反汇编／gadget 证据
  run_emulation.sh  Mac 上批量执行 7 题模拟
  run_all.sh        Linux 上的端到端验证（可选复跑层）
  evidence/         自动生成的静态证据
  results_mac/      模拟日志
```

## 快速开始

```bash
# macOS：CPU 级动态验证（不执行 Linux 二进制）
cd ex2A_src
bash run_emulation.sh

# 重新生成静态证据
python3 gen_evidence.py

# Linux（x86_64 + 32 位运行库）：真实内核端到端验证
bash setup_ubuntu.sh
bash run_all.sh
```

单题运行：

```bash
cd ex2A_src/classroom/ret2text
python3 exploit.py          # 交互
python3 exploit.py TEST=1   # 自动 echo ROP_OK; exit 并断言
```

## 说明

课堂二进制为 32 位 i386 ELF，在 Apple Silicon macOS 上无法原生执行，因此动态证据来自 Unicorn 模拟：它校验控制流、寄存器与参数，但不冒充真实内核 shell。ret2shellcode 依赖旧版 32 位内核的 `READ_IMPLIES_EXEC` 行为，详见报告与 `evidence/ret2shellcode.txt`。

报告：`ex2A_report_draft.md`（源）与 `ex2A_report_draft.docx`（构建产物，`python3 build_report.py` 重新生成）。

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Part 1: Unsorted Bin Attack 复现 —— 验证脚本

攻击原语：释放一个 > tcache 上限的大 chunk 进入 unsorted bin 后，
通过覆盖其 bk 指针，在它被再次分配取出时，把 unsorted bin 头的地址
(main_arena + 0x58) 写到任意目标地址。

环境说明：
  * 该攻击是 glibc 2.23 时代的经典技术（ctf-wiki / how2heap 原始版本）。
  * glibc >= 2.28 增加了 "bck->fd == victim" 双重链表校验，naive 版会被
    "malloc(): unsorted double linked list corrupted" 拦截（见 report 对比章节）。
  * 因此这里用 bundle 的 glibc 2.23 loader (libc/ld-2.23.so) 来运行，
    与 Ubuntu 16.04 原生环境等价，保证可复现。

用法：
  make               # 先编译 unsorted_attack
  python3 exp.py     # 用 2.23 loader 运行并验证攻击结果
"""

import re
from pwn import *

context.log_level = "info"

# 用 glibc 2.23 的 loader 运行，保证走 2.23 的 ptmalloc2 代码路径
argv = ["./libc/ld-2.23.so", "--library-path", "./libc", "./unsorted_attack"]

p = process(argv)
out = p.recvall(timeout=2).decode(errors="replace")
print(out)

m_leak = re.search(r"victim->fd = (0x[0-9a-f]+)", out)
m_target = re.search(r"after malloc\(0x500\), target = (0x[0-9a-f]+)", out)

assert m_leak and m_target, "[-] 未能解析输出，攻击未按预期执行"

leak = int(m_leak.group(1), 16)
target = int(m_target.group(1), 16)

assert leak == target, f"[-] 攻击失败: leak={hex(leak)} != target={hex(target)}"

log.success("Unsorted Bin Attack 复现成功")
log.success(f"  unsorted bin 头地址(main_arena+0x58) = {hex(leak)}")
log.success(f"  target 已被写为同一地址                 = {hex(target)}")

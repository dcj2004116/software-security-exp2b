#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Part 1 加分项: Large Bin Attack 复现 —— 验证脚本

攻击原语：覆盖 large bin 中 chunk 的 bk / bk_nextsize 后，触发另一个 large chunk
插入该 large bin，插入逻辑会把 victim 的堆地址写到 bk->fd 与 bk_nextsize->fd_nextsize
两个目标地址（写的是"堆地址"，区别于 unsorted bin attack 写的"libc 地址"）。

环境：glibc 2.23 (Ubuntu 16.04)
  注意：glibc 2.30+ 在 large bin 插入逻辑新增 nextsize 双向链表完整性校验，
  naive 版会被 "largebin double linked list corrupted (nextsize)" 拦截。

用法：
  make                # 先编译 large_bin_attack
  python3 exp_large_bin.py
"""

import re
from pwn import *

context.log_level = "info"

# 用 glibc 2.23 的 loader 运行，保证走 2.23 的 ptmalloc2 代码路径
argv = ["./libc/ld-2.23.so", "--library-path", "./libc", "./large_bin_attack"]

p = process(argv)
out = p.recvall(timeout=2).decode(errors="replace")
print(out)

m1 = re.search(r"stack_var1 = (0x[0-9a-f]+)", out)
m2 = re.search(r"stack_var2 = (0x[0-9a-f]+)", out)
assert m1 and m2, "[-] 未能解析输出，攻击未按预期执行"

sv1 = int(m1.group(1), 16)
sv2 = int(m2.group(1), 16)

# 两个目标都应被写成堆地址（0x55.../0x1e... 等低地址），而不是 0
assert sv1 != 0 and sv2 != 0, f"[-] 攻击失败: stack_var1={hex(sv1)} stack_var2={hex(sv2)}"

log.success("Large Bin Attack 复现成功")
log.success(f"  stack_var1 = {hex(sv1)} (堆地址)")
log.success(f"  stack_var2 = {hex(sv2)} (堆地址)")

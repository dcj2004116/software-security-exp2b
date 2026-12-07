# 实验二B：堆内存溢出的利用（Linux glibc ptmalloc2）

杜晨洁 202628013229146

本仓库包含实验二B的两部分源码：

```
├── part1_unsorted_bin_attack/   # 复现 Unsorted Bin Attack（glibc 2.23 + 2.31 对比）
└── part2_challenge/             # 自出题 heap_store + 完整 exploit
```

## 环境要求

- Linux（推荐 Ubuntu 20.04，glibc 2.31）
- `gcc`、`python3`、`pwntools`（`pip3 install pwntools`）

## Part 1：Unsorted Bin Attack + Large Bin Attack 复现

```bash
cd part1_unsorted_bin_attack
make                       # 编译 unsorted_attack 与 large_bin_attack
python3 exp.py             # Unsorted Bin Attack（glibc 2.23 loader 运行验证）
python3 exp_large_bin.py   # Large Bin Attack（glibc 2.23 loader 运行验证）
```

说明：两类攻击的 naive 版均需 glibc 2.23 复现；glibc ≥ 2.28/2.30 因新增链表完整性校验被拦截，详见 report 2.4 节。

## Part 2：自出题 heap_store

```bash
cd part2_challenge
make                          # 编译 challenge
python3 exp.py                # 路径 A：UAF 完成 tcache poisoning
python3 exp_heapoverflow.py   # 路径 B：堆溢出完成 tcache poisoning
```

两条利用链殊途同归：unsorted bin 泄露 libc → tcache poisoning → `__free_hook`→`system`→`free("/bin/sh")`。
详细解析见 report 第三部分。

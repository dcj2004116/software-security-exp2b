/*
 * Part 2: 自出题 "heap_store" —— 堆利用 CTF 题
 *
 * 题目描述：
 *   一个极简的堆内存管理器，支持增(add)/改(edit)/删(delete)/查(show)。
 *   存在两处漏洞，考察对 glibc ptmalloc2 (tcache) 与堆利用的理解。
 *
 * 漏洞：
 *   [Vuln 1] 堆溢出：edit() 的 size 由用户指定，程序不做边界校验，
 *            直接 read(0, chunk, size)，可越界写相邻 chunk 的头部。
 *   [Vuln 2] UAF：delete() 只 free() 不置空指针，导致可对已释放 chunk
 *            继续 edit/show（读泄漏 + 篡改 tcache 链表）。
 *
 * 编译（匹配 Ubuntu 20.04 / glibc 2.31）：
 *   gcc -g -no-pie -fno-stack-protector challenge.c -o challenge
 *
 * 目标：拿到 shell。
 *
 * 注：整数输入统一用 read+strtol 行读取（而非 scanf），
 *     避免 scanf 遗留换行符干扰后续 raw read 的数据对齐。
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_CHUNK 16
#define BUF_SZ    32

char *chunks[MAX_CHUNK];
size_t sizes[MAX_CHUNK];

static long read_int(void)
{
    char buf[BUF_SZ];
    int i = 0;
    while (i < BUF_SZ - 1) {
        char c;
        if (read(0, &c, 1) != 1)
            break;
        if (c == '\n' || c == '\r')
            break;
        buf[i++] = c;
    }
    buf[i] = '\0';
    return strtol(buf, NULL, 10);
}

static void menu(void)
{
    puts("==== heap_store ====");
    puts("1. add    (index, size)");
    puts("2. edit   (index, size, data)");
    puts("3. delete (index)");
    puts("4. show   (index)");
    puts("5. exit");
}

static void add(void)
{
    printf("index: ");
    long idx = read_int();
    printf("size: ");
    long size = read_int();
    if (idx < 0 || idx >= MAX_CHUNK || size <= 0) {
        puts("[-] bad");
        return;
    }
    chunks[idx] = malloc(size);
    sizes[idx] = size;
    puts("[+] done");
}

static void edit(void)
{
    printf("index: ");
    long idx = read_int();
    printf("size: ");
    long size = read_int();
    if (idx < 0 || idx >= MAX_CHUNK || chunks[idx] == NULL) {
        puts("[-] bad");
        return;
    }
    printf("data: ");
    /* VULN 1: size 由攻击者指定且不校验 -> 堆溢出 */
    read(0, chunks[idx], (size_t)size);
    puts("[+] done");
}

static void del(void)
{
    printf("index: ");
    long idx = read_int();
    if (idx < 0 || idx >= MAX_CHUNK) {
        puts("[-] bad index");
        return;
    }
    free(chunks[idx]);   /* VULN 2: 未置空 -> UAF */
    puts("[+] done");
}

static void show(void)
{
    printf("index: ");
    long idx = read_int();
    if (idx < 0 || idx >= MAX_CHUNK || chunks[idx] == NULL) {
        puts("[-] bad");
        return;
    }
    /* 按原始 size 输出，可读出已释放 chunk 的 fd/bk -> 泄漏 */
    write(1, chunks[idx], sizes[idx]);
    putchar('\n');
}

int main(void)
{
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    for (;;) {
        int op;
        menu();
        printf("> ");
        op = (int)read_int();
        switch (op) {
        case 1: add();   break;
        case 2: edit();  break;
        case 3: del();   break;
        case 4: show();  break;
        case 5: return 0;
        default: puts("[-] bye"); break;
        }
    }
}

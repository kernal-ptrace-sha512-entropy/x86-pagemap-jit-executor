/*
 * Author: Dravin (@kernal-ptrace-sha512-entropy)
 * Architecture: x86_64 Linux Kernel Internals
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>

#define PAGE_SIZE 4096ULL
#define PFN_MASK  ((1ULL << 55) - 1)
#define PAGE_PRESENT (1ULL << 63)
#define PAGE_SWAPPED (1ULL << 62)

/* Translate a process virtual address into its kernel pagemap entry */
static uint64_t query_pagemap(void *vaddr) {
    int fd = open("/proc/self/pagemap", O_RDONLY);
    if (fd < 0) return 0;

    uint64_t vpn = (uintptr_t)vaddr / PAGE_SIZE;
    uint64_t entry = 0;

    if (pread(fd, &entry, sizeof(entry), vpn * sizeof(uint64_t)) != sizeof(entry)) {
        close(fd);
        return 0;
    }
    close(fd);
    return entry;
}

int main(void) {
    /* 1. Allocate an anonymous 4KB memory page via raw mmap */
    uint8_t *jit_page = mmap(NULL, PAGE_SIZE,
                             PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (jit_page == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    /* Touch page to trigger kernel demand-paging & physical frame allocation */
    jit_page[0] = 0x90;

    uint64_t pagemap_entry = query_pagemap(jit_page);
    printf("=== Kernel Virtual Memory Page Table Inspection ===\n");
    printf("Virtual Page Addr : 0x%016lx\n", (uintptr_t)jit_page);
    printf("Raw PTE Bitmask   : 0x%016lx\n", pagemap_entry);
    printf("Page Present Flag : %s\n", (pagemap_entry & PAGE_PRESENT) ? "1 (RESIDENT IN RAM)" : "0");
    printf("Page Swapped Flag : %s\n", (pagemap_entry & PAGE_SWAPPED) ? "1 (SWAPPED)" : "0");
    printf("Physical PFN      : 0x%014lx (Requires CAP_SYS_ADMIN if 0)\n\n",
           pagemap_entry & PFN_MASK);

    /*
     * 2. Inject raw x86_64 machine instructions (System V AMD64 ABI):
     *    48 89 f8          -> mov rax, rdi      (1st arg into RAX)
     *    48 0f af c6       -> imul rax, rsi     (RAX = RAX * 2nd arg)
     *    48 35 37 13 00 00 -> xor rax, 0x1337 (Bitwise XOR mask)
     *    c3                -> ret               (Return RAX to caller)
     */
    const uint8_t x86_opcodes[] = {
        0x48, 0x89, 0xf8,
        0x48, 0x0f, 0xaf, 0xc6,
        0x48, 0x35, 0x37, 0x13, 0x00, 0x00,
        0xc3
    };

    memcpy(jit_page, x86_opcodes, sizeof(x86_opcodes));

    /* Flip memory page permissions from RW to RX (W^X security enforcement) */
    if (mprotect(jit_page, PAGE_SIZE, PROT_READ | PROT_EXEC) != 0) {
        perror("mprotect");
        munmap(jit_page, PAGE_SIZE);
        return EXIT_FAILURE;
    }

    /* Cast executable memory page to a C function pointer and invoke directly on CPU */
    typedef uint64_t (*jit_fn_t)(uint64_t, uint64_t);
    jit_fn_t native_kernel_op = (jit_fn_t)jit_page;

    uint64_t a = 0x42, b = 0x10;
    uint64_t result = native_kernel_op(a, b);

    printf("=== x86_64 Dynamic JIT Opcode Execution ===\n");
    printf("Input Operands    : 0x%lx, 0x%lx\n", a, b);
    printf("CPU Output (RAX)  : 0x%lx  [(0x%lx * 0x%lx) ^ 0x1337]\n", result, a, b);

    munmap(jit_page, PAGE_SIZE);
    return EXIT_SUCCESS;
}

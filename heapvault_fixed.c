#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_SLOTS 12
#define MIN_NOTE_SIZE 0x20
#define MAX_NOTE_SIZE 0x600

typedef struct {
    size_t cap;
    uint32_t tag;
    uint32_t active;
    char *buf;
} VaultSlot;

static VaultSlot g_slots[MAX_SLOTS];
static char g_archived_copy[64];
static int g_has_archive = 0;
unsigned long g_audit_gate = 0;

static long read_long(const char *prompt) {
    char tmp[32];
    size_t idx = 0;
    printf("%s", prompt);
    fflush(stdout);
    while (idx < sizeof(tmp) - 1) {
        char ch = 0;
        ssize_t n = read(STDIN_FILENO, &ch, 1);
        if (n <= 0) {
            if (idx == 0) {
                _exit(0);
            }
            break;
        }
        tmp[idx++] = ch;
        if (ch == '\n') {
            break;
        }
    }
    tmp[idx] = '\0';
    return strtol(tmp, NULL, 10);
}

static void read_payload(char *dst, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(STDIN_FILENO, dst + got, len - got);
        if (n <= 0) {
            break;
        }
        got += (size_t)n;
    }
}

void print_menu(void) {
    puts("=== SecVault Heap Audit Lab (Hardened) ===");
    puts("1. Create entry");
    puts("2. Update entry");
    puts("3. Archive & free entry");
    puts("4. Inspect archived preview");
    puts("5. Check audit gate");
    puts("6. Exit");
    printf("Choice: ");
    fflush(stdout);
}

void create_entry(void) {
    int i;
    long req_size = read_long("Size (32..1536): ");
    if (req_size < MIN_NOTE_SIZE || req_size > MAX_NOTE_SIZE) {
        puts("Invalid size.");
        return;
    }
    for (i = 0; i < MAX_SLOTS; i++) {
        if (!g_slots[i].active) {
            char *ptr = (char *)calloc(1, (size_t)req_size);
            if (!ptr) {
                puts("Allocation failed.");
                return;
            }
            printf("Content (%ld bytes): ", req_size);
            fflush(stdout);
            read_payload(ptr, (size_t)req_size);
            g_slots[i].buf = ptr;
            g_slots[i].cap = (size_t)req_size;
            g_slots[i].tag = (uint32_t)(0x1000 + i);
            g_slots[i].active = 1;
            printf("Allocated slot %d.\n", i);
            return;
        }
    }
    puts("Vault full.");
}

/* Fix 1: Enforce new_len <= g_slots[idx].cap strictly before reading input. */
void update_entry(void) {
    long idx = read_long("Slot index: ");
    long new_len;
    if (idx < 0 || idx >= MAX_SLOTS || !g_slots[idx].active || !g_slots[idx].buf) {
        puts("Invalid slot.");
        return;
    }
    new_len = read_long("Write length: ");
    if (new_len <= 0 || (size_t)new_len > g_slots[idx].cap) {
        puts("Rejected: length exceeds allocated slot capacity.");
        return;
    }
    printf("Updated content: ");
    fflush(stdout);
    read_payload(g_slots[idx].buf, (size_t)new_len);
    puts("Updated.");
}

/* Fix 2: Copy bounded preview before free() and erase/NULL freed pointers. */
void archive_entry(void) {
    long idx = read_long("Slot index: ");
    size_t copy_len;
    if (idx < 0 || idx >= MAX_SLOTS || !g_slots[idx].active || !g_slots[idx].buf) {
        puts("Invalid slot.");
        return;
    }
    copy_len = g_slots[idx].cap < sizeof(g_archived_copy) ? g_slots[idx].cap : sizeof(g_archived_copy);
    memset(g_archived_copy, 0, sizeof(g_archived_copy));
    memcpy(g_archived_copy, g_slots[idx].buf, copy_len);
    g_has_archive = 1;

    memset(g_slots[idx].buf, 0, g_slots[idx].cap);
    free(g_slots[idx].buf);
    g_slots[idx].buf = NULL;
    g_slots[idx].cap = 0;
    g_slots[idx].active = 0;
    puts("Archived safely.");
}

void inspect_archive(void) {
    if (!g_has_archive) {
        puts("No archived entry.");
        return;
    }
    printf("Archive preview bytes: ");
    fwrite(g_archived_copy, 1, 16, stdout);
    putchar('\n');
    fflush(stdout);
}

void check_audit_gate(void) {
    if (g_audit_gate > 0x400000UL) {
        printf("[AUDIT-PASS] audit_gate modified to 0x%lx\n", g_audit_gate);
    } else {
        printf("[AUDIT-LOCKED] audit_gate=0x%lx\n", g_audit_gate);
    }
}

int main(void) {
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    while (1) {
        long choice;
        print_menu();
        choice = read_long("");
        switch (choice) {
        case 1:
            create_entry();
            break;
        case 2:
            update_entry();
            break;
        case 3:
            archive_entry();
            break;
        case 4:
            inspect_archive();
            break;
        case 5:
            check_audit_gate();
            break;
        case 6:
            return 0;
        default:
            puts("Unknown option.");
            break;
        }
    }
}

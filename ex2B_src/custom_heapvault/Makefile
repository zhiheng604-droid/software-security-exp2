CC ?= gcc
CFLAGS_VULN ?= -O0 -Wall -Wextra -fno-stack-protector -no-pie
CFLAGS_FIXED ?= -O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now
CFLAGS_ASAN ?= -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-omit-frame-pointer

.PHONY: all asan clean

all: heapvault heapvault_fixed

asan: heapvault_asan heapvault_fixed_asan

heapvault: heapvault.c
	$(CC) $(CFLAGS_VULN) -o $@ $<

heapvault_fixed: heapvault_fixed.c
	$(CC) $(CFLAGS_FIXED) -o $@ $<

heapvault_asan: heapvault.c
	$(CC) $(CFLAGS_ASAN) -o $@ $<

heapvault_fixed_asan: heapvault_fixed.c
	$(CC) $(CFLAGS_ASAN) -o $@ $<

clean:
	rm -f heapvault heapvault_fixed heapvault_asan heapvault_fixed_asan heapvault.o heapvault_fixed.o

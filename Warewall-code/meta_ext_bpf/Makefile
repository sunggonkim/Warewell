CLANG ?= clang
CC    ?= gcc
BPFTOOL ?= bpftool
ARCH  := arm64

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -I.
POLICIES := bpf_tailguard.bpf.o bpf_wearbudget.bpf.o bpf_elasticfair.bpf.o

all: vmlinux.h $(POLICIES) meta_ext_ctl

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

%.bpf.o: %.bpf.c vmlinux.h meta_ext_common.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

meta_ext_ctl: meta_ext_ctl.c meta_ext_common.h
	$(CC) -O2 -Wall -Wextra $< -o $@ -lbpf -lelf -lz

clean:
	rm -f $(POLICIES) meta_ext_ctl vmlinux.h

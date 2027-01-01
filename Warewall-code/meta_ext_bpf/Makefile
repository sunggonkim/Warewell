CLANG ?= clang
CC    ?= gcc
BPFTOOL ?= bpftool
UNAME_M := $(shell uname -m)
ARCH ?= $(if $(filter x86_64,$(UNAME_M)),x86,arm64)
VMLINUX ?= /sys/kernel/btf/vmlinux

BPF_CFLAGS := -O2 -g -mcpu=v3 -Wall -Wextra -Wno-missing-declarations -Wno-unused-parameter -target bpf -D__TARGET_ARCH_$(ARCH) -I.
POLICIES := bpf_tailguard.bpf.o bpf_autotailguard.bpf.o bpf_wearbudget.bpf.o \
            bpf_elasticfair.bpf.o bpf_appaware.bpf.o bpf_syncshield.bpf.o

all: vmlinux.h $(POLICIES) meta_ext_ctl bench_meta_ext

vmlinux.h:
	$(BPFTOOL) btf dump file $(VMLINUX) format c > vmlinux.h

%.bpf.o: %.bpf.c vmlinux.h meta_ext_common.h meta_ext_slot_helpers.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

meta_ext_ctl: meta_ext_ctl.c meta_ext_common.h
	$(CC) -O2 -Wall -Wextra $< -o $@ -lbpf -lelf -lz

bench_meta_ext: bench_meta_ext.c
	$(CC) -O2 -Wall -Wextra $< -o $@ -pthread

clean:
	rm -f $(POLICIES) meta_ext_ctl bench_meta_ext vmlinux.h

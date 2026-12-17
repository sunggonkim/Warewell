CC      = gcc
CFLAGS  = -O2 -Wall -Wextra -pthread
LDFLAGS = -pthread -lm

BIN_GATE = bin/wearwall_gate
BIN_WORK = bin/workloads

.PHONY: all clean bpf

all: $(BIN_GATE) $(BIN_WORK)

bin:
	mkdir -p bin

$(BIN_GATE): src/wearwall_gate.c | bin
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(BIN_WORK): src/workloads.c | bin
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

# Optional privileged eBPF CO-RE build (requires clang + bpftool + libbpf-dev on root host)
bpf:
	@which clang >/dev/null 2>&1 || (echo "clang not installed; run: sudo apt install clang llvm bpftool libbpf-dev" && exit 1)
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
	clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 -I./bpf -c bpf/wearwall_attrib.bpf.c -o bpf/wearwall_attrib.bpf.o

clean:
	rm -rf bin bpf/*.o bpf/vmlinux.h

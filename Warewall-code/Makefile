CC      = gcc
CFLAGS  = -O2 -Wall -Wextra -pthread
LDFLAGS = -pthread -lm

BIN_GATE        = bin/wearwall_gate
BIN_WORK        = bin/workloads
BIN_SHIM        = bin/wearwall_shim
BIN_WORK_STATIC = bin/workloads_static
BIN_FDHOLDER    = bin/wearwall_fdholder

.PHONY: all clean

all: $(BIN_GATE) $(BIN_WORK) $(BIN_SHIM) $(BIN_WORK_STATIC) $(BIN_FDHOLDER)

bin:
	mkdir -p bin

$(BIN_GATE): src/wearwall_gate.c src/wearwall_ebpf_jbd2.h | bin
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(BIN_FDHOLDER): src/wearwall_fdholder.c | bin
	$(CC) $(CFLAGS) $< -o $@

$(BIN_WORK): src/workloads.c | bin
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(BIN_SHIM): src/wearwall_shim.c | bin
	$(CC) $(CFLAGS) -static $< -o $@

$(BIN_WORK_STATIC): src/workloads.c | bin
	$(CC) $(CFLAGS) -static $< -o $@ $(LDFLAGS)

clean:
	rm -rf bin

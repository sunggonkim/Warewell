// SPDX-License-Identifier: GPL-2.0-only
/*
 * meta_ext_ctl.c — libbpf Userspace Controller for meta_ext struct_ops
 *
 * - Binds each tenant cgroup via /sys/kernel/meta_ext/slot_bind so kernel and BPF
 *   share the exact unified reclaimable u16 slot (and child cgroups inherit!)
 * - Supports --target-slo-ms (AutoTailGuard), --ablation-mode (Ablation A),
 *   --pin-link / --hotswap (BPF_LINK_UPDATE), and --dump-json
 */
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>
#include "meta_ext_common.h"

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

struct tenant_arg {
	uint64_t cgid;
	uint64_t rate_kibs;
	uint32_t priority;
	uint32_t flags;
	uint32_t rpo_ms;
	uint32_t loc;
	uint32_t wal_dev_id;
	uint32_t db_dev_id;
	uint64_t wal_ino;
	uint64_t db_ino;
};

static int parse_u64_strict(const char *s, uint64_t *out)
{
	if (!s || !*s || s[0] == '-')
		return -1;
	char *end = NULL;
	errno = 0;
	unsigned long long v = strtoull(s, &end, 10);
	if (errno != 0 || !end || *end != '\0')
		return -1;
	*out = (uint64_t)v;
	return 0;
}

static uint16_t bind_kernel_slot(uint64_t cgid)
{
	int lfd = open("/run/meta_ext_slot_bind.lock", O_CREAT | O_RDWR, 0644);
	if (lfd >= 0) {
		while (flock(lfd, LOCK_EX) < 0 && errno == EINTR)
			;
	}

	uint16_t bound = 0;
	for (int attempt = 0; attempt < 3; attempt++) {
		FILE *f = fopen("/sys/kernel/meta_ext/slot_bind", "w");
		if (!f) {
			perror("fopen /sys/kernel/meta_ext/slot_bind (w)");
			continue;
		}
		fprintf(f, "%llu\n", (unsigned long long)cgid);
		fclose(f);

		f = fopen("/sys/kernel/meta_ext/slot_bind", "r");
		if (!f) {
			perror("fopen /sys/kernel/meta_ext/slot_bind (r)");
			continue;
		}
		unsigned long long out_cg = 0;
		unsigned int out_slot = 0;
		int matched = (fscanf(f, "%llu %u", &out_cg, &out_slot) == 2 &&
			       out_cg == (unsigned long long)cgid && out_slot > 0);
		fclose(f);
		if (matched) {
			bound = (uint16_t)out_slot;
			break;
		}
	}

	if (lfd >= 0) {
		flock(lfd, LOCK_UN);
		close(lfd);
	}
	return bound;
}

static void dump_json(struct bpf_object *obj, const char *path)
{
	struct bpf_map *m_st = bpf_object__find_map_by_name(obj, "tenant_state_slots");
	struct bpf_map *m_gs = bpf_object__find_map_by_name(obj, "global_state_map");
	FILE *f = path ? fopen(path, "w") : stdout;
	if (!f) return;

	struct meta_global_state gst = { 0 };
	struct meta_global_state devs[META_MAX_DEVS];
	int n_devs = 0;
	uint64_t best_commits = 0;
	if (m_gs) {
		for (uint32_t d = 0; d < META_MAX_DEVS; d++) {
			struct meta_global_state ds = { 0 };
			if (bpf_map__lookup_elem(m_gs, &d, sizeof(d), &ds, sizeof(ds), 0) != 0)
				continue;
			gst.dev_slot_overflows += ds.dev_slot_overflows;
			if (ds.dev_id == 0 && ds.total_commits == 0)
				continue;
			devs[n_devs++] = ds;
			gst.total_commits += ds.total_commits;
			gst.total_commit_bytes += ds.total_commit_bytes;
			gst.total_flushes += ds.total_flushes;
			gst.ring_overwrites += ds.ring_overwrites;
			gst.participant_drops += ds.participant_drops;
			if (ds.total_commits > best_commits ||
			    (best_commits == 0 && ds.ema_commit_ns > gst.ema_commit_ns)) {
				best_commits = ds.total_commits;
				gst.ema_commit_ns = ds.ema_commit_ns;
				if (ds.aimd_rate_bps > 0)
					gst.aimd_rate_bps = ds.aimd_rate_bps;
			} else if (gst.aimd_rate_bps == 0 && ds.aimd_rate_bps > 0) {
				gst.aimd_rate_bps = ds.aimd_rate_bps;
			}
		}
	}

	fprintf(f, "{\n  \"global\": {\n");
	fprintf(f, "    \"total_commits\": %llu,\n", (unsigned long long)gst.total_commits);
	fprintf(f, "    \"total_commit_bytes\": %llu,\n", (unsigned long long)gst.total_commit_bytes);
	fprintf(f, "    \"total_flushes\": %llu,\n", (unsigned long long)gst.total_flushes);
	fprintf(f, "    \"ema_commit_ns\": %llu,\n", (unsigned long long)gst.ema_commit_ns);
	fprintf(f, "    \"aimd_rate_bps\": %llu,\n", (unsigned long long)gst.aimd_rate_bps);
	fprintf(f, "    \"ring_overwrites\": %llu,\n", (unsigned long long)gst.ring_overwrites);
	fprintf(f, "    \"participant_drops\": %llu,\n", (unsigned long long)gst.participant_drops);
	fprintf(f, "    \"dev_slot_overflows\": %u,\n", gst.dev_slot_overflows);
	fprintf(f, "    \"active_devices\": %d\n", n_devs);
	fprintf(f, "  },\n  \"devices\": [\n");
	for (int i = 0; i < n_devs; i++) {
		fprintf(f, "    {\"dev_id\": %u, \"total_commits\": %llu, \"total_commit_bytes\": %llu, \"ema_commit_ns\": %llu, \"aimd_rate_bps\": %llu, \"dev_tokens\": %lld}%s\n",
			devs[i].dev_id, (unsigned long long)devs[i].total_commits,
			(unsigned long long)devs[i].total_commit_bytes,
			(unsigned long long)devs[i].ema_commit_ns,
			(unsigned long long)devs[i].aimd_rate_bps,
			(long long)devs[i].dev_tokens,
			(i + 1 < n_devs) ? "," : "");
	}
	fprintf(f, "  ],\n  \"tenants\": [\n");

	int first = 1;
	if (m_st) {
		for (uint32_t slot = 1; slot < META_MAX_SLOTS; slot++) {
			struct meta_tenant_state st = { 0 };
			if (bpf_map__lookup_elem(m_st, &slot, sizeof(slot), &st, sizeof(st), 0) != 0)
				continue;
			if (st.cgid == 0 && st.admit_calls == 0 && st.dirty_bytes == 0 && st.committed_bytes == 0)
				continue;
			if (!first) fprintf(f, ",\n");
			first = 0;
			fprintf(f,
				"    {\"slot\": %u, \"cgid\": %llu, \"dirty_bytes\": %llu, "
				"\"kworker_bytes\": %llu, \"ckpt_home_bytes\": %llu, "
				"\"committed_bytes\": %llu, \"total_tokens_debited\": %llu, "
				"\"prov_outstanding\": %llu, \"admit_calls\": %llu, "
				"\"delayed_calls\": %llu, \"delay_ns_total\": %llu, "
				"\"rpo_suppressed\": %llu}",
				slot, (unsigned long long)st.cgid,
				(unsigned long long)st.dirty_bytes,
				(unsigned long long)st.kworker_bytes,
				(unsigned long long)st.ckpt_home_bytes,
				(unsigned long long)st.committed_bytes,
				(unsigned long long)st.total_tokens_debited,
				(unsigned long long)st.prov_outstanding,
				(unsigned long long)st.admit_calls,
				(unsigned long long)st.delayed_calls,
				(unsigned long long)st.delay_ns_total,
				(unsigned long long)st.rpo_suppressed);
		}
	}
	fprintf(f, "\n  ]\n}\n");
	if (path) fclose(f);
}

static struct bpf_map *find_struct_ops_map(struct bpf_object *obj)
{
	struct bpf_map *m;
	bpf_object__for_each_map(m, obj) {
		if (bpf_map__type(m) == BPF_MAP_TYPE_STRUCT_OPS)
			return m;
	}
	return NULL;
}

int main(int argc, char **argv)
{
	const char *obj_path = NULL;
	const char *pin_link = NULL;
	const char *hotswap_pin = NULL;
	const char *dump_path = NULL;
	uint64_t dev_cap_kibs = 0;
	uint64_t coalesce_ms = 0;
	uint64_t target_slo_ms = 8;
	uint32_t ablation_mode = 0;
	struct tenant_arg tenants[256];
	int n_tenants = 0;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--obj") && i + 1 < argc) obj_path = argv[++i];
		else if (!strcmp(argv[i], "--pin-link") && i + 1 < argc) pin_link = argv[++i];
		else if (!strcmp(argv[i], "--hotswap") && i + 1 < argc) hotswap_pin = argv[++i];
		else if (!strcmp(argv[i], "--dump-json") && i + 1 < argc) dump_path = argv[++i];
		else if (!strcmp(argv[i], "--dev-cap-kibs") && i + 1 < argc) { if (parse_u64_strict(argv[++i], &dev_cap_kibs) != 0) { fprintf(stderr, "ERROR: invalid --dev-cap-kibs\n"); return 2; } }
		else if (!strcmp(argv[i], "--coalesce-ms") && i + 1 < argc) { if (parse_u64_strict(argv[++i], &coalesce_ms) != 0) { fprintf(stderr, "ERROR: invalid --coalesce-ms\n"); return 2; } }
		else if (!strcmp(argv[i], "--target-slo-ms") && i + 1 < argc) { if (parse_u64_strict(argv[++i], &target_slo_ms) != 0) { fprintf(stderr, "ERROR: invalid --target-slo-ms\n"); return 2; } }
		else if (!strcmp(argv[i], "--ablation-mode") && i + 1 < argc) ablation_mode = (uint32_t)strtoul(argv[++i], NULL, 10);
		else if (!strcmp(argv[i], "--tenant") && i + 1 < argc && n_tenants < 256) {
			struct tenant_arg *t = &tenants[n_tenants];
			memset(t, 0, sizeof(*t));
			t->loc = 1;
			unsigned long long cg = 0, rk = 0, wino = 0, dino = 0;
			unsigned int pr = 0, fl = 0, rpo = 0, loc = 1, wdev = 0, ddev = 0;
			int n = sscanf(argv[++i], "%llu:%llu:%u:%u:%u:%u:%llu:%llu:%u:%u",
				       &cg, &rk, &pr, &fl, &rpo, &loc, &wino, &dino, &wdev, &ddev);
			if (n >= 3) {
				t->cgid = cg; t->rate_kibs = rk; t->priority = pr;
				t->flags = fl; t->rpo_ms = rpo; t->loc = loc;
				t->wal_ino = wino; t->db_ino = dino;
				t->wal_dev_id = wdev; t->db_dev_id = ddev;
				n_tenants++;
			} else {
				fprintf(stderr, "ERROR: invalid --tenant spec: %s\n", argv[i]);
				return 2;
			}
		} else {
			fprintf(stderr, "ERROR: unknown or incomplete option: %s\n", argv[i]);
			return 2;
		}
	}

	if (!obj_path) {
		fprintf(stderr, "Usage: %s --obj <policy.bpf.o> [--tenant cg:kibs:prio:flags:rpo[:loc[:wal_ino]]] ...\n", argv[0]);
		return 1;
	}

	struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
	if (!obj) { fprintf(stderr, "open_file failed: %s\n", obj_path); return 1; }
	if (bpf_object__load(obj) != 0) {
		fprintf(stderr, "bpf_object__load failed: %s\n", obj_path);
		bpf_object__close(obj);
		return 1;
	}

	/* Configure global_cfg_map */
	struct bpf_map *m_gc = bpf_object__find_map_by_name(obj, "global_cfg_map");
	if (m_gc) {
		uint32_t z = 0;
		struct meta_global_cfg gc = {
			.dev_cap_bps = dev_cap_kibs * 1024ULL,
			.dev_burst_bytes = (dev_cap_kibs > 0) ? (dev_cap_kibs * 1024ULL / 2) : 524288ULL,
			.coalesce_ns = coalesce_ms * 1000000ULL,
			.fg_grace_ns = 250000000ULL,
			.target_slo_ns = target_slo_ms * 1000000ULL,
			.ablation_mode = ablation_mode,
		};
		bpf_map__update_elem(m_gc, &z, sizeof(z), &gc, sizeof(gc), BPF_ANY);
	}

	/* Configure tenant_cfg_slots using unified kernel slot_bind! */
	struct bpf_map *m_tc = bpf_object__find_map_by_name(obj, "tenant_cfg_slots");
	if (m_tc) {
		for (int i = 0; i < n_tenants; i++) {
			uint16_t slot = bind_kernel_slot(tenants[i].cgid);
			if (!slot) {
				fprintf(stderr, "WARN: slot_bind failed for cgid %llu\n",
					(unsigned long long)tenants[i].cgid);
				continue;
			}
			uint32_t key = slot;
			struct meta_tenant_cfg cfg = {
				.rate_bps = tenants[i].rate_kibs * 1024ULL,
				.burst_bytes = (tenants[i].rate_kibs > 0) ?
					       (tenants[i].rate_kibs * 1024ULL / 2) : 131072ULL,
				.priority = (uint16_t)tenants[i].priority,
				.flags = (uint16_t)(tenants[i].flags | META_CFG_F_CONFIGURED),
				.rpo_ms = (uint16_t)tenants[i].rpo_ms,
				.locality_hint = (uint16_t)(tenants[i].loc ? tenants[i].loc : 1),
				.wal_dev_id = tenants[i].wal_dev_id,
				.db_dev_id = tenants[i].db_dev_id,
				.wal_ino = tenants[i].wal_ino,
				.db_ino = tenants[i].db_ino,
			};
			if (cfg.burst_bytes < 65536ULL)
				cfg.burst_bytes = 65536ULL;
			bpf_map__update_elem(m_tc, &key, sizeof(key), &cfg, sizeof(cfg), BPF_ANY);
		}
	}

	struct bpf_map *ops_map = find_struct_ops_map(obj);
	if (!ops_map) {
		fprintf(stderr, "No BPF_MAP_TYPE_STRUCT_OPS map in %s\n", obj_path);
		bpf_object__close(obj);
		return 1;
	}

	if (hotswap_pin) {
		struct bpf_link *existing = bpf_link__open(hotswap_pin);
		if (!existing) {
			fprintf(stderr, "bpf_link__open(%s) failed\n", hotswap_pin);
			bpf_object__close(obj);
			return 1;
		}
		int err = bpf_link__update_map(existing, ops_map);
		if (err) {
			fprintf(stderr, "bpf_link__update_map failed: %d\n", err);
			bpf_link__disconnect(existing);
			bpf_link__destroy(existing);
			bpf_object__close(obj);
			return 1;
		}
		printf("HOTSWAP_OK %s -> %s\n", hotswap_pin, obj_path);
		bpf_link__disconnect(existing);
		bpf_link__destroy(existing);
		bpf_object__close(obj);
		return 0;
	}

	struct bpf_link *link = bpf_map__attach_struct_ops(ops_map);
	if (!link) {
		fprintf(stderr, "attach_struct_ops failed: %s\n", strerror(errno));
		bpf_object__close(obj);
		return 1;
	}
	if (pin_link) {
		unlink(pin_link);
		if (bpf_link__pin(link, pin_link) != 0)
			fprintf(stderr, "WARN: pin_link %s failed\n", pin_link);
	}

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);
	printf("ATTACHED %s (tenants=%d, slo=%llums, abl=%u)\n",
	       obj_path, n_tenants, (unsigned long long)target_slo_ms, ablation_mode);
	fflush(stdout);

	while (!g_stop)
		usleep(100000);

	if (dump_path)
		dump_json(obj, dump_path);
	if (pin_link)
		unlink(pin_link);
	bpf_link__destroy(link);
	bpf_object__close(obj);
	return 0;
}

// SPDX-License-Identifier: GPL-2.0
/*
 * meta_ext_ctl.c — Userspace libbpf loader & telemetry controller for meta_ext
 *
 * Usage:
 *   meta_ext_ctl --obj <policy.bpf.o> [--dev-rate-kibs N] [--coalesce-ms M]
 *                [--tenant cgid:rate_kibs:prio:rpo_ms:loc_pool ...]
 *                [--duration S] [--dump-json path]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "meta_ext_common.h"

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static uint64_t cgroup_path_to_id(const char *arg)
{
	if (arg[0] == '/') {
		struct stat st;
		if (stat(arg, &st) == 0)
			return (uint64_t)st.st_ino;
		fprintf(stderr, "meta_ext_ctl: stat(%s) failed: %s\n", arg, strerror(errno));
		return 0;
	}
	return strtoull(arg, NULL, 10);
}

struct tenant_arg {
	uint64_t cgid;
	struct meta_tenant_cfg cfg;
};

int main(int argc, char **argv)
{
	const char *obj_path = NULL;
	const char *dump_json = NULL;
	const char *pin_link = NULL;
	const char *hotswap_link = NULL;
	uint64_t dev_rate_kibs = 0;
	uint64_t coalesce_ms = 0;
	uint32_t crit_grace_ms = 250;
	int duration_s = 0;
	struct tenant_arg tenants[256];
	int nr_tenants = 0;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--obj") && i + 1 < argc) {
			obj_path = argv[++i];
		} else if (!strcmp(argv[i], "--dev-rate-kibs") && i + 1 < argc) {
			dev_rate_kibs = strtoull(argv[++i], NULL, 10);
		} else if (!strcmp(argv[i], "--coalesce-ms") && i + 1 < argc) {
			coalesce_ms = strtoull(argv[++i], NULL, 10);
		} else if (!strcmp(argv[i], "--crit-grace-ms") && i + 1 < argc) {
			crit_grace_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
		} else if (!strcmp(argv[i], "--duration") && i + 1 < argc) {
			duration_s = atoi(argv[++i]);
		} else if (!strcmp(argv[i], "--dump-json") && i + 1 < argc) {
			dump_json = argv[++i];
		} else if (!strcmp(argv[i], "--pin-link") && i + 1 < argc) {
			pin_link = argv[++i];
		} else if (!strcmp(argv[i], "--hotswap") && i + 1 < argc) {
			hotswap_link = argv[++i];
		} else if (!strcmp(argv[i], "--tenant") && i + 1 < argc && nr_tenants < 256) {
			/* format: <cgid_or_path>:<rate_kibs>:<prio>:<rpo_ms>:<loc_pool> */
			char buf[512];
			snprintf(buf, sizeof(buf), "%s", argv[++i]);
			char *p1 = strchr(buf, ':');
			if (!p1) continue;
			*p1++ = '\0';
			uint64_t cgid = cgroup_path_to_id(buf);
			uint64_t rate_kibs = 350;
			uint32_t prio = 1, rpo_ms = 0, loc_pool = 0;
			sscanf(p1, "%llu:%u:%u:%u",
			       (unsigned long long *)&rate_kibs, &prio, &rpo_ms, &loc_pool);
			struct tenant_arg *t = &tenants[nr_tenants++];
			memset(t, 0, sizeof(*t));
			t->cgid = cgid;
			t->cfg.rate_bps = rate_kibs * 1024ULL;
			t->cfg.burst_bytes = (rate_kibs > 0 ? rate_kibs : 64) * 1024ULL / 4;
			if (t->cfg.burst_bytes < 32768)
				t->cfg.burst_bytes = 32768;
			t->cfg.priority = prio;
			t->cfg.rpo_ms = rpo_ms;
			t->cfg.locality_pool = loc_pool;
			t->cfg.flags = META_CFG_F_ENABLED |
				       (loc_pool ? META_CFG_F_LOCALITY : 0) |
				       (rpo_ms ? META_CFG_F_RPO_OPTIN : 0);
		}
	}

	if (!obj_path) {
		fprintf(stderr, "Usage: %s --obj <policy.bpf.o> [--tenant cgid:rate_kibs:prio:rpo_ms:loc_pool]\n", argv[0]);
		return 1;
	}

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);

	struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
	if (libbpf_get_error(obj)) {
		fprintf(stderr, "meta_ext_ctl: failed to open %s\n", obj_path);
		return 1;
	}

	if (bpf_object__load(obj)) {
		fprintf(stderr, "meta_ext_ctl: failed to load %s (errno=%d)\n", obj_path, errno);
		bpf_object__close(obj);
		return 1;
	}

	/* Populate global_cfg_map */
	struct bpf_map *gcfg_map = bpf_object__find_map_by_name(obj, "global_cfg_map");
	if (gcfg_map) {
		uint32_t zero = 0;
		struct meta_global_cfg gcfg = {
			.dev_rate_bps = dev_rate_kibs * 1024ULL,
			.dev_burst_bytes = dev_rate_kibs ? (dev_rate_kibs * 1024ULL / 2) : (256 * 1024ULL),
			.coalesce_delay_ns = coalesce_ms * 1000000ULL,
			.crit_grace_ms = crit_grace_ms,
			.flags = 1,
		};
		bpf_map_update_elem(bpf_map__fd(gcfg_map), &zero, &gcfg, BPF_ANY);
	}

	/* Populate 2-level slot maps: cgid_to_slot_map -> tenant_cfg_slots[1..N] */
	struct bpf_map *c2s_map = bpf_object__find_map_by_name(obj, "cgid_to_slot_map");
	struct bpf_map *tcfg_map = bpf_object__find_map_by_name(obj, "tenant_cfg_slots");
	struct bpf_map *gst_init_map = bpf_object__find_map_by_name(obj, "global_state_map");
	if (c2s_map && tcfg_map) {
		int c2s_fd = bpf_map__fd(c2s_map);
		int cfg_fd = bpf_map__fd(tcfg_map);
		for (int i = 0; i < nr_tenants; i++) {
			uint32_t slot = (uint32_t)(i + 1);
			tenants[i].cfg.cgid = tenants[i].cgid;
			bpf_map_update_elem(c2s_fd, &tenants[i].cgid, &slot, BPF_ANY);
			bpf_map_update_elem(cfg_fd, &slot, &tenants[i].cfg, BPF_ANY);
		}
		if (gst_init_map) {
			uint32_t zero = 0;
			struct meta_global_state gst_init = { .next_slot = (uint32_t)nr_tenants };
			bpf_map_update_elem(bpf_map__fd(gst_init_map), &zero, &gst_init, BPF_ANY);
		}
	}

	/* Attach struct_ops map */
	struct bpf_map *ops_map = NULL;
	struct bpf_map *m;
	bpf_object__for_each_map(m, obj) {
		if (bpf_map__type(m) == BPF_MAP_TYPE_STRUCT_OPS) {
			ops_map = m;
			break;
		}
	}
	if (!ops_map) {
		fprintf(stderr, "meta_ext_ctl: no struct_ops map found in %s\n", obj_path);
		bpf_object__close(obj);
		return 1;
	}

	struct bpf_link *link = NULL;
	if (hotswap_link) {
		struct bpf_link *existing = bpf_link__open(hotswap_link);
		if (libbpf_get_error(existing)) {
			fprintf(stderr, "meta_ext_ctl: bpf_link__open(%s) failed: %s\n",
				hotswap_link, strerror((int)-libbpf_get_error(existing)));
			bpf_object__close(obj);
			return 1;
		}
		int err = bpf_link__update_map(existing, ops_map);
		if (err) {
			fprintf(stderr, "meta_ext_ctl: bpf_link__update_map failed: %s\n", strerror(-err));
			bpf_link__disconnect(existing);
			bpf_link__destroy(existing);
			bpf_object__close(obj);
			return 1;
		}
		bpf_link__disconnect(existing);
		bpf_link__destroy(existing);
		fprintf(stderr, "meta_ext_ctl: atomically hot-swapped %s onto %s\n",
			obj_path, hotswap_link);
		bpf_object__close(obj);
		return 0;
	}

	link = bpf_map__attach_struct_ops(ops_map);
	if (libbpf_get_error(link)) {
		fprintf(stderr, "meta_ext_ctl: attach_struct_ops failed: %s\n",
			strerror((int)-libbpf_get_error(link)));
		bpf_object__close(obj);
		return 1;
	}
	if (pin_link) {
		unlink(pin_link);
		if (bpf_link__pin(link, pin_link))
			fprintf(stderr, "meta_ext_ctl: warn: pin(%s) failed: %s\n",
				pin_link, strerror(errno));
	}

	fprintf(stderr, "meta_ext_ctl: attached %s (%d tenants, dev_rate=%llu KiB/s, coalesce=%llu ms)\n",
		obj_path, nr_tenants, (unsigned long long)dev_rate_kibs, (unsigned long long)coalesce_ms);
	fflush(stderr);

	int elapsed = 0;
	while (!g_stop) {
		sleep(1);
		elapsed++;
		if (duration_s > 0 && elapsed >= duration_s)
			break;
	}

	/* Dump telemetry JSON before detaching */
	FILE *fp = dump_json ? fopen(dump_json, "w") : stdout;
	if (fp) {
		struct bpf_map *gst_map = bpf_object__find_map_by_name(obj, "global_state_map");
		struct bpf_map *tst_map = bpf_object__find_map_by_name(obj, "tenant_state_slots");
		struct meta_global_state gst = {};
		uint32_t zero = 0;
		if (gst_map)
			bpf_map_lookup_elem(bpf_map__fd(gst_map), &zero, &gst);

		fprintf(fp, "{\n");
		fprintf(fp, "  \"policy\": \"%s\",\n", obj_path);
		fprintf(fp, "  \"global\": {\"total_commits\": %llu, \"total_commit_bytes\": %llu, \"total_flushes\": %llu, \"ring_overwrites\": %llu, \"participant_drops\": %llu},\n",
			(unsigned long long)gst.total_commits,
			(unsigned long long)gst.total_commit_bytes,
			(unsigned long long)gst.total_flushes,
			(unsigned long long)gst.ring_overwrites,
			(unsigned long long)gst.participant_drops);
		fprintf(fp, "  \"tenants\": {\n");
		if (tst_map) {
			int fd = bpf_map__fd(tst_map);
			int first = 1;
			for (uint32_t slot = 1; slot < META_MAX_SLOTS; slot++) {
				struct meta_tenant_state st = {};
				if (bpf_map_lookup_elem(fd, &slot, &st) == 0 && st.cgid != 0) {
					if (!first)
						fprintf(fp, ",\n");
					fprintf(fp, "    \"%llu\": {\"slot\": %u, \"dirty_bytes\": %llu, \"kworker_bytes\": %llu, \"ckpt_home_bytes\": %llu, \"committed_bytes\": %llu, \"admit_calls\": %llu, \"delayed_calls\": %llu, \"delay_ns_total\": %llu, \"rpo_suppressed\": %llu}",
						(unsigned long long)st.cgid, slot,
						(unsigned long long)st.dirty_bytes_total,
						(unsigned long long)st.kworker_bytes_total,
						(unsigned long long)st.ckpt_home_bytes_total,
						(unsigned long long)st.committed_bytes_total,
						(unsigned long long)st.admit_calls,
						(unsigned long long)st.delayed_calls,
						(unsigned long long)st.delay_ns_total,
						(unsigned long long)st.rpo_suppressed);
					first = 0;
				}
			}
		}
		fprintf(fp, "\n  }\n}\n");
		if (dump_json)
			fclose(fp);
	}

	bpf_link__destroy(link);
	bpf_object__close(obj);
	return 0;
}

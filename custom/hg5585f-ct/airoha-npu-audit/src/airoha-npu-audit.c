#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "oaf.h"
#include "tap.h"
#include "tap_l7.h"

#ifndef DEBUGFS_ROOT
#define DEBUGFS_ROOT "/sys/kernel/debug"
#endif
#ifndef AUDIT_LOCK
#define AUDIT_LOCK "/var/lock/airoha-npu-audit.lock"
#endif
#define AUX DEBUGFS_ROOT "/airoha_npu_aux/"
#define DPI DEBUGFS_ROOT "/ppe/audit_dpi_mode"
#define PPE_CONFIG DEBUGFS_ROOT "/ppe/config"
#define CLIENT_MIB DEBUGFS_ROOT "/ppe/client_mib"
#define ACCT DEBUGFS_ROOT "/airoha_npu_audit_acct/"
#define NPU_CLIENT_MIB_MAX 32U
#define SNAP_END (NPU_AUDIT_OFF_RISK + sizeof(struct npu_audit_risk))

_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "SHM requires little endian");

struct hw_client_mib {
	uint32_t ip_hbo;
	uint64_t ul_bytes, ul_pkts, dl_bytes, dl_pkts;
};

struct aux_core {
	unsigned int state, cmd, fault_mcause, fault_mepc, fault_mtval;
	bool found;
};

struct snapshot {
	_Alignas(uint32_t) unsigned char data[SNAP_END];
	struct aux_core aux[3];
	int dpi_mode;
	struct npu_oaf_db_hdr db;
	struct npu_oaf_cat cats[NPU_OAF_MAX_CATS];
	struct npu_oaf_app apps[NPU_OAF_MAX_APPS];
	struct npu_audit_event_class classes[NPU_AUDIT_L7_CAP];
	struct npu_audit_oaf_telem telem;
	bool loaded, have_telem, have_ports;
	struct npu_audit_client_traffic traffic[NPU_AUDIT_MAX_CLIENTS];
	struct npu_audit_client_port ports[NPU_AUDIT_MAX_CLIENTS * NPU_AUDIT_PORTS_PER_CLIENT];
	struct npu_audit_prebind_hdr prebind;
	struct npu_sqm_cfg sqm_cfg;
	struct npu_sqm_stats sqm_stats;
	struct npu_sqm_client_table sqm_clients;
	bool hw_mib_active;
	unsigned int hw_mib_count;
	struct hw_client_mib hw_mibs[NPU_CLIENT_MIB_MAX];
	bool have_tap;
	struct tap_ring_hdr tap_hdr;
	struct tap_ring_slot tap_slots[TAP_RING_CAP];
	uint16_t tap_app[TAP_RING_CAP];
	uint16_t tap_cat[TAP_RING_CAP];
	uint8_t *oaf_blob;
};

static void pause_poll(void)
{
	struct timespec delay = { .tv_nsec = 10000000 };
	while (nanosleep(&delay, &delay) && errno == EINTR)
		;
}

static int transfer(int fd, void *buffer, size_t length, off_t offset, bool writing)
{
	unsigned char *bytes = buffer;
	size_t done = 0;
	while (done < length) {
		ssize_t count = writing ? pwrite(fd, bytes + done, length - done, offset + done) :
			pread(fd, bytes + done, length - done, offset + done);
		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0) {
			if (!count)
				errno = EIO;
			return -1;
		}
		done += (size_t)count;
	}
	return 0;
}

static int write_text(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t count;
	if (fd < 0)
		return -1;
	do {
		count = write(fd, text, strlen(text));
	} while (count < 0 && errno == EINTR);
	if (count >= 0 && (size_t)count != strlen(text)) {
		errno = EIO;
		count = -1;
	}
	int saved = errno;
	if (close(fd) && count >= 0)
		return -1;
	errno = saved;
	return count < 0 ? -1 : 0;
}

static int read_aux(struct aux_core cores[3])
{
	char *line = NULL;
	size_t capacity = 0;
	FILE *file = fopen(AUX "status", "r");
	memset(cores, 0, 3 * sizeof(*cores));
	if (!file)
		return -1;
	while (getline(&line, &capacity, file) >= 0) {
		unsigned int core;
		if (sscanf(line, "core=%u enabled=", &core) != 1 || core < 4 || core > 6)
			continue;
		struct aux_core *entry = &cores[core - 4];
		char *state = strstr(line, " state="), *cmd = strstr(line, " cmd=");
		char *cause = strstr(line, " fault_mcause="), *epc = strstr(line, " fault_mepc=");
		char *tval = strstr(line, " fault_mtval=");
		if (state && cmd && cause && epc && tval &&
		    sscanf(state, " state=%x", &entry->state) == 1 &&
		    sscanf(cmd, " cmd=%x", &entry->cmd) == 1 &&
		    sscanf(cause, " fault_mcause=%x", &entry->fault_mcause) == 1 &&
		    sscanf(epc, " fault_mepc=%x", &entry->fault_mepc) == 1 &&
		    sscanf(tval, " fault_mtval=%x", &entry->fault_mtval) == 1)
			entry->found = true;
	}
	int failed = ferror(file);
	free(line);
	fclose(file);
	if (failed || !cores[0].found || !cores[1].found || !cores[2].found) {
		errno = EIO;
		return -1;
	}
	return 0;
}

static int ensure_debugfs(void)
{
	if (!access(AUX "ctrl", F_OK))
		return 0;
	if (mount("debugfs", DEBUGFS_ROOT, "debugfs", 0, NULL) && errno != EBUSY)
		return -1;
	return access(AUX "ctrl", F_OK);
}

static int wait_ppe(void)
{
	for (unsigned int poll = 0; poll <= 500; poll++) {
		FILE *file = fopen(PPE_CONFIG, "r");
		if (file) {
			char line[128];
			bool ready = false;
			while (fgets(line, sizeof(line), file)) {
				if (!strcmp(line, "ppe_initialized: 1\n")) {
					ready = true;
					break;
				}
			}
			int saved = ferror(file) ? EIO : 0;
			fclose(file);
			if (saved) {
				errno = saved;
				return -1;
			}
			if (ready) return 0;
		} else if (errno != ENOENT) {
			return -1;
		}
		if (poll < 500) pause_poll();
	}
	fprintf(stderr, "PPE did not initialize\n");
	errno = ETIMEDOUT;
	return -1;
}

static void set_flow_acct(int enabled)
{
	if (write_text(ACCT "enable", enabled ? "1\n" : "0\n") && errno != ENOENT)
		fprintf(stderr, "warning: flow accounting %s failed: %s\n",
			enabled ? "enable" : "disable", strerror(errno));
}

static int stop_audit(void)
{
	struct aux_core cores[3];
	int failed = 0, saved = 0;
	if (access(AUX "ctrl", F_OK) && errno == ENOENT && access(DPI, F_OK))
		return 0;
	if (write_text(DPI, "0\n"))
		return -1;
	set_flow_acct(0);
	/* Core 6 is permanently reserved for the independent TUN3 tunnel
	 * offload and is never stopped by the traffic auditor.
	 */
	for (int core = 5; core >= 4; core--) {
		char command[32];
		snprintf(command, sizeof(command), "stop %d\n", core);
		if (write_text(AUX "ctrl", command)) {
			failed = -1;
			saved = errno;
		}
	}
	for (unsigned int poll = 0; poll <= 100; poll++) {
		if (read_aux(cores))
			return -1;
		bool stopped = true;
		for (unsigned int index = 0; index < 2; index++)
			if (cores[index].state == 2 || cores[index].cmd)
				stopped = false;
		if (stopped) {
			if (failed)
				errno = saved;
			return failed;
		}
		if (poll < 100)
			pause_poll();
	}
	errno = ETIMEDOUT;
	return -1;
}

static int wait_core(int fd, unsigned int core)
{
	struct npu_audit_hdr header;
	struct npu_audit_core6_hdr core6;
	uint32_t previous = 0;
	bool previous_valid = false;
	for (unsigned int poll = 0; poll <= 50; poll++) {
		if (transfer(fd, &header, sizeof(header), 0, false) ||
		    transfer(fd, &core6, sizeof(core6), NPU_AUDIT_OFF_CORE6_HDR, false))
			return -1;
		uint32_t state = core == 4 ? header.core4_state :
			core == 5 ? header.core5_state : core6.core6_state;
		uint32_t error = core == 4 ? header.core4_error :
			core == 5 ? header.core5_error : core6.core6_error;
		uint32_t heartbeat = core == 4 ? header.core4_heartbeat :
				     core == 5 ? header.core5_heartbeat : core6.core6_heartbeat;
		bool valid = header.magic == NPU_AUDIT_MAGIC &&
			     header.version == NPU_AUDIT_ABI_VERSION &&
			     state == NPU_AUDIT_STATE_RUNNING && !error;
		/* The header lives in NPU DRAM and survives a warm reboot. A stale
		 * RUNNING state must not count: the core is only up once its
		 * heartbeat advances between two polls. */
		if (valid && previous_valid && heartbeat != previous)
			return 0;
		previous_valid = valid;
		previous = heartbeat;
		if (poll < 50)
			pause_poll();
	}
	errno = ETIMEDOUT;
	return -1;
}

static int number(const char *text, uint32_t minimum, uint32_t maximum, uint32_t *value)
{
	char *end;
	errno = 0;
	unsigned long parsed = strtoul(text, &end, 10);
	if (errno || !*text || *end || *text == '-' || parsed < minimum || parsed > maximum) {
		errno = EINVAL;
		return -1;
	}
	*value = (uint32_t)parsed;
	return 0;
}

static int parse_rules(const char *path, struct npu_audit_rule rules[64], uint32_t *count)
{
	FILE *file = fopen(path, "r");
	char *line = NULL;
	size_t capacity = 0;
	unsigned int line_number = 0;
	int result = -1;
	*count = 0;
	memset(rules, 0, 64 * sizeof(*rules));
	if (!file)
		return -1;
	while (getline(&line, &capacity, file) >= 0) {
		line_number++;
		char *comment = strchr(line, '#');
		if (comment)
			*comment = 0;
		char *context, *type = strtok_r(line, " \t\r\n", &context);
		if (!type)
			continue;
		char *severity = strtok_r(NULL, " \t\r\n", &context);
		char *value = strtok_r(NULL, " \t\r\n", &context);
		if (!severity || !value || strtok_r(NULL, " \t\r\n", &context) || *count == 64)
			goto invalid;
		struct npu_audit_rule *rule = &rules[*count];
		rule->enabled = 1;
		if (!strcmp(severity, "low"))
			rule->severity = 1;
		else if (!strcmp(severity, "med"))
			rule->severity = 2;
		else if (!strcmp(severity, "high"))
			rule->severity = 3;
		else if (number(severity, 1, 3, &rule->severity))
			goto invalid;
		if (!strcmp(type, "suffix") || !strcmp(type, "exact")) {
			rule->type = !strcmp(type, "suffix") ? NPU_AUDIT_RULE_DOMAIN_SUFFIX : NPU_AUDIT_RULE_DOMAIN_EXACT;
			if (rule->type == NPU_AUDIT_RULE_DOMAIN_SUFFIX) {
				if (!strncmp(value, "*.", 2))
					value += 2;
				else if (*value == '.')
					value++;
			}
			size_t length = strlen(value);
			if (!length || length >= sizeof(rule->domain))
				goto invalid;
			for (size_t index = 0; index < length; index++) {
				unsigned char character = (unsigned char)value[index];
				if (character < 33 || character > 126)
					goto invalid;
				rule->domain[index] = (char)tolower(character);
			}
		} else if (!strcmp(type, "ip")) {
			struct in_addr address;
			uint32_t prefix = 32;
			char *slash = strchr(value, '/');
			if (slash) {
				*slash++ = 0;
				if (number(slash, 0, 32, &prefix))
					goto invalid;
			}
			if (inet_pton(AF_INET, value, &address) != 1)
				goto invalid;
			rule->type = NPU_AUDIT_RULE_DST_IP;
			rule->mask = prefix ? UINT32_MAX << (32 - prefix) : 0;
			rule->ip = ntohl(address.s_addr) & rule->mask;
		} else if (!strcmp(type, "port")) {
			rule->type = NPU_AUDIT_RULE_DST_PORT;
			if (number(value, 1, 65535, &rule->port))
				goto invalid;
		} else {
			goto invalid;
		}
		(*count)++;
	}
	if (ferror(file))
		goto done;
	result = 0;
	goto done;
invalid:
	fprintf(stderr, "%s:%u: invalid rule (maximum 64 rules)\n", path, line_number);
	errno = EINVAL;
done:
	free(line);
	int saved = errno;
	fclose(file);
	errno = saved;
	return result;
}

static int publish_rules(int fd, struct npu_audit_rule rules[64], uint32_t count)
{
	struct npu_audit_hdr header;
	uint32_t generation, control[2];
	if (transfer(fd, &header, sizeof(header), 0, false))
		return -1;
	if (header.magic != NPU_AUDIT_MAGIC || header.version != NPU_AUDIT_ABI_VERSION) {
		errno = EPROTO;
		return -1;
	}
	if (transfer(fd, &generation, 4, NPU_AUDIT_OFF_CORE6_HDR + 16, false))
		return -1;
	control[0] = (generation & 1) ? generation : generation + 1;
	control[1] = 0;
	if (transfer(fd, control, sizeof(control), NPU_AUDIT_OFF_CORE6_HDR + 16, true) ||
	    transfer(fd, rules, 64 * sizeof(*rules), NPU_AUDIT_OFF_RULES, true) ||
	    transfer(fd, &count, 4, NPU_AUDIT_OFF_CORE6_HDR + 20, true))
		return -1;
	generation = control[0] + 1;
	return transfer(fd, &generation, 4, NPU_AUDIT_OFF_CORE6_HDR + 16, true);
}

static int load_rules(const char *path)
{
	struct npu_audit_rule rules[64];
	uint32_t count;
	if (parse_rules(path, rules, &count))
		return -1;
	int fd = open(AUX "shm", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -1;
	int result = publish_rules(fd, rules, count), saved = errno;
	close(fd);
	errno = saved;
	return result;
}

static int publish_oaf(int fd, struct npu_oaf_db_hdr *db)
{
	struct npu_audit_hdr header;
	uint32_t gen;
	const size_t offset = offsetof(struct npu_oaf_db_hdr, gen);
	const size_t tail = offset + sizeof(gen);
	if (transfer(fd, &header, sizeof(header), NPU_AUDIT_OFF_HDR, false)) return -1;
	if (header.magic != NPU_AUDIT_MAGIC || header.version != NPU_AUDIT_ABI_VERSION) {
		errno = EPROTO;
		return -1;
	}
	if (transfer(fd, &gen, sizeof(gen), NPU_AUDIT_OFF_OAF_DB + offset, false)) return -1;
	gen |= 1U;
	if (transfer(fd, &gen, sizeof(gen), NPU_AUDIT_OFF_OAF_DB + offset, true) ||
	    transfer(fd, db, offset, NPU_AUDIT_OFF_OAF_DB, true) ||
	    transfer(fd, (char *)db + tail, db->total_bytes - tail, NPU_AUDIT_OFF_OAF_DB + tail, true))
		return -1;
	db->gen = gen == UINT32_MAX ? 2 : gen + 1U;
	return transfer(fd, &db->gen, sizeof(db->gen), NPU_AUDIT_OFF_OAF_DB + offset, true);
}

static int load_oaf(const char *db_path, const char *cfg_path)
{
	struct npu_oaf_db_hdr *db = oaf_import(db_path, cfg_path);
	if (!db) return -1;
	int fd = open(AUX "shm", O_RDWR | O_CLOEXEC);
	int result = fd < 0 ? -1 : publish_oaf(fd, db);
	int saved = errno;
	if (fd >= 0) close(fd);
	if (!result)
		printf("{\"ok\":true,\"has_db\":%s,\"has_cfg\":%s,\"cats\":%u,\"apps\":%u,\"rules\":%u,\"bytes\":%u,\"gen\":%u}\n",
		       db->source_flags & NPU_OAF_SOURCE_DB ? "true" : "false",
		       db->source_flags & NPU_OAF_SOURCE_CFG ? "true" : "false", db->cat_count,
		       db->app_count, db->rule_count, db->total_bytes, db->gen);
	free(db);
	errno = saved;
	return result;
}

static int start_audit(const char *firmware, uint32_t mode, uint32_t port_scan,
		       uint32_t fanout, uint32_t flood, uint32_t samples, const char *rule_file,
		       const char *db_path, const char *cfg_path)
{
	struct stat info;
	struct npu_audit_rule rules[64];
	uint32_t rule_count = 0;
	bool have_rules = rule_file != NULL;
	int input = -1, output = -1, shm = -1, result = -1;
	if (have_rules && parse_rules(rule_file, rules, &rule_count)) {
		if (errno != ENOENT)
			return -1;
		have_rules = false;
	}
	struct npu_oaf_db_hdr *db = oaf_import(db_path, cfg_path);
	if (!db) return -1;
	input = open(firmware, O_RDONLY | O_CLOEXEC);
	if (input < 0) goto done;
	if (fstat(input, &info))
		goto done;
	if (!S_ISREG(info.st_mode) || info.st_size <= 0 || info.st_size > 0x100000) {
		errno = EINVAL;
		goto done;
	}
	if (ensure_debugfs() || wait_ppe() || stop_audit())
		goto done;
	output = open(AUX "payload", O_WRONLY | O_CLOEXEC);
	if (output < 0)
		goto cleanup;
	unsigned char buffer[4096];
	off_t total = 0;
	while (total < info.st_size) {
		size_t length = info.st_size - total > (off_t)sizeof(buffer) ? sizeof(buffer) : (size_t)(info.st_size - total);
		if (transfer(input, buffer, length, total, false) || transfer(output, buffer, length, total, true))
			goto cleanup;
		total += length;
	}
	if (close(output)) {
		output = -1;
		goto cleanup;
	}
	output = -1;
	shm = open(AUX "shm", O_RDWR | O_CLOEXEC);
	if (shm < 0 || write_text(AUX "ctrl", "run 5 84420000 1\n") || wait_core(shm, 5))
		goto cleanup;
	uint32_t thresholds[4] = { samples, port_scan, fanout, flood };
	if (transfer(shm, thresholds, sizeof(thresholds), offsetof(struct npu_audit_hdr, max_sample_pkts), true))
		goto cleanup;
	char command[64];
	snprintf(command, sizeof(command), "run 4 84420000 %x\n", (port_scan & 255) | ((fanout & 255) << 8));
	if (write_text(AUX "ctrl", command) || wait_core(shm, 4) ||
	    wait_core(shm, 6) ||
	    (have_rules && publish_rules(shm, rules, rule_count)) || publish_oaf(shm, db))
		goto cleanup;
	snprintf(command, sizeof(command), "%u\n", mode);
	if (write_text(DPI, command))
		goto cleanup;
	set_flow_acct(1);
	result = 0;
	goto done;
cleanup: {
	int saved = errno;
	if (stop_audit())
		perror("auditor cleanup");
	errno = saved;
}
done: {
	int saved = errno;
	free(db);
	if (input >= 0)
		close(input);
	if (output >= 0)
		close(output);
	if (shm >= 0)
		close(shm);
	errno = saved;
	return result;
}
}

static size_t utf8_width(const unsigned char *text, size_t length)
{
	unsigned int lead = text[0];
	size_t width = lead < 0xc2 || lead > 0xf4 ? 0 : lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
	if (!width || width > length) return 0;
	for (size_t index = 1; index < width; index++)
		if ((text[index] & 0xc0) != 0x80) return 0;
	if ((lead == 0xe0 && text[1] < 0xa0) || (lead == 0xed && text[1] > 0x9f) ||
	    (lead == 0xf0 && text[1] < 0x90) || (lead == 0xf4 && text[1] > 0x8f)) return 0;
	return width;
}

static void json_text(const char *text, size_t length, bool utf8)
{
	putchar('"');
	for (size_t index = 0; index < length && text[index]; index++) {
		unsigned char character = (unsigned char)text[index];
		size_t width = utf8 && character >= 128 ? utf8_width((const unsigned char *)text + index, length - index) : 0;
		if (width) {
			fwrite(text + index, 1, width, stdout);
			index += width - 1;
			continue;
		}
		if (character == '"' || character == '\\')
			printf("\\%c", character);
		else if (character < 32 || character >= 127)
			printf("\\u%04x", character);
		else
			putchar(character);
	}
	putchar('"');
}

static void json_string(const char *text, size_t length)
{
	json_text(text, length, false);
}

static void json_ip(const uint32_t *words, unsigned int version)
{
	uint32_t network[4];
	char text[INET6_ADDRSTRLEN];
	for (unsigned int index = 0; index < 4; index++)
		network[index] = htonl(version == 6 ? words[index] : words[0]);
	if (!inet_ntop(version == 6 ? AF_INET6 : AF_INET, network, text, sizeof(text)))
		strcpy(text, "0.0.0.0");
	json_string(text, sizeof(text));
}

static void json_v4(uint32_t address)
{
	uint32_t words[4] = { address, 0, 0, 0 };
	json_ip(words, 4);
}

static const char *l7_name(uint32_t type)
{
	static const char *const names[] = { "NONE", "TLS_SNI", "HTTP_HOST", "DNS_QUERY", "QUIC_INIT", "SAMPLE", "QUIC_SNI", "TLS_NO_SNI", "TLS_CERT" };
	return type < sizeof(names) / sizeof(names[0]) ? names[type] : "UNKNOWN";
}

struct event_flow_key {
	uint32_t ip_a[4];
	uint32_t ip_b[4];
	uint16_t port_a;
	uint16_t port_b;
	uint8_t ip_ver;
	uint8_t proto;
};

static uint32_t event_flow_canonical(const struct npu_audit_l7_event *ev, struct event_flow_key *key)
{
	memset(key, 0, sizeof(*key));
	key->ip_ver = ev->ip_ver;
	key->proto = ev->proto_l4;
	uint32_t words = ev->ip_ver == 6 ? 4U : 1U;
	int cmp = 0;
	for (uint32_t i = 0; i < words; i++) {
		if (ev->src_ip[i] != ev->dst_ip[i]) {
			cmp = ev->src_ip[i] < ev->dst_ip[i] ? -1 : 1;
			break;
		}
	}
	if (!cmp && ev->src_port != ev->dst_port)
		cmp = ev->src_port < ev->dst_port ? -1 : 1;
	bool swap = cmp > 0;
	for (uint32_t i = 0; i < words; i++) {
		key->ip_a[i] = swap ? ev->dst_ip[i] : ev->src_ip[i];
		key->ip_b[i] = swap ? ev->src_ip[i] : ev->dst_ip[i];
	}
	key->port_a = swap ? ev->dst_port : ev->src_port;
	key->port_b = swap ? ev->src_port : ev->dst_port;

	uint32_t h = 2166136261U ^ key->ip_ver ^ ((uint32_t)key->proto << 8);
	for (uint32_t i = 0; i < words; i++) {
		h = (h ^ key->ip_a[i]) * 16777619U;
		h = (h ^ key->ip_b[i]) * 16777619U;
	}
	h = (h ^ key->port_a) * 16777619U;
	h = (h ^ key->port_b) * 16777619U;
	return h;
}

static bool event_is_ignored_src(const struct npu_audit_l7_event *ev)
{
	if (ev->ip_ver == 4U) {
		uint32_t ip = ev->src_ip[0];
		return ip == 0U || (ip >> 24) == 127U;
	}
	if (ev->ip_ver == 6U) {
		if (!ev->src_ip[0] && !ev->src_ip[1] && !ev->src_ip[2] &&
		    (ev->src_ip[3] == 0U || ev->src_ip[3] == 1U))
			return true;
		if ((ev->src_ip[0] & 0xffc00000U) == 0xfe800000U)
			return true;
		if ((ev->src_ip[0] & 0xff000000U) == 0xff000000U)
			return true;
	}
	return false;
}

static bool event_has_l7_identity(uint32_t l7_type)
{
	return l7_type != NPU_AUDIT_L7_NONE &&
	       l7_type != NPU_AUDIT_L7_SAMPLE &&
	       l7_type != NPU_AUDIT_L7_QUIC_INIT;
}

static bool flow_ht_probe(uint16_t ht[1024], const struct npu_audit_l7_event *events,
			  const struct event_flow_key *key, uint32_t hash, bool insert, uint16_t slot)
{
	struct event_flow_key other;
	for (uint32_t step = 0; step < 1024U; step++) {
		uint32_t idx = (hash + step) & 1023U;
		if (ht[idx] == 0xffffU) {
			if (insert)
				ht[idx] = slot;
			return false;
		}
		event_flow_canonical(&events[ht[idx]], &other);
		if (!memcmp(key, &other, sizeof(*key)))
			return true;
	}
	return false;
}

static const char *alert_name(uint32_t type)
{
	static const char *const names[] = { "UNKNOWN", "PORT_SCAN", "HIGH_FANOUT", "FLOW_FLOOD" };
	return type < sizeof(names) / sizeof(names[0]) ? names[type] : "UNKNOWN";
}

static int read_oaf_snapshot(int fd, struct snapshot *snapshot)
{
	struct npu_oaf_db_hdr *db = &snapshot->db;
	const off_t gen_off = NPU_AUDIT_OFF_OAF_DB + offsetof(struct npu_oaf_db_hdr, gen);
	const off_t seq_off = NPU_AUDIT_OFF_OAF_TELEM + offsetof(struct npu_audit_oaf_telem, seq);
	for (unsigned int attempt = 0; attempt < 8; attempt++) {
		uint32_t seq, seq_after, gen, gen_after;
		if (transfer(fd, &gen, sizeof(gen), gen_off, false)) return -1;
		if (gen & 1U) continue;
		if (transfer(fd, db, sizeof(*db), NPU_AUDIT_OFF_OAF_DB, false)) return -1;
		if (db->gen != gen) continue;
		bool valid = npu_oaf_layout_valid(db);
		if (valid &&
		    ((db->cat_count && transfer(fd, snapshot->cats, db->cat_count * sizeof(snapshot->cats[0]), NPU_AUDIT_OFF_OAF_DB + db->cats_off, false)) ||
		     (db->app_count && transfer(fd, snapshot->apps, db->app_count * sizeof(snapshot->apps[0]), NPU_AUDIT_OFF_OAF_DB + db->apps_off, false))))
			return -1;
		if (valid && snapshot->have_tap && db->total_bytes >= sizeof(*db) &&
		    db->total_bytes <= NPU_AUDIT_OAF_DB_MAX) {
			free(snapshot->oaf_blob);
			snapshot->oaf_blob = malloc(db->total_bytes);
			if (snapshot->oaf_blob &&
			    transfer(fd, snapshot->oaf_blob, db->total_bytes, NPU_AUDIT_OFF_OAF_DB, false)) {
				free(snapshot->oaf_blob);
				snapshot->oaf_blob = NULL;
			}
		}
		if (transfer(fd, &gen_after, sizeof(gen_after), gen_off, false)) return -1;
		if (gen != gen_after) continue;
		snapshot->loaded = valid;
		for (unsigned int read = 0; read < 8; read++) {
			if (transfer(fd, &seq, sizeof(seq), seq_off, false)) return -1;
			if (seq & 1U) continue;
			if (transfer(fd, &snapshot->telem, sizeof(snapshot->telem), NPU_AUDIT_OFF_OAF_TELEM, false) ||
			    transfer(fd, snapshot->classes, sizeof(snapshot->classes), NPU_AUDIT_OFF_EVENT_CLASS, false) ||
			    transfer(fd, &seq_after, sizeof(seq_after), seq_off, false) ||
			    transfer(fd, &gen_after, sizeof(gen_after), gen_off, false)) return -1;
			if (gen != gen_after) break;
			if (seq != seq_after || seq != snapshot->telem.seq) continue;
			snapshot->have_telem = snapshot->telem.active_oaf_gen == gen;
			return 0;
		}
		if (gen == gen_after) return 0;
		snapshot->loaded = false;
	}
	return 0;
}

static void read_client_mib(struct snapshot *snapshot)
{
	snapshot->hw_mib_active = false;
	snapshot->hw_mib_count = 0;
	FILE *file = fopen(CLIENT_MIB, "r");
	if (!file)
		return;
	char line[256];
	while (fgets(line, sizeof(line), file)) {
		if (line[0] == '#') {
			unsigned int active = 0;
			const char *p = strstr(line, "active=");
			if (p && sscanf(p, "active=%u", &active) == 1)
				snapshot->hw_mib_active = active != 0;
			continue;
		}
		unsigned int slot = 0;
		char ip_str[32];
		unsigned long long ul_b = 0, ul_p = 0, dl_b = 0, dl_p = 0;
		if (sscanf(line, "%u %31s %llu %llu %llu %llu",
			   &slot, ip_str, &ul_b, &ul_p, &dl_b, &dl_p) != 6)
			continue;
		struct in_addr in;
		if (inet_pton(AF_INET, ip_str, &in) != 1)
			continue;
		if (snapshot->hw_mib_count >= NPU_CLIENT_MIB_MAX)
			break;
		struct hw_client_mib *m = &snapshot->hw_mibs[snapshot->hw_mib_count++];
		m->ip_hbo = ntohl(in.s_addr);
		m->ul_bytes = (uint64_t)ul_b;
		m->ul_pkts = (uint64_t)ul_p;
		m->dl_bytes = (uint64_t)dl_b;
		m->dl_pkts = (uint64_t)dl_p;
	}
	fclose(file);
}

static void read_tap_ring(struct snapshot *snapshot, bool full)
{
	snapshot->have_tap = false;
	memset(&snapshot->tap_hdr, 0, sizeof(snapshot->tap_hdr));
	int fd = open(TAP_RING_PATH, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return;
	struct tap_ring_hdr hdr;
	if (pread(fd, &hdr, sizeof(hdr), 0) != (ssize_t)sizeof(hdr) ||
	    hdr.magic != TAP_RING_MAGIC || hdr.capacity != TAP_RING_CAP) {
		close(fd);
		return;
	}
	snapshot->tap_hdr = hdr;
	snapshot->have_tap = true;
	if (full && hdr.write_idx) {
		uint32_t count = hdr.write_idx < TAP_RING_CAP ? hdr.write_idx : TAP_RING_CAP;
		for (uint32_t i = 0; i < count; i++) {
			uint32_t expected = hdr.write_idx - i;
			uint32_t idx = (expected - 1U) % TAP_RING_CAP;
			off_t pos = (off_t)(sizeof(hdr) + idx * sizeof(struct tap_ring_slot));
			struct tap_ring_slot *sl = &snapshot->tap_slots[idx];
			if (pread(fd, sl, sizeof(*sl), pos) != (ssize_t)sizeof(*sl) ||
			    sl->seq != expected)
				sl->seq = 0;
		}
	}
	close(fd);
}

static void tap_merge_oaf(struct snapshot *snapshot)
{
	if (!snapshot->have_tap)
		return;
	uint32_t count = snapshot->tap_hdr.write_idx < TAP_RING_CAP ?
			 snapshot->tap_hdr.write_idx : TAP_RING_CAP;
	struct npu_audit_oaf_telem *telem = &snapshot->telem;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t expected = snapshot->tap_hdr.write_idx - i;
		uint32_t idx = (expected - 1U) % TAP_RING_CAP;
		const struct tap_ring_slot *sl = &snapshot->tap_slots[idx];
		uint16_t app = NPU_OAF_UNCLASSIFIED, cat = NPU_OAF_UNCLASSIFIED;
		snapshot->tap_app[idx] = NPU_OAF_UNCLASSIFIED;
		snapshot->tap_cat[idx] = NPU_OAF_UNCLASSIFIED;
		if (sl->seq != expected || event_is_ignored_src(&sl->ev))
			continue;
		if (snapshot->loaded && snapshot->oaf_blob) {
			const struct npu_audit_http_target *req = NULL;
			if (sl->ev.l7_type == NPU_AUDIT_L7_HTTP_HOST &&
			    sl->target.len && sl->target.len <= sizeof(sl->target.text))
				req = &sl->target;
			app = tap_oaf_classify(&snapshot->db, snapshot->oaf_blob, &sl->ev, req);
			if (app != NPU_OAF_UNCLASSIFIED && app < snapshot->db.app_count) {
				cat = snapshot->apps[app].cat_idx;
				if (cat >= snapshot->db.cat_count)
					app = cat = NPU_OAF_UNCLASSIFIED;
			} else {
				app = NPU_OAF_UNCLASSIFIED;
			}
		}
		snapshot->tap_app[idx] = app;
		snapshot->tap_cat[idx] = cat;
		if (!snapshot->loaded)
			continue;
		snapshot->have_telem = true;
		if (app == NPU_OAF_UNCLASSIFIED) {
			telem->unclassified_events++;
			continue;
		}
		telem->classified_events++;
		if (cat < NPU_OAF_MAX_CATS) {
			uint32_t prev = telem->cat_bytes_lo[cat];
			telem->cat_hits[cat]++;
			telem->cat_bytes_lo[cat] += sl->ev.pkt_len;
			if (telem->cat_bytes_lo[cat] < prev)
				telem->cat_bytes_hi[cat]++;
		}
		uint32_t free_top = NPU_OAF_TOP_CAP, worst = 0;
		bool matched = false;
		for (uint32_t t = 0; t < NPU_OAF_TOP_CAP; t++) {
			if (telem->top_apps[t].hits && telem->top_apps[t].app_idx == app) {
				uint32_t prev = telem->top_apps[t].bytes_lo;
				telem->top_apps[t].hits++;
				telem->top_apps[t].bytes_lo += sl->ev.pkt_len;
				if (telem->top_apps[t].bytes_lo < prev)
					telem->top_apps[t].bytes_hi++;
				matched = true;
				break;
			}
			if (!telem->top_apps[t].hits && free_top == NPU_OAF_TOP_CAP)
				free_top = t;
			else if (telem->top_apps[t].hits &&
				 telem->top_apps[t].hits < telem->top_apps[worst].hits)
				worst = t;
		}
		if (!matched) {
			uint32_t dst = free_top < NPU_OAF_TOP_CAP ? free_top : worst;
			telem->top_apps[dst].app_idx = app;
			telem->top_apps[dst].cat_idx = cat;
			telem->top_apps[dst].hits = 1U;
			telem->top_apps[dst].bytes_lo = sl->ev.pkt_len;
			telem->top_apps[dst].bytes_hi = 0U;
		}
		if (sl->ev.ip_ver == 4U) {
			bool edge_ok = false;
			for (uint32_t e = 0; e < telem->edge_count && e < NPU_OAF_EDGE_CAP; e++) {
				if (telem->sankey_edges[e].client_ip == sl->ev.src_ip[0] &&
				    telem->sankey_edges[e].app_idx == app) {
					telem->sankey_edges[e].hits++;
					telem->sankey_edges[e].bytes_lo += sl->ev.pkt_len;
					edge_ok = true;
					break;
				}
			}
			if (!edge_ok && telem->edge_count < NPU_OAF_EDGE_CAP) {
				uint32_t e = telem->edge_count++;
				telem->sankey_edges[e].client_ip = sl->ev.src_ip[0];
				telem->sankey_edges[e].app_idx = app;
				telem->sankey_edges[e].cat_idx = cat;
				telem->sankey_edges[e].hits = 1U;
				telem->sankey_edges[e].bytes_lo = sl->ev.pkt_len;
			}
		}
	}
}

static int read_snapshot(struct snapshot *snapshot, bool full)
{
	read_tap_ring(snapshot, full);
	int fd = open(AUX "shm", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	int result = transfer(fd, snapshot->data, full ? 0x18000 : 0x140, 0, false);
	if (!result)
		result = transfer(fd, snapshot->data + NPU_AUDIT_OFF_CORE6_HDR,
			full ? SNAP_END - NPU_AUDIT_OFF_CORE6_HDR : 64, NPU_AUDIT_OFF_CORE6_HDR, false);
	if (!result)
		result = transfer(fd, snapshot->traffic, sizeof(snapshot->traffic), NPU_AUDIT_OFF_CLIENT_TRAFFIC, false);
	if (!result && full) {
		result = transfer(fd, snapshot->ports, sizeof(snapshot->ports), NPU_AUDIT_OFF_CLIENT_PORTS, false);
		snapshot->have_ports = !result;
	}
	const struct npu_audit_hdr *header = (const void *)snapshot->data;
	if (!result && full && header->magic == NPU_AUDIT_MAGIC && header->version == NPU_AUDIT_ABI_VERSION)
		result = read_oaf_snapshot(fd, snapshot);
	if (!result)
		result = transfer(fd, &snapshot->prebind, sizeof(snapshot->prebind), NPU_AUDIT_OFF_PREBIND_RING, false);
	if (!result)
		result = transfer(fd, &snapshot->sqm_cfg, sizeof(snapshot->sqm_cfg), NPU_AUDIT_OFF_SQM_CFG, false);
	if (!result)
		result = transfer(fd, &snapshot->sqm_stats, sizeof(snapshot->sqm_stats), NPU_AUDIT_OFF_SQM_STATS, false);
	if (!result)
		result = transfer(fd, &snapshot->sqm_clients, sizeof(snapshot->sqm_clients), NPU_AUDIT_OFF_SQM_CLIENTS, false);
	int saved = errno;
	close(fd);
	errno = saved;
	if (result || read_aux(snapshot->aux))
		return -1;
	FILE *file = fopen(DPI, "r");
	if (!file)
		return -1;
	result = fscanf(file, "%d", &snapshot->dpi_mode) == 1 ? 0 : -1;
	fclose(file);
	if (result) {
		errno = EIO;
		return result;
	}
	read_client_mib(snapshot);
	if (full)
		tap_merge_oaf(snapshot);
	return 0;
}

#define REGION(snapshot, type, offset) ((const struct type *)((snapshot)->data + (offset)))
#define FIELD(object, field) printf("\"" #field "\":%" PRIu32 ",", (object)->field)

static bool is_running(const struct snapshot *snapshot)
{
	const struct npu_audit_hdr *header = REGION(snapshot, npu_audit_hdr, 0);
	const struct npu_audit_core6_hdr *core6 = REGION(snapshot, npu_audit_core6_hdr, NPU_AUDIT_OFF_CORE6_HDR);
	return header->magic == NPU_AUDIT_MAGIC && header->version == NPU_AUDIT_ABI_VERSION &&
		header->core4_state == 2 && header->core5_state == 2 && core6->core6_state == 2 &&
		!header->core4_error && !header->core5_error && !core6->core6_error &&
		!snapshot->aux[0].fault_mcause && !snapshot->aux[1].fault_mcause && !snapshot->aux[2].fault_mcause;
}

static const struct npu_oaf_app *find_app(const struct snapshot *snapshot, uint16_t index)
{
	return snapshot->loaded && index < snapshot->db.app_count ? &snapshot->apps[index] : NULL;
}

static const struct npu_oaf_cat *find_cat(const struct snapshot *snapshot, const struct npu_oaf_app *app)
{
	return app && app->cat_idx < snapshot->db.cat_count ? &snapshot->cats[app->cat_idx] : NULL;
}

static void print_identity(const struct snapshot *snapshot, uint16_t index)
{
	const struct npu_oaf_app *app = find_app(snapshot, index);
	const struct npu_oaf_cat *cat = find_cat(snapshot, app);
	printf("\"app_id\":%u,\"app_name\":", app ? app->app_id : 0);
	json_text(app ? app->name : "", app ? sizeof(app->name) : 0, true);
	printf(",\"cat_id\":%u,\"cat_name\":", cat ? cat->cat_id : 0);
	json_text(cat ? cat->name : "", cat ? sizeof(cat->name) : 0, true);
}

static uint64_t byte_total(uint32_t lo, uint32_t hi)
{
	return ((uint64_t)hi << 32) | lo;
}

static int compare_apps(const void *left, const void *right)
{
	const struct npu_oaf_top_app *first = left, *second = right;
	if (first->hits != second->hits) return first->hits < second->hits ? 1 : -1;
	return (int)first->app_idx - (int)second->app_idx;
}

static void print_oaf(const struct snapshot *snapshot)
{
	const struct npu_oaf_db_hdr empty = {0};
	const struct npu_oaf_db_hdr *db = snapshot->loaded ? &snapshot->db : &empty;
	const struct npu_audit_oaf_telem *telem = &snapshot->telem;
	bool ready = snapshot->have_telem;
	printf(",\"oaf\":{\"loaded\":%s,\"has_db\":%s,\"has_cfg\":%s,\"gen\":%u,\"cats\":%u,\"apps\":%u,\"rules\":%u,\"bytes\":%u,"
	       "\"classified_events\":%u,\"unclassified_events\":%u},\"categories\":[",
	       db->rule_count ? "true" : "false", db->source_flags & NPU_OAF_SOURCE_DB ? "true" : "false",
	       db->source_flags & NPU_OAF_SOURCE_CFG ? "true" : "false", db->gen, db->cat_count, db->app_count,
	       db->rule_count, db->total_bytes, ready ? telem->classified_events : 0, ready ? telem->unclassified_events : 0);
	for (uint32_t index = 0; index < db->cat_count; index++) {
		const struct npu_oaf_cat *cat = &snapshot->cats[index];
		printf("%s{\"cat_idx\":%u,\"cat_id\":%u,\"name\":", index ? "," : "", index, cat->cat_id);
		json_text(cat->name, sizeof(cat->name), true);
		printf(",\"hits\":%u,\"bytes\":%" PRIu64 "}", ready ? telem->cat_hits[index] : 0,
		       ready ? byte_total(telem->cat_bytes_lo[index], telem->cat_bytes_hi[index]) : 0);
	}
	printf("],\"top_apps\":[");
	bool comma = false;
	if (ready) {
		struct npu_oaf_top_app top[NPU_OAF_TOP_CAP];
		memcpy(top, telem->top_apps, sizeof(top));
		qsort(top, NPU_OAF_TOP_CAP, sizeof(top[0]), compare_apps);
		for (uint32_t index = 0; index < NPU_OAF_TOP_CAP && top[index].hits; index++) {
			const struct npu_oaf_app *app = find_app(snapshot, top[index].app_idx);
			const struct npu_oaf_cat *cat = find_cat(snapshot, app);
			if (!cat || app->cat_idx != top[index].cat_idx) continue;
			printf("%s{\"app_idx\":%u,\"app_id\":%u,\"name\":", comma ? "," : "", top[index].app_idx, app->app_id);
			json_text(app->name, sizeof(app->name), true);
			printf(",\"cat_idx\":%u,\"cat_name\":", app->cat_idx);
			json_text(cat->name, sizeof(cat->name), true);
			printf(",\"hits\":%u,\"bytes\":%" PRIu64 "}", top[index].hits, byte_total(top[index].bytes_lo, top[index].bytes_hi));
			comma = true;
		}
	}
	printf("],\"sankey_edges\":[");
	comma = false;
	for (uint32_t index = 0; ready && index < telem->edge_count && index < NPU_OAF_EDGE_CAP; index++) {
		const struct npu_oaf_edge *edge = &telem->sankey_edges[index];
		if (!edge->hits) continue;
		printf("%s{\"client_ip\":", comma ? "," : "");
		json_v4(edge->client_ip);
		printf(",\"app_idx\":%u,\"cat_idx\":%u,", edge->app_idx, edge->cat_idx);
		print_identity(snapshot, edge->app_idx);
		printf(",\"hits\":%u,\"bytes\":%u}", edge->hits, edge->bytes_lo);
		comma = true;
	}
	putchar(']');
}

static void print_json(const struct snapshot *snapshot, bool full, uint32_t limit)
{
	const struct npu_audit_hdr *header = REGION(snapshot, npu_audit_hdr, 0);
	const struct npu_audit_stats *stats = REGION(snapshot, npu_audit_stats, NPU_AUDIT_OFF_STATS);
	const struct npu_audit_ring_meta *rings = REGION(snapshot, npu_audit_ring_meta, NPU_AUDIT_OFF_RINGS);
	const struct npu_audit_core6_hdr *core6 = REGION(snapshot, npu_audit_core6_hdr, NPU_AUDIT_OFF_CORE6_HDR);
	printf("{\"available\":true,\"running\":%s,\"engine_mode\":\"dual-core-4-5\",\"dpi_mode\":%d,\"hdr\":{", is_running(snapshot) ? "true" : "false", snapshot->dpi_mode);
	FIELD(header, magic); FIELD(header, version); FIELD(header, ctrl_flags);
	FIELD(header, max_sample_pkts); FIELD(header, port_scan_thresh); FIELD(header, fanout_thresh);
	FIELD(header, flow_flood_thresh); FIELD(header, window_ms); FIELD(header, core4_state); FIELD(header, core5_state);
	FIELD(header, core4_heartbeat); FIELD(header, core5_heartbeat); FIELD(header, core4_scans); FIELD(header, core5_polls);
	FIELD(header, core4_error); printf("\"core5_error\":%u},\"core6\":{", header->core5_error);
	printf("\"state\":%u,\"heartbeat\":%u,\"loops\":%u,\"error\":%u,", core6->core6_state, core6->core6_heartbeat, core6->core6_loops, core6->core6_error);
	FIELD(core6, rules_gen); FIELD(core6, rules_active); FIELD(core6, l7_cursor); FIELD(core6, alert_cursor);
	FIELD(core6, last_decay_ms); printf("\"rule_hits_total\":%u},\"stats\":{", core6->rule_hits_total);
	FIELD(stats, rx16_pkts); FIELD(stats, rx16_crsn_dpi); FIELD(stats, rx16_other); FIELD(stats, rx16_drops);
	FIELD(stats, dpi_clears_ok); FIELD(stats, dpi_clears_sram); FIELD(stats, dpi_clears_dram); FIELD(stats, dpi_clear_busy);
	printf("\"l7_tls\":%" PRIu32 ",\"l7_http\":%" PRIu32 ",\"l7_dns\":%" PRIu32 ",\"l7_quic\":%" PRIu32 ",\"l7_other\":%" PRIu32 ",",
	       stats->l7_tls + (snapshot->have_tap ? snapshot->tap_hdr.l7_tls : 0U),
	       stats->l7_http + (snapshot->have_tap ? snapshot->tap_hdr.l7_http : 0U),
	       stats->l7_dns + (snapshot->have_tap ? snapshot->tap_hdr.l7_dns : 0U),
	       stats->l7_quic + (snapshot->have_tap ? snapshot->tap_hdr.l7_quic : 0U),
	       stats->l7_other + (snapshot->have_tap ? snapshot->tap_hdr.l7_other : 0U));
	FIELD(stats, rx16_q0_dma); FIELD(stats, rx16_q0_cpu); FIELD(stats, rx16_q1_dma); FIELD(stats, rx16_q1_cpu);
	FIELD(stats, foe_bound_total); FIELD(stats, foe_v4_bound); FIELD(stats, foe_v6_bound); FIELD(stats, foe_dpi_marked);
	FIELD(stats, active_clients); FIELD(stats, alerts_total); FIELD(stats, foe_tb_base);
	const uint32_t *arrays[] = { stats->gdm_rx_pkts, stats->gdm_tx_pkts, stats->gdm_rx_bytes, stats->gdm_tx_bytes };
	const char *names[] = { "gdm_rx_pkts", "gdm_tx_pkts", "gdm_rx_bytes", "gdm_tx_bytes" };
	for (unsigned int index = 0; index < 4; index++)
		printf("\"%s\":[%u,%u,%u,%u],", names[index], arrays[index][0], arrays[index][1], arrays[index][2], arrays[index][3]);
	printf("\"uptime_ms\":%u},\"rings\":{", stats->uptime_ms);
	FIELD(rings, l7_write_idx); FIELD(rings, l7_capacity); FIELD(rings, l7_overflow);
	FIELD(rings, alert_write_idx); FIELD(rings, alert_capacity); FIELD(rings, alert_overflow);
	FIELD(rings, client_count); FIELD(rings, client_capacity); FIELD(rings, rule_hit_write_idx); FIELD(rings, rule_hit_capacity);
	printf("\"rule_hit_overflow\":%u},\"aux\":[", rings->rule_hit_overflow);
	for (unsigned int index = 0; index < 3; index++) {
		const struct aux_core *core = &snapshot->aux[index];
		printf("%s{\"core\":%u,\"state\":%u,\"cmd\":%u,\"fault_mcause\":%u,\"fault_mepc\":%u,\"fault_mtval\":%u}",
		       index ? "," : "", index + 4, core->state, core->cmd, core->fault_mcause, core->fault_mepc, core->fault_mtval);
	}
	putchar(']');
	printf(",\"prebind\":{\"capacity\":%u,\"fed\":%u,\"consumed\":%u,\"dropped\":%u,\"pending\":%u}",
	       snapshot->prebind.capacity, snapshot->prebind.fed_pkts, snapshot->prebind.consumed_pkts,
	       snapshot->prebind.dropped, (uint32_t)(snapshot->prebind.write_idx - snapshot->prebind.read_idx));
	printf(",\"tap\":{\"active\":%s,\"seen\":%u,\"forwarded\":%u,\"budget_drops\":%u,\"write_idx\":%u,"
	       "\"l7_tls\":%u,\"l7_http\":%u,\"l7_dns\":%u,\"l7_quic\":%u,\"l7_other\":%u}",
	       snapshot->have_tap ? "true" : "false", snapshot->tap_hdr.seen,
	       snapshot->tap_hdr.forwarded, snapshot->tap_hdr.budget_drops,
	       snapshot->tap_hdr.write_idx, snapshot->tap_hdr.l7_tls,
	       snapshot->tap_hdr.l7_http, snapshot->tap_hdr.l7_dns,
	       snapshot->tap_hdr.l7_quic, snapshot->tap_hdr.l7_other);
	printf(",\"sqm\":{\"enabled\":%u,\"active\":%u,\"gen\":%u,\"policy_qos_mode\":%u,\"ifc_auto\":%u,"
	       "\"mode\":%u,\"reason\":%u,\"game_active\":%u,\"game_flows\":%u,"
	       "\"ul_kbps\":%u,\"dl_kbps\":%u,\"dl_bulk_kbps\":%u,\"dl_bt_kbps\":%u,"
	       "\"ul_bulk_kbps\":%u,\"ul_bt_kbps\":%u,\"wed_ch8_kbps\":%u,"
	       "\"foe_rewrite_ok\":%u,\"foe_rewrite_fail\":%u,\"foe_restored\":%u,"
	       "\"policy_flows_shaped\":%u,\"policy_retires\":%u,\"wed_qid_skipped\":%u,"
	       "\"meter_prog_ok\":%u,\"meter_prog_fail\":%u,\"client_flows_limited\":%u,"
	       "\"client_limits_gen\":%u,\"client_limits_active_mask\":%u}",
	       snapshot->sqm_cfg.enabled, snapshot->sqm_stats.active, snapshot->sqm_cfg.gen,
	       snapshot->sqm_cfg.policy_qos_mode, snapshot->sqm_cfg.ifc_auto, snapshot->sqm_stats.mode_state,
	       snapshot->sqm_stats.last_adjust_reason, snapshot->sqm_stats.game_active,
	       snapshot->sqm_stats.game_flows, snapshot->sqm_cfg.ul_kbps, snapshot->sqm_cfg.dl_kbps,
	       snapshot->sqm_stats.qdma0_bulk_kbps, snapshot->sqm_stats.qdma0_bt_kbps,
	       snapshot->sqm_stats.ul_bulk_kbps, snapshot->sqm_stats.ul_bt_kbps,
	       snapshot->sqm_cfg.wed_ch8_kbps, snapshot->sqm_stats.foe_rewrite_ok,
	       snapshot->sqm_stats.foe_rewrite_fail, snapshot->sqm_stats.foe_restored,
	       snapshot->sqm_stats.policy_flows_shaped, snapshot->sqm_stats.policy_retires,
	       snapshot->sqm_stats.wed_qid_skipped, snapshot->sqm_stats.meter_prog_ok,
	       snapshot->sqm_stats.meter_prog_fail, snapshot->sqm_stats.client_flows_limited,
	       snapshot->sqm_clients.gen, snapshot->sqm_clients.active_mask);
	if (!full) {
		puts("}");
		return;
	}
	const struct npu_audit_risk *risk = REGION(snapshot, npu_audit_risk, NPU_AUDIT_OFF_RISK);
	const struct npu_audit_client *clients = REGION(snapshot, npu_audit_client, NPU_AUDIT_OFF_CLIENTS);
	printf(",\"clients\":[");
	bool comma = false;
	uint32_t seen_hw_mask = 0;
	for (unsigned int index = 0; index < NPU_AUDIT_MAX_CLIENTS; index++) {
		const struct npu_audit_client *client = &clients[index];
		const struct npu_audit_client_traffic *traffic = &snapshot->traffic[index];
		uint64_t ct_tx = ((uint64_t)traffic->tx_hi << 32) | traffic->tx_lo;
		uint64_t ct_rx = ((uint64_t)traffic->rx_hi << 32) | traffic->rx_lo;
		uint64_t tcp_bytes = ((uint64_t)traffic->tcp_hi << 32) | traffic->tcp_lo;
		uint64_t udp_bytes = ((uint64_t)traffic->udp_hi << 32) | traffic->udp_lo;
		const struct hw_client_mib *hw = NULL;
		for (unsigned int h = 0; h < snapshot->hw_mib_count; h++) {
			if (snapshot->hw_mibs[h].ip_hbo == client->ip_hbo) {
				hw = &snapshot->hw_mibs[h];
				seen_hw_mask |= (1U << h);
				break;
			}
		}
		uint64_t tx_bytes = hw ? hw->ul_bytes : ct_tx;
		uint64_t rx_bytes = hw ? hw->dl_bytes : ct_rx;
		uint64_t tx_pkts = hw ? hw->ul_pkts : 0;
		uint64_t rx_pkts = hw ? hw->dl_pkts : 0;
		const char *acct_src = hw ? "fe_ifc" : "conntrack";
		bool has_traffic = tx_bytes || rx_bytes || ct_tx || ct_rx;
		bool has_ports = false;
		if (snapshot->have_ports) {
			for (uint32_t slot = 0; slot < NPU_AUDIT_PORTS_PER_CLIENT; slot++)
				has_ports |= snapshot->ports[index * NPU_AUDIT_PORTS_PER_CLIENT + slot].dport != 0;
		}
		if (!client->ip_hbo || (!client->active_flows && !has_ports && !has_traffic))
			continue;
		printf("%s{\"ip\":", comma ? "," : ""); comma = true;
		json_v4(client->ip_hbo); putchar(',');
		FIELD(client, active_flows); FIELD(client, new_flows_win); FIELD(client, uniq_dports); FIELD(client, uniq_dips);
		FIELD(client, last_seen_ms); FIELD(client, alert_mask);
		printf("\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"tx_pkts\":%llu,\"rx_pkts\":%llu,"
		       "\"ct_tx_bytes\":%llu,\"ct_rx_bytes\":%llu,\"acct_src\":\"%s\","
		       "\"tcp_bytes\":%llu,\"udp_bytes\":%llu,",
		       (unsigned long long)tx_bytes, (unsigned long long)rx_bytes,
		       (unsigned long long)tx_pkts, (unsigned long long)rx_pkts,
		       (unsigned long long)ct_tx, (unsigned long long)ct_rx, acct_src,
		       (unsigned long long)tcp_bytes, (unsigned long long)udp_bytes);
		printf("\"risk_score\":%u,\"port_scan_hits\":%u,\"high_fanout_hits\":%u,\"flow_flood_hits\":%u,\"watch_hits\":%u",
		       risk->score[index], risk->port_scan[index], risk->high_fanout[index], risk->flow_flood[index], risk->watch_hits[index]);
		if (snapshot->have_ports) {
			bool port_comma = false;
			printf(",\"ports\":[");
			for (uint32_t slot = 0; slot < NPU_AUDIT_PORTS_PER_CLIENT; slot++) {
				const struct npu_audit_client_port *port = &snapshot->ports[index * NPU_AUDIT_PORTS_PER_CLIENT + slot];
				if (!port->dport)
					continue;
				printf("%s{\"proto\":\"%s\",\"port\":%u}", port_comma ? "," : "",
				       port->proto == 6 ? "TCP" : port->proto == 17 ? "UDP" : "OTHER", port->dport);
				port_comma = true;
			}
			printf("],\"port_stats\":[");
			port_comma = false;
			for (uint32_t slot = 0; slot < NPU_AUDIT_PORTS_PER_CLIENT; slot++) {
				const struct npu_audit_client_port *port = &snapshot->ports[index * NPU_AUDIT_PORTS_PER_CLIENT + slot];
				if (!port->dport)
					continue;
				printf("%s{\"proto\":\"%s\",\"port\":%u,\"tx_bytes\":%u,\"rx_bytes\":%u}",
				       port_comma ? "," : "",
				       port->proto == 6 ? "TCP" : port->proto == 17 ? "UDP" : "OTHER",
				       port->dport, port->tx_bytes, port->rx_bytes);
				port_comma = true;
			}
			putchar(']');
		}
		putchar('}');
	}
	for (unsigned int h = 0; h < snapshot->hw_mib_count; h++) {
		if (seen_hw_mask & (1U << h))
			continue;
		const struct hw_client_mib *hw = &snapshot->hw_mibs[h];
		printf("%s{\"ip\":", comma ? "," : ""); comma = true;
		json_v4(hw->ip_hbo);
		printf(",\"active_flows\":0,\"new_flows_win\":0,\"uniq_dports\":0,\"uniq_dips\":0,"
		       "\"last_seen_ms\":0,\"alert_mask\":0,"
		       "\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"tx_pkts\":%llu,\"rx_pkts\":%llu,"
		       "\"ct_tx_bytes\":0,\"ct_rx_bytes\":0,\"acct_src\":\"fe_ifc\","
		       "\"tcp_bytes\":0,\"udp_bytes\":0,"
		       "\"risk_score\":0,\"port_scan_hits\":0,\"high_fanout_hits\":0,\"flow_flood_hits\":0,\"watch_hits\":0}",
		       (unsigned long long)hw->ul_bytes, (unsigned long long)hw->dl_bytes,
		       (unsigned long long)hw->ul_pkts, (unsigned long long)hw->dl_pkts);
	}
	printf("],\"client_mib\":{\"active\":%s,\"count\":%u},\"events\":[",
	       snapshot->hw_mib_active ? "true" : "false", snapshot->hw_mib_count); comma = false;
	const struct npu_audit_l7_event *events = REGION(snapshot, npu_audit_l7_event, NPU_AUDIT_OFF_L7_EVENTS);
	uint32_t count = rings->l7_write_idx < NPU_AUDIT_L7_CAP ? rings->l7_write_idx : NPU_AUDIT_L7_CAP;
	uint32_t tap_count = (snapshot->have_tap && snapshot->tap_hdr.write_idx) ?
			     (snapshot->tap_hdr.write_idx < TAP_RING_CAP ? snapshot->tap_hdr.write_idx : TAP_RING_CAP) : 0U;
	uint16_t flow_ht[1024];
	memset(flow_ht, 0xff, sizeof(flow_ht));
	for (uint32_t index = 0; index < count; index++) {
		uint32_t expected = rings->l7_write_idx - index;
		uint32_t slot = (expected - 1) % NPU_AUDIT_L7_CAP;
		const struct npu_audit_l7_event *event = &events[slot];
		if (!event->seq || event->seq != expected || event_is_ignored_src(event) ||
		    !event_has_l7_identity(event->l7_type))
			continue;
		struct event_flow_key key;
		uint32_t hash = event_flow_canonical(event, &key);
		flow_ht_probe(flow_ht, events, &key, hash, true, (uint16_t)slot);
	}
	uint32_t emitted = 0;
	for (uint32_t index = 0; index < tap_count && emitted < limit; index++) {
		uint32_t expected = snapshot->tap_hdr.write_idx - index;
		uint32_t slot = (expected - 1U) % TAP_RING_CAP;
		const struct tap_ring_slot *ts = &snapshot->tap_slots[slot];
		const struct npu_audit_l7_event *event = &ts->ev;
		if (!ts->seq || ts->seq != expected || event_is_ignored_src(event))
			continue;
		emitted++;
		printf("%s{", comma ? "," : ""); comma = true;
		FIELD(event, seq); FIELD(event, ts_ms);
		printf("\"qdma\":%u,\"foe_hash\":%u,\"crsn\":%u,\"sport\":%u,\"proto\":", event->qdma_id, event->foe_hash, event->crsn, event->sport);
		char protocol[16];
		snprintf(protocol, sizeof(protocol), "%u", event->proto_l4);
		const char *proto = event->proto_l4 == 6 ? "TCP" : event->proto_l4 == 17 ? "UDP" :
			event->proto_l4 == 1 ? "ICMP" : event->proto_l4 == 58 ? "ICMPv6" : protocol;
		json_string(proto, strlen(proto)); printf(",\"l7\":");
		const char *name = l7_name(event->l7_type);
		json_string(name, strlen(name));
		printf(",\"sni_decrypted\":%s,\"pkt_len\":%u,\"ip_ver\":%u,\"dpi_cleared\":%s,\"src_ip\":",
		       event->flags & NPU_AUDIT_L7_FLAG_SNI_DECRYPTED ? "true" : "false", event->pkt_len, event->ip_ver, event->dpi_cleared ? "true" : "false");
		json_ip(event->src_ip, event->ip_ver); printf(",\"dst_ip\":"); json_ip(event->dst_ip, event->ip_ver);
		printf(",\"src_port\":%u,\"dst_port\":%u,\"host\":", event->src_port, event->dst_port);
		json_string(event->host, event->host_len < sizeof(event->host) ? event->host_len : sizeof(event->host));
		printf(",\"engine\":"); json_string(name, strlen(name));
		uint32_t alpn = (event->flags & NPU_AUDIT_L7_FLAG_ALPN_MASK) >> NPU_AUDIT_L7_FLAG_ALPN_SHIFT;
		uint32_t user_agent = (event->flags & NPU_AUDIT_L7_FLAG_UA_MASK) >> NPU_AUDIT_L7_FLAG_UA_SHIFT;
		if (alpn) {
			static const char *const names[] = { "", "http/1.1", "h2", "dot", "doq", "hq", "other" };
			const char *value = alpn < 7 ? names[alpn] : names[6];
			printf(",\"alpn\":"); json_string(value, strlen(value));
		}
		if (user_agent) {
			static const char *const names[] = { "", "MicroMessenger", "WeChat", "Chrome", "Safari", "Firefox",
					"Edge", "Quark", "UCBrowser", "QQBrowser", "MiuiBrowser", "HuaweiBrowser", "okhttp", "Dalvik",
					"curl", "wget", "Python", "Go", "Java", "DownloadManager", "Facebook", "Instagram" };
			const char *value = user_agent < sizeof(names) / sizeof(names[0]) ? names[user_agent] : names[0];
			printf(",\"user_agent\":"); json_string(value, strlen(value));
		}
		if (event->l7_type == NPU_AUDIT_L7_TLS_SNI || event->l7_type == NPU_AUDIT_L7_TLS_NO_SNI)
			printf(",\"tls_fp\":\"%04x\"", event->aux_u16);
		uint32_t payload_len = (event->flags & NPU_AUDIT_L7_FLAG_PLEN_MASK) >> NPU_AUDIT_L7_FLAG_PLEN_SHIFT;
		printf(",\"payload_head_len\":%u,", payload_len <= sizeof(event->payload_head) ? payload_len : 0);
		print_identity(snapshot, snapshot->tap_app[slot]);
		putchar('}');
	}
	for (uint32_t index = 0; index < count && emitted < limit; index++) {
		uint32_t expected = rings->l7_write_idx - index;
		uint32_t slot = (expected - 1) % NPU_AUDIT_L7_CAP;
		const struct npu_audit_l7_event *event = &events[slot];
		if (!event->seq || event->seq != expected || event_is_ignored_src(event))
			continue;
		if (event->l7_type == NPU_AUDIT_L7_SAMPLE && !event->host_len) {
			struct event_flow_key key;
			uint32_t hash = event_flow_canonical(event, &key);
			if (flow_ht_probe(flow_ht, events, &key, hash, false, 0))
				continue;
			bool tap_dup = false;
			for (uint32_t ti = 0; ti < tap_count; ti++) {
				uint32_t texp = snapshot->tap_hdr.write_idx - ti;
				uint32_t tsl = (texp - 1U) % TAP_RING_CAP;
				if (snapshot->tap_slots[tsl].seq != texp ||
				    !event_has_l7_identity(snapshot->tap_slots[tsl].ev.l7_type))
					continue;
				struct event_flow_key tkey;
				if (event_flow_canonical(&snapshot->tap_slots[tsl].ev, &tkey) == hash &&
				    !memcmp(&key, &tkey, sizeof(key))) {
					tap_dup = true;
					break;
				}
			}
			if (tap_dup)
				continue;
		}
		emitted++;
		printf("%s{", comma ? "," : ""); comma = true;
		FIELD(event, seq); FIELD(event, ts_ms);
		printf("\"qdma\":%u,\"foe_hash\":%u,\"crsn\":%u,\"sport\":%u,\"proto\":", event->qdma_id, event->foe_hash, event->crsn, event->sport);
		char protocol[16];
		snprintf(protocol, sizeof(protocol), "%u", event->proto_l4);
		const char *proto = event->proto_l4 == 6 ? "TCP" : event->proto_l4 == 17 ? "UDP" :
			event->proto_l4 == 1 ? "ICMP" : event->proto_l4 == 58 ? "ICMPv6" : protocol;
		json_string(proto, strlen(proto)); printf(",\"l7\":");
		const char *name = l7_name(event->l7_type);
		json_string(name, strlen(name));
		printf(",\"sni_decrypted\":%s,\"pkt_len\":%u,\"ip_ver\":%u,\"dpi_cleared\":%s,\"src_ip\":",
		       event->flags & NPU_AUDIT_L7_FLAG_SNI_DECRYPTED ? "true" : "false", event->pkt_len, event->ip_ver, event->dpi_cleared ? "true" : "false");
		json_ip(event->src_ip, event->ip_ver); printf(",\"dst_ip\":"); json_ip(event->dst_ip, event->ip_ver);
		printf(",\"src_port\":%u,\"dst_port\":%u,\"host\":", event->src_port, event->dst_port);
		bool abi_v3 = header->version == NPU_AUDIT_ABI_VERSION;
		size_t capacity = abi_v3 ? sizeof(event->host) : sizeof(event->host) + sizeof(event->payload_head);
		json_string((const char *)event + offsetof(struct npu_audit_l7_event, host),
		            event->host_len < capacity ? event->host_len : capacity);
		const char *engine = event->l7_type == NPU_AUDIT_L7_SAMPLE ? "SIGNATURE" : name;
		printf(",\"engine\":"); json_string(engine, strlen(engine));
		uint32_t alpn = (event->flags & NPU_AUDIT_L7_FLAG_ALPN_MASK) >> NPU_AUDIT_L7_FLAG_ALPN_SHIFT;
		uint32_t user_agent = (event->flags & NPU_AUDIT_L7_FLAG_UA_MASK) >> NPU_AUDIT_L7_FLAG_UA_SHIFT;
		if (alpn) {
			static const char *const names[] = { "", "http/1.1", "h2", "dot", "doq", "hq", "other" };
			const char *value = alpn < 7 ? names[alpn] : names[6];
			printf(",\"alpn\":"); json_string(value, strlen(value));
		}
		if (user_agent) {
			static const char *const names[] = { "", "MicroMessenger", "WeChat", "Chrome", "Safari", "Firefox",
					"Edge", "Quark", "UCBrowser", "QQBrowser", "MiuiBrowser", "HuaweiBrowser", "okhttp", "Dalvik",
					"curl", "wget", "Python", "Go", "Java", "DownloadManager", "Facebook", "Instagram" };
			const char *value = user_agent < sizeof(names) / sizeof(names[0]) ? names[user_agent] : names[0];
			printf(",\"user_agent\":"); json_string(value, strlen(value));
		}
		if (event->l7_type == NPU_AUDIT_L7_TLS_SNI || event->l7_type == NPU_AUDIT_L7_TLS_NO_SNI)
			printf(",\"tls_fp\":\"%04x\"", event->aux_u16);
		uint32_t payload_len = abi_v3 ? (event->flags & NPU_AUDIT_L7_FLAG_PLEN_MASK) >> NPU_AUDIT_L7_FLAG_PLEN_SHIFT : 0;
		printf(",\"payload_head_len\":%u,", payload_len <= sizeof(event->payload_head) ? payload_len : 0);
		const struct npu_audit_event_class *class = &snapshot->classes[slot];
		const struct npu_oaf_app *app = find_app(snapshot, class->app_idx);
		bool classified = snapshot->have_telem && class->event_seq == event->seq && app && app->cat_idx == class->cat_idx;
		print_identity(snapshot, classified ? class->app_idx : NPU_OAF_UNCLASSIFIED);
		putchar('}');
	}
	printf("],\"alerts\":["); comma = false;
	const struct npu_audit_alert *alerts = REGION(snapshot, npu_audit_alert, NPU_AUDIT_OFF_ALERTS);
	count = rings->alert_write_idx < NPU_AUDIT_ALERT_CAP ? rings->alert_write_idx : NPU_AUDIT_ALERT_CAP;
	for (uint32_t index = 0; index < count && index < limit; index++) {
		const struct npu_audit_alert *alert = &alerts[(rings->alert_write_idx - 1 - index) % NPU_AUDIT_ALERT_CAP];
		if (!alert->seq)
			continue;
		printf("%s{", comma ? "," : ""); comma = true;
		FIELD(alert, seq); FIELD(alert, ts_ms); printf("\"type\":");
		const char *name = alert_name(alert->alert_type);
		json_string(name, strlen(name)); printf(",\"client_ip\":"); json_v4(alert->client_ip);
		printf(",\"metric\":%u,\"threshold\":%u,\"sample_dst_ip\":", alert->metric_val, alert->threshold);
		json_v4(alert->sample_dst_ip);
		printf(",\"sample_dst_port\":%u,\"active_flows\":%u}", alert->sample_dst_port, alert->active_flows);
	}
	printf("],\"rule_hits\":["); comma = false;
	const struct npu_audit_rule_hit *hits = REGION(snapshot, npu_audit_rule_hit, NPU_AUDIT_OFF_RULE_HITS);
	count = rings->rule_hit_write_idx < NPU_AUDIT_RULE_HIT_CAP ? rings->rule_hit_write_idx : NPU_AUDIT_RULE_HIT_CAP;
	for (uint32_t index = 0; index < count && index < limit; index++) {
		const struct npu_audit_rule_hit *hit = &hits[(rings->rule_hit_write_idx - 1 - index) % NPU_AUDIT_RULE_HIT_CAP];
		if (!hit->seq)
			continue;
		printf("%s{", comma ? "," : ""); comma = true;
		FIELD(hit, seq); FIELD(hit, ts_ms); FIELD(hit, rule_idx); FIELD(hit, severity);
		printf("\"client_ip\":"); json_v4(hit->client_ip); printf(",\"event_seq\":%u,\"dst_ip\":", hit->event_seq);
		json_v4(hit->dst_ip); printf(",\"dst_port\":%u,\"host\":", hit->dst_port);
		json_string(hit->host, sizeof(hit->host)); putchar('}');
	}
	printf("],\"rules\":[");
	const struct npu_audit_rule *rules = REGION(snapshot, npu_audit_rule, NPU_AUDIT_OFF_RULES);
	for (uint32_t index = 0; index < core6->rules_active && index < NPU_AUDIT_MAX_RULES; index++) {
		const struct npu_audit_rule *rule = &rules[index];
		printf("%s{\"idx\":%u,", index ? "," : "", index);
		FIELD(rule, enabled); FIELD(rule, type); FIELD(rule, severity); FIELD(rule, port);
		printf("\"ip\":"); json_v4(rule->ip); printf(",\"mask\":"); json_v4(rule->mask); putchar(',');
		FIELD(rule, match_count); printf("\"domain\":"); json_string(rule->domain, sizeof(rule->domain)); putchar('}');
	}
	putchar(']');
	print_oaf(snapshot);
	puts("}");
}

static int show_status(bool json, bool full, uint32_t limit)
{
	if ((access(AUX "shm", F_OK) && errno == ENOENT) || (access(DPI, F_OK) && errno == ENOENT)) {
		puts("{\"available\":false,\"running\":false}");
		return 0;
	}
	struct snapshot *snapshot = calloc(1, sizeof(*snapshot));
	if (!snapshot)
		return -1;
	int result = read_snapshot(snapshot, full);
	if (!result) {
		if (json || full)
			print_json(snapshot, full, limit);
		else {
			const struct npu_audit_hdr *header = REGION(snapshot, npu_audit_hdr, 0);
			const struct npu_audit_core6_hdr *core6 = REGION(snapshot, npu_audit_core6_hdr, NPU_AUDIT_OFF_CORE6_HDR);
			const struct npu_audit_stats *stats = REGION(snapshot, npu_audit_stats, NPU_AUDIT_OFF_STATS);
			printf("NPU audit ABI %u: %s dpi_mode=%d\nCore 4: state=%u heartbeat=%u error=%u\nCore 5: state=%u heartbeat=%u error=%u\nSHM Core 6 compatibility: state=%u heartbeat=%u error=%u rules=%u hits=%u\nRX16=%u clears=%u bound=%u dpi_marked=%u clients=%u alerts=%u\n",
			       header->version, is_running(snapshot) ? "RUNNING" : "STOPPED", snapshot->dpi_mode,
			       header->core4_state, header->core4_heartbeat, header->core4_error,
			       header->core5_state, header->core5_heartbeat, header->core5_error,
			       core6->core6_state, core6->core6_heartbeat, core6->core6_error, core6->rules_active, core6->rule_hits_total,
			       stats->rx16_pkts, stats->dpi_clears_ok, stats->foe_bound_total, stats->foe_dpi_marked, stats->active_clients, stats->alerts_total);
			for (unsigned int index = 0; index < 3; index++)
				printf("Aux core %u: state=%u cmd=%u fault_mcause=0x%x fault_mepc=0x%x fault_mtval=0x%x\n", index + 4,
				       snapshot->aux[index].state, snapshot->aux[index].cmd, snapshot->aux[index].fault_mcause,
				       snapshot->aux[index].fault_mepc, snapshot->aux[index].fault_mtval);
		}
	}
	int saved = errno;
	free(snapshot->oaf_blob);
	free(snapshot);
	errno = saved;
	return result;
}

static int apply_sqm(const struct npu_sqm_cfg *in)
{
	if (in->ifc_auto && in->auto_demote_en) {
		errno = EINVAL;
		return -1;
	}
	int fd = open(AUX "shm", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -1;
	struct npu_sqm_cfg cur;
	memset(&cur, 0, sizeof(cur));
	int result = transfer(fd, &cur, sizeof(cur), NPU_AUDIT_OFF_SQM_CFG, false);
	if (!result) {
		uint32_t odd = (cur.gen + 1U) | 1U;
		if (!odd) odd = 1U;
		/* Never overwrite the leading 16-byte meter_lock Peterson structure. */
		size_t body_off = offsetof(struct npu_sqm_cfg, gen);
		struct npu_sqm_cfg next = *in;
		next.meter_lock = cur.meter_lock;
		next.gen = odd;
		result = transfer(fd, &next.gen, sizeof(next.gen),
				  NPU_AUDIT_OFF_SQM_CFG + body_off, true);
		if (!result)
			result = transfer(fd, (uint8_t *)&next + body_off + sizeof(next.gen),
					  sizeof(next) - body_off - sizeof(next.gen),
					  NPU_AUDIT_OFF_SQM_CFG + body_off + sizeof(next.gen), true);
		if (!result) {
			next.gen = odd + 1U;
			result = transfer(fd, &next.gen, sizeof(next.gen),
					  NPU_AUDIT_OFF_SQM_CFG + body_off, true);
		}
	}
	int saved = errno;
	close(fd);
	errno = saved;
	return result;
}

static int load_sqm_clients(const char *path)
{
	FILE *file = fopen(path, "r");
	if (!file)
		return -1;
	struct npu_sqm_client_table next;
	memset(&next, 0, sizeof(next));
	char *line = NULL;
	size_t cap = 0;
	ssize_t len;
	int err = 0;
	while ((len = getline(&line, &cap, file)) >= 0) {
		char *p = line;
		while (*p == ' ' || *p == '\t') p++;
		if (*p == '#' || *p == '\n' || *p == '\r' || *p == '\0')
			continue;
		char ip_str[64];
		unsigned int ul = 0, dl = 0;
		char extra[8];
		if (sscanf(p, "%63s %u %u %7s", ip_str, &ul, &dl, extra) != 3) {
			err = EINVAL;
			break;
		}
		if (ul > 10000000U || dl > 10000000U) {
			err = EINVAL;
			break;
		}
		if (ul == 0U && dl == 0U)
			continue;
		struct in_addr addr;
		if (inet_pton(AF_INET, ip_str, &addr) != 1) {
			err = EINVAL;
			break;
		}
		uint32_t ip_hbo = ntohl(addr.s_addr);
		if (!ip_hbo) {
			err = EINVAL;
			break;
		}
		bool dup = false;
		for (uint32_t i = 0; i < next.count; i++) {
			if (next.rules[i].ip == ip_hbo) {
				dup = true;
				break;
			}
		}
		if (dup) {
			err = EINVAL;
			break;
		}
		if (next.count >= NPU_SQM_CLIENT_CAP) {
			err = E2BIG;
			break;
		}
		struct npu_sqm_client_rule *r = &next.rules[next.count++];
		r->ip = ip_hbo;
		r->ul_kbps = ul;
		r->dl_kbps = dl;
		r->flags = NPU_SQM_CLIENT_FLAG_EN;
	}
	free(line);
	fclose(file);
	if (err) {
		errno = err;
		return -1;
	}
	int fd = open(AUX "shm", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -1;
	struct npu_sqm_client_table cur;
	memset(&cur, 0, sizeof(cur));
	int result = transfer(fd, &cur, sizeof(cur), NPU_AUDIT_OFF_SQM_CLIENTS, false);
	if (!result) {
		uint32_t odd = (cur.gen + 1U) | 1U;
		if (!odd) odd = 1U;
		next.gen = odd;
		next.active_mask = cur.active_mask;
		result = transfer(fd, &next.gen, sizeof(next.gen), NPU_AUDIT_OFF_SQM_CLIENTS, true);
		if (!result)
			result = transfer(fd, (uint8_t *)&next + sizeof(next.gen),
					  sizeof(next) - sizeof(next.gen),
					  NPU_AUDIT_OFF_SQM_CLIENTS + sizeof(next.gen), true);
		if (!result) {
			next.gen = odd + 1U;
			result = transfer(fd, &next.gen, sizeof(next.gen), NPU_AUDIT_OFF_SQM_CLIENTS, true);
		}
	}
	int saved = errno;
	close(fd);
	errno = saved;
	return result;
}

static void usage(const char *program)
{
	fprintf(stderr, "Usage: %s start [--firmware PATH] [--dpi-mode 0|1|2] [--port-scan 1..255] [--fanout 1..255] [--flow-flood N] [--max-sample-pkts 1..63] [--rules FILE] [--oaf-db PATH] [--oaf-cfg PATH]\n"
	        "       %s stop | tap [--ifname NAME]... [--ring PATH] | rules-load FILE | sqm-clients-load FILE | status [--json] | snapshot [--json] [--limit 0..512]\n"
	        "       %s sqm-apply [--enabled 0|1] [--ul-kbps N] [--dl-kbps N] [--bulk-pct-idle N] [--bulk-pct-game N] [--bt-pct-idle N] [--bt-pct-game N] [--bucket-kib N] [--game-hold-ms N] [--wan-pse-port N] [--wan-gdm-idx N] [--wan-chan-override N] [--wan-chan-orig N] [--wan-bank N] [--wan-chan N] [--wed-ch8-kbps N] [--policy-qos-mode 0|1] [--auto-demote 0|1] [--auto-demote-sec N] [--rtt-probe 0|1] [--rtt-thresh-ms N] [--dscp-mark 0|1] [--ifc-auto 0|1]\n"
	        "       %s compile-db CFG DB | oaf-load [--db PATH] [--cfg PATH] | oaf-clear\n", program, program, program, program);
}

int main(int argc, char **argv)
{
	static const struct option options[] = {
		{ "firmware", required_argument, NULL, 'f' }, { "dpi-mode", required_argument, NULL, 'd' },
		{ "port-scan", required_argument, NULL, 'p' }, { "fanout", required_argument, NULL, 'a' },
		{ "flow-flood", required_argument, NULL, 'w' }, { "max-sample-pkts", required_argument, NULL, 'm' },
		{ "rules", required_argument, NULL, 'r' }, { "json", no_argument, NULL, 'j' },
		{ "db", required_argument, NULL, 'D' }, { "cfg", required_argument, NULL, 'C' },
		{ "oaf-db", required_argument, NULL, 'D' }, { "oaf-cfg", required_argument, NULL, 'C' },
		{ "limit", required_argument, NULL, 'l' },
		{ "enabled", required_argument, NULL, 1001 }, { "ul-kbps", required_argument, NULL, 1002 },
		{ "dl-kbps", required_argument, NULL, 1003 }, { "bulk-pct-idle", required_argument, NULL, 1004 },
		{ "bulk-pct-game", required_argument, NULL, 1005 }, { "bt-pct-idle", required_argument, NULL, 1006 },
		{ "bt-pct-game", required_argument, NULL, 1007 }, { "bucket-kib", required_argument, NULL, 1008 },
		{ "game-hold-ms", required_argument, NULL, 1009 }, { "wan-pse-port", required_argument, NULL, 1010 },
		{ "wan-gdm-idx", required_argument, NULL, 1011 }, { "wan-chan-override", required_argument, NULL, 1012 },
		{ "wan-chan-orig", required_argument, NULL, 1013 }, { "wan-bank", required_argument, NULL, 1014 },
		{ "wan-chan", required_argument, NULL, 1015 }, { "wed-ch8-kbps", required_argument, NULL, 1016 },
		{ "policy-qos-mode", required_argument, NULL, 1017 }, { "auto-demote", required_argument, NULL, 1018 },
		{ "auto-demote-sec", required_argument, NULL, 1019 }, { "rtt-probe", required_argument, NULL, 1020 },
		{ "rtt-thresh-ms", required_argument, NULL, 1021 }, { "dscp-mark", required_argument, NULL, 1022 },
		{ "ifc-auto", required_argument, NULL, 1023 },
		{ NULL, 0, NULL, 0 }
	};
	if (argc < 2) {
		usage(argv[0]);
		return 2;
	}
	if (!strcmp(argv[1], "compile-db")) {
		if (argc != 4) goto invalid;
		if (!oaf_compile(argv[2], argv[3])) return 0;
		perror(argv[1]);
		return 1;
	}
	if (!strcmp(argv[1], "tap"))
		return run_tap(argc - 2, argv + 2);
	bool start = !strcmp(argv[1], "start"), status = !strcmp(argv[1], "status");
	bool snapshot = !strcmp(argv[1], "snapshot"), stop = !strcmp(argv[1], "stop");
	bool rules = !strcmp(argv[1], "rules-load"), json = false;
	bool sqm_clients = !strcmp(argv[1], "sqm-clients-load");
	bool load = !strcmp(argv[1], "oaf-load"), clear = !strcmp(argv[1], "oaf-clear");
	bool sqm = !strcmp(argv[1], "sqm-apply");
	const char *firmware = "/lib/firmware/airoha/npu_audit.bin", *rule_file = NULL;
	const char *db_path = OAF_DEFAULT_DB, *cfg_path = OAF_DEFAULT_CFG;
	uint32_t mode = 1, port_scan = 20, fanout = 30, flood = 128, samples = 8, limit = 100;
	struct npu_sqm_cfg sqm_cfg;
	memset(&sqm_cfg, 0, sizeof(sqm_cfg));
	sqm_cfg.bulk_pct_idle = 95;
	sqm_cfg.bulk_pct_game = 60;
	sqm_cfg.bt_pct_idle = 70;
	sqm_cfg.bt_pct_game = 25;
	sqm_cfg.bucket_kib = 128;
	sqm_cfg.game_hold_ms = 3000;
	sqm_cfg.auto_demote_sec = 3;
	sqm_cfg.rtt_thresh_ms = 15;
	sqm_cfg.policy_qos_mode = NPU_SQM_POLICY_BYPASS;
	int option;
	optind = 2;
	while ((option = getopt_long(argc, argv, "", options, NULL)) != -1) {
		if (option == 'j' && (status || snapshot))
			json = true;
		else if (option == 'D' && (start || load))
			db_path = optarg;
		else if (option == 'C' && (start || load))
			cfg_path = optarg;
		else if (option == 'l' && snapshot) {
			if (number(optarg, 0, 512, &limit)) goto invalid;
		} else if (sqm) {
			uint32_t v = 0;
			switch (option) {
			case 1001: if (number(optarg, 0, 1, &sqm_cfg.enabled)) goto invalid; break;
			case 1002: if (number(optarg, 0, 10000000, &sqm_cfg.ul_kbps)) goto invalid; break;
			case 1003: if (number(optarg, 0, 10000000, &sqm_cfg.dl_kbps)) goto invalid; break;
			case 1004: if (number(optarg, 1, 100, &sqm_cfg.bulk_pct_idle)) goto invalid; break;
			case 1005: if (number(optarg, 1, 100, &sqm_cfg.bulk_pct_game)) goto invalid; break;
			case 1006: if (number(optarg, 1, 100, &sqm_cfg.bt_pct_idle)) goto invalid; break;
			case 1007: if (number(optarg, 1, 100, &sqm_cfg.bt_pct_game)) goto invalid; break;
			case 1008: if (number(optarg, 4, 4096, &sqm_cfg.bucket_kib)) goto invalid; break;
			case 1009: if (number(optarg, 0, 60000, &sqm_cfg.game_hold_ms)) goto invalid; break;
			case 1010: if (number(optarg, 0, 15, &sqm_cfg.wan_pse_port)) goto invalid; break;
			case 1011: if (number(optarg, 0, 4, &sqm_cfg.wan_gdm_idx)) goto invalid; break;
			case 1012: if (number(optarg, 0, 32, &sqm_cfg.wan_chan_override)) goto invalid; break;
			case 1013: if (number(optarg, 0, 31, &sqm_cfg.wan_chan_orig)) goto invalid; break;
			case 1014: if (number(optarg, 0, 1, &sqm_cfg.wan_bank)) goto invalid; break;
			case 1015: if (number(optarg, 0, 31, &sqm_cfg.wan_chan)) goto invalid; break;
			case 1016: if (number(optarg, 0, 10000000, &sqm_cfg.wed_ch8_kbps)) goto invalid; break;
			case 1017: if (number(optarg, 0, 1, &sqm_cfg.policy_qos_mode)) goto invalid; break;
			case 1018: if (number(optarg, 0, 1, &sqm_cfg.auto_demote_en)) goto invalid; break;
			case 1019: if (number(optarg, 1, 600, &sqm_cfg.auto_demote_sec)) goto invalid; break;
			case 1020: if (number(optarg, 0, 1, &v)) goto invalid; if (v) sqm_cfg.flags |= NPU_SQM_FLAG_RTT_PROBE; else sqm_cfg.flags &= ~NPU_SQM_FLAG_RTT_PROBE; break;
			case 1021: if (number(optarg, 1, 1000, &sqm_cfg.rtt_thresh_ms)) goto invalid; break;
			case 1022: if (number(optarg, 0, 1, &v)) goto invalid; if (v) sqm_cfg.flags |= NPU_SQM_FLAG_DSCP_MARK; else sqm_cfg.flags &= ~NPU_SQM_FLAG_DSCP_MARK; break;
			case 1023: if (number(optarg, 0, 1, &sqm_cfg.ifc_auto)) goto invalid; break;
			default: goto invalid;
			}
		} else if (start) {
			switch (option) {
			case 'f': firmware = optarg; break;
			case 'r': rule_file = optarg; break;
			case 'd': if (number(optarg, 0, 2, &mode)) goto invalid; break;
			case 'p': if (number(optarg, 1, 255, &port_scan)) goto invalid; break;
			case 'a': if (number(optarg, 1, 255, &fanout)) goto invalid; break;
			case 'w': if (number(optarg, 1, UINT32_MAX, &flood)) goto invalid; break;
			case 'm': if (number(optarg, 1, NPU_AUDIT_MAX_SAMPLE_PKTS, &samples)) goto invalid; break;
			default: goto invalid;
			}
		} else goto invalid;
	}
	if ((rules || sqm_clients) && optind + 1 == argc)
		rule_file = argv[optind++];
	if (optind != argc || (!start && !status && !snapshot && !stop && !rules && !sqm_clients && !load && !clear && !sqm) || ((rules || sqm_clients) && !rule_file))
		goto invalid;
	int lock = -1, result;
	if (start || stop || rules || sqm_clients || load || clear || sqm) {
		lock = open(AUDIT_LOCK, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
		if (lock < 0 || flock(lock, LOCK_EX)) {
			perror("audit lock");
			if (lock >= 0) close(lock);
			return 1;
		}
	}
	if (start)
		result = start_audit(firmware, mode, port_scan, fanout, flood, samples, rule_file, db_path, cfg_path);
	else if (stop)
		result = stop_audit();
	else if (rules)
		result = load_rules(rule_file);
	else if (sqm_clients)
		result = load_sqm_clients(rule_file);
	else if (load || clear)
		result = load_oaf(clear ? NULL : db_path, clear ? NULL : cfg_path);
	else if (sqm)
		result = apply_sqm(&sqm_cfg);
	else
		result = show_status(json, snapshot, limit);
	if (result)
		perror(argv[1]);
	else if (start || stop || rules || sqm_clients || sqm)
		printf("%s: OK\n", argv[1]);
	if (lock >= 0)
		close(lock);
	return result ? 1 : 0;
invalid:
	usage(argv[0]);
	return 2;
}

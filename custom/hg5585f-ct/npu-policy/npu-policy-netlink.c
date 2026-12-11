// SPDX-License-Identifier: GPL-2.0-only
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "npu_policy_abi.h"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define POLICY_REQUEST_SIZE 131072

#ifndef NLA_ALIGNTO
#define NLA_ALIGNTO 4
#define NLA_ALIGN(len) (((len) + NLA_ALIGNTO - 1) & ~(NLA_ALIGNTO - 1))
#endif
#ifndef NLA_OK
#define NLA_OK(nla, len) ((len) >= (int)sizeof(struct nlattr) && (nla)->nla_len >= sizeof(struct nlattr) && (nla)->nla_len <= (len))
#endif
#ifndef NLA_NEXT
#define NLA_NEXT(nla, attrlen) ((attrlen) -= NLA_ALIGN((nla)->nla_len), (struct nlattr *)(((char *)(nla)) + NLA_ALIGN((nla)->nla_len)))
#endif
#ifndef NLA_TYPE_MASK
#define NLA_TYPE_MASK (~(NLA_F_NESTED | NLA_F_NET_BYTEORDER))
#endif

struct request {
	struct nlmsghdr nlh;
	struct genlmsghdr genlh;
	char attributes[POLICY_REQUEST_SIZE];
};

struct cidr {
	char address[INET_ADDRSTRLEN];
	uint8_t prefix;
};

struct range_list {
	struct airoha_npu_policy_range *item;
	size_t count;
	size_t capacity;
};

static int compare_range(const void *a, const void *b)
{
	const struct airoha_npu_policy_range *left = a;
	const struct airoha_npu_policy_range *right = b;

	if (left->start < right->start)
		return -1;
	if (left->start > right->start)
		return 1;
	if (left->end < right->end)
		return -1;
	return left->end > right->end;
}

static int parse_cidr(const char *text, struct cidr *cidr)
{
	char buffer[INET_ADDRSTRLEN + 4];
	char *slash;
	char *end;
	unsigned long prefix;
	struct in_addr address;
	size_t length;

	length = strlen(text);
	if (!length || length >= sizeof(buffer))
		return -EINVAL;
	memcpy(buffer, text, length + 1);
	slash = strchr(buffer, '/');
	if (!slash)
		return -EINVAL;
	*slash++ = '\0';
	errno = 0;
	prefix = strtoul(slash, &end, 10);
	if (errno || *end || prefix > 32)
		return -EINVAL;
	if (inet_pton(AF_INET, buffer, &address) != 1)
		return -EINVAL;
	snprintf(cidr->address, sizeof(cidr->address), "%.15s", buffer);
	cidr->prefix = prefix;
	return 0;
}

static void range_list_free(struct range_list *list)
{
	free(list->item);
	memset(list, 0, sizeof(*list));
}

static int range_list_add(struct range_list *list, uint32_t start, uint32_t end)
{
	struct airoha_npu_policy_range *next;
	size_t capacity;

	if (list->count >= list->capacity) {
		capacity = list->capacity ? list->capacity * 2U : 256U;
		if (capacity > AIROHA_NPU_POLICY_MAX_RANGES_PER_SET * 4U)
			return -EFBIG;
		next = realloc(list->item, capacity * sizeof(*next));
		if (!next)
			return -ENOMEM;
		list->item = next;
		list->capacity = capacity;
	}
	list->item[list->count].start = start;
	list->item[list->count].end = end;
	list->count++;
	return 0;
}

static int cidr_to_range(const char *text, struct range_list *list)
{
	struct airoha_npu_policy_range *entry;
	struct in_addr address;
	struct cidr cidr;
	uint32_t mask, start;

	if (parse_cidr(text, &cidr) ||
	    inet_pton(AF_INET, cidr.address, &address) != 1)
		return -EINVAL;
	mask = cidr.prefix ? UINT32_MAX << (32U - cidr.prefix) : 0U;
	start = ntohl(address.s_addr) & mask;
	if (range_list_add(list, start, start | ~mask))
		return -ENOMEM;
	entry = &list->item[list->count - 1U];
	if (entry->start > entry->end)
		return -EINVAL;
	return 0;
}

static int parse_range_text(const char *text, struct range_list *list)
{
	char *copy, *token, *saveptr = NULL;
	int err = 0;
	size_t length;

	if (!text)
		return 0;
	length = strlen(text);
	if (!length)
		return 0;
	if (length > 1048576U)
		return -EINVAL;
	copy = malloc(length + 1);
	if (!copy)
		return -ENOMEM;
	memcpy(copy, text, length + 1);
	for (token = strtok_r(copy, ",", &saveptr); token;
	     token = strtok_r(NULL, ",", &saveptr)) {
		err = cidr_to_range(token, list);
		if (err)
			break;
	}
	free(copy);
	return err;
}

static char *trim_line(char *line)
{
	char *end;

	while (*line == ' ' || *line == '\t' || *line == '\r' || *line == '\n')
		line++;
	end = line + strlen(line);
	while (end > line && (end[-1] == ' ' || end[-1] == '\t' ||
			      end[-1] == '\r' || end[-1] == '\n'))
		*--end = '\0';
	return line;
}

static int parse_range_file(const char *path, struct range_list *list)
{
	char line[256];
	FILE *file;

	file = fopen(path, "r");
	if (!file)
		return -errno;
	while (fgets(line, sizeof(line), file)) {
		char *text = trim_line(line);
		char *comment;

		if (strlen(line) == sizeof(line) - 1U && line[sizeof(line) - 2U] != '\n') {
			fclose(file);
			return -EINVAL;
		}
		if (!*text || *text == '#')
			continue;
		comment = strchr(text, '#');
		if (comment)
			*comment = '\0';
		text = trim_line(text);
		if (!*text)
			continue;
		if (strchr(text, ':'))
			continue;
		if (cidr_to_range(text, list)) {
			fclose(file);
			return -EINVAL;
		}
	}
	if (ferror(file)) {
		fclose(file);
		return -EIO;
	}
	fclose(file);
	return 0;
}

static int normalize_ranges(struct range_list *input, struct range_list *output)
{
	size_t i;

	memset(output, 0, sizeof(*output));
	if (!input->count)
		return 0;
	qsort(input->item, input->count, sizeof(input->item[0]), compare_range);
	for (i = 0; i < input->count; i++) {
		uint32_t start = input->item[i].start;
		uint32_t end = input->item[i].end;

		while (i + 1U < input->count &&
		       (input->item[i + 1U].start <= end ||
			(end != UINT32_MAX &&
			 input->item[i + 1U].start == end + 1U))) {
			if (input->item[i + 1U].end > end)
				end = input->item[i + 1U].end;
			i++;
		}
		while ((start >> 24U) != (end >> 24U)) {
			uint32_t boundary = ((start >> 24U) + 1U) << 24U;

			if (range_list_add(output, start, boundary - 1U))
				goto fail;
			start = boundary;
		}
		if (range_list_add(output, start, end))
			goto fail;
		if (output->count > AIROHA_NPU_POLICY_MAX_RANGES_PER_SET)
			goto fail;
	}
	return 0;
fail:
	range_list_free(output);
	return -EFBIG;
}

static struct nlattr *put_attr(struct request *request, uint16_t type,
			       const void *data, size_t length)
{
	size_t offset = NLMSG_ALIGN(request->nlh.nlmsg_len);
	size_t attr_length = NLA_HDRLEN + length;
	struct nlattr *attr;

	if (offset < NLMSG_HDRLEN + GENL_HDRLEN ||
	    offset + NLA_ALIGN(attr_length) > sizeof(*request))
		return NULL;
	attr = (struct nlattr *)((char *)request + offset);
	attr->nla_type = type;
	attr->nla_len = attr_length;
	memcpy((char *)attr + NLA_HDRLEN, data, length);
	memset((char *)attr + attr_length, 0, NLA_ALIGN(attr_length) - attr_length);
	request->nlh.nlmsg_len = offset + NLA_ALIGN(attr_length);
	return attr;
}

static int put_string(struct request *request, uint16_t type, const char *value)
{
	return put_attr(request, type, value, strlen(value) + 1) ? 0 : -EMSGSIZE;
}

static int put_u8(struct request *request, uint16_t type, uint8_t value)
{
	return put_attr(request, type, &value, sizeof(value)) ? 0 : -EMSGSIZE;
}

static int put_u16(struct request *request, uint16_t type, uint16_t value)
{
	return put_attr(request, type, &value, sizeof(value)) ? 0 : -EMSGSIZE;
}

static int put_u32(struct request *request, uint16_t type, uint32_t value)
{
	return put_attr(request, type, &value, sizeof(value)) ? 0 : -EMSGSIZE;
}

static int put_ranges(struct request *request, uint16_t type,
		      const struct range_list *list)
{
	if (!list->count)
		return 0;
	return put_attr(request, type, list->item,
			list->count * sizeof(list->item[0])) ? 0 : -EMSGSIZE;
}

static void request_init(struct request *request, uint16_t command)
{
	memset(request, 0, sizeof(*request));
	request->nlh.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
	request->nlh.nlmsg_type = 0;
	request->nlh.nlmsg_flags = NLM_F_REQUEST;
	request->nlh.nlmsg_seq = (uint32_t)getpid();
	request->genlh.cmd = command;
	request->genlh.version = AIROHA_NPU_POLICY_FAMILY_VERSION;
}

static int open_netlink(void)
{
	struct sockaddr_nl address = {
		.nl_family = AF_NETLINK,
		.nl_pid = 0,
	};
	struct timeval timeout = {
		.tv_sec = 5,
		.tv_usec = 0,
	};
	int fd;

	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
	if (fd < 0)
		return -errno;
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
		int err = -errno;

		close(fd);
		return err;
	}
	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
		       sizeof(timeout)) < 0) {
		int err = -errno;

		close(fd);
		return err;
	}
	return fd;
}

static int send_request(int fd, struct request *request)
{
	struct sockaddr_nl address = {
		.nl_family = AF_NETLINK,
	};
	ssize_t sent;

	sent = sendto(fd, request, request->nlh.nlmsg_len, 0,
		      (struct sockaddr *)&address, sizeof(address));
	if (sent < 0)
		return -errno;
	return sent == (ssize_t)request->nlh.nlmsg_len ? 0 : -EIO;
}

static int receive_ack(int fd, uint32_t sequence)
{
	char buffer[8192];

	for (;;) {
		struct nlmsghdr *header;
		ssize_t received = recv(fd, buffer, sizeof(buffer), 0);

		if (received < 0)
			return -errno;
		for (header = (struct nlmsghdr *)buffer;
		     NLMSG_OK(header, received); header = NLMSG_NEXT(header, received)) {
			if (header->nlmsg_seq != sequence)
				continue;
			if (header->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *error = NLMSG_DATA(header);

				return error->error;
			}
			if (header->nlmsg_type == NLMSG_DONE)
				return 0;
		}
	}
}

static int resolve_family(int fd)
{
	char buffer[8192];
	struct request request;
	uint32_t sequence;
	int err;

	request_init(&request, CTRL_CMD_GETFAMILY);
	request.nlh.nlmsg_type = GENL_ID_CTRL;
	request.nlh.nlmsg_seq = sequence = (uint32_t)getpid() ^ 0x5a5aU;
	err = put_string(&request, CTRL_ATTR_FAMILY_NAME,
			 AIROHA_NPU_POLICY_FAMILY_NAME);
	if (err)
		return err;
	err = send_request(fd, &request);
	if (err)
		return err;

	for (;;) {
		struct nlmsghdr *header;
		ssize_t received = recv(fd, buffer, sizeof(buffer), 0);

		if (received < 0)
			return -errno;
		for (header = (struct nlmsghdr *)buffer;
		     NLMSG_OK(header, received); header = NLMSG_NEXT(header, received)) {
			struct genlmsghdr *genlh;
			struct nlattr *attr;
			int remaining;

			if (header->nlmsg_seq != sequence)
				continue;
			if (header->nlmsg_type == NLMSG_ERROR)
				return ((struct nlmsgerr *)NLMSG_DATA(header))->error;
			genlh = NLMSG_DATA(header);
			remaining = header->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
			attr = (struct nlattr *)((char *)genlh + GENL_HDRLEN);
			while (NLA_OK(attr, remaining)) {
				if ((attr->nla_type & NLA_TYPE_MASK) ==
				    CTRL_ATTR_FAMILY_ID) {
					uint16_t family;

					memcpy(&family, (char *)attr + NLA_HDRLEN,
					       sizeof(family));
					return family;
				}
				attr = NLA_NEXT(attr, remaining);
			}
		}
	}
}

static int send_policy(int fd, int family, struct request *request)
{
	int err;

	request->nlh.nlmsg_type = family;
	request->nlh.nlmsg_flags |= NLM_F_ACK;
	err = send_request(fd, request);
	if (err)
		return err;
	return receive_ack(fd, request->nlh.nlmsg_seq);
}

static int set_policy(int fd, int family, int argc, char **argv)
{
	const char *ingress = NULL, *egress = NULL, *source = NULL;
	const char *src_plen = NULL, *dst_plen = NULL;
	const char *destination = NULL, *next_hop = NULL, *mark_text = NULL;
	const char *src_prefixes_text = NULL, *dst_prefixes_text = NULL;
	const char *src_list_file = NULL, *dst_list_file = NULL;
	const char *capture_text = NULL;
	uint16_t dport_min = 0, dport_max = 65535;
	uint8_t protocol = 0, src_invert = 0, dst_invert = 0;
	int dec_ttl = 1;
	struct cidr src, dst, capture;
	struct range_list src_raw = {}, dst_raw = {};
	struct range_list src_ranges = {}, dst_ranges = {};
	struct request request;
	unsigned long mark, tmp;
	char *end;
	int option;
	int err;

	static const struct option options[] = {
		{ "ingress", required_argument, NULL, 'i' },
		{ "egress", required_argument, NULL, 'e' },
		{ "src-ip", required_argument, NULL, 's' },
		{ "src-plen", required_argument, NULL, 'S' },
		{ "dst-ip", required_argument, NULL, 'd' },
		{ "dst-plen", required_argument, NULL, 'D' },
		{ "next-hop", required_argument, NULL, 'n' },
		{ "protocol", required_argument, NULL, 'p' },
		{ "dport-min", required_argument, NULL, 'l' },
		{ "dport-max", required_argument, NULL, 'u' },
		{ "mark", required_argument, NULL, 'm' },
		{ "no-dec-ttl", no_argument, NULL, 'T' },
		{ "src-prefixes", required_argument, NULL, 1000 },
		{ "dst-prefixes", required_argument, NULL, 1001 },
		{ "src-invert", required_argument, NULL, 1002 },
		{ "dst-invert", required_argument, NULL, 1003 },
		{ "capture-cidr", required_argument, NULL, 1004 },
		{ "src-list-file", required_argument, NULL, 1005 },
		{ "dst-list-file", required_argument, NULL, 1006 },
		{ NULL, 0, NULL, 0 },
	};
	char source_cidr[INET_ADDRSTRLEN + 4] = {};
	char destination_cidr[INET_ADDRSTRLEN + 4] = {};

	optind = 1;
	while ((option = getopt_long(argc, argv, "", options, NULL)) != -1) {
		switch (option) {
		case 'i': ingress = optarg; break;
		case 'e': egress = optarg; break;
		case 's': source = optarg; break;
		case 'S': src_plen = optarg; break;
		case 'd': destination = optarg; break;
		case 'D': dst_plen = optarg; break;
		case 'n': next_hop = optarg; break;
		case 'p':
			tmp = strtoul(optarg, &end, 0);
			if (*end || tmp > 255)
				return -EINVAL;
			protocol = (uint8_t)tmp;
			break;
		case 'l':
			tmp = strtoul(optarg, &end, 0);
			if (*end || tmp > 65535)
				return -EINVAL;
			dport_min = (uint16_t)tmp;
			break;
		case 'u':
			tmp = strtoul(optarg, &end, 0);
			if (*end || tmp > 65535)
				return -EINVAL;
			dport_max = (uint16_t)tmp;
			break;
		case 'm': mark_text = optarg; break;
		case 'T': dec_ttl = 0; break;
		case 1000: src_prefixes_text = optarg; break;
		case 1001: dst_prefixes_text = optarg; break;
		case 1002:
			tmp = strtoul(optarg, &end, 0);
			if (*end || tmp > 1)
				return -EINVAL;
			src_invert = (uint8_t)tmp;
			break;
		case 1003:
			tmp = strtoul(optarg, &end, 0);
			if (*end || tmp > 1)
				return -EINVAL;
			dst_invert = (uint8_t)tmp;
			break;
		case 1004: capture_text = optarg; break;
		case 1005: src_list_file = optarg; break;
		case 1006: dst_list_file = optarg; break;
		default: return -EINVAL;
		}
	}
	if (capture_text) {
		snprintf(source_cidr, sizeof(source_cidr), "%s", capture_text);
		snprintf(destination_cidr, sizeof(destination_cidr), "%s", capture_text);
	} else {
		if (!source || !src_plen || !destination || !dst_plen)
			return -EINVAL;
		snprintf(source_cidr, sizeof(source_cidr), "%s/%s", source ? source : "",
			 src_plen ? src_plen : "");
		snprintf(destination_cidr, sizeof(destination_cidr), "%s/%s",
			 destination ? destination : "", dst_plen ? dst_plen : "");
	}
	if (!ingress || !egress || !source_cidr[0] || !destination_cidr[0] ||
	    !next_hop || !mark_text || dport_min > dport_max)
		return -EINVAL;
	mark = strtoul(mark_text, &end, 0);
	if (*end || !mark || mark > UINT32_MAX)
		return -EINVAL;
	if (parse_cidr(source_cidr, &src) || parse_cidr(destination_cidr, &dst))
		return -EINVAL;
	if (capture_text && parse_cidr(capture_text, &capture))
		return -EINVAL;
	if (parse_range_text(src_prefixes_text, &src_raw) ||
	    parse_range_text(dst_prefixes_text, &dst_raw) ||
	    (src_list_file && parse_range_file(src_list_file, &src_raw)) ||
	    (dst_list_file && parse_range_file(dst_list_file, &dst_raw)) ||
	    normalize_ranges(&src_raw, &src_ranges) ||
	    normalize_ranges(&dst_raw, &dst_ranges) ||
	    (src_invert && !src_ranges.count) ||
	    (dst_invert && !dst_ranges.count)) {
		err = -EINVAL;
		goto out;
	}

	request_init(&request, AIROHA_NPU_POLICY_CMD_SET);
	if ((err = put_string(&request, AIROHA_NPU_POLICY_A_INGRESS, ingress)) ||
	    (err = put_string(&request, AIROHA_NPU_POLICY_A_EGRESS, egress)) ||
	    (err = put_string(&request, AIROHA_NPU_POLICY_A_SRC, src.address)) ||
	    (err = put_u8(&request, AIROHA_NPU_POLICY_A_SRC_PLEN, src.prefix)) ||
	    (err = put_string(&request, AIROHA_NPU_POLICY_A_DST, dst.address)) ||
	    (err = put_u8(&request, AIROHA_NPU_POLICY_A_DST_PLEN, dst.prefix)) ||
	    (err = put_string(&request, AIROHA_NPU_POLICY_A_NEXT_HOP, next_hop)) ||
	    (err = put_u32(&request, AIROHA_NPU_POLICY_A_MARK, (uint32_t)mark)) ||
	    (err = put_u16(&request, AIROHA_NPU_POLICY_A_DPORT_MIN, dport_min)) ||
	    (err = put_u16(&request, AIROHA_NPU_POLICY_A_DPORT_MAX, dport_max)))
		goto out;
	if (protocol &&
	    (err = put_u8(&request, AIROHA_NPU_POLICY_A_PROTOCOL, protocol)))
		goto out;
	if (!dec_ttl &&
	    (err = put_u8(&request, AIROHA_NPU_POLICY_A_DEC_TTL, 0)))
		goto out;
	if ((err = put_u32(&request, AIROHA_NPU_POLICY_A_SRC_RANGE_COUNT,
			   src_ranges.count)) ||
	    (err = put_u32(&request, AIROHA_NPU_POLICY_A_DST_RANGE_COUNT,
			   dst_ranges.count)) ||
	    (err = put_ranges(&request, AIROHA_NPU_POLICY_A_SRC_RANGES,
			      &src_ranges)) ||
	    (err = put_ranges(&request, AIROHA_NPU_POLICY_A_DST_RANGES,
			      &dst_ranges)) ||
	    (err = put_u8(&request, AIROHA_NPU_POLICY_A_SRC_INVERT, src_invert)) ||
	    (err = put_u8(&request, AIROHA_NPU_POLICY_A_DST_INVERT, dst_invert)))
		goto out;
	if (capture_text) {
		snprintf(source_cidr, sizeof(source_cidr), "%s", capture_text);
		if ((err = put_string(&request, AIROHA_NPU_POLICY_A_CAPTURE,
				      source_cidr)))
			goto out;
	}
	err = send_policy(fd, family, &request);
out:
	range_list_free(&src_raw);
	range_list_free(&dst_raw);
	range_list_free(&src_ranges);
	range_list_free(&dst_ranges);
	return err;
}

static int simple_command(int fd, int family, uint16_t command)
{
	struct request request;

	request_init(&request, command);
	return send_policy(fd, family, &request);
}

static int status(int fd, int family)
{
	char buffer[8192];
	struct request request;
	uint32_t sequence;
	int err;

	request_init(&request, AIROHA_NPU_POLICY_CMD_GET);
	request.nlh.nlmsg_type = family;
	request.nlh.nlmsg_seq = sequence = (uint32_t)getpid() ^ 0xa5a5U;
	err = send_request(fd, &request);
	if (err)
		return err;
	for (;;) {
		struct nlmsghdr *header;
		ssize_t received = recv(fd, buffer, sizeof(buffer), 0);

		if (received < 0)
			return -errno;
		for (header = (struct nlmsghdr *)buffer;
		     NLMSG_OK(header, received); header = NLMSG_NEXT(header, received)) {
			struct genlmsghdr *genlh;
			struct nlattr *attr;
			int remaining;

			if (header->nlmsg_seq != sequence)
				continue;
			if (header->nlmsg_type == NLMSG_ERROR)
				return ((struct nlmsgerr *)NLMSG_DATA(header))->error;
			genlh = NLMSG_DATA(header);
			remaining = header->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
			attr = (struct nlattr *)((char *)genlh + GENL_HDRLEN);
			while (NLA_OK(attr, remaining)) {
				uint32_t value = 0;

				if (attr->nla_len >= NLA_HDRLEN + sizeof(value))
					memcpy(&value, (char *)attr + NLA_HDRLEN,
					       sizeof(value));
				switch (attr->nla_type & NLA_TYPE_MASK) {
				case AIROHA_NPU_POLICY_A_ENABLED:
					printf("enabled=%u\n", value);
					break;
				case AIROHA_NPU_POLICY_A_MARK:
					printf("mark=0x%x\n", value);
					break;
				case AIROHA_NPU_POLICY_A_RX_PACKETS:
					printf("rx_packets=%u\n", value);
					break;
				case AIROHA_NPU_POLICY_A_TX_PACKETS:
					printf("tx_packets=%u\n", value);
					break;
				case AIROHA_NPU_POLICY_A_SRC_RANGE_COUNT:
					printf("src_ranges=%u\n", value);
					break;
				case AIROHA_NPU_POLICY_A_DST_RANGE_COUNT:
					printf("dst_ranges=%u\n", value);
					break;
				case AIROHA_NPU_POLICY_A_POLICY_RULE_COUNT:
					printf("policy_rules=%u\n", value);
					break;
				case AIROHA_NPU_POLICY_A_POLICY_LIST_COUNT:
					printf("policy_lists=%u\n", value);
					break;
				case AIROHA_NPU_POLICY_A_POLICY_ACTION_COUNT:
					printf("policy_actions=%u\n", value);
					break;
				case AIROHA_NPU_POLICY_A_FLOW_CACHE_HITS:
					printf("flow_hits=%u\n", value);
					break;
				case AIROHA_NPU_POLICY_A_FLOW_CACHE_MISSES:
					printf("flow_misses=%u\n", value);
					break;
				case AIROHA_NPU_POLICY_A_FLOW_CACHE_INSERTS:
					printf("flow_inserts=%u\n", value);
					break;
				case AIROHA_NPU_POLICY_A_FLOW_CACHE_EVICTIONS:
					printf("flow_evictions=%u\n", value);
					break;
				case AIROHA_NPU_POLICY_A_FLOW_CACHE_STALE:
					printf("flow_stale=%u\n", value);
					break;
				default:
					break;
				}
				attr = NLA_NEXT(attr, remaining);
			}
			return 0;
		}
	}
}

static int self_test(void)
{
	struct cidr cidr;
	struct range_list ranges = {};
	struct request req;
	struct nlattr *attr;
	int remaining, count = 0;
	uint32_t seen_mark = 0, seen_range_count = 0;
	size_t seen_range_bytes = 0;

	if (parse_cidr("192.168.199.1/24", &cidr) ||
	    strcmp(cidr.address, "192.168.199.1") || cidr.prefix != 24)
		return 1;
	if (!parse_cidr("192.168.199.1/33", &cidr))
		return 1;
	if (!parse_cidr("fd00::1/64", &cidr))
		return 1;
	if (range_list_add(&ranges, 0x0a000000U, 0x0a0000ffU) ||
	    range_list_add(&ranges, 0xc0a8c700U, 0xc0a8c7ffU))
		return 1;

	/* Verify multi-attribute packing appends sequentially with NLA alignment */
	request_init(&req, AIROHA_NPU_POLICY_CMD_SET);
	if (put_string(&req, AIROHA_NPU_POLICY_A_INGRESS, "br-lan") ||
	    put_string(&req, AIROHA_NPU_POLICY_A_EGRESS, "lan4") ||
	    put_u8(&req, AIROHA_NPU_POLICY_A_SRC_PLEN, 24) ||
	    put_u16(&req, AIROHA_NPU_POLICY_A_DPORT_MIN, 20000) ||
		put_u32(&req, AIROHA_NPU_POLICY_A_MARK, 0x100U) ||
		put_u32(&req, AIROHA_NPU_POLICY_A_SRC_RANGE_COUNT,
			(uint32_t)ranges.count) ||
		put_ranges(&req, AIROHA_NPU_POLICY_A_SRC_RANGES, &ranges))
		return 1;

	remaining = req.nlh.nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
	attr = (struct nlattr *)((char *)&req + NLMSG_LENGTH(GENL_HDRLEN));
	while (NLA_OK(attr, remaining)) {
		if ((attr->nla_type & NLA_TYPE_MASK) == AIROHA_NPU_POLICY_A_MARK)
			memcpy(&seen_mark, (char *)attr + NLA_HDRLEN, sizeof(seen_mark));
		if ((attr->nla_type & NLA_TYPE_MASK) ==
		    AIROHA_NPU_POLICY_A_SRC_RANGE_COUNT)
			memcpy(&seen_range_count, (char *)attr + NLA_HDRLEN,
			       sizeof(seen_range_count));
		if ((attr->nla_type & NLA_TYPE_MASK) ==
		    AIROHA_NPU_POLICY_A_SRC_RANGES)
			seen_range_bytes = attr->nla_len - NLA_HDRLEN;
		count++;
		attr = NLA_NEXT(attr, remaining);
	}
	if (count != 7 || remaining != 0 || seen_mark != 0x100U ||
	    seen_range_count != 2U ||
	    seen_range_bytes != 2U * sizeof(struct airoha_npu_policy_range))
		return 1;
	range_list_free(&ranges);
	return 0;
}

static int write_test_file(const char *text, char *path, size_t path_size)
{
	FILE *file;
	int fd;

	snprintf(path, path_size, "/tmp/npu-range-XXXXXX");
	fd = mkstemp(path);
	if (fd < 0)
		return -errno;
	file = fdopen(fd, "w");
	if (!file) {
		close(fd);
		unlink(path);
		return -errno;
	}
	if (fputs(text, file) == EOF) {
		fclose(file);
		unlink(path);
		return -EIO;
	}
	if (fclose(file)) {
		unlink(path);
		return -EIO;
	}
	return 0;
}

static int range_self_test(void)
{
	struct range_list raw = {}, ranges = {};
	char file_name[64];
	int err = 1;

	if (parse_range_text("192.168.128.0/17,192.168.0.0/17,"
			     "203.0.113.0/24,200.0.0.0/7", &raw) ||
	    normalize_ranges(&raw, &ranges) || ranges.count != 4U)
		goto out;
	if (ranges.item[0].start != 0xc0a80000U ||
	    ranges.item[0].end != 0xc0a8ffffU ||
	    ranges.item[1].start != 0xc8000000U ||
	    ranges.item[1].end != 0xc8ffffffU ||
	    ranges.item[2].start != 0xc9000000U ||
	    ranges.item[2].end != 0xc9ffffffU ||
	    ranges.item[3].start != 0xcb007100U ||
	    ranges.item[3].end != 0xcb0071ffU)
		goto out;
	range_list_free(&raw);
	range_list_free(&ranges);
	if (write_test_file("# comment\n10.0.0.0/8\n10.1.0.0/16\n"
			    "11.0.0.0/8\n2a00::/16\n",
			    file_name, sizeof(file_name)) ||
	    parse_range_file(file_name, &raw) ||
	    normalize_ranges(&raw, &ranges) || ranges.count != 2U)
		goto out;
	unlink(file_name);
	range_list_free(&raw);
	range_list_free(&ranges);
	if (write_test_file("not-a-cidr\n", file_name, sizeof(file_name)) ||
	    parse_range_file(file_name, &raw) == 0)
		goto out;
	unlink(file_name);
	range_list_free(&raw);
	range_list_free(&ranges);
	for (size_t i = 0; i <= AIROHA_NPU_POLICY_MAX_RANGES_PER_SET; i++) {
		if (range_list_add(&raw, (uint32_t)(i * 2U),
				   (uint32_t)(i * 2U)))
			goto out;
	}
	if (normalize_ranges(&raw, &ranges) != -EFBIG)
		goto out;
	range_list_free(&raw);
	range_list_free(&ranges);
	err = 0;
out:
	range_list_free(&raw);
	range_list_free(&ranges);
	return err;
}

static int range_stats(const char *path)
{
	struct range_list raw = {}, ranges = {};
	int err;

	err = parse_range_file(path, &raw);
	if (!err)
		err = normalize_ranges(&raw, &ranges);
	if (!err)
		printf("ranges=%zu max=%u\n", ranges.count,
		       AIROHA_NPU_POLICY_MAX_RANGES_PER_SET);
	range_list_free(&raw);
	range_list_free(&ranges);
	return err;
}

static uint32_t stable_id(const char *text)
{
	uint32_t hash = 2166136261U;

	while (*text) {
		hash ^= (uint8_t)*text++;
		hash *= 16777619U;
	}
	return hash ? hash : 1U;
}

static int parse_u32(const char *text, uint32_t *value)
{
	char *end;
	unsigned long parsed;

	errno = 0;
	parsed = strtoul(text, &end, 0);
	if (errno || !*text || *end || parsed > UINT32_MAX)
		return -EINVAL;
	*value = (uint32_t)parsed;
	return 0;
}

static int copy_string(char *destination, size_t size, const char *source)
{
	size_t length = strlen(source);

	if (!length || length >= size)
		return -EINVAL;
	memcpy(destination, source, length + 1U);
	return 0;
}

static int append_list_ranges(struct airoha_npu_policy_snapshot *snapshot,
			      struct airoha_npu_policy_wire_list *wire,
			      uint32_t list_id, const char *path)
{
	struct range_list raw = {}, ranges = {};
	uint32_t offset = snapshot->range_count;
	int err;

	err = parse_range_file(path, &raw);
	if (!err)
		err = normalize_ranges(&raw, &ranges);
	if (err)
		goto out;
	if (!ranges.count || ranges.count > AIROHA_NPU_POLICY_MAX_RANGES_PER_SET ||
	    ranges.count > AIROHA_NPU_POLICY_MAX_RANGES - offset) {
		err = -EFBIG;
		goto out;
	}
	memcpy(&snapshot->ranges[offset], ranges.item,
	       ranges.count * sizeof(ranges.item[0]));
	wire->list_id = list_id;
	wire->range_offset = offset;
	wire->range_count = ranges.count;
	snapshot->range_count += ranges.count;
out:
	range_list_free(&raw);
	range_list_free(&ranges);
	return err;
}

static int build_snapshot(const char *path,
			  struct airoha_npu_policy_snapshot *snapshot)
{
	char line[1024];
	char list_names[AIROHA_NPU_POLICY_MAX_LISTS][64] = {};
	char list_files[AIROHA_NPU_POLICY_MAX_LISTS][256] = {};
	uint8_t rule_seen[AIROHA_NPU_POLICY_MAX_RULES] = {};
	uint32_t action_seen = 1U;
	FILE *file;
	int err = 0;

	memset(snapshot, 0, sizeof(*snapshot));
	snapshot->magic = AIROHA_NPU_POLICY_SNAPSHOT_MAGIC;
	snapshot->version = AIROHA_NPU_POLICY_FAMILY_VERSION;
	file = fopen(path, "r");
	if (!file)
		return -errno;
	while (fgets(line, sizeof(line), file)) {
		char *saveptr = NULL;
		char *op, *p1, *p2, *p3, *p4, *p5, *p6, *p7, *p8, *p9, *p10, *p11, *p12;
		uint32_t value, rule_index;

		if (strlen(line) == sizeof(line) - 1U && line[sizeof(line) - 2U] != '\n') {
			err = -EINVAL;
			break;
		}
		op = strtok_r(line, " \t\r\n", &saveptr);
		if (!op || op[0] == '#')
			continue;
		if (!strcmp(op, "capture")) {
			p1 = strtok_r(NULL, " \t\r\n", &saveptr);
			if (!p1 || copy_string(snapshot->capture, sizeof(snapshot->capture), p1)) {
				err = -EINVAL;
				break;
			}
		} else if (!strcmp(op, "action")) {
			p1 = strtok_r(NULL, " \t\r\n", &saveptr);
			p2 = strtok_r(NULL, " \t\r\n", &saveptr);
			p3 = strtok_r(NULL, " \t\r\n", &saveptr);
			p4 = strtok_r(NULL, " \t\r\n", &saveptr);
			if (!p1 || !p2 || !p3 || !p4 || parse_u32(p1, &value) || !value ||
			    value >= AIROHA_NPU_POLICY_MAX_ACTIONS ||
			    snapshot->actions[value].action_id ||
			    parse_u32(p2, &snapshot->actions[value].mark) ||
			    copy_string(snapshot->actions[value].gateway,
					sizeof(snapshot->actions[value].gateway), p3) ||
			    copy_string(snapshot->actions[value].egress,
					sizeof(snapshot->actions[value].egress), p4)) {
				err = -EINVAL;
				break;
			}
			snapshot->actions[value].action_id = value;
			if (value >= action_seen)
				action_seen = value + 1U;
		} else if (!strcmp(op, "list")) {
			p1 = strtok_r(NULL, " \t\r\n", &saveptr);
			p2 = strtok_r(NULL, " \t\r\n", &saveptr);
			if (!p1 || !p2 || snapshot->list_count >= AIROHA_NPU_POLICY_MAX_LISTS ||
			    copy_string(list_names[snapshot->list_count],
					 sizeof(list_names[0]), p1) ||
			    copy_string(list_files[snapshot->list_count],
					 sizeof(list_files[0]), p2)) {
				err = -EINVAL;
				break;
			}
			snapshot->list_count++;
		} else if (!strcmp(op, "rule")) {
			p1 = strtok_r(NULL, " \t\r\n", &saveptr);
			p2 = strtok_r(NULL, " \t\r\n", &saveptr);
			p3 = strtok_r(NULL, " \t\r\n", &saveptr);
			p4 = strtok_r(NULL, " \t\r\n", &saveptr);
			p5 = strtok_r(NULL, " \t\r\n", &saveptr);
			p6 = strtok_r(NULL, " \t\r\n", &saveptr);
			p7 = strtok_r(NULL, " \t\r\n", &saveptr);
			p8 = strtok_r(NULL, " \t\r\n", &saveptr);
			p9 = strtok_r(NULL, " \t\r\n", &saveptr);
			p10 = strtok_r(NULL, " \t\r\n", &saveptr);
			p11 = strtok_r(NULL, " \t\r\n", &saveptr);
			p12 = strtok_r(NULL, " \t\r\n", &saveptr);
			if (!p1 || !p2 || !p3 || !p4 || !p5 || !p6 || !p7 || !p8 ||
			    !p9 || !p10 || !p11 || !p12 || parse_u32(p1, &rule_index) ||
			    rule_index >= AIROHA_NPU_POLICY_MAX_RULES || rule_seen[rule_index] ||
			    parse_u32(p2, &snapshot->rules[rule_index].action_id) ||
			    copy_string(snapshot->rules[rule_index].ingress,
					 sizeof(snapshot->rules[rule_index].ingress), p3) ||
			    parse_u32(p5, &value)) {
				err = -EINVAL;
				break;
			}
			snapshot->rules[rule_index].priority = rule_index;
			snapshot->rules[rule_index].src_list_id = !strcmp(p4, "-") ?
				UINT32_MAX : stable_id(p4);
			if (value > 1U) {
				err = -EINVAL;
				break;
			}
			snapshot->rules[rule_index].src_invert = (uint8_t)value;
			if (parse_u32(p7, &value)) {
				err = -EINVAL;
				break;
			}
			snapshot->rules[rule_index].dst_list_id = !strcmp(p6, "-") ?
				UINT32_MAX : stable_id(p6);
			if (value > 1U) {
				err = -EINVAL;
				break;
			}
			snapshot->rules[rule_index].dst_invert = (uint8_t)value;
			if (parse_u32(p8, &snapshot->rules[rule_index].proto) ||
			    snapshot->rules[rule_index].proto > 255U ||
			    parse_u32(p9, &value) || value > 65535U) {
				err = -EINVAL;
				break;
			}
			snapshot->rules[rule_index].dport_min = (uint16_t)value;
			if (parse_u32(p10, &value) || value > 65535U) {
				err = -EINVAL;
				break;
			}
			snapshot->rules[rule_index].dport_max = (uint16_t)value;
			if (parse_u32(p11, &value) || value > 1U) {
				err = -EINVAL;
				break;
			}
			snapshot->rules[rule_index].dec_ttl = (uint8_t)value;
			if (parse_u32(p12, &value) || value > 1U) {
				err = -EINVAL;
				break;
			}
			snapshot->rules[rule_index].direct_mode = (uint8_t)value;
			rule_seen[rule_index] = 1;
			if (rule_index + 1U > snapshot->rule_count)
				snapshot->rule_count = rule_index + 1U;
		} else {
			err = -EINVAL;
			break;
		}
	}
	if (ferror(file))
		err = -EIO;
	fclose(file);
	if (err)
		return err;
	if (!snapshot->capture[0] || !snapshot->rule_count)
		return -EINVAL;
	snapshot->action_count = action_seen;
	for (uint32_t i = 0; i < snapshot->list_count; i++) {
		err = append_list_ranges(snapshot, &snapshot->lists[i],
					stable_id(list_names[i]), list_files[i]);
		if (err)
			return err;
	}
	for (uint32_t i = 0; i < snapshot->rule_count; i++) {
		struct airoha_npu_policy_wire_rule *rule = &snapshot->rules[i];
		rule->flags = AIROHA_NPU_POLICY_WIRE_VALID |
			      AIROHA_NPU_POLICY_WIRE_MATCH_INGRESS;
		if (rule->src_list_id != UINT32_MAX)
			rule->flags |= AIROHA_NPU_POLICY_WIRE_MATCH_SRC;
		if (rule->dst_list_id != UINT32_MAX)
			rule->flags |= AIROHA_NPU_POLICY_WIRE_MATCH_DST;
		if (rule->src_invert)
			rule->flags |= AIROHA_NPU_POLICY_WIRE_SRC_INVERT;
		if (rule->dst_invert)
			rule->flags |= AIROHA_NPU_POLICY_WIRE_DST_INVERT;
		if (rule->proto)
			rule->flags |= AIROHA_NPU_POLICY_WIRE_MATCH_PROTO;
		if (rule->dport_min || rule->dport_max != 65535U)
			rule->flags |= AIROHA_NPU_POLICY_WIRE_MATCH_DPORT;
		if (rule->action_id >= snapshot->action_count && rule->action_id)
			return -EINVAL;
		if (rule->action_id && rule->direct_mode) {
			fprintf(stderr,
				"snapshot: direct mode is valid only for action zero\n");
			return -EINVAL;
		}
	}
	return 0;
}

static int set_snapshot(int fd, int family, const char *path)
{
	struct airoha_npu_policy_snapshot *snapshot;
	struct request request;
	int err;

	snapshot = calloc(1, sizeof(*snapshot));
	if (!snapshot)
		return -ENOMEM;
	err = build_snapshot(path, snapshot);
	if (err)
		goto out;
	request_init(&request, AIROHA_NPU_POLICY_CMD_SET);
	if (!put_attr(&request, AIROHA_NPU_POLICY_A_SNAPSHOT, snapshot,
		      sizeof(*snapshot)))
		err = -EMSGSIZE;
	else
		err = send_policy(fd, family, &request);
out:
	free(snapshot);
	return err;
}

static int snapshot_stats(const char *path)
{
	struct airoha_npu_policy_snapshot *snapshot;
	int err;

	snapshot = calloc(1, sizeof(*snapshot));
	if (!snapshot)
		return -ENOMEM;
	err = build_snapshot(path, snapshot);
	if (!err)
		printf("rules=%u actions=%u lists=%u ranges=%u\n",
		       snapshot->rule_count, snapshot->action_count,
		       snapshot->list_count, snapshot->range_count);
	free(snapshot);
	return err;
}

int main(int argc, char **argv)
{
	int fd, family, err;

	if (argc == 2 && !strcmp(argv[1], "self-test")) {
		if (self_test()) {
			fprintf(stderr, "self-test failed\n");
			return 1;
		}
		return 0;
	}
	if (argc == 2 && !strcmp(argv[1], "prefix-self-test")) {
		if (range_self_test()) {
			fprintf(stderr, "prefix-self-test failed\n");
			return 1;
		}
		return 0;
	}
	if (argc == 2 && !strcmp(argv[1], "range-self-test")) {
		if (range_self_test()) {
			fprintf(stderr, "range-self-test failed\n");
			return 1;
		}
		return 0;
	}
	if (argc == 3 && !strcmp(argv[1], "range-stats")) {
		err = range_stats(argv[2]);
		if (err < 0)
			fprintf(stderr, "range-stats: %s\n", strerror(-err));
		return err ? 1 : 0;
	}
	if (argc == 3 && !strcmp(argv[1], "snapshot-stats")) {
		err = snapshot_stats(argv[2]);
		if (err < 0)
			fprintf(stderr, "snapshot-stats: %s\n", strerror(-err));
		return err ? 1 : 0;
	}
	if (argc < 2) {
		fprintf(stderr, "usage: %s set --snapshot-file FILE|status|clear\n",
			argv[0]);
		return 2;
	}
	fd = open_netlink();
	if (fd < 0) {
		fprintf(stderr, "netlink open: %s\n", strerror(-fd));
		return 1;
	}
	family = resolve_family(fd);
	if (family < 0) {
		fprintf(stderr, "resolve %s: %s\n", AIROHA_NPU_POLICY_FAMILY_NAME,
			strerror(-family));
		close(fd);
		return 1;
	}
	if (!strcmp(argv[1], "set") && argc == 4 &&
	    !strcmp(argv[2], "--snapshot-file"))
		err = set_snapshot(fd, family, argv[3]);
	else if (!strcmp(argv[1], "set"))
		err = set_policy(fd, family, argc - 1, argv + 1);
	else if (!strcmp(argv[1], "status"))
		err = status(fd, family);
	else if (!strcmp(argv[1], "clear"))
		err = simple_command(fd, family, AIROHA_NPU_POLICY_CMD_CLEAR);
	else
		err = -EINVAL;
	close(fd);
	if (err < 0) {
		fprintf(stderr, "%s: %s\n", AIROHA_NPU_POLICY_FAMILY_NAME,
			strerror(-err));
		return 1;
	}
	return 0;
}

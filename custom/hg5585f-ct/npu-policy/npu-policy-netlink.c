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
#include <unistd.h>

#include "npu_policy_abi.h"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define POLICY_REQUEST_SIZE 4096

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

struct prefix_list {
	struct airoha_npu_policy_prefix item[AIROHA_NPU_POLICY_MAX_PREFIXES];
	size_t count;
};

static int compare_prefix(const void *a, const void *b)
{
	const struct airoha_npu_policy_prefix *left = a;
	const struct airoha_npu_policy_prefix *right = b;
	int left_length = __builtin_popcount(left->mask);
	int right_length = __builtin_popcount(right->mask);

	if (left_length != right_length)
		return right_length - left_length;
	if (left->network < right->network)
		return -1;
	return left->network > right->network;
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

static int parse_prefix_list(const char *text, struct prefix_list *list)
{
	char *copy, *token, *saveptr = NULL;
	int err = -EINVAL;
	size_t length;

	memset(list, 0, sizeof(*list));
	if (!text)
		return 0;
	length = strlen(text);
	if (!length || length > 2048)
		return -EINVAL;
	copy = malloc(length + 1);
	if (!copy)
		return -ENOMEM;
	memcpy(copy, text, length + 1);
	for (token = strtok_r(copy, ",", &saveptr); token;
	     token = strtok_r(NULL, ",", &saveptr)) {
		struct airoha_npu_policy_prefix *entry;
		struct in_addr address;
		struct cidr cidr;
		uint32_t mask;

		if (list->count >= AIROHA_NPU_POLICY_MAX_PREFIXES ||
		    parse_cidr(token, &cidr) ||
		    inet_pton(AF_INET, cidr.address, &address) != 1)
			goto out;
		mask = cidr.prefix ? UINT32_MAX << (32 - cidr.prefix) : 0;
		entry = &list->item[list->count++];
		entry->network = ntohl(address.s_addr) & mask;
		entry->mask = mask;
	}
	qsort(list->item, list->count, sizeof(list->item[0]), compare_prefix);
	err = list->count ? 0 : -EINVAL;
out:
	free(copy);
	return err;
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

static int put_prefix_list(struct request *request, uint16_t type,
			   const struct prefix_list *list)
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
	int fd;

	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
	if (fd < 0)
		return -errno;
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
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
	const char *capture_text = NULL;
	uint16_t dport_min = 0, dport_max = 65535;
	uint8_t protocol = 0, src_invert = 0, dst_invert = 0;
	int dec_ttl = 1;
	struct cidr src, dst, capture;
	struct prefix_list src_prefixes, dst_prefixes;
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
	if (parse_cidr(source_cidr, &src) || parse_cidr(destination_cidr, &dst) ||
	    parse_prefix_list(src_prefixes_text, &src_prefixes) ||
	    parse_prefix_list(dst_prefixes_text, &dst_prefixes))
		return -EINVAL;
	if (capture_text && parse_cidr(capture_text, &capture))
		return -EINVAL;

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
		return err;
	if (protocol &&
	    (err = put_u8(&request, AIROHA_NPU_POLICY_A_PROTOCOL, protocol)))
		return err;
	if (!dec_ttl &&
	    (err = put_u8(&request, AIROHA_NPU_POLICY_A_DEC_TTL, 0)))
		return err;
	if ((err = put_prefix_list(&request, AIROHA_NPU_POLICY_A_SRC_PREFIXES,
				   &src_prefixes)) ||
	    (err = put_prefix_list(&request, AIROHA_NPU_POLICY_A_DST_PREFIXES,
				   &dst_prefixes)) ||
	    (err = put_u8(&request, AIROHA_NPU_POLICY_A_SRC_INVERT, src_invert)) ||
	    (err = put_u8(&request, AIROHA_NPU_POLICY_A_DST_INVERT, dst_invert)))
		return err;
	if (capture_text) {
		snprintf(source_cidr, sizeof(source_cidr), "%s", capture_text);
		if ((err = put_string(&request, AIROHA_NPU_POLICY_A_CAPTURE,
				      source_cidr)))
			return err;
	}
	return send_policy(fd, family, &request);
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
	struct request req;
	struct nlattr *attr;
	int remaining, count = 0;
	uint32_t seen_mark = 0;

	if (parse_cidr("192.168.199.1/24", &cidr) ||
	    strcmp(cidr.address, "192.168.199.1") || cidr.prefix != 24)
		return 1;
	if (!parse_cidr("192.168.199.1/33", &cidr))
		return 1;
	if (!parse_cidr("fd00::1/64", &cidr))
		return 1;

	/* Verify multi-attribute packing appends sequentially with NLA alignment */
	request_init(&req, AIROHA_NPU_POLICY_CMD_SET);
	if (put_string(&req, AIROHA_NPU_POLICY_A_INGRESS, "br-lan") ||
	    put_string(&req, AIROHA_NPU_POLICY_A_EGRESS, "lan4") ||
	    put_u8(&req, AIROHA_NPU_POLICY_A_SRC_PLEN, 24) ||
	    put_u16(&req, AIROHA_NPU_POLICY_A_DPORT_MIN, 20000) ||
	    put_u32(&req, AIROHA_NPU_POLICY_A_MARK, 0x100U))
		return 1;

	remaining = req.nlh.nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
	attr = (struct nlattr *)((char *)&req + NLMSG_LENGTH(GENL_HDRLEN));
	while (NLA_OK(attr, remaining)) {
		if ((attr->nla_type & NLA_TYPE_MASK) == AIROHA_NPU_POLICY_A_MARK)
			memcpy(&seen_mark, (char *)attr + NLA_HDRLEN, sizeof(seen_mark));
		count++;
		attr = NLA_NEXT(attr, remaining);
	}
	if (count != 5 || remaining != 0 || seen_mark != 0x100U)
		return 1;
	return 0;
}

static int prefix_self_test(void)
{
	char text[2048];
	char item[32];
	struct prefix_list list;
	size_t offset = 0;
	int i;

	for (i = 0; i < AIROHA_NPU_POLICY_MAX_PREFIXES; i++) {
		int length = snprintf(item, sizeof(item), "%s10.0.%d.%d/32",
				      i ? "," : "", i / 254, i % 254 + 1);

		if (length <= 0 || offset + length >= sizeof(text))
			return 1;
		memcpy(text + offset, item, length + 1);
		offset += length;
	}
	if (parse_prefix_list(text, &list) ||
	    list.count != AIROHA_NPU_POLICY_MAX_PREFIXES)
		return 1;
	if (offset + strlen(",10.1.0.1/32") >= sizeof(text))
		return 1;
	strcat(text, ",10.1.0.1/32");
	if (!parse_prefix_list(text, &list))
		return 1;
	if (!parse_prefix_list("10.0.0.1/33", &list))
		return 1;
	if (parse_prefix_list("10.0.0.0/8,10.1.1.1/32,10.2.0.0/24", &list) ||
	    __builtin_popcount(list.item[0].mask) != 32 ||
	    __builtin_popcount(list.item[1].mask) != 24 ||
	    __builtin_popcount(list.item[2].mask) != 8)
		return 1;
	if (!airoha_npu_policy_prefix_contains(0xc0a80000, 0xffff0000,
						0xc0a8c700, 0xffffff00) ||
	    airoha_npu_policy_prefix_contains(0xc0a80000, 0xffff0000,
						0xc0a9c700, 0xffffff00) ||
	    airoha_npu_policy_prefix_contains(0xc0a8c700, 0xffffff00,
						0xc0a80000, 0xffff0000))
		return 1;
	return 0;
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
		if (prefix_self_test()) {
			fprintf(stderr, "prefix-self-test failed\n");
			return 1;
		}
		return 0;
	}
	if (argc < 2) {
		fprintf(stderr, "usage: %s set|status|clear\n", argv[0]);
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
	if (!strcmp(argv[1], "set"))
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

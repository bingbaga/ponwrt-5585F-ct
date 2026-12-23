#define _GNU_SOURCE
#include "mieru_crypto.h"
#include "mieru_proto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define TX_BATCH_CAP  (128U * 1024U)
#define RX_BUF_CAP    (128U * 1024U)

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void fill_random(uint8_t *buf, size_t n)
{
	size_t off = 0;

	while (off < n) {
		ssize_t r = getrandom(buf + off, n - off, 0);
		if (r > 0) {
			off += (size_t)r;
		} else if (errno != EINTR) {
			for (size_t i = off; i < n; i++)
				buf[i] = (uint8_t)(i * 131U + 17U);
			break;
		}
	}
}

/* Fast non-crypto PRNG for padding bytes only (never used for keys/nonces) */
struct pad_rng {
	uint64_t s;
};

static inline uint32_t pad_next(struct pad_rng *r)
{
	uint64_t x = r->s;
	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	r->s = x;
	return (uint32_t)((x * 2685821657736338717ULL) >> 32);
}

static void pad_fill(struct pad_rng *r, uint8_t *buf, size_t n)
{
	size_t i = 0;

	while (i + 4U <= n) {
		uint32_t v = pad_next(r);
		memcpy(buf + i, &v, 4U);
		i += 4U;
	}
	while (i < n)
		buf[i++] = (uint8_t)pad_next(r);
}

struct key_cache {
	int64_t window;
	uint8_t keys[3][MIERU_KEY_LEN]; /* -1, 0, +1 */
};

static void key_cache_refresh(struct key_cache *kc, const char *user,
			      const char *pass, int64_t now)
{
	int64_t w = now / 120;

	if (w == kc->window)
		return;
	mieru_derive_key(user, pass, now, -1, kc->keys[0]);
	mieru_derive_key(user, pass, now,  0, kc->keys[1]);
	mieru_derive_key(user, pass, now,  1, kc->keys[2]);
	kc->window = w;
}

static int open_tun(const char *name, int mtu)
{
	struct ifreq ifr;
	int fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);

	if (fd < 0) {
		perror("open /dev/net/tun");
		return -1;
	}
	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
	snprintf(ifr.ifr_name, IFNAMSIZ, "%s", name);
	if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
		perror("ioctl TUNSETIFF");
		close(fd);
		return -1;
	}
	if (mtu > 0) {
		int s = socket(AF_INET, SOCK_DGRAM, 0);
		if (s >= 0) {
			memset(&ifr, 0, sizeof(ifr));
			snprintf(ifr.ifr_name, IFNAMSIZ, "%s", name);
			ifr.ifr_mtu = mtu;
			ioctl(s, SIOCSIFMTU, &ifr);
			close(s);
		}
	}
	return fd;
}

static void tune_tcp(int fd)
{
	int one = 1;
	int buf = 2 * 1024 * 1024;

	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
	setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
}

static int make_listener(const char *bind_ip, uint16_t port)
{
	struct sockaddr_in sa;
	int one = 1;
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		perror("socket");
		return -1;
	}
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	if (!bind_ip || !bind_ip[0]) {
		sa.sin_addr.s_addr = INADDR_ANY;
	} else if (inet_pton(AF_INET, bind_ip, &sa.sin_addr) != 1) {
		fprintf(stderr, "invalid bind IP: %s\n", bind_ip);
		close(fd);
		return -1;
	}
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		perror("bind");
		close(fd);
		return -1;
	}
	if (listen(fd, 4) < 0) {
		perror("listen");
		close(fd);
		return -1;
	}
	return fd;
}

static int connect_peer(const char *bind_ip, const char *peer_ip, uint16_t port)
{
	struct sockaddr_in sa;
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		perror("socket");
		return -1;
	}
	if (bind_ip && bind_ip[0]) {
		struct sockaddr_in local;
		memset(&local, 0, sizeof(local));
		local.sin_family = AF_INET;
		if (inet_pton(AF_INET, bind_ip, &local.sin_addr) == 1)
			bind(fd, (struct sockaddr *)&local, sizeof(local));
	}
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	if (inet_pton(AF_INET, peer_ip, &sa.sin_addr) != 1) {
		fprintf(stderr, "invalid peer IP: %s\n", peer_ip);
		close(fd);
		return -1;
	}
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		perror("connect");
		close(fd);
		return -1;
	}
	tune_tcp(fd);
	int fl = fcntl(fd, F_GETFL, 0);
	fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	return fd;
}

struct stats {
	uint64_t tx_pkts, tx_bytes;
	uint64_t rx_pkts, rx_bytes;
	uint64_t auth_fail, replay_drop, bad_frame;
};

static int try_decrypt_header(const struct key_cache *kc, const char *user,
			      const uint8_t hdr[MIERU_HDR_WIRE_LEN],
			      uint8_t out_meta[MIERU_META_LEN],
			      uint8_t out_key[MIERU_KEY_LEN])
{
	uint8_t expect_nonce[MIERU_NONCE_LEN];

	memcpy(expect_nonce, hdr, MIERU_NONCE_LEN);
	mieru_nonce_set_user_hint(user, expect_nonce);
	if (mieru_ct_memcmp(expect_nonce + 20U, hdr + 20U, 4U) != 0)
		return -1;

	/* Try current window first (index 1), then -1 (0) and +1 (2) */
	static const int order[3] = { 1, 0, 2 };
	for (int i = 0; i < 3; i++) {
		const uint8_t *k = kc->keys[order[i]];
		if (mieru_xchacha20_poly1305_decrypt(k, hdr, NULL, 0,
						     hdr + MIERU_NONCE_LEN,
						     MIERU_META_LEN,
						     hdr + MIERU_NONCE_LEN + MIERU_META_LEN,
						     out_meta) == 0) {
			memcpy(out_key, k, MIERU_KEY_LEN);
			return 0;
		}
	}
	return -1;
}

static size_t encode_segment(const uint8_t key[MIERU_KEY_LEN],
			     const char *user,
			     const uint8_t nonce_prefix[16],
			     uint32_t session_id, uint32_t seq,
			     uint8_t proto, const uint8_t *payload,
			     uint16_t payload_len, uint16_t max_pad,
			     struct pad_rng *rng, uint8_t *out)
{
	uint8_t nonce[MIERU_NONCE_LEN], pnonce[MIERU_NONCE_LEN];
	uint8_t meta_pt[MIERU_META_LEN];
	struct mieru_meta m;
	uint16_t pmid = max_pad ? (uint16_t)(pad_next(rng) % (max_pad + 1U)) : 0;
	uint16_t pend = max_pad ? (uint16_t)(pad_next(rng) % (max_pad + 1U)) : 0;
	size_t off = 0;

	memcpy(nonce, nonce_prefix, 16U);
	nonce[16] = (uint8_t)(seq);
	nonce[17] = (uint8_t)(seq >> 8);
	nonce[18] = (uint8_t)(seq >> 16);
	nonce[19] = (uint8_t)(seq >> 24);
	mieru_nonce_set_user_hint(user, nonce);

	memset(&m, 0, sizeof(m));
	m.protocol = proto;
	m.timestamp = (uint32_t)time(NULL);
	m.session_id = session_id;
	m.seq = seq;
	m.payload_len = payload_len;
	m.pad_len_mid = pmid;
	m.pad_len_end = pend;
	mieru_meta_encode(&m, meta_pt);

	memcpy(out + off, nonce, MIERU_NONCE_LEN);
	off += MIERU_NONCE_LEN;
	mieru_xchacha20_poly1305_encrypt(key, nonce, NULL, 0,
					 meta_pt, MIERU_META_LEN,
					 out + off, out + off + MIERU_META_LEN);
	const uint8_t *meta_ct = out + off;
	off += MIERU_META_LEN + MIERU_TAG_LEN;

	if (pmid) {
		pad_fill(rng, out + off, pmid);
		off += pmid;
	}

	memcpy(pnonce, nonce, MIERU_NONCE_LEN);
	pnonce[16] ^= 0xffU;
	pnonce[17] ^= 0xffU;
	pnonce[18] ^= 0xffU;
	pnonce[19] ^= 0xffU;
	mieru_xchacha20_poly1305_encrypt(key, pnonce, meta_ct, MIERU_META_LEN,
					 payload, payload_len,
					 out + off, out + off + payload_len);
	off += payload_len + MIERU_TAG_LEN;

	if (pend) {
		pad_fill(rng, out + off, pend);
		off += pend;
	}
	return off;
}

static int run_session(int tun_fd, int sock_fd, const char *user,
		       const char *pass, uint16_t max_pad, struct stats *st)
{
	struct key_cache kc;
	struct pad_rng rng;
	uint8_t nonce_prefix[16];
	uint32_t session_id = 0, tx_seq = 1;
	uint8_t *tx_buf = malloc(TX_BATCH_CAP);
	uint8_t *rx_buf = malloc(RX_BUF_CAP);
	uint8_t pkt[MIERU_MAX_PAYLOAD];
	uint8_t meta_pt[MIERU_META_LEN], dec_key[MIERU_KEY_LEN], pnonce[MIERU_NONCE_LEN];
	size_t tx_off = 0, tx_len = 0, rx_len = 0;
	int have_hdr = 0;
	struct mieru_meta cur_meta;
	int rc = 0;

	memset(&cur_meta, 0, sizeof(cur_meta));

	if (!tx_buf || !rx_buf) {
		free(tx_buf);
		free(rx_buf);
		return -1;
	}
	memset(&kc, 0, sizeof(kc));
	kc.window = -1;
	fill_random(nonce_prefix, sizeof(nonce_prefix));
	fill_random((uint8_t *)&session_id, sizeof(session_id));
	fill_random((uint8_t *)&rng.s, sizeof(rng.s));
	if (!rng.s)
		rng.s = 0x9e3779b97f4a7c15ULL;

	while (!g_stop) {
		int64_t now = (int64_t)time(NULL);
		key_cache_refresh(&kc, user, pass, now);

		/* Drain pending TCP write buffer first */
		while (tx_off < tx_len) {
			ssize_t w = send(sock_fd, tx_buf + tx_off, tx_len - tx_off, MSG_NOSIGNAL);
			if (w > 0) {
				tx_off += (size_t)w;
			} else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
				break;
			} else if (w < 0 && errno == EINTR) {
				continue;
			} else {
				rc = -1;
				goto out;
			}
		}
		if (tx_off == tx_len)
			tx_off = tx_len = 0;

		struct pollfd pfds[2];
		pfds[0].fd = tun_fd;
		pfds[0].events = (tx_len + MIERU_MAX_FRAME_LEN <= TX_BATCH_CAP) ? POLLIN : 0;
		pfds[1].fd = sock_fd;
		pfds[1].events = POLLIN | ((tx_off < tx_len) ? POLLOUT : 0);

		int pr = poll(pfds, 2, 200);
		if (pr < 0) {
			if (errno == EINTR)
				continue;
			rc = -1;
			goto out;
		}
		if (pr == 0)
			continue;

		/* Coalesced TUN -> TCP encrypted frames */
		if (pfds[0].revents & POLLIN) {
			for (int b = 0; b < 32 && tx_len + MIERU_MAX_FRAME_LEN <= TX_BATCH_CAP; b++) {
				ssize_t n = read(tun_fd, pkt, sizeof(pkt));
				if (n < 0) {
					if (errno == EAGAIN || errno == EWOULDBLOCK)
						break;
					if (errno == EINTR)
						continue;
					rc = -1;
					goto out;
				}
				if (n == 0)
					break;
				uint8_t ip_ver = (pkt[0] >> 4) & 0xfU;
				uint8_t proto = (ip_ver == 4) ? MIERU_PROTO_IPV4 :
						(ip_ver == 6) ? MIERU_PROTO_IPV6 : 0;
				if (!proto)
					continue;
				size_t flen = encode_segment(kc.keys[1], user, nonce_prefix,
							     session_id, tx_seq++, proto,
							     pkt, (uint16_t)n, max_pad, &rng,
							     tx_buf + tx_len);
				tx_len += flen;
				st->tx_pkts++;
				st->tx_bytes += (uint64_t)n;
			}
			while (tx_off < tx_len) {
				ssize_t w = send(sock_fd, tx_buf + tx_off, tx_len - tx_off, MSG_NOSIGNAL);
				if (w > 0) {
					tx_off += (size_t)w;
				} else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
					break;
				} else if (w < 0 && errno == EINTR) {
					continue;
				} else {
					rc = -1;
					goto out;
				}
			}
			if (tx_off == tx_len)
				tx_off = tx_len = 0;
		}

		/* TCP -> TUN decrypt & forward */
		if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
			for (;;) {
				if (rx_len == RX_BUF_CAP)
					break;
				ssize_t n = recv(sock_fd, rx_buf + rx_len, RX_BUF_CAP - rx_len, 0);
				if (n > 0) {
					rx_len += (size_t)n;
				} else if (n == 0) {
					rc = 0;
					goto out;
				} else if (errno == EAGAIN || errno == EWOULDBLOCK) {
					break;
				} else if (errno == EINTR) {
					continue;
				} else {
					rc = -1;
					goto out;
				}
			}

			size_t pos = 0;
			while (pos < rx_len) {
				if (!have_hdr) {
					if (rx_len - pos < MIERU_HDR_WIRE_LEN)
						break;
					if (try_decrypt_header(&kc, user, rx_buf + pos,
							       meta_pt, dec_key) != 0) {
						st->auth_fail++;
						rc = -1;
						goto out;
					}
					mieru_meta_decode(meta_pt, &cur_meta);
					if (cur_meta.payload_len > MIERU_MAX_PAYLOAD ||
					    cur_meta.pad_len_mid > MIERU_MAX_PAD ||
					    cur_meta.pad_len_end > MIERU_MAX_PAD) {
						st->bad_frame++;
						rc = -1;
						goto out;
					}
					int64_t skew = (int64_t)cur_meta.timestamp - now;
					if (skew < -MIERU_TIME_TOLERANCE_SEC || skew > MIERU_TIME_TOLERANCE_SEC) {
						st->replay_drop++;
						rc = -1;
						goto out;
					}
					have_hdr = 1;
				}
				size_t total = (size_t)MIERU_HDR_WIRE_LEN + cur_meta.pad_len_mid +
					       cur_meta.payload_len + MIERU_TAG_LEN + cur_meta.pad_len_end;
				if (rx_len - pos < total)
					break;

				const uint8_t *hdr = rx_buf + pos;
				const uint8_t *meta_ct = hdr + MIERU_NONCE_LEN;
				const uint8_t *pay_ct = hdr + MIERU_HDR_WIRE_LEN + cur_meta.pad_len_mid;
				const uint8_t *pay_tag = pay_ct + cur_meta.payload_len;

				memcpy(pnonce, hdr, MIERU_NONCE_LEN);
				pnonce[16] ^= 0xffU;
				pnonce[17] ^= 0xffU;
				pnonce[18] ^= 0xffU;
				pnonce[19] ^= 0xffU;
				if (mieru_xchacha20_poly1305_decrypt(dec_key, pnonce,
								     meta_ct, MIERU_META_LEN,
								     pay_ct, cur_meta.payload_len,
								     pay_tag, pkt) != 0) {
					st->auth_fail++;
					rc = -1;
					goto out;
				}
				if ((cur_meta.protocol == MIERU_PROTO_IPV4 ||
				     cur_meta.protocol == MIERU_PROTO_IPV6) &&
				    cur_meta.payload_len > 0) {
					ssize_t wn = write(tun_fd, pkt, cur_meta.payload_len);
					(void)wn;
					st->rx_pkts++;
					st->rx_bytes += cur_meta.payload_len;
				}
				pos += total;
				have_hdr = 0;
			}
			if (pos > 0) {
				if (pos < rx_len)
					memmove(rx_buf, rx_buf + pos, rx_len - pos);
				rx_len -= pos;
			}
		}
	}

out:
	free(tx_buf);
	free(rx_buf);
	return rc;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s --mode server|client --tun IFNAME --port PORT --user USER --pass PASS\n"
		"          [--bind IP] [--peer IP] [--mtu MTU] [--max-pad 0..255]\n", prog);
}

int main(int argc, char **argv)
{
	const char *mode = NULL, *tun_name = "diytun0", *bind_ip = "";
	const char *peer_ip = NULL, *user = "diytun", *pass = "diytun-secret";
	uint16_t port = 18443, max_pad = 0;
	int mtu = 1400;
	struct stats st;

	memset(&st, 0, sizeof(st));
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--mode") && i + 1 < argc) mode = argv[++i];
		else if (!strcmp(argv[i], "--tun") && i + 1 < argc) tun_name = argv[++i];
		else if (!strcmp(argv[i], "--bind") && i + 1 < argc) bind_ip = argv[++i];
		else if (!strcmp(argv[i], "--peer") && i + 1 < argc) peer_ip = argv[++i];
		else if (!strcmp(argv[i], "--port") && i + 1 < argc) port = (uint16_t)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--user") && i + 1 < argc) user = argv[++i];
		else if (!strcmp(argv[i], "--pass") && i + 1 < argc) pass = argv[++i];
		else if (!strcmp(argv[i], "--mtu") && i + 1 < argc) mtu = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--max-pad") && i + 1 < argc) max_pad = (uint16_t)atoi(argv[++i]);
		else { usage(argv[0]); return 2; }
	}
	if (!mode || (strcmp(mode, "server") && strcmp(mode, "client")) ||
	    max_pad > MIERU_MAX_PAD || (!strcmp(mode, "client") && !peer_ip)) {
		usage(argv[0]);
		return 2;
	}

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);
	signal(SIGPIPE, SIG_IGN);

	int tun_fd = open_tun(tun_name, mtu);
	if (tun_fd < 0)
		return 1;
	fprintf(stderr, "diytun: mode=%s tun=%s port=%u mtu=%d max_pad=%u crypto=%s\n",
		mode, tun_name, port, mtu, max_pad, mieru_crypto_backend());
	fflush(stderr);

	if (!strcmp(mode, "server")) {
		int lfd = make_listener(bind_ip, port);
		if (lfd < 0) {
			close(tun_fd);
			return 1;
		}
		while (!g_stop) {
			struct pollfd p = { .fd = lfd, .events = POLLIN };
			if (poll(&p, 1, 200) <= 0)
				continue;
			int cfd = accept(lfd, NULL, NULL);
			if (cfd < 0)
				continue;
			tune_tcp(cfd);
			int fl = fcntl(cfd, F_GETFL, 0);
			fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
			fprintf(stderr, "diytun: client connected\n");
			fflush(stderr);
			run_session(tun_fd, cfd, user, pass, max_pad, &st);
			close(cfd);
		}
		close(lfd);
	} else {
		while (!g_stop) {
			int cfd = connect_peer(bind_ip, peer_ip, port);
			if (cfd < 0) {
				sleep(1);
				continue;
			}
			fprintf(stderr, "diytun: connected to %s:%u\n", peer_ip, port);
			fflush(stderr);
			run_session(tun_fd, cfd, user, pass, max_pad, &st);
			close(cfd);
			if (!g_stop)
				sleep(1);
		}
	}

	close(tun_fd);
	fprintf(stderr, "diytun: exit crypto=%s tx_pkts=%llu tx_bytes=%llu rx_pkts=%llu rx_bytes=%llu auth_fail=%llu replay_drop=%llu bad_frame=%llu\n",
		mieru_crypto_backend(),
		(unsigned long long)st.tx_pkts, (unsigned long long)st.tx_bytes,
		(unsigned long long)st.rx_pkts, (unsigned long long)st.rx_bytes,
		(unsigned long long)st.auth_fail, (unsigned long long)st.replay_drop,
		(unsigned long long)st.bad_frame);
	return 0;
}

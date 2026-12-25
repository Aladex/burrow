/* SPDX-License-Identifier: MIT */
/*
 * A stand-in for burrow-relay in its udp2tcp mode, for tests/relay/run.sh. It
 * takes the same command line and refuses any other with status 2, as a busy
 * port; it listens on the loopback, connects when a datagram arrives, from a
 * socket bound to the device it was given, and carries datagrams both ways,
 * each behind its length in two bytes. SIGTERM ends it.
 *
 * What it reads from /tmp/standin changes that:
 *   exit N   ends at once with status N
 *   noport   runs without listening
 *   deaf     ignores SIGTERM
 *
 * `standin serve PORT TO` is the far end for one connection at a time: what
 * arrives at TCP PORT goes on to UDP port TO of the loopback, and back.
 */
#include <arpa/inet.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int address(char *s, struct sockaddr_in *a)
{
	char *p = strrchr(s, ':');

	if (p == NULL)
		return -1;
	*p = 0;
	memset(a, 0, sizeof(*a));
	a->sin_family = AF_INET;
	a->sin_port = htons(atoi(p + 1));
	return inet_pton(AF_INET, s, &a->sin_addr) == 1 ? 0 : -1;
}

static int serve(int port, int to)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	struct sockaddr_in b = { .sin_family = AF_INET, .sin_port = htons(to) };
	unsigned char buf[65538];
	int l = socket(AF_INET, SOCK_STREAM, 0), one = 1;

	b.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(l, (struct sockaddr *)&a, sizeof(a)) || listen(l, 4))
		return 1;
	for (;;) {
		int c = accept(l, NULL, NULL), u = socket(AF_INET, SOCK_DGRAM, 0);
		struct pollfd p[2] = { { c, POLLIN, 0 }, { u, POLLIN, 0 } };
		ssize_t n;

		if (connect(u, (struct sockaddr *)&b, sizeof(b)))
			return 1;
		while (poll(p, 2, -1) > 0) {
			if (p[0].revents) {
				if (recv(c, buf, 2, MSG_WAITALL) != 2)
					break;
				n = buf[0] << 8 | buf[1];
				if (n == 0)
					continue;
				if (recv(c, buf, n, MSG_WAITALL) != n)
					break;
				(void)!send(u, buf, n, 0);
			}
			if (p[1].revents) {
				n = recv(u, buf + 2, sizeof(buf) - 2, 0);
				if (n <= 0)
					continue;
				buf[0] = n >> 8;
				buf[1] = n & 0xff;
				if (write(c, buf, n + 2) != n + 2)
					break;
			}
		}
		close(c);
		close(u);
	}
}

int main(int argc, char **argv)
{
	static const char *names[] = { "-mode", "-listen", "-remote", "-device" };
	struct sockaddr_in listen_at, remote, peer = { 0 };
	socklen_t len;
	unsigned char buf[65538];
	char how[32] = "";
	int udp, tcp = -1, i;
	FILE *f = fopen("/tmp/standin", "r");

	if (argc == 4 && strcmp(argv[1], "serve") == 0)
		return serve(atoi(argv[2]), atoi(argv[3]));
	if (f != NULL) {
		if (fgets(how, sizeof(how), f) == NULL)
			how[0] = 0;
		fclose(f);
	}
	if (strncmp(how, "exit ", 5) == 0)
		return atoi(how + 5);
	if (argc != 9)
		return 2;
	for (i = 0; i < 4; i++)
		if (strcmp(argv[1 + 2 * i], names[i]) != 0)
			return 2;
	/* The command line must stay as it was given: work on copies. */
	if (address(strdup(argv[4]), &listen_at) || address(strdup(argv[6]), &remote))
		return 2;
	if (strncmp(how, "deaf", 4) == 0)
		signal(SIGTERM, SIG_IGN);
	if (strncmp(how, "noport", 6) == 0)
		for (;;)
			pause();
	udp = socket(AF_INET, SOCK_DGRAM, 0);
	if (bind(udp, (struct sockaddr *)&listen_at, sizeof(listen_at)))
		return 2;
	for (;;) {
		struct pollfd p[2] = { { udp, POLLIN, 0 }, { tcp, POLLIN, 0 } };
		ssize_t n;

		if (poll(p, 2, -1) < 0)
			continue;
		if (p[0].revents) {
			len = sizeof(peer);
			n = recvfrom(udp, buf + 2, sizeof(buf) - 2, 0, (struct sockaddr *)&peer, &len);
			if (n <= 0)
				continue;
			if (tcp < 0) {
				struct timeval t = { 2, 0 };

				tcp = socket(AF_INET, SOCK_STREAM, 0);
				setsockopt(tcp, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof(t));
				if (setsockopt(tcp, SOL_SOCKET, SO_BINDTODEVICE, argv[8], strlen(argv[8])) ||
				    connect(tcp, (struct sockaddr *)&remote, sizeof(remote))) {
					close(tcp);
					tcp = -1;
					continue;
				}
			}
			buf[0] = n >> 8;
			buf[1] = n & 0xff;
			if (write(tcp, buf, n + 2) != n + 2) {
				close(tcp);
				tcp = -1;
			}
		}
		if (tcp >= 0 && p[1].revents) {
			size_t want;

			if (recv(tcp, buf, 2, MSG_WAITALL) != 2 || (want = buf[0] << 8 | buf[1]) == 0 ||
			    recv(tcp, buf, want, MSG_WAITALL) != (ssize_t)want) {
				close(tcp);
				tcp = -1;
				continue;
			}
			sendto(udp, buf, want, 0, (struct sockaddr *)&peer, sizeof(peer));
		}
	}
}

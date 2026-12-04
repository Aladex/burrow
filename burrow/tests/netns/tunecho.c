// SPDX-License-Identifier: MIT
// A stand-in for a process tunnel's engine, for tests/netns/e2e.sh: run as
// the engine does (`<binary> -c <configuration>`), it attaches to the TUN
// the configuration names (`device_name` under [listener.tun], the device
// netifd created for the engine user) and answers every IPv4 ICMP echo
// request read from it with the reply the far side would send: the far
// end of a tunnel that is up, as the guest and the router's probe see it.
// Nothing else is answered, and nothing at all while the file SILENT
// exists (a tunnel whose far side does not answer). SIGTERM and SIGINT end
// it; SIGHUP (the recovery's reconnect) is taken and ignored.

#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define SILENT "/tmp/tunecho-silent"

static volatile sig_atomic_t stop;

static void on_stop(int sig)
{
	(void)sig;
	stop = 1;
}

static void on_hup(int sig)
{
	(void)sig;
}

static uint16_t csum(const uint8_t *p, size_t n)
{
	uint32_t s = 0;
	for (size_t i = 0; i + 1 < n; i += 2)
		s += (uint32_t)(p[i] << 8 | p[i + 1]);
	if (n & 1)
		s += (uint32_t)(p[n - 1] << 8);
	while (s >> 16)
		s = (s & 0xffff) + (s >> 16);
	return (uint16_t)~s;
}

// The device the configuration names: the value of the first
// `device_name = "..."` line.
static int device_of(const char *path, char *out, size_t len)
{
	FILE *f = fopen(path, "r");
	char line[512];
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		char *q;
		if (strncmp(line, "device_name = \"", 15) != 0)
			continue;
		q = strchr(line + 15, '"');
		if (!q || (size_t)(q - (line + 15)) >= len)
			break;
		memcpy(out, line + 15, (size_t)(q - (line + 15)));
		out[q - (line + 15)] = 0;
		fclose(f);
		return 0;
	}
	fclose(f);
	return -1;
}

int main(int argc, char **argv)
{
	const char *cfg = NULL;
	char dev[IFNAMSIZ];
	struct ifreq ifr;
	uint8_t buf[65536];
	struct sigaction sa;
	int fd;

	for (int i = 1; i + 1 < argc; i++)
		if (strcmp(argv[i], "-c") == 0)
			cfg = argv[i + 1];
	if (!cfg || device_of(cfg, dev, sizeof(dev)) != 0) {
		fprintf(stderr, "tunecho: no device in the configuration\n");
		return 2;
	}
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_stop;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sa.sa_handler = on_hup;
	sigaction(SIGHUP, &sa, NULL);

	fd = open("/dev/net/tun", O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "tunecho: /dev/net/tun: %s\n", strerror(errno));
		return 1;
	}
	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
	memcpy(ifr.ifr_name, dev, strlen(dev));
	if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
		fprintf(stderr, "tunecho: attach %s: %s\n", dev, strerror(errno));
		return 1;
	}
	while (!stop) {
		ssize_t n = read(fd, buf, sizeof(buf));
		size_t ihl;
		uint8_t t[4];
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n < 20 || (buf[0] >> 4) != 4 || buf[9] != 1)
			continue;
		if (access(SILENT, F_OK) == 0)
			continue;
		ihl = (size_t)(buf[0] & 0x0f) * 4;
		if ((size_t)n < ihl + 8 || buf[ihl] != 8)
			continue;
		memcpy(t, buf + 12, 4);
		memcpy(buf + 12, buf + 16, 4);
		memcpy(buf + 16, t, 4);
		buf[8] = 64;
		buf[10] = buf[11] = 0;
		uint16_t h = csum(buf, ihl);
		buf[10] = (uint8_t)(h >> 8);
		buf[11] = (uint8_t)h;
		buf[ihl] = 0;
		buf[ihl + 2] = buf[ihl + 3] = 0;
		uint16_t c = csum(buf + ihl, (size_t)n - ihl);
		buf[ihl + 2] = (uint8_t)(c >> 8);
		buf[ihl + 3] = (uint8_t)c;
		if (write(fd, buf, (size_t)n) < 0 && errno != EINTR)
			break;
	}
	close(fd);
	return 0;
}

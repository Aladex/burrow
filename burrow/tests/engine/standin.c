/* SPDX-License-Identifier: MIT */
/*
 * A stand-in for the engine binary, run as `standin -c <config>` in place of
 * /opt/trusttunnel_client/trusttunnel_client. It opens the configuration
 * (failing as the client would when it cannot), refuses one the real client
 * must never get (no vpn_mode, the internal kill switch off, the client's
 * own routes or DNS, a TUN it would create, no uplink device), reports the
 * ids it runs with, and then waits for a signal like the client does. A
 * SIGHUP, as for the client, is a reconnect: the process goes on.
 *
 *   STANDIN_ONESHOT=1      exit after the report
 *   STANDIN_IGNORE_TERM=1  ignore SIGTERM (only SIGKILL ends it)
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t hups;

static void on_hup(int sig)
{
	(void)sig;
	hups++;
}

static const char *required[] = {
	"vpn_mode = \"general\"\n",
	"killswitch_enabled = true\n",
	"killswitch_allow_ports = []\n",
	"exclusions = []\n",
	"post_quantum_group_enabled = ",
	"use_existing = true\n",
	"change_system_dns = false\n",
	"included_routes = []\n",
	"excluded_routes = []\n",
	"\nbound_if = \"",
	NULL
};
static const char *forbidden[] = {
	"dns_upstreams", "custom_sni", "certificate", "netns", "anti_dpi", "bound_if = \"\"", NULL
};

int main(int argc, char **argv)
{
	char buf[16384];
	size_t n;
	FILE *f;
	int i;

	if (argc != 3 || strcmp(argv[1], "-c") != 0) {
		fprintf(stderr, "usage: %s -c <config>\n", argv[0]);
		return 2;
	}
	f = fopen(argv[2], "r");
	if (f == NULL) {
		perror(argv[2]);
		return 3;
	}
	n = fread(buf, 1, sizeof(buf) - 1, f);
	buf[n] = '\0';
	fclose(f);
	for (i = 0; required[i] != NULL; i++)
		if (strstr(buf, required[i]) == NULL) {
			fprintf(stderr, "refused: the configuration lacks %s\n", required[i]);
			return 4;
		}
	for (i = 0; forbidden[i] != NULL; i++)
		if (strstr(buf, forbidden[i]) != NULL) {
			fprintf(stderr, "refused: the configuration has %s\n", forbidden[i]);
			return 4;
		}
	if (getenv("STANDIN_IGNORE_TERM") != NULL)
		signal(SIGTERM, SIG_IGN);
	printf("standin uid=%d euid=%d gid=%d egid=%d\n", (int)getuid(), (int)geteuid(), (int)getgid(), (int)getegid());
	fflush(stdout);
	if (getenv("STANDIN_ONESHOT") != NULL)
		return 0;
	signal(SIGHUP, on_hup);
	for (;;)
		pause();
}

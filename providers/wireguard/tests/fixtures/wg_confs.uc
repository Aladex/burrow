// SPDX-License-Identifier: MIT
// WireGuard configuration files shaped like the ones VPN services and
// self-hosted servers hand out: the identity they share, a home server with
// a preshared key and IPv6, and a service file with several peers, one of
// them IPv4 only. Documentation addresses (RFC 5737, RFC 3849) throughout;
// the keys are random test values.

'use strict';

const K = {
	PRIVATE: '+D36NmyQciYdBGx4TI0Rbepx2PZkyP3m+pPu9Z8H7Fw=',
	OTHER_PRIVATE: 'q6v6eRL7GRaK8u5uNqbHYXxqpH+nvK6bMJl2+KqEJCQ=',
	HOME_PUB: 'io98vmZVb1QLPTUFkd+GmSWFDNu6NCYe2VXLF1TOrnw=',
	AMS_PUB: 'c0i8Y2EG3/O8YSLPgNbYEb6Ax7nyaSzMc0GQyEKaTCM=',
	FRA_PUB: 'mrYO8wHaybCQimInkmwFEE14DWWOzwIXYndQIOuEUsY=',
	PSK: 'Y52CVpCZL+wYhCMB+sHROr/80650/+12v/cp0c8htMw='
};

// A self-hosted server: comments, a preshared key, both families.
const HOME = `# wg0 client, generated on the server
[Interface]
PrivateKey = ${K.PRIVATE}
Address = 10.66.66.2/32, fd42:42:42::2/128
DNS = 10.66.66.1, fd42:42:42::1
MTU = 1420   # the core's mtu option covers this

[Peer]
# home
PublicKey = ${K.HOME_PUB}
PresharedKey = ${K.PSK}
Endpoint = 198.51.100.20:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 15
`;

// A service's file of the same identity: CRLF line ends, lower-case keys, two
// peers, the second one IPv4 only, an IPv6 endpoint.
const SERVICE = join('\r\n', [
	'[Interface]',
	'privatekey = ' + K.PRIVATE,
	'address = 10.66.66.2/32',
	'address = fd42:42:42::2/128',
	'dns = 10.66.66.1, fd42:42:42::1',
	'',
	'[Peer]',
	'publickey = ' + K.AMS_PUB,
	'allowedips = 0.0.0.0/1, 128.0.0.0/1',
	'allowedips = ::/1, 8000::/1',
	'endpoint = [2001:db8:7::1]:51820',
	'',
	'[Peer]',
	'publickey = ' + K.FRA_PUB,
	'allowedips = 0.0.0.0/0',
	'endpoint = 203.0.113.9:443',
	''
]);

return { K, HOME, SERVICE };

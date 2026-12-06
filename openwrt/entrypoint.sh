#!/bin/sh
# Container entrypoint for OpenWrt.
#
# The container engine (Podman/Docker) assigns addresses to eth0, eth1, ...
# Once /sbin/init starts, netifd configures the interfaces from
# /etc/config/network and would replace those addresses with OpenWrt's
# default 192.168.1.1. So before booting, we write a network config that
# keeps the addresses the engine assigned.
#
# Environment:
#   LAN_PREFIX  address prefix that identifies the LAN interface, e.g. "172.29.10."
#               (empty: the first interface with an IPv4 address becomes lan)
#   WAN_PREFIX  address prefix that identifies the WAN interface, e.g. "172.29.20."
#               (empty: no wan interface; single-network mode)
#   WAN_GW      WAN default gateway (default: the engine's default route on that interface)
#   LAN_GW      default gateway in single-network mode (default: the engine's default route)
#   DNS         upstream DNS server (default 1.1.1.1)
set -eu

mkdir -p /var/lock

LAN_PREFIX="${LAN_PREFIX:-}"
WAN_PREFIX="${WAN_PREFIX:-}"
DNS="${DNS:-1.1.1.1}"

cidr_of() { ip -4 -o addr show dev "$1" | awk '{print $4; exit}'; }
gw_of()   { ip -4 route show default dev "$1" | awk '{print $3; exit}'; }
has_prefix() { [ -n "$2" ] && [ "${1#"$2"}" != "$1" ]; }

LAN_DEV="" LAN_CIDR="" WAN_DEV="" WAN_CIDR=""
for path in /sys/class/net/*; do
    dev="${path##*/}"
    [ "$dev" = lo ] && continue
    cidr="$(cidr_of "$dev")"
    [ -n "$cidr" ] || continue
    addr="${cidr%/*}"
    if has_prefix "$addr" "$WAN_PREFIX"; then
        WAN_DEV="$dev" WAN_CIDR="$cidr"
    elif [ -z "$LAN_DEV" ] && { [ -z "$LAN_PREFIX" ] || has_prefix "$addr" "$LAN_PREFIX"; }; then
        LAN_DEV="$dev" LAN_CIDR="$cidr"
    fi
done

if [ -z "$LAN_DEV" ]; then
    echo "entrypoint: no interface matches LAN_PREFIX='$LAN_PREFIX'" >&2
    ip -4 addr >&2 || true
    exit 1
fi
if [ -n "$WAN_PREFIX" ] && [ -z "$WAN_DEV" ]; then
    echo "entrypoint: no interface matches WAN_PREFIX='$WAN_PREFIX'" >&2
    ip -4 addr >&2 || true
    exit 1
fi

{
    cat <<EOF
config interface 'loopback'
	option device 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1/8'

config interface 'lan'
	option device '$LAN_DEV'
	option proto 'static'
	option ipaddr '$LAN_CIDR'
EOF
    if [ -n "$WAN_DEV" ]; then
        WAN_GW="${WAN_GW:-$(gw_of "$WAN_DEV")}"
        cat <<EOF

config interface 'wan'
	option device '$WAN_DEV'
	option proto 'static'
	option ipaddr '$WAN_CIDR'
EOF
        [ -n "$WAN_GW" ] && printf "\toption gateway '%s'\n" "$WAN_GW"
        printf "\tlist dns '%s'\n" "$DNS"
    else
        LAN_GW="${LAN_GW:-$(gw_of "$LAN_DEV")}"
        [ -n "$LAN_GW" ] && printf "\toption gateway '%s'\n" "$LAN_GW"
        printf "\tlist dns '%s'\n" "$DNS"
    fi
} > /etc/config/network

echo "entrypoint: lan=$LAN_DEV ($LAN_CIDR) wan=${WAN_DEV:-none} (${WAN_CIDR:-})"

# Don't hand out DHCP leases or router advertisements on the engine's networks.
uci -q set dhcp.lan.ignore='1'
uci -q set dhcp.lan.dhcpv6='disabled'
uci -q set dhcp.lan.ra='disabled'
uci commit dhcp

exec /sbin/init

#!/bin/sh
# #
#   ConfigServer Firewall › DNS Whitelist
#   
#   @app                ConfigServer Security & Firewall (CSF)
#                       Login Failure Daemon (LFD)
#   @website            https://configserver.dev
#   @docs               https://docs.configserver.dev
#   @download           https://download.configserver.dev
#   @repo               https://github.com/Aetherinox/csf-firewall
#   @copyright          Copyright (C) 2025-2026 Aetherinox
#   @license            GPLv3
#   @updated            12.27.2026
#   
#   @file               dns-whitelist.sh
#   @port               53
#   @proto              tcp + udp
#   @service            DNS, Pihole
#   
#   Whitelisted IPs that are allowed to access a DNS server running
#   on the server. Drops all other attempted connections. Rules are
#   placed in a raw table, since docker ports skip normal CSF rules.
#   
#   CSF loads this file into its own script.
#   
#   Manual Install:
#       -   Update the IPs in the list IPS_DNS_ALLOW.
#       -   Run Commands:
#               chmod +x /usr/local/include/csf/post.d/dns-whitelist.sh
#               sudo sh /usr/local/include/csf/post.d/dns-whitelist.sh
#   
#   CSF Install:
#       -   To integrate this script into CSF, drop this file into:
#               /usr/local/include/csf/post.d/dns-whitelist.sh
#       -   Run Commands:
#               chmod +x /usr/local/include/csf/post.d/dns-whitelist.sh
#               sudo csf -ra
#   
#   Disable:
#       This removes the rules; port 53 is open to everyone again:
#       -   Set DNS_ENABLED=false, then run either command:
#               sudo sh /usr/local/include/csf/post.d/dns-whitelist.sh
#       -   or
#               sudo csf -ra
# #

# #
#   Enable or disable this whitelist
#   
#   true        Only the IPs in IPS_DNS_ALLOW can use port 53
#   false       Removes the rules
# #

DNS_ENABLED=true

# #
#   IPs to allow through to port 53 (one per line).
#   Accepts IPv4 and IPv6. Text after # is ignored.
# #

IPS_DNS_ALLOW="
    xx.xx.xx.xx
"

# #
#   NIC card connected to the internet
# #

dns_iface=$( ip -o route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1 )

# #
#   Clean List
#   
#   Remove comments; skip anything that isn't an IP.
# #

dns_ips=""

for dns_ip in $( printf '%s\n' "$IPS_DNS_ALLOW" | sed 's/#.*//' ); do
    case "$dns_ip" in
        *[!0-9A-Fa-f:./]*)  echo "  DNS whitelist: skipped $dns_ip; not an IP" ;;
        *.*|*:*)            dns_ips="$dns_ips $dns_ip" ;;
        *)                  echo "  DNS whitelist: skipped $dns_ip; not an IP" ;;
    esac
done

# #
#   Remove Rules
#   
#   @param      cmd             str             iptables | ip6tables
# #

dns_whitelist_remove( )
{
    command -v "$1" > /dev/null 2>&1 || return 0

    # #
    #   Delete by line num; also works if the NIC has a new name
    # #

    while :; do
        dns_line=$( "$1" -w -t raw -L PREROUTING -n --line-numbers 2> /dev/null | sed -n 's/^\([0-9][0-9]*\) *DNS-WHITELIST .*/\1/p' | head -n 1 )
        [ -n "$dns_line" ] || break
        "$1" -w -t raw -D PREROUTING "$dns_line" || break
    done

    "$1" -w -t raw -F DNS-WHITELIST 2> /dev/null
    "$1" -w -t raw -X DNS-WHITELIST 2> /dev/null

    return 0
}

# #
#   Add Rules
#   
#   @param      cmd             str             iptables | ip6tables
#   @param      family          str             4 | 6
# #

dns_whitelist_add( )
{
    command -v "$1" > /dev/null 2>&1 || return 0
    "$1" -w -t raw -L PREROUTING -n > /dev/null 2>&1 || return 0

    # #
    #   Start clean; ensures we don't add the rules twice
    # #

    dns_whitelist_remove "$1"
    "$1" -w -t raw -N DNS-WHITELIST

    for dns_ip in $dns_ips; do
        case "$dns_ip" in
            *:*) [ "$2" = 6 ] || continue ;;
            *)   [ "$2" = 4 ] || continue ;;
        esac

        "$1" -w -t raw -A DNS-WHITELIST -s "$dns_ip" -j RETURN
    done

    "$1" -w -t raw -A DNS-WHITELIST -j DROP

    for dns_proto in udp tcp; do
        "$1" -w -t raw -I PREROUTING -i "$dns_iface" -p "$dns_proto" --dport 53 -j DNS-WHITELIST
    done
}

# #
#   Run
# #

if [ "$DNS_ENABLED" != true ]; then
    dns_whitelist_remove iptables
    dns_whitelist_remove ip6tables
    echo "  DNS whitelist: disabled"
elif [ -z "$dns_iface" ]; then
    echo "  DNS whitelist: no internet connection found, so port 53 was NOT protected"
elif [ -z "$dns_ips" ]; then
    echo "  DNS whitelist: no IPs in IPS_DNS_ALLOW, so nothing was changed"
else
    dns_whitelist_add iptables 4
    dns_whitelist_add ip6tables 6
    echo "  DNS whitelist: port 53 on $dns_iface is only open to$dns_ips"
fi

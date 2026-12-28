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
#   @updated            12.28.2026
#   
#   @file               dns-whitelist.sh
#   @port               53      Default
#                       5353    Common alternative
#                       Note    Change with DNS_PORT
#   @proto              tcp + udp
#   @service            DNS, Pihole
#   
#   Whitelisted IPs that are allowed to access a DNS server running
#   on the server. Drops all other attempted connections. Rules are
#   placed in a raw table, since docker ports skip normal CSF rules.
#   
#   CSF loads this file into its own script.
#   
#   Install › Manual:
#       -   Update setting DNS_IPS_ALLOW with IPs to whitelist.
#       -   Update setting DNS_PORT if DNS server does not use port 53
#               or if you have multiple DNS ports.
#       -   Run Commands:
#               $   chmod +x /usr/local/include/csf/post.d/dns-whitelist.sh
#               $   sudo sh /usr/local/include/csf/post.d/dns-whitelist.sh
#   
#   Install › CSF:
#       -   Update setting DNS_IPS_ALLOW with IPs to whitelist.
#       -   Update setting DNS_PORT if DNS server does not use port 53
#               or if you have multiple DNS ports.
#       -   To integrate this script into CSF, drop this file into:
#               /usr/local/include/csf/post.d/dns-whitelist.sh
#       -   Run Commands:
#               $   chmod +x /usr/local/include/csf/post.d/dns-whitelist.sh
#               $   sudo csf -ra
#   
#   Disable / Undo:
#       -   Remove the file from its installed location, OR, in this file, set:
#               DNS_ENABLED=false
#   
#       -   If you choose to set DNS_ENABLED=false; you will need to either 
#           re-run the script with command:
#               $   sudo sh /usr/local/include/csf/post.d/dns-whitelist.sh
#           Or if using ConfigServer Security & Firewall, restart with command:
#               $   sudo csf -ra
# #

# #
#   Config › DNS › Enable / Disable Script
#   
#   Enable or disable this whitelist
#   
#   true        Only the IPs in DNS_IPS_ALLOW can use DNS_PORT
#   false       Removes the rules next time this script is ran.
#   
#               Apply changes by manually running script:
#                   $   sudo sh /usr/local/include/csf/post.d/dns-whitelist.sh
#               Or by restarting csf.
#                   $   sudo csf -ra
# #

DNS_ENABLED=true

# #
#   Config › DNS › Port
#   
#   Specify the port number that your DNS server runs on.
#       default:        53
#       alternative:    5353
#   
#   For docker, use the port on the server; not the port assigned inside the container.
#       eg:     Bind Docker Port:               -p 5353:53
#               Set DNS_PORT in this script:    DNS_PORT=5353
#   
#   For multiple ports, separate each one with a space or comma:
#       eg:     DNS_PORT="53"
#               DNS_PORT="53 5353"
#               DNS_PORT="53, 5353"
# #

DNS_PORT="53"

# #
#   Config › DNS › Whitelisted IPs
#   
#   IPs to allow through to DNS_PORT (one per line).
#   Accepts IPv4 and IPv6. Text after # is ignored.
# #

DNS_IPS_ALLOW="
    xx.xx.xx.xx
"

# #
#   NIC card connected to the internet
# #

dns_iface=$( ip -o route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1 )

# #
#   DNS › Clean List
#   
#   Remove comments; skip anything that isn't an IP.
# #

dns_ips=""

for dns_ip in $( printf '%s\n' "$DNS_IPS_ALLOW" | sed 's/#.*//' ); do
    case "$dns_ip" in
        *[!0-9A-Fa-f:./]*)  echo "  DNS whitelist: skipped $dns_ip; not an IP" ;;
        *.*|*:*)            dns_ips="$dns_ips $dns_ip" ;;
        *)                  echo "  DNS whitelist: skipped $dns_ip; not an IP" ;;
    esac
done

# #
#   DNS › Port › Validate
#   
#   Each port must be between 1 - 65535; skip anything that isn't.
# #

dns_ports=""

for dns_port in $( printf '%s\n' "$DNS_PORT" | tr ',' ' ' ); do
    case "$dns_port" in
        0*|*[!0-9]*|??????*)    dns_valid=false ;;
        *)                      [ "$dns_port" -le 65535 ] && dns_valid=true || dns_valid=false ;;
    esac

    if [ "$dns_valid" != true ]; then
        echo "  DNS whitelist: skipped port $dns_port; must be a number from 1 to 65535"
        continue
    fi

    # #
    #   Ignore ports if listed twice
    # #

    case "$dns_ports " in
        *" $dns_port "*)    continue ;;
    esac

    dns_ports="$dns_ports $dns_port"
done

# #
#   DNS › Rules › Remove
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
#   DNS › Rules › Add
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

    for dns_port in $dns_ports; do
        for dns_proto in udp tcp; do
            "$1" -w -t raw -I PREROUTING -i "$dns_iface" -p "$dns_proto" --dport "$dns_port" -j DNS-WHITELIST
        done
    done
}

# #
#   DNS › Run Script
# #

if [ "$DNS_ENABLED" != true ]; then
    dns_whitelist_remove iptables
    dns_whitelist_remove ip6tables
    echo "  DNS whitelist: disabled"
elif [ -z "$dns_ports" ]; then
    echo "  DNS whitelist: no valid ports in DNS_PORT; nothing changed"
elif [ -z "$dns_iface" ]; then
    echo "  DNS whitelist: no internet connection found, port(s)$dns_ports NOT protected"
elif [ -z "$dns_ips" ]; then
    echo "  DNS whitelist: no IPs in DNS_IPS_ALLOW; nothing changed"
else
    dns_whitelist_add iptables 4
    dns_whitelist_add ip6tables 6
    echo "  DNS whitelist: port(s)$dns_ports on $dns_iface only open to$dns_ips"
fi

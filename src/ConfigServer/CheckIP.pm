# #
#   @app                ConfigServer Security & Firewall (CSF)
#                       Login Failure Daemon (LFD)
#   @website            https://configserver.dev
#   @docs               https://docs.configserver.dev
#   @download           https://download.configserver.dev
#   @repo               https://github.com/Aetherinox/csf-firewall
#   @copyright          Copyright (C) 2025-2026 Aetherinox
#                       Copyright (C) 2006-2025 Jonathan Michaelson
#                       Copyright (C) 2006-2025 Way to the Web Ltd.
#   @license            GPLv3
#   @updated            12.04.2026
#   
#   This program is distributed in the hope that it will be useful, but
#   WITHOUT ANY WARRANTY; without even the implied warranty of
#   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
#   General Public License for more details.
#   
#   You should have received a copy of the GNU General Public License
#   along with this program; if not, see <https://www.gnu.org/licenses>.
#   
#   @commands       Load module directly:
#                       sudo perl -I. ConfigServer/CheckIP.pm
#   
#                   Check module for syntax errors:
#                       sudo  perl -I. -c ConfigServer/CheckIP.pm
#   
#                   Module docs:
#                       perldoc -T ConfigServer/CheckIP.pm
#   
#                   Run test suite:
#                       sudo prove -I. -v tests/CheckIP.t
#   
#                   Locate modules:
#                       sudo perl -I. -MConfigServer::CheckIP -e 'print qq{CheckIP: $INC{"ConfigServer/CheckIP.pm"}\nConfig:  $INC{"ConfigServer/Config.pm"}\nNet::IP: $INC{"Net/IP.pm"}\n};'
# #

## no critic (RequireUseWarnings, ProhibitExplicitReturnUndef, ProhibitMixedBooleanOperators, RequireBriefOpen)

# #
#   Declare › Package
# #

package ConfigServer::CheckIP;

# #
#   Declare › Use
# #

use strict;
use lib '/usr/local/csf/lib';
use Carp;
use Net::IP qw( );
use ConfigServer::Config;
use ConfigServer::Colors ( );
use Math::BigInt qw( );

# #
#	Declare › Export
# #

use Exporter qw( import );
our @EXPORT_OK = qw( checkip cccheckip );

# #
#	Declare › Version
# #

our $VERSION    = 16.00;

# #
#   Declare › IP Regex
# #

my $ipv4address = ConfigServer::Config->ipv4address;
my $ipv6address = ConfigServer::Config->ipv6address;

# #
#	Declare › Colors
# #

my %C = %{ ConfigServer::Colors::colors( ) };

# #
#   Declare › Constants › IP Addr
#   
#   IP_LENGTH_MAX
#       Max chars allowed in complete IP value. Both v4 and v6.
#   
#   IP_ADDRESS_CHARS
#       Allowed chars in the addr portion before full validation.
#   
#   IPV6_ZONE_ID
#       IPv6 zone ID with 1 to 15 allowed chars.
#       First char cannot be a period or hyphen.
#   
#       Linux IFNAMSIZ allows 16 bytes, including the ending null byte.
#       This leaves 15 bytes for the zone ID.
#           Ref:    https://github.com/torvalds/linux/blob/master/include/uapi/linux/if.h
#   
#   IPTYPE_CHARS
#       Allowed chars in the addr type returned by addr_iptype().
#   
#   CIDR_PREFIX
#       Decimal CIDR prefix without leading zeros.
#   
#   IPV4_BITS
#       Total bits in an ipv4 addr.
#   
#   IPV6_BITS
#       Total bits in an ipv6 addr.
#   
#   IPV4_FAMILY
#       Net::IP family value for ipv4.
#   
#   IPV6_FAMILY
#       Net::IP family value for ipv6 addr.
# #

use constant IP_LENGTH_MAX      => 256;
use constant IP_ADDRESS_CHARS   => qr/[0-9A-Fa-f:.]+/;
use constant IPV6_ZONE_ID       => qr/[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}/;        # https://github.com/torvalds/linux/blob/master/include/uapi/linux/if.h
use constant IPTYPE_CHARS       => qr/[A-Z0-9-]+/;
use constant CIDR_PREFIX        => qr/(?:0|[1-9][0-9]{0,2})/;
use constant IPV4_BITS          => 32;
use constant IPV6_BITS          => 128;
use constant IPV4_FAMILY        => 4;
use constant IPV6_FAMILY        => 6;

# #
#   Declare › IP Regex
# #

my $ipv4address_only    = qr/\A($ipv4address)\z/;
my $ipv6address_only    = qr/\A($ipv6address)\z/;
my $ipchars_only        = qr/\A(@{[ IP_ADDRESS_CHARS ]})\z/;

# #
#   CheckIP › Types › Ranges
#   
#   IP types used in Net::IP. Store binary prefixes so that
#   addr_parse() can define an IP type.
#   
#   Prefixes sorted from longest => shortest.
#   
#   @ref        https://metacpan.org/release/MANU/Net-IP-1.26/source/IP.pm
# #

my %iptype_ipv4_ranges =
(
    '00000000'                          => 'PRIVATE',       # 0/8
    '00001010'                          => 'PRIVATE',       # 10/8
    '0110010001'                        => 'SHARED',        # 100.64/10
    '01111111'                          => 'LOOPBACK',      # 127.0/8
    '1010100111111110'                  => 'LINK-LOCAL',    # 169.254/16
    '101011000001'                      => 'PRIVATE',       # 172.16/12
    '110000000000000000000000'          => 'RESERVED',      # 192.0.0/24
    '110000000000000000000010'          => 'TEST-NET',      # 192.0.2/24
    '110000000101100001100011'          => '6TO4-RELAY',    # 192.88.99.0/24 
    '1100000010101000'                  => 'PRIVATE',       # 192.168/16
    '110001100001001'                   => 'RESERVED',      # 198.18/15
    '110001100011001101100100'          => 'TEST-NET',      # 198.51.100/24
    '110010110000000001110001'          => 'TEST-NET',      # 203.0.113/24
    '1110'                              => 'MULTICAST',     # 224/4
    '1111'                              => 'RESERVED',      # 240/4
    '11111111111111111111111111111111'  => 'BROADCAST',     # 255.255.255.255/32
);

my %iptype_ipv6_ranges =
(
    '00000000'                                          => 'RESERVED',                  # ::/8
    ( '0' x 128 )                                       => 'UNSPECIFIED',               # ::/128
    ( '0' x 127 ) . '1'                                 => 'LOOPBACK',                  # ::1/128
    ( '0' x  80 ) . ( '1' x 16 )                        => 'IPV4MAP',                   # ::FFFF:0:0/96
    '00000001'                                          => 'RESERVED',                  # 0100::/8
    '0000000100000000' . ( '0' x 48 )                   => 'DISCARD',                   # 0100::/64
    '0000001'                                           => 'RESERVED',                  # 0200::/7
    '000001'                                            => 'RESERVED',                  # 0400::/6
    '00001'                                             => 'RESERVED',                  # 0800::/5
    '0001'                                              => 'RESERVED',                  # 1000::/4
    '001'                                               => 'GLOBAL-UNICAST',            # 2000::/3
    '0010000000000001' . ( '0' x 16 )                   => 'TEREDO',                    # 2001::/32
    '00100000000000010000000000000010' . ( '0' x 16 )   => 'BMWG',                      # 2001:0002::/48            
    '00100000000000010000110110111000'                  => 'DOCUMENTATION',             # 2001:DB8::/32
    '0010000000000001000000000001'                      => 'ORCHID',                    # 2001:10::/28
    '0010000000000010'                                  => '6TO4',                      # 2002::/16
    '010'                                               => 'RESERVED',                  # 4000::/3
    '011'                                               => 'RESERVED',                  # 6000::/3
    '100'                                               => 'RESERVED',                  # 8000::/3
    '101'                                               => 'RESERVED',                  # A000::/3
    '110'                                               => 'RESERVED',                  # C000::/3
    '1110'                                              => 'RESERVED',                  # E000::/4
    '11110'                                             => 'RESERVED',                  # F000::/5
    '111110'                                            => 'RESERVED',                  # F800::/6
    '1111110'                                           => 'UNIQUE-LOCAL-UNICAST',      # FC00::/7
    '111111100'                                         => 'RESERVED',                  # FE00::/9
    '1111111010'                                        => 'LINK-LOCAL-UNICAST',        # FE80::/10
    '1111111011'                                        => 'RESERVED',                  # FEC0::/10
    '11111111'                                          => 'MULTICAST',                 # FF00::/8
);

# #
#   CheckIP › Types › Ranges › Sort
#   
#   Sort prefixes from longest => shortest.
# #

my @iptype_ipv4_prefixes = sort { length( $b ) <=> length( $a ) }
    keys( %iptype_ipv4_ranges );

my @iptype_ipv6_prefixes = sort { length( $b ) <=> length( $a ) }
    keys( %iptype_ipv6_ranges );

# #
#   CheckIP › Addr › Rejected
#   
#   Reject rules for checkip() and cccheckip().
#   
#   This sub receives IP data from either:
#       addr_parse()
#       _checkip_fast_parse()
#   
#   Only use the following fields, so that both parsers work:
#       $family     IP4 or IP6
#       $binip      IP addr converted to binary
#       $iptype     Addr type (PUBLIC, LOOPBACK, or IPV4MAP)
#   
#   @test       Note:           Allow / reject rules, use full addr_parse() hash and the minimal _checkip_fast_parse() hash
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::CheckIP -e 'my $failed = 0; printf "%-30s %-22s %-22s %-22s %-8s %-8s %-8s %s\n",q{Test},q{IP},q{Opts},q{IP type},q{Parsed},q{Minimal},q{Expect},q{Status}; printf "%s\n",q{-} x 140; for my $t ([q{IPv4 public},q{8.8.8.8},{},q{allow}],[q{IPv4 private},q{192.168.1.1},{},q{allow}],[q{IPv4 private, public req},q{192.168.1.1},{require_public_ip => 1},q{reject}],[q{IPv4 public, public req},q{8.8.8.8},{require_public_ip => 1},q{allow}],[q{IPv4 multicast, public req},q{224.0.0.1},{require_public_ip => 1},q{reject}],[q{IPv4 loopback},q{127.0.0.1},{},q{reject}],[q{IPv4 loopback range},q{127.42.10.5},{},q{reject}],[q{IPv4 below loopback},q{126.255.255.255},{},q{allow}],[q{IPv6 loopback},q{::1},{},q{reject}],[q{IPv6 unspecified},q{::},{},q{allow}],[q{IPv6 unique-local, public req},q{fc00::1},{require_public_ip => 1},q{allow}],[q{Mapped public},q{::ffff:8.8.8.8},{},q{allow}],[q{Mapped loopback},q{::ffff:127.0.0.1},{},q{reject}],[q{Mapped loopback (hex)},q{::ffff:7f00:1},{},q{reject}],[q{Mapped below loopback},q{::ffff:126.255.255.255},{},q{allow}]) { my ($label,$ip,$opts,$expect) = @{$t}; my $p = ConfigServer::CheckIP::addr_parse($ip); die qq{addr_parse failed for $ip\n} if !defined($p); my $full = ConfigServer::CheckIP::_checkip_rejected($p,$opts) ? q{reject} : q{allow}; my $min = ConfigServer::CheckIP::_checkip_rejected({family => $p->{family},binip => $p->{binip},iptype => $p->{iptype}},$opts) ? q{reject} : q{allow}; my $opts_text = join(q{,},map { qq{$_=$opts->{$_}} } sort keys %{$opts}) || q{-}; my $status = ($full eq $expect and $min eq $expect) ? q{OK} : q{FAILED}; $failed++ if $status eq q{FAILED}; printf "%-30s %-22s %-22s %-22s %-8s %-8s %-8s %s\n",$label,$ip,$opts_text,$p->{iptype},$full,$min,$expect,$status; } die qq{$failed _checkip_rejected tests failed\n} if $failed;'
#   
#               Note:           Test calling sub as function CheckIP::_checkip_rejected() and method CheckIP->_checkip_rejected()
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::CheckIP -e 'my $failed = 0; printf "%-30s %-22s %-22s %-8s %-8s %-8s %s\n",q{Test},q{IP},q{Opts},q{::},q{->},q{Expect},q{Status}; printf "%s\n",q{-} x 115; for my $t ([q{IPv4 public},q{8.8.8.8},{},q{allow}],[q{IPv4 private},q{192.168.1.1},{},q{allow}],[q{IPv4 private, public req},q{192.168.1.1},{require_public_ip => 1},q{reject}],[q{IPv4 loopback},q{127.0.0.1},{},q{reject}],[q{IPv6 loopback},q{::1},{},q{reject}],[q{IPv6 unique-local, public req},q{fc00::1},{require_public_ip => 1},q{allow}],[q{Mapped public},q{::ffff:8.8.8.8},{},q{allow}],[q{Mapped loopback},q{::ffff:127.0.0.1},{},q{reject}]) { my ($label,$ip,$opts,$expect) = @{$t}; my $p = ConfigServer::CheckIP::addr_parse($ip); die qq{addr_parse failed for $ip\n} if !defined($p); my $colon = ConfigServer::CheckIP::_checkip_rejected($p,$opts) ? q{reject} : q{allow}; my $arrow = ConfigServer::CheckIP->_checkip_rejected($p,$opts) ? q{reject} : q{allow}; my $opts_text = join(q{,},map { qq{$_=$opts->{$_}} } sort keys %{$opts}) || q{-}; my $status = ($colon eq $expect and $arrow eq $expect) ? q{OK} : q{FAILED}; $failed++ if $status eq q{FAILED}; printf "%-30s %-22s %-22s %-8s %-8s %-8s %s\n",$label,$ip,$opts_text,$colon,$arrow,$expect,$status; } die qq{$failed _checkip_rejected tests failed\n} if $failed;'
# #

sub _checkip_rejected
{
    # #
    #   Reverse compat, allow both CheckIP->_checkip_rejected() and CheckIP::_checkip_rejected()
    # #

    # shift if @_ and defined( $_[ 0 ] ) and !ref( $_[ 0 ] ) and $_[ 0 ] eq __PACKAGE__;

    my ( $ip, $opts ) = @_;

    my $family  = $ip->{family};
    my $binip   = $ip->{binip};
    my $iptype  = $ip->{iptype};

    # #
    #   Loopback: 127.0.0.0/8 and ::1
    # #
    
    return 1
        if $iptype eq "LOOPBACK";

    # #
    #   Loopback (ipv6): ::ffff:127.0.0.0/104
    # #

    return 1
        if $family == IPV6_FAMILY and $iptype eq "IPV4MAP" and
            substr( $binip, IPV6_BITS - IPV4_BITS, 8 ) eq "01111111";

    # #
    #   cccheckip(): Only allow public ipv4
    # #

    return 1
        if $opts->{require_public_ip} and $family == IPV4_FAMILY and $iptype ne "PUBLIC";

    # #
    #   No reject
    # #

    return 0;

}

# #
#   CheckIP › Addr › Fast Checkip
#   
#   Accepts plaintext ip4/ip6 addrs, with or without a CIDR prefix:
#       Eg:     8.8.8.8, 2001:db8::1, 10.0.0.0/24
#   
#   This sub _checkip_fast_parse() and addr_parse() both validate
#   an IP. However, addr_parse() is much slower to process large
#   country/ASN lists, since it returns more info such as mask / range.
#   
#   DON'T call this sub directly. Use addr_parse() when you need
#   detailed info about an IP.
#   
#   @note       Reject rules defined in _checkip_rejected(). Don't
#               add new reject rules below.
#
#   @test       Note:           Plain text IPs pass fast path; everything else falls back to addr_parse() with same result
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::CheckIP -e 'my $failed = 0; my @tests = ([q{IPv4 public},q{8.8.8.8},{},q{4 8.8.8.8},4,q{8.8.8.8}],[q{IPv4 public CIDR},q{8.8.8.8/24},{},q{4 8.8.8.8/24},4,q{8.8.8.8/24}],[q{IPv4 private},q{192.168.1.1},{},q{4 192.168.1.1},4,q{192.168.1.1}],[q{IPv4 private public req},q{192.168.1.1},{require_public_ip => 1},q{fallback},0,q{192.168.1.1}],[q{IPv4 unspecified},q{0.0.0.0},{},q{4 0.0.0.0},4,q{0.0.0.0}],[q{IPv4 loopback},q{127.0.0.1},{},q{fallback},0,q{127.0.0.1}],[q{IPv4 octet too large},q{192.0.2.256},{},q{fallback},0,q{192.0.2.256}],[q{IPv4 CIDR too large},q{1.2.3.4/33},{},q{fallback},0,q{1.2.3.4/33}],[q{IPv4 prefix zero},q{8.8.8.8/0},{},q{fallback},0,q{8.8.8.8/0}],[q{IPv4 prefix zero allowed},q{8.8.8.8/0},{allow_prefix_zero => 1},q{4 8.8.8.8/0},4,q{8.8.8.8/0}],[q{Hex input},q{08080808},{},q{fallback},4,q{8.8.8.8}],[q{Decimal input},q{134744072},{},q{fallback},4,q{8.8.8.8}],[q{Text with hex format},q{8.8.8.8},{input_format => q{hex}},q{fallback},0,q{8.8.8.8}],[q{IPv6 normalize CIDR},q{2001:0DB8:0000::0001/64},{},q{6 2001:db8::1/64},6,q{2001:db8::1/64}],[q{IPv6 unspecified},q{::},{},q{6 ::},6,q{::}],[q{IPv6 unique-local public req},q{fc00::1},{require_public_ip => 1},q{6 fc00::1},6,q{fc00::1}],[q{IPv6 loopback},q{::1},{},q{fallback},0,q{::1}],[q{IPv4-mapped IPv6},q{::ffff:192.0.2.1},{},q{6 ::ffff:c000:201},6,q{::ffff:c000:201}],[q{IPv4-mapped loopback},q{::ffff:127.0.0.1},{},q{fallback},0,q{::ffff:127.0.0.1}],[q{Zone ID allowed},q{fe80::1%eth0},{allow_zone_id => 1},q{fallback},6,q{fe80::1%eth0}],[q{Zone placeholder line},q{#},{},q{fallback},0,q{#}]); printf "%-28s %-26s %-22s %-20s %-6s %-18s %-10s %s\n",q{Test},q{Input},q{Opts},q{Fast path},q{Result},q{Value},q{Full parse},q{Status}; printf "%s\n",q{-} x 148; for my $t (@tests) { my ($label,$ip,$opts,$fast_expect,$res_expect,$val_expect) = @{$t}; my $fast = ConfigServer::CheckIP::_checkip_fast_parse($ip,{%{$opts}}); my $fast_text = defined($fast) ? qq{$fast->{family} $fast->{addr_zone_cidr}} : q{fallback}; my $value = $ip; my $res = ConfigServer::CheckIP::checkip(\$value,{%{$opts}}); my $p = ConfigServer::CheckIP::addr_parse($ip,{%{$opts}}); my $slow = (!defined($p) or ConfigServer::CheckIP::addr_is_loopback($p) or ($opts->{require_public_ip} and $p->{family} == 4 and $p->{iptype} ne q{PUBLIC})) ? 0 : $p->{family}; my $agree = !defined($fast) ? q{n/a} : ($fast->{family} == $slow and $fast->{addr_zone_cidr} eq $p->{addr_zone_cidr}) ? q{same} : q{DIFFERENT}; my $opts_text = join(q{,},map { qq{$_=$opts->{$_}} } sort keys %{$opts}) || q{-}; my $status = ($fast_text eq $fast_expect and $res == $res_expect and $value eq $val_expect and $agree ne q{DIFFERENT}) ? q{OK} : q{FAILED}; $failed++ if $status eq q{FAILED}; printf "%-28s %-26s %-22s %-20s %-6s %-18s %-10s %s\n",$label,$ip,$opts_text,$fast_text,$res,$value,$agree,$status; } die qq{$failed _checkip_fast_parse tests failed\n} if $failed;'
#   
#   @params     ip                  str                 v4, v6, or CIDR IP to validate
#               opts                hashref|undef       (Optional) Parser options
#                   allow_prefix_zero                       Allow /0 CIDR prefix
#                   input_format                            Input type: auto, text, binary, hex, or decimal
#                   require_public_ip                       Require public ipv4 type
#   
#   @return                         hashref|undef       Parsed IP result
#                                                           hashref     Valid parsed IP
#                                                           undef       Invalid IP or opts
# #

sub _checkip_fast_parse
{
    my ( $ip, $opts ) = @_;

    my $input_format    = defined( $opts->{input_format} )
                            ? $opts->{input_format}
                            : "auto";

    return
        if ref( $input_format ) or ( $input_format ne "auto" and $input_format ne "text" ) or
           length( $ip ) > IP_LENGTH_MAX;

    # #
    #   Addr must have a period or colon, so `auto` input_format
    #   always handles it as text.
    # #

    my ( $addr, $cidr ) = $ip =~ m{\A(@{[ IP_ADDRESS_CHARS ]})(?:/(@{[ CIDR_PREFIX ]}))?\z};

    return
        if !defined( $addr ) or $addr !~ /[.:]/;

    my $family  = index( $addr, ":" ) >= 0 ? IPV6_FAMILY : IPV4_FAMILY;
    my $bits_i  = $family == IPV4_FAMILY ? IPV4_BITS : IPV6_BITS;

    return
        if $family == IPV4_FAMILY and $addr !~ /\A$ipv4address\z/;

    return
        if $family == IPV6_FAMILY and $addr !~ /\A$ipv6address\z/;

    return
        if !addr_cidr_valid( $cidr, $family, $opts );

    my $version = Net::IP::ip_get_version( $addr );
    return
        if !$version or $version != $family;

    my $addr_full = Net::IP::ip_expand_address( $addr, $family );
    return
        if !defined( $addr_full );

    my $binip = Net::IP::ip_iptobin( $addr_full, $family );
    return
        if !defined( $binip ) or length( $binip ) != $bits_i;

    my $addr_only = $family == IPV4_FAMILY
                        ? Net::IP::ip_compress_v4_prefix( $addr_full, IPV4_BITS )
                        : Net::IP::ip_compress_address( $addr_full, $family );

    my $addr_regex = $family == IPV4_FAMILY ? $ipv4address_only : $ipchars_only;
    return
        if !defined( $addr_only ) or $addr_only !~ $addr_regex or $addr_full !~ $addr_regex;

    $addr_only = lc( $addr_only )
        if $family == IPV6_FAMILY;

    my $iptype = addr_iptype( $binip, $family );
    return
        if !defined( $iptype ) or _checkip_rejected( { family => $family, binip => $binip, iptype => $iptype }, $opts );

    return
    {
        family          => $family,
        addr_zone_cidr  => defined( $cidr ) ? "$addr_only/$cidr" : $addr_only,
    };
}

# #
#   CheckIP › Addr › Checkip Validate
#   
#   Both checkip() and cccheckip() call this sub to validate IPs.
#   
#   Parse IP first with _checkip_fast_parse(). Parse a 2nd time with
#   addr_parse() if the first parse fails.
#   
#   checkip()   Rejects:    IPv4 Loopback       127.0.0.0/8
#                           IPv6 loopback       ::1
#                           IPv4 map loopback   ::ffff:127.0.0.0/104
#                           IPv4 CIDR prefix    /33+
#                           IPv6 CIDR prefix    /129+
#                           CIDR prefix /0      No (unless allow_prefix_zero => 1 )
#                           Invalid addresses
#   
#   cccheckip() Rejects:    IPv4 Loopback       127.0.0.0/8
#                           IPv6 loopback       ::1
#                           IPv4 map loopback   ::ffff:127.0.0.0/104
#                           IPv4 CIDR prefix    /33+
#                           IPv6 CIDR prefix    /129+
#                           CIDR prefix /0      No (unless allow_prefix_zero => 1 )
#                           IPv4 Not PUBLIC     192.168.1.1, 10.0.0.1, [...]
#                           Invalid addresses
#   
#   @note       Reject rules defined in _checkip_rejected(). Don't
#               add new reject rules below.
#   
#   @test       Note:           Test IPs
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::CheckIP -e 'my $failed = 0; for my $t ([q{IPv4 value},q{192.168.1.1},q{192.168.1.1},q{value},undef,4,q{192.168.1.1}],[q{IPv4 scalarref},q{8.8.8.8/32},q{8.8.8.8/32},q{scalarref},undef,4,q{8.8.8.8/32}],[q{IPv6 scalarref normalize},q{2001:0DB8:0000:0000:0000:0000:0000:0001/64},q{2001:0DB8:0000:0000:0000:0000:0000:0001/64},q{scalarref},undef,6,q{2001:db8::1/64}],[q{IPv4 loopback},q{127.42.10.5},q{127.42.10.5},q{value},undef,0,q{127.42.10.5}],[q{IPv6 loopback},q{::1},q{::1},q{value},undef,0,q{::1}],[q{Mapped loopback},q{::ffff:127.0.0.1},q{::ffff:127.0.0.1},q{value},undef,0,q{::ffff:127.0.0.1}],[q{Public required private},q{192.168.1.1},q{192.168.1.1},q{value},{require_public_ip => 1},0,q{192.168.1.1}],[q{Public required public},q{8.8.8.8},q{8.8.8.8},q{value},{require_public_ip => 1},4,q{8.8.8.8}],[q{Public applies IPv4 only},q{fc00::1},q{fc00::1},q{value},{require_public_ip => 1},6,q{fc00::1}],[q{IPv4 prefix zero disabled},q{8.8.8.8/0},q{8.8.8.8/0},q{value},undef,0,q{8.8.8.8/0}],[q{IPv4 prefix zero enabled},q{8.8.8.8/0},q{8.8.8.8/0},q{value},{allow_prefix_zero => 1},4,q{8.8.8.8/0}],[q{IPv6 prefix zero enabled},q{2001:db8::1/0},q{2001:db8::1/0},q{value},{allow_prefix_zero => 1},6,q{2001:db8::1/0}],[q{Zone ID disabled},q{fe80::1%eth0},q{fe80::1%eth0},q{value},undef,0,q{fe80::1%eth0}],[q{Zone ID enabled},q{fe80::1%eth0},q{fe80::1%eth0},q{scalarref},{allow_zone_id => 1},6,q{fe80::1%eth0}],[q{Invalid opts ref},q{8.8.8.8},q{8.8.8.8},q{value},[],0,q{8.8.8.8}],[q{Undefined value},q{<undef>},undef,q{value},undef,0,q{<undef>}],[q{Undefined scalarref},q{<undef scalarref>},undef,q{scalarref},undef,0,q{<undef>}],[q{Invalid input ref},q{<array ref>},undef,q{arrayref},undef,0,q{<array ref>}]) { my $value = $t->[2]; my $arg = $t->[3] eq q{scalarref} ? \$value : $t->[3] eq q{arrayref} ? [] : $value; my $returned = ConfigServer::CheckIP::_checkip_validate($arg,$t->[4]); my $after = $t->[3] eq q{arrayref} ? q{<array ref>} : defined($value) ? $value : q{<undef>}; my $status = $returned == $t->[5] && $after eq $t->[6] ? q{PASS} : q{FAIL}; printf "%-30s input=%-51s => return=%-2d value=%-39s %s\n",$t->[0],$t->[1],$returned,$after,$status; $failed++ if $status eq q{FAIL}; } die qq{$failed _checkip_validate tests failed\n} if $failed;'
#   
#   @params     ipin            str|scalarref|undef     v4, v6, or CIDR IP to validate
#               opts            hashref|undef           (Optional) Parser opts:
#                   allow_prefix_zero                       Allow /0 CIDR prefix
#                   allow_zone_id                           Allow 'link-local' ipv6 zone ID
#                   allow_scope_id                          Alias for allow_zone_id
#                   input_format                            Input type: auto, text, binary, hex, or decimal
#                   require_public_ip                       Require PUBLIC ipv4 type
#   
#   @return                     int                     IP validation status
#                                                           0           Invalid or rejected
#                                                           4           Valid ipv4
#                                                           6           Valid ipv6
# #

sub _checkip_validate
{
    my ( $ipin, $opts ) = @_;

    $opts = {}
        if !defined( $opts );

    return 0
        if ref( $opts ) ne "HASH" or !defined( $ipin );

    my $value;
    if ( ref( $ipin ) eq "SCALAR" )
    {
        return 0
            if !defined( ${$ipin} );

        $value = ${$ipin};
    }
    elsif ( ref( $ipin ) )
    {
        return 0;
    }
    else
    {
        $value = $ipin;
    }

    my $fast = _checkip_fast_parse( $value, $opts );
    if ( defined( $fast ) )
    {
        ${$ipin} = $fast->{addr_zone_cidr}
            if ref( $ipin ) eq "SCALAR";

        return $fast->{family};
    }

    my $parsed = addr_parse( $value, $opts );
    return 0
        if !defined( $parsed ) or _checkip_rejected( $parsed, $opts );

    # #
    #   scalarref $ipin: Allows both family int AND converted IP in
    #   standard notation.
    #   
    #   checkip() or cccheckip() returns the family int:
    #       0, 4, or 6.
    #   
    #   scalarref stores converted IP:
    #       $ip = "8.8.8.8";
    #   
    #   Eg:     my $ip      = "134744072";
    #           my $family  = checkip( \$ip );
    #       
    #           $ip         = "8.8.8.8";
    #           $family     = 4;
    # #

    ${$ipin} = $parsed->{addr_zone_cidr}
        if ref( $ipin ) eq "SCALAR";

    return $parsed->{family};
}

# #
#   CheckIP › Addr › checkip()
#   
#   Validate ip4 and ip6 addrs, except loopback.
#   
#   checkip():      Accepts any ip4/ip6 addr, except loopback.
#   cccheckip():    Accepts any ip4/ip6 addr, except loopback, but v4 MUST be public.
#   
#   IPs can be specified as one of the following below. Input format
#   is 'auto' (unless $opts->{input_format} is set):
#   
#   Formats:    Text:               8.8.8.8
#               Hexadecimal:        08080808
#               Binary:             00001000000010000000100000001000
#               Decimal:            134744072
#   
#   Accepts:    All non loopback IP4 addrs
#               All non loopback IP6 addrs
#               IP4 CIDR prefix     /1 - /32, or /0     (when enabled)
#               IP6 CIDR prefix     /1 - /128, or /0    (when enabled)
#   
#   Rejects:    IP4 loopback        127.0.0.0/8
#               IP6 loopback        ::1
#               IP4 map loopback    ::ffff:127.0.0.0/104
#               IP4 CIDR prefix     /33+
#               IP6 CIDR prefix     /129+
#               CIDR prefix /0      No; Unless allow_prefix_zero => 1
#               Invalid addresses
#   
#   Eg          192.168.1.1     4   (accept / PRIVATE)
#               172.16.0.1      4   (accept / PRIVATE)
#               10.0.0.1        4   (accept / PRIVATE)
#               8.8.8.8/0       0   (reject / PREFIX ZERO DISALLOWED)
#               169.254.1.1     4   (accept / LINK-LOCAL)
#               224.0.0.1       4   (accept / MULTICAST)
#   
#   Tests       List above generated from sub { tests_checkip }
#                   perl -I. -MConfigServer::CheckIP -e "ConfigServer::CheckIP::tests_checkip()"
#   
#   @test       Note:           Test accepted and rejected: v4, v6, and cidr inputs
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::CheckIP -e 'my $failed = 0; for my $t ([q{IPv4 loopback},q{127.0.0.1},undef,0],[q{IPv4 private},q{192.168.1.1},undef,4],[q{IPv4 private},q{172.16.0.1},undef,4],[q{IPv4 private},q{10.0.0.1},undef,4],[q{IPv4 public},q{8.8.8.8},undef,4],[q{IPv4 prefix zero disabled},q{8.8.8.8/0},undef,0],[q{IPv4 prefix zero enabled},q{8.8.8.8/0},{allow_prefix_zero => 1},4],[q{IPv4 host prefix},q{8.8.8.8/32},undef,4],[q{IPv4 public},q{1.1.1.1},undef,4],[q{IPv4 link-local},q{169.254.1.1},undef,4],[q{IPv4 multicast},q{224.0.0.1},undef,4],[q{IPv6 loopback},q{::1},undef,0],[q{IPv6 documentation},q{2001:db8::1},undef,6],[q{IPv6 prefix zero disabled},q{2001:db8::1/0},undef,0],[q{IPv6 prefix zero enabled},q{2001:db8::1/0},{allow_prefix_zero => 1},6],[q{IPv6 documentation network},q{2001:db8::/64},undef,6],[q{IPv6 documentation host},q{2001:db8::1/64},undef,6],[q{IPv6 global-unicast},q{2606:4700:4700::1111},undef,6],[q{IPv6 global-unicast},q{2001:4860:4860::8888},undef,6],[q{IPv6 unique-local},q{fc00::1},undef,6],[q{IPv6 unique-local},q{fd00::1},undef,6],[q{IPv6 link-local},q{fe80::1},undef,6],[q{IPv6 multicast},q{ff02::1},undef,6],[q{Invalid address},q{invalid},undef,0]) { my $got = ConfigServer::CheckIP::checkip($t->[1],$t->[2]); my $status = $got == $t->[3] ? q{OK} : q{FAILED}; printf "%-28s %-30s => %-8s %s\n",$t->[0],$t->[1],$got,$status; $failed++ if $status eq q{FAILED}; } die qq{$failed checkip tests failed\n} if $failed;'
#   
#               Note:           Compare cccheckip() results with/without using _checkip_fast_parse():
#                                   New:    Call _checkip_fast_parse() first, then call
#                                           addr_parse() as fallback.
#                                   Old:    Call addr_parse() only.
#               Command:        cd ./src
#                               sudo perl -I. -e 'use ConfigServer::CheckIP qw(checkip cccheckip); use Time::HiRes qw(time); my $diff = 0; my @files = (glob(q{/var/lib/csf/zone/*.zone}), glob(q{/var/lib/csf/zone/*.zone6})); die qq{No zone files found\n} if !@files; printf "%-40s %-9s %-9s %-9s %-9s %s\n",q{Zone file},q{Lines},q{Accepted},q{New},q{Old},q{Faster}; printf "%s\n",q{-} x 90; for my $f (@files) { open(my $IN,"<",$f) or die qq{$f: $!\n}; my ($n,$ok,$tn,$to) = (0,0,0,0); while (my $line = <$IN>) { chomp $line; next if $line =~ /^(\s|\#|$)/; my ($ip,undef) = split(/\s/,$line,2); my ($new,$old) = ($ip,$ip); my $t = time; my $rn = cccheckip(\$new); $tn += time - $t; my $ro; { no warnings q{redefine}; local *ConfigServer::CheckIP::_checkip_fast_parse = sub { return }; $t = time; $ro = cccheckip(\$old); $to += time - $t; } $n++; $ok++ if $rn; if ($rn != $ro or $new ne $old) { $diff++; print qq{DIFF  $f: $ip => new=$rn [$new] old=$ro [$old]\n}; } } close($IN); printf "%-40s %-9d %-9d %-9s %-9s %s\n",$f,$n,$ok,sprintf(q{%.2fs},$tn),sprintf(q{%.2fs},$to),($tn > 0 ? sprintf(q{%.1fx},$to/$tn) : q{-}); } die qq{\n$diff differences\n} if $diff; print qq{\nOK: cccheckip() gives the same result with and without _checkip_fast_parse()\n};'
#   
#               Note:           Compare _checkip_fast_parse() and addr_parse()
#                                   New:    Call _checkip_fast_parse(), which calls _checkip_rejected(). (No fallback)
#                                   Old:    Call addr_parse(), then call _checkip_rejected() itself.
#               Command:        cd ./src
#                               sudo perl -I. -e 'use ConfigServer::CheckIP; use Time::HiRes qw(time); my $diff = 0; my $o = {require_public_ip => 1}; my @files = (glob(q{/var/lib/csf/zone/*.zone}), glob(q{/var/lib/csf/zone/*.zone6})); die qq{No zone files found\n} if !@files; printf "%-40s %-8s %-8s %-9s %-14s %-14s %s\n",q{Zone file},q{Lines},q{Fast},q{Fallback},q{fast_parse},q{addr_parse},q{Faster}; printf "%s\n",q{-} x 105; for my $f (@files) { open(my $IN,"<",$f) or die qq{$f: $!\n}; my ($n,$hit,$fb,$tf,$ts) = (0,0,0,0,0); while (my $line = <$IN>) { chomp $line; next if $line =~ /^(\s|\#|$)/; my ($ip,undef) = split(/\s/,$line,2); my $t = time; my $fast = ConfigServer::CheckIP::_checkip_fast_parse($ip,$o); $tf += time - $t; $t = time; my $p = ConfigServer::CheckIP::addr_parse($ip,$o); my $ok = (defined($p) and !ConfigServer::CheckIP::_checkip_rejected($p,$o)) ? 1 : 0; $ts += time - $t; $n++; if (defined($fast)) { $hit++; if (!$ok or $fast->{family} != $p->{family} or $fast->{addr_zone_cidr} ne $p->{addr_zone_cidr}) { $diff++; print qq{DIFF  $f: $ip => fast=[$fast->{family} $fast->{addr_zone_cidr}] addr_parse=[}.($ok ? qq{$p->{family} $p->{addr_zone_cidr}} : q{rejected}).qq{]\n}; } } else { $fb++; } } close($IN); printf "%-40s %-8d %-8d %-9d %-14s %-14s %s\n",$f,$n,$hit,$fb,sprintf(q{%.2fs},$tf),sprintf(q{%.2fs},$ts),($tf > 0 ? sprintf(q{%.1fx},$ts/$tf) : q{-}); } die qq{\n$diff differences\n} if $diff; print qq{\nOK: _checkip_fast_parse() matches addr_parse() on every IP it accepts\n};'
#   
#   @params     ipin            str|scalarref|undef     v4, v6, or CIDR IP to validate
#               opts            hashref|undef           (Optional) Parser and validation options
#                   allow_prefix_zero                       Allow /0 CIDR prefix
#                   allow_zone_id                           Allow 'link-local' ipv6 zone ID
#                   allow_scope_id                          Alias for allow_zone_id
#                   input_format                            Input type: auto, text, binary, hex, or decimal
#                   require_public_ip                       Require PUBLIC IPv4 type
#   
#   @return                     int                     IP validation status
#                                                           0           Invalid or rejected
#                                                           4           Valid ipv4
#                                                           6           Valid ipv6
# #

sub checkip
{
    my ( $ipin, $opts ) = @_;

    $opts = {}
        if !defined( $opts );

    return 0
        if ref( $opts ) ne "HASH";

    # #
    #   @note       $ipin has not yet been converted if client passes
    #               IP in bin / hex / int format.
    # #

    return _checkip_validate( $ipin, $opts );
}

# #
#   CheckIP › Addr › cccheckip()
#   
#   Validate ip4 and ip6 addrs, except loopback, and IPv4 MUST be
#   PUBLIC.
#   
#   checkip():      Accepts any ip4/ip6 addr, except loopback.
#   cccheckip():    Accepts any ip4/ip6 addr, except loopback, but v4 MUST be public.
#   
#   IPs can be specified as one of the following below. Input format
#   is 'auto' (unless $opts->{input_format} is set):
#   
#   Formats:    Text:               8.8.8.8
#               Hexadecimal:        08080808
#               Binary:             00001000000010000000100000001000
#               Decimal:            134744072
#   
#   Accepts:    IPv4 addrs marked PUBLIC by addr_iptype()
#               All non loopback ipv6 addrs
#               IPv4 CIDR prefix    /1 - /32, or /0     (when enabled)
#               IPv6 CIDR prefix    /1 - /128, or /0    (when enabled)
#   
#   Rejects:    IPv4 addrs not marked PUBLIC by addr_iptype()
#               IPv4 loopback       127.0.0.0/8
#               IPv6 loopback       ::1
#               IPv4 map loopback   ::ffff:127.0.0.0/104
#               IPv4 CIDR prefix    /33+
#               IPv6 CIDR prefix    /129+
#               CIDR prefix /0      No; Unless allow_prefix_zero => 1
#               Invalid addresses
#   
#   Eg          192.168.1.1     0   (reject / PRIVATE)
#               172.16.0.1      0   (reject / PRIVATE)
#               10.0.0.1        0   (reject / PRIVATE)
#               8.8.8.8/0       0   (reject / PREFIX ZERO DISALLOWED)
#               169.254.1.1     0   (reject / LINK-LOCAL)
#               224.0.0.1       0   (reject / MULTICAST)
#   
#   Tests       List above generated from sub { tests_checkip }
#                   perl -I. -MConfigServer::CheckIP -e "ConfigServer::CheckIP::tests_checkip()"
#   
#   @test       Note:           Test accepted and rejected: v4, v6, and cidr inputs
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::CheckIP -e 'my $failed = 0; for my $t ([q{IPv4 loopback},q{127.0.0.1},undef,0],[q{IPv4 private},q{192.168.1.1},undef,0],[q{IPv4 private},q{172.16.0.1},undef,0],[q{IPv4 private},q{10.0.0.1},undef,0],[q{IPv4 public},q{8.8.8.8},undef,4],[q{IPv4 prefix zero disabled},q{8.8.8.8/0},undef,0],[q{IPv4 prefix zero enabled},q{8.8.8.8/0},{allow_prefix_zero => 1},4],[q{IPv4 host prefix},q{8.8.8.8/32},undef,4],[q{IPv4 public},q{1.1.1.1},undef,4],[q{IPv4 link-local},q{169.254.1.1},undef,0],[q{IPv4 multicast},q{224.0.0.1},undef,0],[q{IPv6 loopback},q{::1},undef,0],[q{IPv6 documentation},q{2001:db8::1},undef,6],[q{IPv6 prefix zero disabled},q{2001:db8::1/0},undef,0],[q{IPv6 prefix zero enabled},q{2001:db8::1/0},{allow_prefix_zero => 1},6],[q{IPv6 documentation network},q{2001:db8::/64},undef,6],[q{IPv6 documentation host},q{2001:db8::1/64},undef,6],[q{IPv6 global-unicast},q{2606:4700:4700::1111},undef,6],[q{IPv6 global-unicast},q{2001:4860:4860::8888},undef,6],[q{IPv6 unique-local},q{fc00::1},undef,6],[q{IPv6 unique-local},q{fd00::1},undef,6],[q{IPv6 link-local},q{fe80::1},undef,6],[q{IPv6 multicast},q{ff02::1},undef,6],[q{Invalid address},q{invalid},undef,0]) { my $got = ConfigServer::CheckIP::cccheckip($t->[1],$t->[2]); my $status = $got == $t->[3] ? q{OK} : q{FAILED}; printf "%-28s %-30s => %-8s %s\n",$t->[0],$t->[1],$got,$status; $failed++ if $status eq q{FAILED}; } die qq{$failed cccheckip tests failed\n} if $failed;'
#   
#   @params     ipin            str|scalarref|undef     v4, v6, or CIDR IP to validate
#               opts            hashref|undef           (Optional) Parser and validation options
#                   allow_prefix_zero                       Allow /0 CIDR prefix
#                   allow_zone_id                           Allow 'link-local' ipv6 zone ID
#                   allow_scope_id                          Alias for allow_zone_id
#                   input_format                            Input type: auto, text, binary, hex, or decimal
#                   require_public_ip                       Always enabled by cccheckip()
#   
#   @return                     int                     IP validation status
#                                                           0           Invalid or rejected
#                                                           4           Valid ipv4
#                                                           6           Valid ipv6
# #

sub cccheckip
{
    my ( $ipin, $opts ) = @_;

    $opts = {}
        if !defined( $opts );

    return 0
        if ref( $opts ) ne "HASH";

    my %cc_opts = %{$opts};
    $cc_opts{require_public_ip} = 1;

    # #
    #   @note       $ipin has not yet been converted if client passes
    #               IP in binary / hex / int format.
    # #

    return _checkip_validate( $ipin, \%cc_opts );
}

# #
#   CheckIP › Addr › Binary to IP
#   
#   Convert 32 or 128 bit binary addr to normal notation IP.
#   
#   Detect IP family (4 or 6) from the binary length unless 
#   family is manually supplied.
#   
#   @usage      my $ip          = ConfigServer::CheckIP::addr_bin_to_ip( "00001000000010000000100000001000" );
#   @params     binip           str|undef       Binary v4 or v6 addr
#               family          int|undef       (Optional) IP family: 4 or 6
#   @return     address         str|undef       Converted IP addr
#                                                   str             Normal ip text
#                                                   undef           Invalid binary or family
# #

sub addr_bin_to_ip
{
    my ( $binip, $family ) = @_;

    return
        if !defined( $binip ) or ref( $binip ) or
           $binip !~ /\A[01]+\z/;

    if ( defined( $family ) )
    {
        return
            if ref( $family ) or ( $family ne IPV4_FAMILY and $family ne IPV6_FAMILY );
    }
    elsif ( length( $binip ) == IPV4_BITS )
    {
        $family = IPV4_FAMILY;
    }
    elsif ( length( $binip ) == IPV6_BITS )
    {
        $family = IPV6_FAMILY;
    }
    else
    {
        return;
    }

    my $bits = $family == IPV4_FAMILY ? IPV4_BITS : IPV6_BITS;
    return
        if length( $binip ) != $bits;

    my $addr;

    if ( $family == IPV4_FAMILY )
    {
        $addr = join( ".", unpack( "C4", pack( "B32", $binip ) ) );
    }
    else
    {
        my $addr_full = join( ":", unpack( "(A4)8", unpack( "H32", pack( "B128", $binip ) ) ) );

        local $SIG{__DIE__};
        local $@;

        $addr = eval { Net::IP::ip_compress_address( $addr_full, IPV6_FAMILY ) };
    }

    return
        if !defined( $addr ) or ref( $addr ) or $addr eq "";

    my $addr_regex = $family == IPV4_FAMILY ? $ipv4address_only : $ipv6address_only;
    return
        if $addr !~ $addr_regex;

    return $family == IPV6_FAMILY ? lc( $addr ) : $addr;
}

# #
#   CheckIP › Addr › Binary to Decimal
#   
#   Convert 32 or 128 bit binary addr to decimal str.
#   
#   @since      CSF v16.02 => 16.03
#               Replace Net::IP->intip() in addr_parse(). Net::IP
#               is significantly slower.
#   
#   @usage      my $int = ConfigServer::CheckIP::addr_bin_to_int( "11000000000000000000001000000001" );
#   @params     binip           str|undef       Binary v4 (32) or v6 (128) addr
#   @return     intip           str|undef       Decimal str
#                                                   str             Decimal addr
#                                                   undef           Invalid binary
# #

sub addr_bin_to_int
{
    my ( $binip ) = @_;

    return
        if !defined( $binip ) or ref( $binip ) or $binip !~ /\A[01]+\z/;

    return
        if length( $binip ) != IPV4_BITS and length( $binip ) != IPV6_BITS;

    return _bin_to_dec( $binip );
}

# #
#   CheckIP › Addr › Binary to Decimal
#   
#   Convert binary str of any len to exact decimal str.
#   
#   @params     bin             str         Binary digits (validated by caller)
#   @return     dec             str         Decimal str without leading zeros
# #

sub _bin_to_dec
{
    my ( $bin ) = @_;

    $bin = ( "0" x ( ( 16 - length( $bin ) % 16 ) % 16 ) ) . $bin;

    my @parts = ( 0 );                              # base 10^7; lowest part first
    for my $chunk ( unpack( "(A16)*", $bin ) )
    {
        my $carry = oct( "0b$chunk" );
        for my $part ( @parts )
        {
            my $value   = $part * 65536 + $carry;
            $carry      = int( $value / 10_000_000 );
            $part       = $value - $carry * 10_000_000;
        }

        while ( $carry )
        {
            my $next    = int( $carry / 10_000_000 );
            push( @parts, $carry - $next * 10_000_000 );
            $carry      = $next;
        }
    }

    my $dec = join( "", reverse( map { sprintf( "%07d", $_ ) } @parts ) );
    $dec    =~ s/\A0+(?=[0-9])//;

    return $dec;
}

# #
#   CheckIP › Addr › Powers of Two
# #

my @pwr2_dec = map { _bin_to_dec( "1" . ( "0" x $_ ) ) } 0 .. IPV6_BITS;

# #
#   CheckIP › Addr › Hexadecimal to IP
#   
#   Convert 8 or 32 char hexadecimal addr to normal IP notation.
#   
#   Detect IP family (4 or 6) from the hexadecimal length unless 
#   family is manually specified.
#   
#   Hex can be read in one of two byte orders:
#       1.  Network byte order      Default
#       2.  CPU byte order          $opts->{ host_order => 1 }
#   
#       1.  Network Byte Order
#           Bytes written from most => least significant.
#           Default byte order for hex IPs.
#   
#       2.  CPU Byte Order
#           Linux writes /proc/net/tcp and /proc/net/tcp6 in the CPU
#           byte order, which reverses each 32 bit block on x86/arm.
#           Each block swapped to network byte order before converting.
#   
#           Does not detect byte order. Only use for hex read from 
#           /proc/net/tcp* files, otherwise IP gets reversed.
#   @params     hexip           str|undef       Hexadecimal v4 or v6 addr
#               family          int|undef       (Optional) IP family: 4 or 6
#               opts            hashref/undef   (Optional) Options:
#                   host_order                      Hex is in CPU byte order
#   @return     address         str|undef       Converted IP addr
#                                                   str             Normal IP text
#                                                   undef           Invalid hexadecimal or family
# #

sub addr_hex_to_ip
{
    my ( $hexip, $family, $opts ) = @_;

    return
        if !defined( $hexip ) or ref( $hexip ) or $hexip !~ /\A[0-9A-Fa-f]+\z/;

    return
        if defined( $opts ) and ref( $opts ) ne "HASH";

    if ( defined( $family ) )
    {
        return
            if ref( $family ) or ( $family ne IPV4_FAMILY and $family ne IPV6_FAMILY );
    }
    elsif ( length( $hexip ) == IPV4_BITS / 4 )
    {
        $family = IPV4_FAMILY;
    }
    elsif ( length( $hexip ) == IPV6_BITS / 4 )
    {
        $family = IPV6_FAMILY;
    }
    else
    {
        return;
    }

    my $hex_chars = $family == IPV4_FAMILY ? IPV4_BITS / 4 : IPV6_BITS / 4;
    return
        if length( $hexip ) != $hex_chars;

    # #
    #   Order:      /proc/net/tcp, /proc/net/tcp6 store each 32 bit
    #               block in CPU byte order (reversed on x86/arm).
    #               Swap each block to network bytes before converting.
    # #

    $hexip = unpack( "H*", pack( "N*", unpack( "L*", pack( "H*", $hexip ) ) ) )
        if defined( $opts ) and $opts->{host_order};

    my $binip = unpack( "B*", pack( "H*", $hexip ) );
    return addr_bin_to_ip( $binip, $family );
}

# #
#   CheckIP › Addr › Decimal to IP
#   
#   Convert decimal addr to normal IP notation.
#   
#   Detect IP family (4 or 6) from the hexadecimal length unless 
#   family is manually supplied.
#   
#   @params     intip           str|undef       Decimal v4 or v6 addr
#               family          int|undef       (Optional) IP family: 4 or 6
#   @return     address         str|undef       Converted IP addr
#                                                   str             Normal IP text
#                                                   undef           Invalid decimal or family
# #

sub addr_int_to_ip
{
    my ( $intip, $family ) = @_;

    return
        if !defined( $intip ) or ref( $intip ) or $intip !~ /\A(?:0|[1-9][0-9]*)\z/;

    if ( defined( $family ) )
    {
        return
            if ref( $family ) or ( $family ne IPV4_FAMILY and $family ne IPV6_FAMILY );
    }

    my $int_value   = Math::BigInt->new( $intip );
    return
        if $int_value->is_nan( ) or $int_value->is_neg( );

    my $ipv4_max    = Math::BigInt->new( 2 )->bpow( IPV4_BITS )->bdec( );
    my $ipv6_max    = Math::BigInt->new( 2 )->bpow( IPV6_BITS )->bdec( );

    if ( !defined( $family ) )
    {
        if ( $int_value->bcmp( $ipv4_max ) <= 0 )
        {
            $family = IPV4_FAMILY;
        }
        elsif ( $int_value->bcmp( $ipv6_max ) <= 0 )
        {
            $family = IPV6_FAMILY;
        }
        else
        {
            return;
        }
    }

    my $max_int = $family == IPV4_FAMILY ? $ipv4_max : $ipv6_max;
    return
        if $int_value->bcmp( $max_int ) > 0;

    my $bits    = $family == IPV4_FAMILY ? IPV4_BITS : IPV6_BITS;
    my $binip   = $int_value->as_bin( );
    $binip      =~ s/\A0b//;

    return
        if $binip !~ /\A[01]+\z/ or length( $binip ) > $bits;

    $binip = ( "0" x ( $bits - length( $binip ) ) ) . $binip;

    return addr_bin_to_ip( $binip, $family );
}

# #
#   CheckIP › Addr › Short Form (Internal)
#   
#   Return short form of full addr (similar to Net::IP->short( ))
#       ipv4    192.0.2.1
#       ipv6    2001:db8::1     (Net::IP::ip_compress_address)
#   
#   @params     addr_full       str         Full addr from ip_expand_address( )
#               family          int         4 or 6
#   @return     addr_short      str|undef   Short addr
# #

sub _addr_short
{
    my ( $addr_full, $family ) = @_;

    return $family == IPV4_FAMILY
        ? Net::IP::ip_compress_v4_prefix( $addr_full, IPV4_BITS )
        : Net::IP::ip_compress_address( $addr_full, $family );
}

# #
#   CheckIP › Addr › Parse
#   
#   Validate and normalize v4 or v6 addrs.
#   
#   If CIDR prefix supplied, calculate network range, first and last
#   address, masks, bit count, etc.
#   
#   All opts disabled by default:
#   $opts:
#       input_format
#           Set the format of the supplied IP.
#   
#           Default:        auto
#           Options:        auto, hexadecimal, decimal, binary, text
#           Eg:             addr_parse( "c0000201/24", { input_format => "hex" } );
#   
#       allow_zone_id, allow_scope_id                       ( fe80::1%eth0 )
#           Allow ipv6 ip with type 'LINK-LOCAL-UNICAST' to include the
#           network interface used to reach it.
#   
#           Options:        0, 1
#           Eg:             addr_parse( "fe80::1%eth0/64", { allow_zone_id => 1 } );
#   
#       allow_prefix_zero                                   ( /0 cidr prefix )
#           Allows CIDR prefix /0
#   
#           Options:        0, 1
#           Eg:             addr_parse( "192.0.2.10/0", { allow_prefix_zero => 1 } );
#   
#   @note       checkip() / cccheckip() reject rules in _checkip_rejected()
#   
#   @ref        https://metacpan.org/pod/Net::IP
#   
#   @usage      my $binip = ConfigServer::CheckIP::addr_parse( "8.8.8.8" )->{binip};
#   
#   @params     ip                  str|undef           v4, v6, or CIDR ip to parse
#               opts                hashref|undef       (Optional) Parser options
#                   allow_prefix_zero                       Allow /0 CIDR prefix
#                   allow_zone_id                           Allow 'link-local' ipv6 zone ID
#                   allow_scope_id                          Alias for allow_zone_id
#                   input_format                            Input type: auto, text, binary, hex, or decimal
#   @return                         hashref|undef       Parsed ip result
#                                                           hashref     Valid parsed ip
#                                                           undef       Invalid ip or opts
# #

sub addr_parse
{
    my ( $ip, $opts ) = @_;

    $opts = {}
        if !defined( $opts );

    return
        if !defined( $ip ) or ref( $ip ) or
           ref( $opts ) ne "HASH" or $ip eq "" or
           length( $ip ) > IP_LENGTH_MAX;

    # #
    #   Convert binary, hexadecimal, or decimal
    #   
    #   `auto` detection checks which type of IP was input. Output
    #    IP in standard notion (x.x.x.x).
    # #

    my $input_format    = defined( $opts->{input_format} )
                            ? $opts->{input_format}
                            : "auto";

    return
        if ref( $input_format ) or
           ( $input_format ne "auto" and
             $input_format ne "text" and
             $input_format ne "binary" and
             $input_format ne "hex" and
             $input_format ne "decimal" );

    if ( $input_format ne "text" )
    {
        my @input_parts = split( /\//, $ip, -1 );
        return
            if @input_parts > 2;

        my ( $input_addr, $input_cidr ) = @input_parts;
        return
            if !defined( $input_addr ) or $input_addr eq "";

        my $convert_format = $input_format;
        if ( $convert_format eq "auto" )
        {
            if ( $input_addr =~ /\A[01]+\z/ and
                 ( length( $input_addr ) == IPV4_BITS or
                   length( $input_addr ) == IPV6_BITS ) )
            {
                $convert_format = "binary";
            }
            elsif ( $input_addr =~ /\A[0-9A-Fa-f]+\z/ and
                    ( length( $input_addr ) == IPV4_BITS / 4 or
                      length( $input_addr ) == IPV6_BITS / 4 ) )
            {
                $convert_format = "hex";
            }
            elsif ( $input_addr =~ /\A(?:0|[1-9][0-9]*)\z/ )
            {
                $convert_format = "decimal";
            }
            else
            {
                $convert_format = "text";
            }
        }

        my $converted_addr = $convert_format eq "binary"
            ? addr_bin_to_ip( $input_addr )
            : $convert_format eq "hex"
                ? addr_hex_to_ip( $input_addr )
                : $convert_format eq "decimal"
                    ? addr_int_to_ip( $input_addr )
                    : $input_addr;

        return
            if !defined( $converted_addr );

        if ( $convert_format ne "text" )
        {
            $ip     = $converted_addr;
            $ip     .= "/" . $input_cidr
                        if @input_parts == 2;
        }
    }

    # #
    #   Allow Zone id / Scope alias
    #   
    #   @ref        https://rfc-editor.org/rfc/rfc4007.html
    #               https://ip.network/tools/ipv6-zone-id
    #               https://networkingtoolbox.net/ip-address-convertor/notation/zone-id
    # #

    my $allow_zone_id = $opts->{allow_zone_id} || $opts->{allow_scope_id};

    my ( $addr, $zone_id, $cidr ) = $ip =~ m{\A(@{[ IP_ADDRESS_CHARS ]})(?:%(@{[ IPV6_ZONE_ID ]}))?(?:/(@{[ CIDR_PREFIX ]}))?\z};

    return
        if !defined( $addr );

    my $family = index( $addr, ":" ) >= 0 ? IPV6_FAMILY : IPV4_FAMILY;
    return
        if defined( $zone_id ) and
           ( !$allow_zone_id or $family != IPV6_FAMILY );

    if ( $family == IPV4_FAMILY )
    {
        my ( $addr_valid ) = $addr =~ /\A($ipv4address)\z/;
        return
            if !defined( $addr_valid );

        $addr = $addr_valid;
    }
    else
    {
        my ( $addr_valid ) = $addr =~ /\A($ipv6address)\z/;
        return
            if !defined( $addr_valid );

        $addr = $addr_valid;
    }

    return
        if !addr_cidr_valid( $cidr, $family, $opts );

    $cidr = 0 + $cidr
        if defined( $cidr );

    my $parsed;

    {
        local $SIG{__DIE__};
        local $@;

        $parsed = eval
        {
            my $bits_addr       = $family == IPV4_FAMILY ? IPV4_BITS : IPV6_BITS;
            my $version         = Net::IP::ip_get_version( $addr );
            my $addr_full       = ( $version and $version == $family )
                                    ? Net::IP::ip_expand_address( $addr, $family )
                                    : undef;
            my $binip           = defined( $addr_full )
                                    ? Net::IP::ip_iptobin( $addr_full, $family )
                                    : undef;
            my $is_parsed       = ( defined( $binip ) and length( $binip ) == $bits_addr ) ? 1 : 0;
            my $addr_short      = $is_parsed ? _addr_short( $addr_full, $family ) : undef;
            my $iptype          = $is_parsed ? addr_iptype( $binip ) : undef;
            my $reverse_ip      = $is_parsed ? Net::IP::ip_reverse( $addr_full, $bits_addr, $family ) : undef;
            my $intip           = $is_parsed ? addr_bin_to_int( $binip ) : undef;

            # #
            #   @bug        Net::IP 1.26 can return undef from intip()
            #               for all zero ipv4 or v6 addr. Use zero
            #               only when binip() confirms every addr bit
            #               is zero.
            #   
            #               https://sources.debian.org/patches/libnet-ip-perl/1.26-4/
            # #

            $intip = "0"
                if $is_parsed and !defined( $intip ) and
                   defined( $binip ) and $binip =~ /\A0+\z/;

            my ( $addr_first, $addr_first_full, $addr_netmask );
            my ( $addr_last, $addr_last_full );
            my $is_first_address;

            if ( $is_parsed and defined( $cidr ) )
            {
                my $addr_binary = $binip;
                my $bits_i      = $family == IPV4_FAMILY ? IPV4_BITS : IPV6_BITS;
                my $bits_host   = $bits_i - $cidr;
                $is_parsed      = ( defined( $addr_binary ) and length( $addr_binary ) == $bits_i ) ? 1 : 0;

                if ( $is_parsed )
                {
                    my $network_binary  = substr( $addr_binary, 0, $cidr ) .
                                            ( "0" x $bits_host );
                    my $last_binary     = substr( $addr_binary, 0, $cidr ) .
                                            ( "1" x $bits_host );
                    my $netmask_binary  = ( "1" x $cidr ) . ( "0" x $bits_host );
                    my $network_raw     = Net::IP::ip_bintoip( $network_binary, $family );
                    my $last_raw        = Net::IP::ip_bintoip( $last_binary, $family );
                    my $netmask_raw     = Net::IP::ip_bintoip( $netmask_binary, $family );
                    my $network_full    = defined( $network_raw )
                                            ? Net::IP::ip_expand_address( $network_raw, $family )
                                            : undef;

                    my $last_full       = defined( $last_raw )
                                            ? Net::IP::ip_expand_address( $last_raw, $family )
                                            : undef;

                    $is_parsed = (
                        defined( $network_full ) and
                        defined( $last_full ) and
                        defined( $netmask_raw )
                    ) ? 1 : 0;

                    if ( $is_parsed )
                    {
                        $addr_first             = _addr_short( $network_full, $family );
                        $addr_first_full        = $network_full;
                        $addr_netmask           = $netmask_raw;
                        $addr_last              = _addr_short( $last_full, $family );
                        $addr_last_full         = $last_full;
                        $is_first_address       = $addr_binary eq $network_binary ? 1 : 0;
                    }
                }
            }

            $is_parsed
                ? {
                    family              => $family,
                    address             => $addr_short,
                    addr_full           => $addr_full,
                    iptype              => $iptype,
                    binip               => $binip,
                    reverse_ip          => $reverse_ip,
                    intip               => $intip,
                    addr_first          => $addr_first,
                    addr_first_full     => $addr_first_full,
                    addr_netmask        => $addr_netmask,
                    addr_last           => $addr_last,
                    addr_last_full      => $addr_last_full,
                    is_first_address    => $is_first_address,
                  }
                : undef;
        };
    }

    return
        if ref( $parsed ) ne "HASH" or
           !defined( $parsed->{family} ) or
           $parsed->{family} ne $family or
           !defined( $parsed->{address} ) or
           !defined( $parsed->{addr_full} ) or
           !defined( $parsed->{iptype} );

    return
        if !defined( $parsed->{binip} ) or
           !defined( $parsed->{reverse_ip} ) or
           !defined( $parsed->{intip} );

    my $addr_regex      = $family == IPV4_FAMILY ? $ipv4address_only : $ipchars_only;
    my ( $addr_only )   = $parsed->{address} =~ $addr_regex;
    my ( $addr_full )   = $parsed->{addr_full} =~ $addr_regex;
    my ( $iptype )      = $parsed->{iptype} =~ /\A(@{[ IPTYPE_CHARS ]})\z/;
    my ( $binip )       = $parsed->{binip} =~ /\A([01]+)\z/;
    my ( $reverse_ip )  = $parsed->{reverse_ip} =~ /\A([A-Za-z0-9.-]+)\z/;
    my $intip_raw       = "" . $parsed->{intip};
    my ( $intip )       = $intip_raw =~ /\A([0-9]+)\z/;
    my $bits_i          = $family == IPV4_FAMILY ? IPV4_BITS : IPV6_BITS;

    return
        if !defined( $addr_only ) or !defined( $addr_full ) or
           !defined( $iptype ) or
           !defined( $binip ) or length( $binip ) != $bits_i or
           !defined( $reverse_ip ) or !defined( $intip );

    $addr_only = lc( $addr_only )
        if $family == IPV6_FAMILY;

    $addr_full = lc( $addr_full )
        if $family == IPV6_FAMILY;

    my $is_loopback_address = (
        ( $family == IPV4_FAMILY and $addr_only =~ /\A127\./ ) or
        ( $family == IPV6_FAMILY and $addr_only eq "::1" )
    ) ? 1 : 0;

    # #
    #   @bug        ipv4 loopbacks can also be written as an ipv4 mapped
    #               ipv6 addr (eg: ::ffff:127.0.0.1), which is parsed
    #               as ipv6. A normal ipv4 loopback check will miss it.
    #   
    #               Extract embedded ipv4 addr from either a dotted
    #               or hexadecimal format. Reject mapped 127.0.0.0/8
    #               loopback range.
    #   
    #   @test       Note:           Test ipv4 mapped ipv6 loopback addrs
    #               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::CheckIP -e 'for my $test ([q{::ffff:127.0.0.1},1],[q{::ffff:127.42.10.5},1],[q{0:0:0:0:0:ffff:7f00:1},1],[q{::ffff:126.255.255.255},0],[q{::ffff:128.0.0.0},0],[q{::ffff:192.0.2.1},0]) { my ($ip,$expected) = @{$test}; my $parsed = ConfigServer::CheckIP::addr_parse($ip); die qq{Failed: addr_parse returned undef for [$ip]\n} if !defined($parsed); my $returned = $parsed->{is_loopback_address}; my $from_string = ConfigServer::CheckIP::addr_is_loopback($ip); my $from_parsed = ConfigServer::CheckIP::addr_is_loopback($parsed); die qq{Failed: $ip return field [$returned], expected [$expected]\n} if $returned != $expected; die qq{Failed: $ip string input [$from_string], expected [$expected]\n} if $from_string != $expected; die qq{Failed: $ip parsed input [$from_parsed], expected [$expected]\n} if $from_parsed != $expected; my $status = $returned ? q{LOOPBACK} : q{Not loopback}; printf "%-39s => %-22s type=%-8s %s\n",$ip,$parsed->{address},$parsed->{iptype},$status; }'
    # #

    my $ipv4_embedded = addr_get_embedded_v4( $parsed );
    $is_loopback_address = 1
        if defined( $ipv4_embedded ) and $ipv4_embedded =~ /\A127\./;

    # #
    #   @bug        Some Net::IP versions remove trailing zero octets
    #               when creating ipv4 reverse name:
    #                   Incorrect:  192.0.2.0 => "2.0.192.in-addr.arpa."
    #                   Correct:    192.0.2.0 => "0.2.0.192.in-addr.arpa."
    #   
    #               Build reverse name from all 4 validated ipv4 octets.
    #   
    #               https://sources.debian.org/patches/libnet-ip-perl/1.26-4/ip_reverse.patch/
    #               https://sources.debian.org/src/libnet-ip-perl/1.26-3/IP.pm/
    #   
    #   @test       Note:           Test reverse IP patch
    #               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::CheckIP -e 'for my $test ([q{192.0.2.0/24},q{0.2.0.192.in-addr.arpa.}],[q{192.0.2.10/24},q{10.2.0.192.in-addr.arpa.}],[q{192.0.2.255/24},q{255.2.0.192.in-addr.arpa.}],[q{10.0.0.0/8},q{0.0.0.10.in-addr.arpa.}],[q{10.0.0.1/8},q{1.0.0.10.in-addr.arpa.}],[q{10.10.0.0/16},q{0.0.10.10.in-addr.arpa.}],[q{172.16.0.0/12},q{0.0.16.172.in-addr.arpa.}],[q{192.168.0.0/16},q{0.0.168.192.in-addr.arpa.}],[q{169.254.0.0/16},q{0.0.254.169.in-addr.arpa.}],[q{100.64.0.0/10},q{0.0.64.100.in-addr.arpa.}],[q{127.0.0.1/8},q{1.0.0.127.in-addr.arpa.}],[q{203.0.113.0/24},q{0.113.0.203.in-addr.arpa.}],[q{198.51.100.0/24},q{0.100.51.198.in-addr.arpa.}],[q{1.0.0.0},q{0.0.0.1.in-addr.arpa.}],[q{1.2.0.0},q{0.0.2.1.in-addr.arpa.}],[q{1.2.3.0},q{0.3.2.1.in-addr.arpa.}],[q{1.2.3.4},q{4.3.2.1.in-addr.arpa.}],[q{8.8.8.8},q{8.8.8.8.in-addr.arpa.}],[q{0.0.0.0},q{0.0.0.0.in-addr.arpa.}],[q{255.255.255.255},q{255.255.255.255.in-addr.arpa.}]) { my ($ip,$expected) = @{$test}; my $res = ConfigServer::CheckIP::addr_parse($ip); my $got = defined($res) ? $res->{reverse_ip} : q{undef}; my $status = $got eq $expected ? q{OK} : q{FAILED}; printf "%-20s => %-36s %s\n",$ip,$got,$status; die qq{Failed: $ip returned [$got], expected [$expected]\n} if $got ne $expected; }'
    # #

    $reverse_ip = join( ".", reverse( split( /\./, $addr_only ) ), "in-addr", "arpa." )
        if $family == IPV4_FAMILY;

    my ( $addr_first, $addr_first_full, $addr_first_int );
    my ( $addr_last, $addr_last_full, $addr_last_int );
    my ( $addr_netmask, $addr_wildcard_mask );
    my ( $bits_host, $addr_range_count );
    my ( $is_first_address, $is_last_address );

    if ( defined( $cidr ) )
    {
        for my $field (
            "addr_first", "addr_first_full", "addr_netmask",
            "addr_last", "addr_last_full"
        )
        {
            return
                if !defined( $parsed->{$field} );

            my ( $field_valid ) = $parsed->{$field} =~ $addr_regex;
            return
                if !defined( $field_valid );

            $parsed->{$field}   = $family == IPV6_FAMILY
                                    ? lc( $field_valid )
                                    : $field_valid;
        }

        return
            if !defined( $parsed->{is_first_address} ) or $parsed->{is_first_address} !~ /\A[01]\z/;

        $addr_first             = $parsed->{addr_first};
        $addr_first_full        = $parsed->{addr_first_full};
        $addr_last              = $parsed->{addr_last};
        $addr_last_full         = $parsed->{addr_last_full};
        $addr_netmask           = $parsed->{addr_netmask};
        $bits_host              = ( $family == IPV4_FAMILY ? IPV4_BITS : IPV6_BITS ) - $cidr;

        my $network_binary      = substr( $binip, 0, $cidr ) . ( "0" x $bits_host );
        my $last_binary         = substr( $binip, 0, $cidr ) . ( "1" x $bits_host );

        $addr_first_int         = _bin_to_dec( $network_binary );
        $addr_last_int          = _bin_to_dec( $last_binary );
        $addr_range_count       = $pwr2_dec[ $bits_host ];
        $is_first_address       = $parsed->{is_first_address};
        $is_last_address        = $binip eq $last_binary ? 1 : 0;

        if ( $family == IPV4_FAMILY )
        {
            my @netmask_octets  = split( /\./, $addr_netmask );
            $addr_wildcard_mask = join( ".", map { 255 - $_ } @netmask_octets );
        }
    }

    return
        if defined( $zone_id ) and $iptype ne "LINK-LOCAL-UNICAST";

    my $addr_zone_cidr = join(
        "",
        $addr_only,
        defined( $zone_id ) ? "%$zone_id" : "",
        defined( $cidr ) ? "/$cidr" : "",
    );

    my $addr_network_cidr   = defined( $cidr ) ? "$addr_first/$cidr" : undef;
    my $addr_range_short    = defined( $cidr ) ? "$addr_first - $addr_last" : undef;
    my $addr_range_full     = defined( $cidr ) ? "$addr_first_full - $addr_last_full" : undef;

    # #
    #   address (str)
    #       Short ip addr without cidr or zone id.
    #       Eg:     addr_parse( "2001:db8::1" )
    #               address = "2001:db8::1"
    #   
    #   addr_full (str)
    #       Full ip addr without cidr or zone id.
    #       Eg:     addr_parse( "2001:db8::1" )
    #               addr_full = "2001:0db8:0000:0000:0000:0000:0000:0001"
    #   
    #   addr_zone_cidr (str)
    #       Short ip addr; includes zone id and cidr when supplied.
    #   
    #       Eg:     addr_parse( "fe80::1%eth0/64", { allow_zone_id => 1 } )
    #               addr_zone_cidr = "fe80::1%eth0/64"
    #       Eg:     addr_parse( "fe80::1%eth0/64", { allow_zone_id => 0 } )
    #               IP:     "fe80::1%eth0/64"
    #               Status: DENIED
    #               return: undef
    #   
    #   family (int)
    #       IPv4 = 4
    #       IPv6 = 6
    #   
    #       Eg:     addr_parse( "192.0.2.10" )
    #               family = 4
    #   
    #   cidr (int|undef)
    #       CIDR prefix number (eg: 24)
    #       CIDR prefix required OR returns undef.
    #   
    #       Eg:     addr_parse( "10.0.0.1/8" )
    #               cidr = 8
    #   
    #   zone_id (str|undef)                         (Zone AKA Scope id)
    #       IPv6 zone id (eg: eth0).
    #       Zone id required OR returns undef.
    #       Requires option 'allow_scope_id'.
    #   
    #       Eg:     addr_parse( "fe80::1%eth0" )
    #               zone_id = undef <none>
    #       Eg:     addr_parse( "fe80::1%eth0", { allow_scope_id => 1 } )
    #               zone_id = "eth0"
    #   
    #   iptype (str)
    #       Addr type returned by addr_iptype():
    #           PUBLIC,
    #           PRIVATE,
    #           LOOPBACK,
    #           TEST-NET,
    #           DOCUMENTATION,
    #           LINK-LOCAL-UNICAST.
    #   
    #       List of ipv4 and ipv6 IP types:
    #           https://metacpan.org/release/MANU/Net-IP-1.26/source/IP.pm
    #   
    #       Eg:     addr_parse( "192.0.2.10" )
    #               iptype = "TEST-NET"
    #   
    #   binip (str)
    #       IP addr as binary digits.
    #       IPv4 (32 digits)
    #       IPv6 (128 digits).
    #   
    #       Eg:     addr_parse( "192.0.2.10" )
    #               binip = "11000000000000000000001000001010"
    #   
    #   reverse_ip (str)
    #       Reverse DNS name for ip. Does not perform DNS lookup.
    #   
    #       Eg:     addr_parse( "192.0.2.10" )
    #               reverse_ip = "10.2.0.192.in-addr.arpa."
    #   
    #   intip (str)
    #       IP addr as decimal int. Return as str since ipv6 values
    #       can exceed Perl's int range / limit.
    #   
    #       Eg:     addr_parse( "192.0.2.10" )
    #               intip = "3221225994"
    #   
    #   addr_network_cidr (str|undef)
    #       First addr in CIDR range with prefix.
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "192.0.2.10/24" )
    #               addr_network_cidr = "192.0.2.0/24"
    #       Eg:     addr_parse( "2001:db8::1/1" )
    #               addr_network_cidr = "::/1"
    #   
    #   addr_netmask (str|undef)
    #       Network mask created from CIDR.
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "10.0.0.1/8" )
    #               addr_netmask = "255.0.0.0"
    #       Eg:     addr_parse( "2001:db8::1/1" )
    #               addr_netmask = "8000:0000:0000:0000:0000:0000:0000:0000"
    #   
    #   addr_wildcard_mask (str|undef)
    #       Inverse ipv4 network mask. Returns undef for ipv6.
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "10.0.0.1/29" )
    #               addr_wildcard_mask = "0.0.0.7"
    #   
    #   addr_first (str|undef)
    #       First addr in CIDR network.
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "192.0.2.10/24" )
    #               addr_first = "192.0.2.0"
    #   
    #   addr_first_int (str|undef)
    #       First addr in CIDR network as decimal.
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "10.0.0.1/29" )
    #               addr_first_int = "167772160"
    #   
    #   addr_last (str|undef)
    #       Final addr in CIDR network.
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "192.0.2.10/24" )
    #               addr_last = "192.0.2.255"
    #       Eg:     addr_parse( "10.0.0.1/8" )
    #               addr_last = "10.255.255.255"
    #   
    #   addr_last_int (str|undef)
    #       Final addr in CIDR network as decimal.
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "10.0.0.1/29" )
    #               addr_last_int = "167772167"
    #   
    #   addr_range_short (str|undef)
    #       First and final addr in the CIDR network using the short
    #       addr format. 
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "2001:db8::1/64" )
    #               addr_range_short =
    #                   "2001:db8:: - 2001:db8::ffff:ffff:ffff:ffff"
    #   
    #   addr_range_full (str|undef)
    #       First and final addr in the CIDR network using the full
    #       addr format.
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "10.0.0.1/29" )
    #               addr_range_full = "10.0.0.0 - 10.0.0.7"
    #   
    #   addr_range_count (str|undef)
    #       Total num of IP addrs in CIDR range. Return as decimal str
    #       since ipv6 counts exceed Perl int range/limit.
    #       Includes every addr in range.
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "192.0.2.10/24" )
    #               addr_range_count = "256"
    #       Eg:     addr_parse( "2001:db8::1/64" )
    #               addr_range_count = "18446744073709551616"
    #   
    #   bits_mask (int|undef)
    #       Num of addr bits used by CIDR prefix. Same value as cidr.
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "192.0.2.10/24" )
    #               bits_mask = 24
    #   
    #   bits_host (int|undef)
    #       Num of addr bits outside CIDR prefix.
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "10.0.0.1/8" )
    #               bits_host = 24
    #   
    #   is_first_address (int|undef)
    #       Return 1: addr is first addr in its CIDR network.
    #       Return 0: addr is another addr in the network.
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "10.0.0.1/8" )
    #               is_first_address = 0
    #       Eg:     addr_parse( "192.0.2.0/24" )
    #               is_first_address = 1
    #   
    #   is_last_address (int|undef)
    #       Return 1: addr is last addr in its CIDR network.
    #       Return 0: addr is another addr in the network.
    #       CIDR prefix required OR return undef.
    #   
    #       Eg:     addr_parse( "10.0.0.7/29" )
    #               is_last_address = 1
    #   
    #   is_loopback_address (int)
    #       Return 1: if ipv4 (127.0.0.0/8), ipv6 (::1), or an
    #       IPv4 mapped ipv6 addr containing ipv4 (127.0.0.0/8).
    #       Return 0: any other valid addr.
    #   
    #       Eg:     addr_parse( "127.42.10.5" )
    #               is_loopback_address = 1
    #       Eg:     addr_parse( "::1" )
    #               is_loopback_address = 1
    #       Eg:     addr_parse( "192.0.2.10" )
    #               is_loopback_address = 0
    # #

    return
    {
        address             => $addr_only,              # fe80::1                                       short ip with no cidr or zone id
        addr_full           => $addr_full,              # fe80:0000:0000:0000:0000:0000:0000:0001       full ip with no cidr or zone id
        addr_zone_cidr      => $addr_zone_cidr,         # fe80::1%eth0/64                               ip with zone id and cidr
        family              => $family,                 # 6                                             4 or 6
        cidr                => $cidr,                   # 64                                            /1 - /128
        zone_id             => $zone_id,                # eth0                                          ipv6 zone / scope id (eg: fe80::1%eth0)
        iptype              => $iptype,                 # LINK-LOCAL-UNICAST                            List at https://metacpan.org/release/MANU/Net-IP-1.26/source/IP.pm
        binip               => $binip,                  # 11111110100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001
        reverse_ip          => $reverse_ip,             # 1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.
        intip               => $intip,                  # 338288524927261089654018896841347694593
        addr_network_cidr   => $addr_network_cidr,      # fe80::/64
        addr_netmask        => $addr_netmask,           # ffff:ffff:ffff:ffff:0000:0000:0000:0000
        addr_wildcard_mask  => $addr_wildcard_mask,     # <undef>                                       only ipv4
        addr_first          => $addr_first,             # fe80::
        addr_first_int      => $addr_first_int,         # 338288524927261089654018896841347694592
        addr_last           => $addr_last,              # fe80::ffff:ffff:ffff:ffff
        addr_last_int       => $addr_last_int,          # 338288524927261089672465640915057246207
        addr_range_short    => $addr_range_short,       # fe80:: - fe80::ffff:ffff:ffff:ffff
        addr_range_full     => $addr_range_full,        # fe80:0000:0000:0000:0000:0000:0000:0000 - fe80:0000:0000:0000:ffff:ffff:ffff:ffff
        addr_range_count    => $addr_range_count,       # 18446744073709551616
        bits_mask           => $cidr,                   # 64
        bits_host           => $bits_host,              # 64
        is_first_address    => $is_first_address,       # 0
        is_last_address     => $is_last_address,        # 0
        is_loopback_address => $is_loopback_address,    # 0
    };
}

# #
#   Convert ip4 or ip6 addr to standard format, allows for two IPs
#   to be compared.
#   
#   Converts ip4 mapped ip6 addr to ip4.
#   
#   Invalid IPs and IPs with CIDR prefix are returned with no changes.
#   
#   @eg     2001:db8:0:0:0:0:0:1        2001:db8::1     (ip6)
#           0:0:0:0:0:ffff:102:304      1.2.3.4         (ip4 mapped)
#           0:0:0:0:0:ffff:127.0.0.1    127.0.0.1       (ip4 mapped)
#           10.10.0.8                   10.10.0.8       (ip4)
#   @ref    Convert v6 to v4 with:
#               https://whatsmydns.net/ipv6-to-ipv4
# #

sub addr_normalize
{
	my ( $ip ) = @_;

	my $parsed = addr_parse( $ip, { input_format => "text" } );
	return $ip
		if !defined( $parsed ) or defined( $parsed->{cidr} );

	my $ipv4 = addr_get_embedded_v4( $parsed );
	return defined( $ipv4 ) ? $ipv4 : $parsed->{address};
}

# #
#   CheckIP › Addr › Get Embedded IPv4
#   
#   Get ipv4 addr inside ipv4 mapped ipv6 addr:
#       ::ffff:192.0.2.1    =>   192.0.2.1
#   
#   Accept an IP in a string, or hashref from addr_parse():
#       'String':
#           my $ipv4 = ConfigServer::CheckIP::addr_get_embedded_v4(
#               "::ffff:192.0.2.1",
#           );
#   
#       'Hashref':
#           my $parsed = ConfigServer::CheckIP::addr_parse(
#               "::ffff:192.0.2.1",
#           );
#           my $ipv4 = ConfigServer::CheckIP::addr_get_embedded_v4(
#               $parsed,
#           );
#   
#   Accept ipv4 mapped ipv6 written in either format:
#       IPv6 with dotted ipv4 tail:
#           my $ipv4 = ConfigServer::CheckIP::addr_get_embedded_v4(
#               "::ffff:192.0.2.1",
#           );
#           print "$ipv4\n";       # 192.0.2.1
#   
#       IPv6 using only hexadecimal groups:
#           my $ipv4 = ConfigServer::CheckIP::addr_get_embedded_v4(
#               "0:0:0:0:0:ffff:c000:201",
#           );
#           print "$ipv4\n";       # 192.0.2.1
#   
#   Return undef for ipv4 addrs, other ipv6 types, and invalid input.
#   
#   @test       Note:           Extract mapped ipv4 addrs from str and parsed hash inputs
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::CheckIP -e 'my $sub = ConfigServer::CheckIP->can(q{addr_get_embedded_v4}); die qq{ConfigServer::CheckIP::addr_get_embedded_v4() not found\n} if !defined($sub); my $failed = 0; my @tests = ([q{Mapped zero dotted},q{::ffff:0.0.0.0},q{0.0.0.0}],[q{Mapped normal dotted},q{::ffff:1.2.3.4},q{1.2.3.4}],[q{Mapped public dotted},q{::ffff:8.8.8.8},q{8.8.8.8}],[q{Mapped private dotted},q{::ffff:10.0.0.1},q{10.0.0.1}],[q{Mapped loopback dotted},q{::ffff:127.0.0.1},q{127.0.0.1}],[q{Mapped loopback range},q{::ffff:127.42.10.5},q{127.42.10.5}],[q{Mapped link-local},q{::ffff:169.254.1.1},q{169.254.1.1}],[q{Mapped documentation},q{::ffff:192.0.2.1},q{192.0.2.1}],[q{Mapped private range},q{::ffff:192.168.1.1},q{192.168.1.1}],[q{Mapped multicast},q{::ffff:224.0.0.1},q{224.0.0.1}],[q{Mapped broadcast},q{::ffff:255.255.255.255},q{255.255.255.255}],[q{Mapped zero hexadecimal},q{0:0:0:0:0:ffff:0:0},q{0.0.0.0}],[q{Mapped normal hexadecimal},q{::ffff:102:304},q{1.2.3.4}],[q{Mapped loopback hexadecimal},q{0:0:0:0:0:ffff:7f00:1},q{127.0.0.1}],[q{Mapped documentation hex},q{::ffff:c000:201},q{192.0.2.1}],[q{Mapped broadcast hex},q{::ffff:ffff:ffff},q{255.255.255.255}],[q{Mapped host CIDR},q{::ffff:192.0.2.1/128},q{192.0.2.1}],[q{Mapped network CIDR},q{::ffff:192.0.2.1/64},q{192.0.2.1}],[q{IPv4 input},q{192.0.2.1},undef],[q{IPv6 unspecified},q{::},undef],[q{IPv6 loopback},q{::1},undef],[q{IPv6 documentation},q{2001:db8::1},undef],[q{IPv6 link-local},q{fe80::1},undef],[q{IPv6 multicast},q{ff02::1},undef],[q{Nonmapped dotted tail},q{2001:db8::192.0.2.1},undef],[q{IPv4 compatible IPv6},q{::192.0.2.1},undef],[q{NAT64 dotted tail},q{64:ff9b::192.0.2.1},undef],[q{Prefix zero disabled},q{::ffff:192.0.2.1/0},undef],[q{Invalid mapped IPv4},q{::ffff:192.0.2.256},undef],[q{Invalid text},q{invalid},undef],[q{Empty input},q{},undef],[q{Undefined input},undef,undef]); printf "%-31s %-39s %-10s %-20s %-20s %s\n",q{Test},q{IP},q{Input Mode},q{Expect},q{Actual},q{Status}; for my $test (@tests) { my ($label,$ip,$expect) = @{$test}; my $parsed = defined($ip) ? ConfigServer::CheckIP::addr_parse($ip) : undef; for my $mode ([q{String},$ip],[q{Parsed},$parsed]) { my ($mode_name,$input) = @{$mode}; my $actual = $sub->($input); my $expect_text = defined($expect) ? $expect : q{undef}; my $actual_text = defined($actual) ? $actual : q{undef}; my $status = defined($expect) ? defined($actual) && $actual eq $expect ? q{PASS} : q{FAIL} : !defined($actual) ? q{PASS} : q{FAIL}; my $ip_text = defined($ip) && $ip ne q{} ? $ip : defined($ip) ? q{<empty>} : q{<undef>}; printf "%-31s %-39s %-10s %-20s %-20s %s\n",$label,$ip_text,$mode_name,$expect_text,$actual_text,$status; $failed++ if $status eq q{FAIL}; } } die qq{$failed addr_get_embedded_v4 string/hash tests failed\n} if $failed;'
#   
#               Note:           Accept valid parsed hashes; reject missing / malformed
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::CheckIP -e 'my $sub = ConfigServer::CheckIP->can(q{addr_get_embedded_v4}); die qq{ConfigServer::CheckIP::addr_get_embedded_v4() not found\n} if !defined($sub); my $ipv4_family = ConfigServer::CheckIP::IPV4_FAMILY(); my $ipv6_family = ConfigServer::CheckIP::IPV6_FAMILY(); my $ipv6_bits = ConfigServer::CheckIP::IPV6_BITS(); my $mapped = Net::IP->new(q{::ffff:192.0.2.1},$ipv6_family)->binip(); my $global = Net::IP->new(q{2001:db8::1},$ipv6_family)->binip(); my $parsed = ConfigServer::CheckIP::addr_parse(q{::ffff:192.0.2.1}); my $parsed_zero = ConfigServer::CheckIP::addr_parse(q{::ffff:192.0.2.1/0},{allow_prefix_zero => 1}); my $family_ref = $ipv6_family; my $binip_ref = $mapped; my $failed = 0; my @tests = ([q{Complete parsed hash},$parsed,q{192.0.2.1}],[q{Minimal valid hash},{family => $ipv6_family,binip => $mapped},q{192.0.2.1}],[q{Enabled prefix zero hash},$parsed_zero,q{192.0.2.1}],[q{Nonmapped IPv6 hash},{family => $ipv6_family,binip => $global},undef],[q{Wrong IPv4 family},{family => $ipv4_family,binip => $mapped},undef],[q{Missing family},{binip => $mapped},undef],[q{Missing binary},{family => $ipv6_family},undef],[q{Undefined family},{family => undef,binip => $mapped},undef],[q{Undefined binary},{family => $ipv6_family,binip => undef},undef],[q{Family scalarref},{family => \$family_ref,binip => $mapped},undef],[q{Binary scalarref},{family => $ipv6_family,binip => \$binip_ref},undef],[q{Short binary},{family => $ipv6_family,binip => q{0} x ($ipv6_bits - 1)},undef],[q{Long binary},{family => $ipv6_family,binip => q{0} x ($ipv6_bits + 1)},undef],[q{Invalid binary char},{family => $ipv6_family,binip => (q{0} x ($ipv6_bits - 1)).q{x}},undef],[q{Empty hash},{},undef],[q{Arrayref input},[],undef],[q{Undefined input},undef,undef]); printf "%-29s %-20s %-20s %s\n",q{Test},q{Expect},q{Actual},q{Status}; for my $test (@tests) { my ($label,$input,$expect) = @{$test}; my $actual = $sub->($input); my $expect_text = defined($expect) ? $expect : q{undef}; my $actual_text = defined($actual) ? $actual : q{undef}; my $status = defined($expect) ? defined($actual) && $actual eq $expect ? q{PASS} : q{FAIL} : !defined($actual) ? q{PASS} : q{FAIL}; printf "%-29s %-20s %-20s %s\n",$label,$expect_text,$actual_text,$status; $failed++ if $status eq q{FAIL}; } die qq{$failed addr_get_embedded_v4 hash validation tests failed\n} if $failed;'
#   
#               Note:           Detect ip4 mapped ip6 loop addrs and range limits
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::CheckIP -e 'my $sub = ConfigServer::CheckIP->can(q{addr_get_embedded_v4}); die qq{ConfigServer::CheckIP::addr_get_embedded_v4() not found\n} if !defined($sub); my $failed = 0; my @tests = ([q{Mapped loopback dotted},q{::ffff:127.0.0.1},q{127.0.0.1},1],[q{Mapped loopback range},q{::ffff:127.42.10.5},q{127.42.10.5},1],[q{Mapped loopback maximum},q{::ffff:127.255.255.255},q{127.255.255.255},1],[q{Mapped loopback hex},q{0:0:0:0:0:ffff:7f00:1},q{127.0.0.1},1],[q{Mapped below loopback},q{::ffff:126.255.255.255},q{126.255.255.255},0],[q{Mapped above loopback},q{::ffff:128.0.0.0},q{128.0.0.0},0],[q{Mapped private},q{::ffff:10.0.0.1},q{10.0.0.1},0],[q{Mapped documentation},q{::ffff:192.0.2.1},q{192.0.2.1},0],[q{Native IPv4 loopback},q{127.0.0.1},undef,1],[q{Native IPv6 loopback},q{::1},undef,1],[q{Normal IPv6},q{2001:db8::1},undef,0]); printf "%-28s %-39s %-20s %-20s %-10s %-10s %s\n",q{Test},q{IP},q{Embedded Expect},q{Embedded Actual},q{Loop Exp},q{Loop Act},q{Status}; for my $test (@tests) { my ($label,$ip,$embedded_expect,$loop_expect) = @{$test}; my $parsed = ConfigServer::CheckIP::addr_parse($ip); my $embedded_actual = defined($parsed) ? $sub->($parsed) : undef; my $loop_actual = defined($parsed) ? $parsed->{is_loopback_address} : undef; my $embedded_expect_text = defined($embedded_expect) ? $embedded_expect : q{undef}; my $embedded_actual_text = defined($embedded_actual) ? $embedded_actual : q{undef}; my $loop_actual_text = defined($loop_actual) ? $loop_actual : q{undef}; my $embedded_ok = defined($embedded_expect) ? defined($embedded_actual) && $embedded_actual eq $embedded_expect : !defined($embedded_actual); my $loop_ok = defined($loop_actual) && $loop_actual == $loop_expect; my $status = $embedded_ok && $loop_ok ? q{PASS} : q{FAIL}; printf "%-28s %-39s %-20s %-20s %-10s %-10s %s\n",$label,$ip,$embedded_expect_text,$embedded_actual_text,$loop_expect,$loop_actual_text,$status; $failed++ if $status eq q{FAIL}; } die qq{$failed addr_get_embedded_v4 integration tests failed\n} if $failed;'
#   
#   @params     input           str|hashref|undef   IP str or parsed hash
#   @return     address         str|undef           Embedded ipv4 addr
#                                                       str         IPv4 addr
#                                                       undef       No embedded ipv4
# #

sub addr_get_embedded_v4
{
    my ( $input ) = @_;

    my $parsed;
    if ( ref( $input ) eq "HASH" )
    {
        $parsed = $input;
    }
    elsif ( defined( $input ) and !ref( $input ) )
    {
        $parsed = addr_parse( $input );
    }
    else
    {
        return;
    }

    return
        if ref( $parsed ) ne "HASH" or
           !defined( $parsed->{family} ) or ref( $parsed->{family} ) or
           $parsed->{family} ne IPV6_FAMILY;

    my $binip = $parsed->{binip};
    return
        if !defined( $binip ) or ref( $binip ) or
           $binip !~ /\A[01]+\z/ or length( $binip ) != IPV6_BITS;

    my $iptype = addr_iptype( $binip, IPV6_FAMILY );
    return
        if !defined( $iptype ) or $iptype ne "IPV4MAP";

    my $ipv4_binary     = substr( $binip, IPV6_BITS - IPV4_BITS, IPV4_BITS );
    my @octets          = map { oct( "0b$_" ) } $ipv4_binary =~ /([01]{8})/g;

    return
        if @octets != 4;

    return join( ".", @octets );
}

# #
#   CheckIP › Addr › Get IP Type
#   
#   Return IP type for a validated binary ipv4 or ipv6 addr.
#   
#   Check longest prefix first so a specific range overrides any
#   larger range that has it.
#   
#   v4 addrs without a matching special range are PUBLIC.
#   
#   @params     binip           str         Binary v4 or v6 addr
#               family          int|undef   (Optional) v4 or v6 family
#   @return     iptype          str|undef   IP type result
#                                               str         Matching IP type
#                                               undef       Invalid binary IP or family
# #

sub addr_iptype
{
    my ( $binip, $family ) = @_;

    return
        if !defined( $binip ) or ref( $binip ) or $binip !~ /\A[01]+\z/;

    if ( defined( $family ) )
    {
        return
            if ref( $family ) or ( $family ne IPV4_FAMILY and $family ne IPV6_FAMILY );
    }
    elsif ( length( $binip ) == IPV4_BITS )
    {
        $family = IPV4_FAMILY;
    }
    elsif ( length( $binip ) == IPV6_BITS )
    {
        $family = IPV6_FAMILY;
    }
    else
    {
        return;
    }

    my $bits = $family == IPV4_FAMILY ? IPV4_BITS : IPV6_BITS;
    return
        if length( $binip ) != $bits;

    my $ranges      = $family == IPV4_FAMILY ? \%iptype_ipv4_ranges : \%iptype_ipv6_ranges;
    my $prefixes    = $family == IPV4_FAMILY ? \@iptype_ipv4_prefixes : \@iptype_ipv6_prefixes;
    for my $prefix ( @{$prefixes} )
    {
        return $ranges->{$prefix}
            if index( $binip, $prefix ) == 0;
    }

    return "PUBLIC"
        if $family == IPV4_FAMILY;

    return;
}

# #
#   CheckIP › Addr › CIDR Valid
#   
#   Check CIDR prefix. Used by addr_parse() and _checkip_fast_parse().
#       Eg: 10.0.0.0/24
#   
#   @test       Note:           Check CIDR prefix limits for v4 and v6, with and without allow_prefix_zero
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::CheckIP -e 'my $failed = 0; my $v4 = ConfigServer::CheckIP::IPV4_FAMILY(); my $v6 = ConfigServer::CheckIP::IPV6_FAMILY(); printf "%-30s %-8s %-8s %-22s %-8s %-8s %s\n",q{Test},q{CIDR},q{Family},q{Opts},q{Result},q{Expect},q{Status}; printf "%s\n",q{-} x 100; for my $t ([q{No CIDR},undef,$v4,{},1],[q{IPv4 /1},1,$v4,{},1],[q{IPv4 /24},24,$v4,{},1],[q{IPv4 /32 max},32,$v4,{},1],[q{IPv4 /33 too large},33,$v4,{},0],[q{IPv4 /0 not allowed},0,$v4,{},0],[q{IPv4 /0 allowed},0,$v4,{allow_prefix_zero => 1},1],[q{IPv6 /33 valid for v6},33,$v6,{},1],[q{IPv6 /64},64,$v6,{},1],[q{IPv6 /128 max},128,$v6,{},1],[q{IPv6 /129 too large},129,$v6,{},0],[q{IPv6 /0 not allowed},0,$v6,{},0],[q{IPv6 /0 allowed},0,$v6,{allow_prefix_zero => 1},1],[q{Allowed /0, still too large},33,$v4,{allow_prefix_zero => 1},0]) { my ($label,$cidr,$family,$opts,$expect) = @{$t}; my $got = ConfigServer::CheckIP::addr_cidr_valid($cidr,$family,$opts) ? 1 : 0; my $opts_text = join(q{,},map { qq{$_=$opts->{$_}} } sort keys %{$opts}) || q{-}; my $status = $got == $expect ? q{OK} : q{FAILED}; $failed++ if $status eq q{FAILED}; printf "%-30s %-8s %-8s %-22s %-8s %-8s %s\n",$label,(defined($cidr) ? qq{/$cidr} : q{none}),qq{IPv$family},$opts_text,($got ? q{valid} : q{invalid}),($expect ? q{valid} : q{invalid}),$status; } die qq{$failed addr_cidr_valid tests failed\n} if $failed;'
# #

sub addr_cidr_valid
{
    my ( $cidr, $family, $opts ) = @_;

    return 1
        if !defined( $cidr );

    my $cidr_max = $family == IPV4_FAMILY ? IPV4_BITS : IPV6_BITS;
    return 0
        if $cidr > $cidr_max or ( $cidr == 0 and !$opts->{allow_prefix_zero} );

    return 1;
}

# #
#   CheckIP › Addr › Is Loopback
#   
#   Check if IP is v4 or v6 loopback address.
#   
#   IPv4 loopback:  127.0.0.0/8
#   IPv6 loopback:  ::1
#   
#   @test       Note:           Test if a bunch of IPs are loopback
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::CheckIP -e 'for my $test ([q{127.0.0.0},1],[q{127.0.0.1},1],[q{127.0.0.1/8},1],[q{127.42.10.5},1],[q{127.255.255.255},1],[q{126.255.255.255},0],[q{128.0.0.0},0],[q{0.0.0.0},0],[q{8.8.8.8},0],[q{192.0.2.10},0],[q{::1},1],[q{0:0:0:0:0:0:0:1},1],[q{::1/128},1],[q{::ffff:127.0.0.1},1],[q{::ffff:127.42.10.5},1],[q{0:0:0:0:0:ffff:7f00:1},1],[q{::ffff:126.255.255.255},0],[q{::ffff:192.0.2.1},0],[q{::},0],[q{::2},0],[q{fe80::1},0],[q{2001:db8::1},0],[q{ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff},0]) { my ($ip,$expected) = @{$test}; my $parsed = ConfigServer::CheckIP::addr_parse($ip); die qq{Failed: addr_parse returned undef for [$ip]\n} if !defined($parsed); my $returned = $parsed->{is_loopback_address}; my $from_string = ConfigServer::CheckIP::addr_is_loopback($ip); my $from_parsed = ConfigServer::CheckIP::addr_is_loopback($parsed); die qq{Failed: $ip return field [$returned], expected [$expected]\n} if $returned != $expected; die qq{Failed: $ip string input [$from_string], expected [$expected]\n} if $from_string != $expected; die qq{Failed: $ip parsed input [$from_parsed], expected [$expected]\n} if $from_parsed != $expected; my $status = $returned ? q{LOOPBACK} : q{Not loopback}; printf "%-39s => %s\n",$ip,$status; }'
#   
#   @params     input           str|hashref     IP (str) or parsed (hash) from addr_parse()
#   @return     is_loopback     int             Loopback result
#                                                   1           Loopback addr
#                                                   0           Invalid / other addr
# #

sub addr_is_loopback
{
    my ( $input ) = @_;

    my $parsed;
    if ( ref( $input ) eq "HASH" )
    {
        $parsed = $input;
    }
    elsif ( defined( $input ) and !ref( $input ) )
    {
        $parsed = addr_parse( $input );
    }
    else
    {
        return 0;
    }

    return 0
        if ref( $parsed ) ne "HASH";

    my $is_loopback = $parsed->{is_loopback_address};
    return 0
        if !defined( $is_loopback ) or ref( $is_loopback ) or
           $is_loopback !~ /\A[01]\z/;

    return 0 + $is_loopback;
}

# #
#   CheckIP › Tests
#   
#   Runs tests on checkip() and cccheckip() subs. Builds a list of
#   IPs to test with, and output a list that is used in the comments
#   of the two subs that can be copied/pasted.
#   
#   Only used by the developer to make life easier. End-user does not
#   need to mess with this.
#   
#   Runs sub { checkip() }:
#       Check for valid ipv4 and ipv6 addrs.
#       Does not require ipv4 addrs to be flagged as 'PUBLIC'.
#   
#   Runs sub { cccheckip() }:
#       Check for valid ipv4 and ipv6 addrs.
#       IPv4 addrs must be flagged by Net::IP as 'PUBLIC', or rejected.
#   
#   @tag            15.11 [CheckIP::tests_checkip()->new]
#   @usage          sudo perl -I. -MConfigServer::CheckIP -e "ConfigServer::CheckIP::tests_checkip()"
# #

sub tests_checkip
{
    my $package     = __PACKAGE__;
    my $sub_full    = ( caller( 0 ) )[3];
    my $sub_name    = $sub_full;
    $sub_name       =~ s/^.*:://;

    require Time::HiRes;
    my $bench_start = [ Time::HiRes::gettimeofday( ) ];
    print "\n\n";

    # #
    #   Use the same list defined in cccheckip() comment; just so I
    #   can copy/paste the updated list if I add/change an IP.
    #   
    #   Each item contains the IP, expected checkip() result, and
    #   expected cccheckip() result.
    # #

    my @ips =
    (
        [ '127.0.0.1',                  0,           0 ],
        [ '192.168.1.1',                IPV4_FAMILY, 0 ],
        [ '172.16.0.1',                 IPV4_FAMILY, 0 ],
        [ '10.0.0.1',                   IPV4_FAMILY, 0 ],
        [ '8.8.8.8',                    IPV4_FAMILY, IPV4_FAMILY ],
        [ '8.8.8.8/0',                  0,           0 ],
        [ '8.8.8.8/32',                 IPV4_FAMILY, IPV4_FAMILY ],
        [ '1.1.1.1',                    IPV4_FAMILY, IPV4_FAMILY ],
        [ '169.254.1.1',                IPV4_FAMILY, 0 ],
        [ '224.0.0.1',                  IPV4_FAMILY, 0 ],

        [ '::1',                        0,           0 ],
        [ '2001:db8::1',                IPV6_FAMILY, IPV6_FAMILY ],
        [ '2001:db8::1/0',              0,           0 ],
        [ '2001:db8::/64',              IPV6_FAMILY, IPV6_FAMILY ],
        [ '2001:db8::1/64',             IPV6_FAMILY, IPV6_FAMILY ],
        [ '2606:4700:4700::1111',       IPV6_FAMILY, IPV6_FAMILY ],
        [ '2001:4860:4860::8888',       IPV6_FAMILY, IPV6_FAMILY ],
        [ 'fc00::1',                    IPV6_FAMILY, IPV6_FAMILY ],
        [ 'fd00::1',                    IPV6_FAMILY, IPV6_FAMILY ],
        [ 'fe80::1',                    IPV6_FAMILY, IPV6_FAMILY ],
        [ 'ff02::1',                    IPV6_FAMILY, IPV6_FAMILY ],
    );

    my @failures;

    print $C{greym}, "# # ", $C{end}, "\n";

    # #
    #   Process › sub checkip()
    #   
    #   Run each ip in the array through the subroutine checkip() and 
    #   get the detected flags and validation status.
    #   
    #   Unlike sub cccheckip(), checkip() does not require ipv4
    #   Addrs to be classified as 'PUBLIC' by addr_iptype().
    # #

    my $first = 1;
    foreach my $test ( @ips )
    {
        my ( $ip, $expected ) = @{$test}[ 0, 1 ];
        my ( $addr )        = split( /\//, $ip, 2 );
        my $parsed          = addr_parse( $addr );

        # #
        #   List of possible ipv4 and ipv6 value types:
        #   
        #   @ref        https://metacpan.org/release/MANU/Net-IP-1.26/source/IP.pm
        # #

        my $type            = ref( $parsed ) eq "HASH" ? $parsed->{iptype} : "INVALID";

        $type = "PREFIX ZERO DISALLOWED"
            if $ip =~ m{/0\z};

        my $check_res       = checkip( $ip );
        my $status          = $check_res ? "accept" : "reject";
        my $result          = "($status / $type)";
        my $test_status     = $check_res == $expected ? "PASS" : "FAIL";
        my $prefix          = $first ? "#   \@checkip    " : "#               ";
        my $color           = $check_res ? $C{greenl} : $C{redm};
        my $test_color      = $test_status eq "PASS" ? $C{greenl} : $C{redm};

        printf "%s%s%s%s%-24s%s%s%-8d%s%s%-35s%s%s%s%s\n",
            $C{greym},      $prefix,
            $C{end},
            $C{greyl},      $ip,
            $C{end},
            $color,         $check_res,
            $C{end},
            $color,         $result,
            $C{end},
            $test_color,    $test_status,
            $C{end};

        push( @failures, qq{checkip("$ip") returned $check_res, expected $expected} )
            if $test_status eq "FAIL";

        $first = 0;
    }

    print $C{greym}, "#   ", $C{end}, "\n";

    # #
    #   Process › sub cccheckip()
    #   
    #   Run each ip in the array through the subroutine cccheckip() and 
    #   get the detected flags and validation status.
    #   
    #   IPv4 addrs are classified using addr_iptype() and must be
    #   flagged as 'PUBLIC' to be accepted.
    # #

    $first = 1;
    foreach my $test ( @ips )
    {
        my ( $ip, $expected ) = @{$test}[ 0, 2 ];
        my ( $addr )        = split( /\//, $ip, 2 );
        my $parsed          = addr_parse( $addr );
        my $type            = ref( $parsed ) eq "HASH" ? $parsed->{iptype} : "INVALID";

        $type = "PREFIX ZERO DISALLOWED"
            if $ip =~ m{/0\z};

        my $ccip            = $ip;
        my $cccheckip       = cccheckip( \$ccip );
        my $status          = $cccheckip ? "accept" : "reject";
        my $result          = "($status / $type)";
        my $test_status     = $cccheckip == $expected ? "PASS" : "FAIL";
        my $prefix          = $first ? "#   \@cccheckip  " : "#               ";
        my $color           = $cccheckip ? $C{greenl} : $C{redm};
        my $test_color      = $test_status eq "PASS" ? $C{greenl} : $C{redm};

        printf "%s%s%s%s%-24s%s%s%-8d%s%s%-35s%s%s%s%s\n",
            $C{greym},      $prefix,
            $C{end},
            $C{greyl},      $ip,
            $C{end},
            $color,         $cccheckip,
            $C{end},
            $color,         $result,
            $C{end},
            $test_color,    $test_status,
            $C{end};

        push( @failures, qq{cccheckip("$ip") returned $cccheckip, expected $expected} )
            if $test_status eq "FAIL";

        $first = 0;
    }

    print $C{greym}, "#   ", $C{end}, "\n";

    if ( @failures )
    {
        die join( "\n", @failures ), "\n";
    }

    # #
    #   I'm lazy; print the command to re-generate the list.
    # #

    my $include             = -e "./ConfigServer/CheckIP.pm" ? "." : "..";
    my $benchmark_elapsed   = Time::HiRes::tv_interval( $bench_start );
    printf "%s%-15s%s %s%s%s\n",
        $C{greym},      "# \@usage",
        $C{end},
        $C{orangem},    "perl -I$include -M$package -e \"$package\::$sub_name( )\"",
        $C{end};
    print $C{greym}, "# # ", $C{end}, "\n";

    print "\n\n";

    printf "     %s%-10s%s %s%s%s\n",
        $C{greym},      "OS:",
        $C{end},
        $C{orangem},    "$^O",
        $C{end};

    printf "     %s%-10s%s %s%s%s\n",
        $C{greym},      "Sub:",
        $C{end},
        $C{orangem},    "$sub_name()",
        $C{end};

    printf "     %s%-10s%s %s%s%s\n",
        $C{greym},      "Command:",
        $C{end},
        $C{orangem},    "perl -I$include -M$package -e \"$package\::$sub_name( )\"",
        $C{end};

    printf "     %s%-10s%s %s%.4f seconds%s ( %s%.2f ms%s )\n",
        $C{greym},      "Elapsed:",
        $C{end},
        $C{greenm},     $benchmark_elapsed,
        $C{end},
        $C{greenm},     $benchmark_elapsed * 1000,
        $C{end};

    print "\n\n";
}

1;
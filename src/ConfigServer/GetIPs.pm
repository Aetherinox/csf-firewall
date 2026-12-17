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
#   @updated            12.17.2026
#   
#   This program is free software; you can redistribute it and/or modify
#   it under the terms of the GNU General Public License as published by
#   the Free Software Foundation; either version 3 of the License, or (at
#   your option) any later version.
#   
#   This program is distributed in the hope that it will be useful, but
#   WITHOUT ANY WARRANTY; without even the implied warranty of
#   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
#   General Public License for more details.
#   
#   You should have received a copy of the GNU General Public License
#   along with this program; if not, see <https://www.gnu.org/licenses>.
# #

## no critic (RequireUseWarnings, ProhibitExplicitReturnUndef, ProhibitMixedBooleanOperators, RequireBriefOpen)

# #
#   Declare › Package
# #

package ConfigServer::GetIPs;

# #
#   Declare › Use
# #

use strict;
use lib '/usr/local/csf/lib';
use Socket ( );
use IPC::Open3 ( );
use ConfigServer::Config ( );

# #
#   Declare › Version
# #

our $VERSION 	= "16.02";

# #
#   Declare › Config
# #

my $config      = ConfigServer::Config->loadconfig( );
my %config      = $config->config( );
my $ipv4reg     = ConfigServer::Config->ipv4reg;
my $ipv6reg     = ConfigServer::Config->ipv6reg;

# #
#   IPv6 › Process Side
#   
#   Converts one side of an ip6 addr into a list of sections.
#   Side grabs the text before or after "::":
#       2001:db8::1 =>
#           left side:      2001:db8
#           right side:     1
#   
#   The final section could have an ip4 addr.
#   
#   @usage      _ipv6_side( '2001:db8:0:1' );
#   @params     side            str|undef       One side of an ip6 addr
#   @return     sections        arrayref|undef  Parsed ip6 sections
#                                                   []          Side empty
#                                                   undef       Side invalid
# #

sub _ipv6_side
{
    my ( $side ) = @_;
    return []
        if !defined( $side ) || $side eq '';

    my @parts = split /:/, $side, -1;
    return
        if grep { $_ eq '' } @parts;        # empty chunks only valid via ::

    my @out;
    for ( my $i = 0; $i < @parts; $i++ )
    {
        my $p = $parts[ $i ];

        # #
        #   The ip6 addr could end with an ip4 addr. If so, ip4 addr
        #   must be the final part:
        #       ::ffff:192.168.1.1
        # #

        if ( $p =~ /^\d+\.\d+\.\d+\.\d+$/ )
        {
            return
                if $i != $#parts;

            my @o = split /\./, $p;
            return
                if grep { $_ !~ /^\d+$/ || $_ > 255 } @o;

            push @out, ( ( $o[ 0 ] << 8 ) | $o[ 1 ] ), ( ( $o[ 2 ] << 8 ) | $o[ 3 ] );
        }
        elsif ( $p =~ /^[0-9A-Fa-f]{1,4}$/ )
        {
            push @out, hex( $p );
        }
        else
        {
            return;
        }
    }

    return \@out;
}

# #
#   IPv6 › Expand Address
#   
#   Convert ip6 addr into its 8 numeric sections.
#   
#   If ip6 addr has "::", add the missing zero sections:
#       2001:db8::1
#       2001:db8:0:0:0:0:0:1
#   
#   Reject addrs that have more than one "::", too many sections,
#   or an incorrect number of sections.
#   
#   @usage      my @sections = _ipv6_hextets( '2001:db8::1' );
#   @params     ip              str             Ip6 addr to process
#   @return     sections        array           Eight num ip6 sections
#                                               Empty if addr invalid
# #

sub _ipv6_hextets
{
    my ( $ip ) = @_;

    return
        if $ip =~ /::.*::/; # only one :: allowed

    my $has_doublecolon     = ( $ip =~ /::/ ) ? 1 : 0;
    my ( $sec_l, $sec_r )   = split /::/, $ip, 2;

    my $_lf = _ipv6_side( $sec_l );
    return
        if !defined( $_lf );

    my $_rt = defined( $sec_r ) ? _ipv6_side( $sec_r ) : [];
    return
        if !defined( $_rt );

    my @sec_all;
    if ( $has_doublecolon )
    {
        my $sec_missing = 8 - ( @$_lf + @$_rt );
        return
            if $sec_missing < 1;

        @sec_all = ( @$_lf, (0) x $sec_missing, @$_rt );
    }
    else
    {
        @sec_all = @$_lf;
        return
            if @sec_all != 8;
    }

    return @sec_all;
}

# #
#	GetIPs.pm › IP to Hostname
#   
#   Resolve hostname into all IP addrs (IPv4/IPv6).
#   
#   Tries external 'host' command first (with timeout); if unavailable,
#   fallback to Perl DNS lookup, return list of IPs found.
#   
#	@note       csf 15.10; sub re-named from 'getips' to 'resolve'.
#   
#   @usage      my @ips = ConfigServer::GetIPs::resolve( 'google.com' );
#               logfile( "IPList " . join( ', ', @ips ) );
#   
#               my ( $ip ) = ConfigServer::GetIPs::resolve( 'google.com' );
#               logfile( "IPList $ip" );
# #

sub resolve
{
    my ( $hostname ) = @_;

    my @ips;
    if ( -e $config{HOST} and -x $config{HOST} )
    {
        my $cmdpid;
        eval
        {
            local $SIG{__DIE__} = undef;
            local $SIG{'ALRM'}  = sub { die };

            alarm( 10 );

            my ( $childin, $childout );
            $cmdpid = IPC::Open3::open3( $childin, $childout, $childout, $config{HOST}, "-W", "5", $hostname );

            close $childin;
            my @res = <$childout>;
            waitpid ( $cmdpid, 0 );
            chomp @res;

            foreach my $line ( @res )
            {
                if ( $line =~ /($ipv4reg|$ipv6reg)/ )
                {
                    push @ips, $1
                }
            }
    
            alarm( 0 );
        };

        alarm( 0 );

        if ( $cmdpid =~ /\d+/ and $cmdpid > 1 and kill( 0, $cmdpid ) )
        {
            kill( 9, $cmdpid )
        }
    }
    else
    {
        # #
        #   @note       Perl v5.14, core perl includes the funcs we
        #               need in from Socket6:
        #                   getnameinfo(), getaddrinfo() 
        #               
        #               Could drop the use of Socket6, but it would
        #               restrict machines to only using Perl 5.14 or
        #               newer.
        #   
        #               Test to see if Socket6 has the consts:
        #                   NI_NUMERICSERV, NI_NUMERICSERV
        #   
        #               perl -e "require Socket6; print qq{NI_NUMERICHOST=}, Socket6::NI_NUMERICHOST(), qq{\nNI_NUMERICSERV=}, Socket6::NI_NUMERICSERV(), qq{\n};"
        # #

        local $SIG{__DIE__} = undef;

        my $s6_loaded = eval
        {
            require Socket6;
            1;
        };

        if ( !$s6_loaded )
        {
            my @iplist;
            my ( undef, undef, undef, undef, @addrs ) = CORE::gethostbyname( $hostname );
            foreach ( @addrs )
            {
                push( @iplist,join( ".", unpack( "C4", $_ ) ) )
            }
            push @ips, $_ foreach( @iplist );
        }
        else
        {
            eval
            {
                my @res = Socket6::getaddrinfo( $hostname, undef, Socket::AF_UNSPEC( ), Socket::SOCK_STREAM( ) );
                while ( scalar( @res ) >= 5 )
                {
                    my $saddr;
                    ( undef, undef, undef, $saddr, undef, @res ) = @res;

                    my ( $host, undef ) = Socket6::getnameinfo( $saddr, Socket6::NI_NUMERICHOST( ) | Socket6::NI_NUMERICSERV( ) );

                    push @ips, $host;
                }
            };
        }
    }

    return @ips;
}

# #
#   GetIPs.pm › Hexadecimal to IP
#   
#   Convert hexadecimal IP addr into plaintext ip4 or ip6 addr.
#   Used for csf connection and process tracking.
#   
#   Ex (little endian hex input):
#       0100007F                => 127.0.0.1
#       0101A8C0                => 192.168.1.1
#	
#   Hex str => bytes, split into native endian 32 bit unsigned:
#       1 word (4 bytes)        => treated as IPv4
#       4 words (16 bytes)      => treated as IPv6
#   
#	@note       Moved from lfd.pl::hex2ip in CSF v15.10.
#   
#	@usage      logfile( "Hex2IP: 0100007F " . ConfigServer::GetIPs::hex2ip( '0100007F' ) );
#               logfile( "Hex2IP: 0101A8C0 " . ConfigServer::GetIPs::hex2ip( '0101A8C0' ) );
# #

sub hex2ip
{
    my $bin     = pack "C*" => map hex, $_[0] =~ /../g;     # (C*) unsigned char (octet) / https://perldoc.perl.org/functions/pack
    my @l       = unpack "L*", $bin;                        # (L*) unsigned long val; using native byte order

    if ( @l == 4 )
    {
        return join ':', map { sprintf "%x:%x", $_ >> 16, $_ & 0xffff } @l;
    }
    elsif ( @l == 1 )
    {
        return join '.', map { $_ >> 24, ($_ >> 16 ) & 0xff, ( $_ >> 8 ) & 0xff, $_ & 0xff } @l;
    }
}

# #
#	GetIPs.pm › IP to Hexadecimal
#   
#   Convert plaintext ip addr into hexadecimal.
#   
#   IP6 note:   If '::' is NOT used, addr must be full
#               length (exactly 8 hextets).
#   
#               Ex: "2001:db8:0:1" (invalid):
#               (only 4 hextets), ip2hex() returns undef.
#   
#               Use either compressed form with "::":
#                   eg: '2001:db8::1'
#               or full form with 8 hextets:
#                   eg: '2001:db8:0:0:0:0:0:1'
#   
#   @eg (native endian output):
#       127.0.0.1               => 0100007F
#       192.168.1.1             => 0101A8C0
#       2001:db8:0:0:0:0:0:1    => B80D0120000000000000000001000000
#       ::1                     => 00000000000000000000000001000000
#   
#   @return:
#       8 hex chars             => ip4 addr
#       32 hex chars            => ip6 addr
#       undef                   => invalid or empty input
#   
#   @usage      logfile( "IP2Hex: 127.0.0.1 " . ConfigServer::GetIPs::ip2hex( '127.0.0.1' ) );
#               logfile( "IP2Hex: 192.168.1.1 " . ConfigServer::GetIPs::ip2hex( '192.168.1.1' ) );
#               logfile( "IP2Hex: 2001:db8:0:0:0:0:0:1 " . ConfigServer::GetIPs::ip2hex( '2001:db8:0:0:0:0:0:1' ) );
# #

sub ip2hex
{
    my ( $ip ) = @_;

    return
        if !defined( $ip ) || $ip eq '';

    # #
    #   IPv4
    # #

    if ( my @o = ( $ip =~ /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/ ) )
    {
        return
            if grep { $_ > 255 } @o;

        my $v4 = ( $o[ 0 ] << 24 ) | ( $o[ 1 ] << 16 ) | ( $o[ 2 ] << 8 ) | $o[ 3 ];
        return uc unpack( "H*", pack( "L", $v4 ) );
    }

    # #
    #   IPv6
    # #

    my @h = _ipv6_hextets( $ip );
    return
        if @h != 8;

    my $hex = '';
    for ( my $i = 0; $i < 8; $i += 2 )
    {
        my $v = ( $h[ $i ] << 16 ) | $h[ $i+1 ];
        $hex .= unpack( "H*", pack( "L", $v ) );
    }

    return uc $hex;
}

# #
#   GetIPs.pm › IPv4 from IPv6
#   
#   Convert last two sections of expanded ip6 into ip4.
#   
#   @note       Moved from lfd.pl::ipv4in6 in CSF v15.10.
#	@eg         0000:0000:0000:0000:0000:ffff:c0a8:0101 => 192.168.1.1
#	@usage      logfile( "ipv4in6: 0000:0000:0000:0000:0000:ffff:c0a8:0101  " . ConfigServer::GetIPs::ipv4in6( '0000:0000:0000:0000:0000:ffff:c0a8:0101 ' ) );
# #

sub ipv4in6
{
    my $in      = $_[ 0 ];
    my @ipv6    = split ( ":", $in );

    my $v6part1 = hex( $ipv6[ 6 ] );
    my $v6part2 = hex( $ipv6[ 7 ] );

    my $ip41    = scalar( $v6part1>>8 );
    my $ip42    = scalar( $v6part1&0xff );
    my $ip43    = scalar( $v6part2>>8 );
    my $ip44    = scalar( $v6part2&0xff );

    my $out     = $ip41 . "." . $ip42 . "." . $ip43 . "." . $ip44;
    
    return $out;
}

1;
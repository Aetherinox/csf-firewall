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
#   @updated            11.20.2026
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
#   
#   @commands       Load module directly:
#                       sudo perl -I. ConfigServer/Config.pm
#   
#                   Check module for syntax errors:
#                       sudo  perl -I. -c ConfigServer/Config.pm
#   
#                   Module docs:
#                       perldoc -T ConfigServer/Config.pm
#   
#                   Run test suite:
#                       sudo prove -I. -v tests/Config.t
# #

# #
#   Declare › Package
# #

package ConfigServer::Config;

# #
#   Declare › Use
# #

use strict;
use lib '/usr/local/csf/lib';
use version;
use Fcntl ( );
use Carp ( );
use IPC::Open3 ( );
use ConfigServer::Slurp ( );
use ConfigServer::JSON ( );
use ConfigServer::Perl::URI ( );

# #
#   Declare › Export
# #

use Exporter 	qw( import );
our @EXPORT_OK	= qw( );

# # 
#	Declare › Version
# #

our $VERSION    = '16.02';

# #
#   Declare › IP Regex
#   
#   Original ipv6 regex was one large expression which contained 
#   almost 74 numbered capture groups.
#   
#   An audit concluded that only capture group $1 returned the 
#   complete address. The remaining capture groups had repetitive 
#   fragments depending on the format.
#
#   New regex builds expressions from named v4 and v6 parts.
#   
#   Created the sub _test_ipreg() to test ipv4 and ipv6 regex.
#   
#   @since      15.11
#   @todo       Migrate to new regex module
# #

our $ipv4octet   = qr/(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])/;
our $ipv4address = qr/$ipv4octet(?:\.$ipv4octet){3}/;
our $ipv4reg     = qr/(?<![A-Za-z0-9_.-])$ipv4address(?![A-Za-z0-9_.-])/;
our $ipv6group   = qr/[0-9A-Fa-f]{1,4}/;
our $ipv6ending  = qr/(?:$ipv6group:$ipv6group|$ipv4address)/;
our $ipv6address = qr/
	(?:
		(?:$ipv6group:){6}$ipv6ending
		|
		::(?:$ipv6group:){5}$ipv6ending
		|
		(?:$ipv6group)?::(?:$ipv6group:){4}$ipv6ending
		|
		(?:(?:$ipv6group:){0,1}$ipv6group)?::(?:$ipv6group:){3}$ipv6ending
		|
		(?:(?:$ipv6group:){0,2}$ipv6group)?::(?:$ipv6group:){2}$ipv6ending
		|
		(?:(?:$ipv6group:){0,3}$ipv6group)?::$ipv6group:$ipv6ending
		|
		(?:(?:$ipv6group:){0,4}$ipv6group)?::$ipv6ending
		|
		(?:(?:$ipv6group:){0,5}$ipv6group)?::$ipv6group
		|
		(?:(?:$ipv6group:){0,6}$ipv6group)?::
	)
/x;
our $ipv6reg     = qr/(?<![A-Za-z0-9_.:%-])($ipv6address)(?![A-Za-z0-9_.:%-])/;

# #
#   Declare › Vars
# #

my %config;
my %configsetting;
my $warning;
my $version;
my %defaults;
my $slurpreg 	= ConfigServer::Slurp->slurpreg;
my $cleanreg 	= ConfigServer::Slurp->cleanreg;

# #
#   Declare › Files
# #

my $file_config     = "/etc/csf/csf.conf";
my $file_defaults   = "/usr/local/csf/lib/defaults.txt";
my $file_sanity     = "/usr/local/csf/lib/sanity.txt";

# #
#   Declare › Check › Value
#   
#   The commands below are used in iptable commands, which are allowed
#   to run as room.
#   
#   There are other security measures in place, and this is more of a
#   secondary precaution in case another layer fails.
#   
#   Without these checks, users inject their own command in settings:
#       eg:     ETH_DEVICE = "eth0; random-cmd"   
#   
#   Each pattern below defines the list of characters a setting is
#   allowed to have. If a setting has anything else, then the setting
#   is replaced with the default value.
#   
#   This check ONLY validates the characters in the setting, it does
#   NOT validate the setting itself.
#   
#   @key        match           regex           Pattern the value must match
#               default         str             Value to use if setting bad
#               list            bool            Setting is comma separated list;
#                                               check each item, remove only bad ones
# #

my $re_device   = qr/[A-Za-z0-9_][A-Za-z0-9_.:@+-]*/;       # eth0, eth+, eth0:1, br-lan
my $re_rate     = qr/[0-9]+(?:\/[A-Za-z]+)?/;               # 100/s, 30/minute, 5
my $re_number   = qr/[0-9]+/;                               # 150
my $re_port     = qr/[A-Za-z0-9:][A-Za-z0-9:-]*/;           # 21, 135:139, ftp
my $re_rule     = qr/[A-Za-z0-9:;]+/;                       # 22;tcp;5;300
my $re_network  = qr/[0-9A-Fa-f.:\/,]+/;                    # 172.17.0.0/16
my $re_time     = qr/(?:[01]?[0-9]|2[0-3])(?::?[0-5][0-9])?/;   # 2230, 22:30, 22
my $re_host     = qr/[A-Za-z0-9:][A-Za-z0-9_.:\/-]*/;       # 192.0.2.1, host.domain.com

my %value_checks =
(
	AUTO_UPDATES_UTC    => { match => $re_time,     default => "0000" },
	CLUSTER_PORT        => { match => $re_port,     default => "7777" },
	CLUSTER_RECVFROM    => { match => $re_host,     default => "",              list => 1 },
	CLUSTER_SENDTO      => { match => $re_host,     default => "",              list => 1 },
	CONNLIMIT           => { match => $re_rule,     default => "",              list => 1 },
	DOCKER_DEVICE       => { match => $re_device,   default => "docker0" },
	DOCKER_NETWORK4     => { match => $re_network,  default => "172.17.0.0/16" },
	DOCKER_NETWORK6     => { match => $re_network,  default => "" },
	ETH_DEVICE          => { match => $re_device,   default => "" },
	ETH6_DEVICE         => { match => $re_device,   default => "" },
	ICMP_IN_RATE        => { match => $re_rate,     default => "1/s" },
	ICMP_OUT_RATE       => { match => $re_rate,     default => "0" },
	MESSENGER_BURST     => { match => $re_number,   default => "150" },
	MESSENGER_HTML      => { match => $re_port,     default => "8888" },
	MESSENGER_HTML_IN   => { match => $re_port,     default => "80",            list => 1 },
	MESSENGER_HTTPS     => { match => $re_port,     default => "8887" },
	MESSENGER_HTTPS_IN  => { match => $re_port,     default => "443",           list => 1 },
	MESSENGER_RATE      => { match => $re_rate,     default => "100/s" },
	MESSENGER_TEXT      => { match => $re_port,     default => "8889" },
	MESSENGER_TEXT_IN   => { match => $re_port,     default => "21",            list => 1 },
	PORTFLOOD           => { match => $re_rule,     default => "",              list => 1 },
	PORTKNOCKING        => { match => $re_rule,     default => "",              list => 1 },
	SMTP_PORTS          => { match => $re_port,     default => "25,465,587",    list => 1 },
	SYNFLOOD_BURST      => { match => $re_number,   default => "150" },
	SYNFLOOD_RATE       => { match => $re_rate,     default => "100/s" },
	UDPFLOOD_BURST      => { match => $re_number,   default => "500" },
	UDPFLOOD_LIMIT      => { match => $re_rate,     default => "100/s" },
	USE_FTPHELPER       => { match => $re_port,     default => "0" },
);

# #
#   Config › Trim
#	
#	Certain CSF features will append spaces or underscores_ to the end
#	of a config item.
#	
#	Remove trailing spaces and underscore_
#   
#   @test       Note:           Test a bunch of words to trim
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::Config -e 'my $failed = 0; for my $test ([q{Plain word},q{csf},0,q{csf}],[q{Leading spaces},q{  csf},0,q{csf}],[q{Trailing spaces},q{csf  },0,q{csf}],[q{Spaces on both sides},q{  csf security  },0,q{csf security}],[q{Trailing underscore kept},q{csf_},0,q{csf_}],[q{Trailing underscore removed},q{csf_},1,q{csf}],[q{Spaces then underscore removed},q{  csf_  },1,q{csf}],[q{Multiple trailing underscores},q{csf___},1,q{csf__}],[q{Leading underscore},q{_csf},1,q{_csf}],[q{Internal underscore},q{csf_security},1,q{csf_security}],[q{Empty string},q{},0,q{}],[q{Spaces only},q{   },0,q{}],[q{Undefined input},undef,1,undef]) { my ($description,$input,$strip,$expected) = @{$test}; my $res = ConfigServer::Config::_trim($input,$strip); my $shown = defined($input) ? qq{[$input]} : q{<undef>}; my $got = defined($res) ? qq{[$res]} : q{<undef>}; my $expected_value = defined($expected) ? qq{[$expected]} : q{<undef>}; my $status = $got eq $expected_value ? q{OK} : q{FAILED}; printf "%-31s %-24s strip=%-3s => %-20s %s\n",$description,$shown,$strip,$got,$status; $failed++ if $status eq q{FAILED}; } die qq{$failed trim tests failed\n} if $failed;'
# #

sub _trim
{
	my ( $s, $strip_underscore ) = @_;
	return undef unless defined( $s );

	$s =~ s/^\s+|\s+$//g;
	if ( $strip_underscore )
	{
		$s =~ s/_\z//;
	}

	return $s;
}

# #
#   Config › Load
# #

sub loadconfig
{
	my $class 	= shift;
	my $self    = {};

	bless( $self, $class );

	if ( %config )
	{
		$self->{warning} = $warning;
		return $self;
	}

	undef %configsetting;
	undef %config;
	undef $warning;

	my @file = ConfigServer::Slurp::slurp( $file_config );
	foreach my $line ( @file )
	{
		$line =~ s/$cleanreg//g;
		if ( $line =~ /^(\s|\#|$)/ )
        {
            next
        }

		if ( $line !~ /=/ )
        {
            next
        }

		my ( $name,$value ) = split ( /=/, $line, 2 );
		$name =~ s/\s//g;

		if ( $value =~ /\"(.*)\"/ )
		{
			$value = $1;
		}
		else
		{
			Carp::croak( "*Error* Invalid configuration line [$line] in $file_config" );
		}
	
		if ( $configsetting{$name} )
		{
			Carp::croak( "*Error* Setting $name is repeated in $file_config - you must remove the duplicates and then restart csf and lfd" );
		}
	
		$config{$name}          = $value;
		$configsetting{$name}   = 1;
	}

	if ( $config{LF_IPSET} )
	{
		if ( !$config{LF_IPSET_HASHSIZE} )
		{
			$config{LF_IPSET_HASHSIZE} 			= "1024";
			$configsetting{LF_IPSET_HASHSIZE} 	= 1;
		}
		if ( !$config{LF_IPSET_MAXELEM} )
		{
			$config{LF_IPSET_MAXELEM} 			= "65536";
			$configsetting{LF_IPSET_MAXELEM}    = 1;
		}
	}

	if ( $config{USE_FTPHELPER} eq "1" )
	{
		$warning .= "USE_FTPHELPER should be set to your FTP server port (21), not 1. USE_FTPHELPER has been disabled\n";
		$config{USE_FTPHELPER} = 0;
	}

	if ( $config{IPTABLES} eq "" or !( -x $config{IPTABLES} ) )
	{
		Carp::croak( "*Error* The path to iptables is either not set or incorrect for IPTABLES [$config{IPTABLES}] in /etc/csf/csf.conf" );
	}

	if ( -e "/proc/sys/net/netfilter/nf_conntrack_helper" and !$config{USE_FTPHELPER} )
	{
		my $setting = ConfigServer::Slurp::slurp( "/proc/sys/net/netfilter/nf_conntrack_helper" );
		chomp( $setting );

		if ( $setting == 0 )
		{
			open ( my $PROC, ">", "/proc/sys/net/netfilter/nf_conntrack_helper" );
			print $PROC "1\n";
			close( $PROC );
		}
	}

	# #
	#   DROP, DROP_OUT are used in commands which are ran as root.
	#   Only accept known targets:
    #       DROP, REJECT, TARPIT
	# #

	foreach my $name ( "DROP", "DROP_OUT" )
	{
		my $target = _drop_target( $config{$name} );
		if ( !defined( $target ) )
		{
			$warning   .= "*WARNING* $name in $file_config must be DROP, REJECT, or TARPIT - set to DROP\n";
			$target     = "DROP";
		}

		$config{$name} = $target;
	}

	# #
	#   CLUSTER_SENDTO, CLUSTER_RECVFROM can be a path to a file; checked
	#   later on once file is read.
	# #

	_check_values( grep { !/\ACLUSTER_(?:SENDTO|RECVFROM)\z/ } sort keys %value_checks );
	_check_numbers( );

	# #
	#   Set by CSF only; ignore value if added to csf.conf
	# #

	$config{IPTABLESWAIT} = $config{WAITLOCK} ? "--wait" : "";

	my @results = iptablescmd( $config{IPTABLES}, "--version" );
	if ( $results[ 0 ] =~ /iptables v(\d+\.\d+\.\d+)/ )
	{
		$version = $1;

		$config{IPTABLESWAIT} = "";
		if ( $config{WAITLOCK} )
		{
			my @ipdata;
			eval
			{
				local $SIG{__DIE__}     = undef;
				local $SIG{ALRM}        = sub { die "alarm\n" };
	
				alarm( $config{WAITLOCK_TIMEOUT} );
	
				my ( $childin, $childout );

				my $cmdpid  = IPC::Open3::open3(
					$childin, $childout, $childout,
					$config{IPTABLES}, qw( --wait -L OUTPUT -nv )
				);
				@ipdata     = <$childout>;

				waitpid     ( $cmdpid, 0 );
				chomp( @ipdata );

				if ( $ipdata[ 0 ] =~ /# Warning: iptables-legacy tables present/ )
				{
					shift @ipdata
				}
				alarm(0);
			};
	
			alarm( 0 );
			if ( $@ eq "alarm\n" )
			{
				Carp::croak( "*ERROR* Timeout after $config{WAITLOCK_TIMEOUT} seconds for iptables --wait - WAITLOCK\n" );
			}

			if ( $ipdata[ 0 ] =~ /^Chain OUTPUT/ )
			{
				$config{IPTABLESWAIT} = "--wait";
			}
			else
			{
				$warning            .= "*WARNING* This version of iptables does not support the --wait option - disabling WAITLOCK\n";
				$config{WAITLOCK}   = 0;
			}
		}
	}
	else
	{
		$warning .= "*WARNING* Unable to detect iptables version [$results[0]]\n";
	}

	if ( $config{CC_LOOKUPS} and $config{CC_LOOKUPS} != 4 and $config{CC_SRC} eq "1" )
	{
		if ( $config{MM_LICENSE_KEY} eq "" )
		{
			$warning .= "*ERROR*: Country Code Lookups setting MM_LICENSE_KEY must be set in /etc/csf/csf.conf to continue using the MaxMind databases\n";
		}
	}

	foreach my $cclist ( "CC_DENY","CC_ALLOW","CC_ALLOW_FILTER","CC_ALLOW_PORTS","CC_DENY_PORTS","CC_ALLOW_SMTPAUTH" )
	{
		$config{$cclist} =~ s/\s//g;
		my $newcclist;
		foreach my $cc ( split( /\,/,$config{$cclist} ) )
		{
			if ( $cc ne "" and ( ( length( $cc ) == 2 and $cc =~ /^[a-zA-Z][a-zA-Z]$/i) or ( length( $cc ) > 2 and $cc =~ /^AS\d+$/i ) ) )
			{
				$cc = lc( $cc );
				if ( $newcclist eq "" )
				{
					$newcclist = "$cc"
				}
				else
				{
					$newcclist .= ",$cc"
				}
			}
			else
			{
				$warning .= "*WARNING* $cclist contains an invalid entry [$cc]\n";
			}
		}
		$config{$cclist} = $newcclist;
	}

	if ($config{CC_DENY} or $config{CC_ALLOW} or $config{CC_ALLOW_FILTER} or $config{CC_ALLOW_PORTS} or $config{CC_DENY_PORTS} or $config{CC_ALLOW_SMTPAUTH})
	{
		if ($config{MM_LICENSE_KEY} eq "" and $config{CC_SRC} eq "1")
		{
			$warning .= "*ERROR*: Country Code Filters setting MM_LICENSE_KEY must be set in /etc/csf/csf.conf to continue updating the MaxMind databases\n";
		}
	}

	if ($config{DROP_OUT} ne "DROP")
	{
		my @data = iptablescmd( $config{IPTABLES}, qw( -N TESTDENY ) );
		unless ($data[0] =~ /^iptables/)
		{
			my @ipdata = iptablescmd( $config{IPTABLES}, qw( -I TESTDENY -j ), split( ' ', $config{DROP_OUT} ) );
			if ($ipdata[0] =~ /^iptables/)
			{
				$warning .= "*WARNING* Cannot use DROP_OUT value of [$config{DROP_OUT}] on this server, set to DROP\n";
				$config{DROP_OUT} = "DROP";
			}

			iptablescmd( $config{IPTABLES}, qw( -F TESTDENY ) );
			iptablescmd( $config{IPTABLES}, qw( -X TESTDENY ) );
		}
	}

    # #
    #   iptables › Table › RAW
    #   
    #   Check whether the iptables raw table is available.
    #   Set RAW to 1 when the PREROUTING chain can be read.
    # #

	my @raw = iptablescmd( $config{IPTABLES}, qw( -L PREROUTING -t raw ) );
	if ( $raw[ 0 ] =~ /^Chain PREROUTING/ )
    {
        $config{RAW} = 1
    }
    else
    {
        $config{RAW} = 0 
    }

    # #
    #   iptables › Table › MANGLE
    #   
    #   Check whether the iptables mangle table is available.
    #   Set MANGLE to 1 when the PREROUTING chain can be read.
    # #

	my @mangle = iptablescmd( $config{IPTABLES}, qw( -L PREROUTING -t mangle ) );
	if ( $mangle[0] =~ /^Chain PREROUTING/ )
    {
        $config{MANGLE} = 1
    }
    else
    {
        $config{MANGLE} = 0 
    }

    # #
    #   iptables › Version
    #   
    #   IPv6-specific checks only if IPv6 is enabled.
    #   
    #   Configured ip6tables binary is executable, and an iptables 
    #   version was successfully detected.
    # #

	if ( $config{IPV6} and -x $config{IP6TABLES} and $version )
	{
        # #
        #   iptables › Version › < 1.3.5
        #   
        #   Disable USE_CONNTRACK if detected iptables version is 1.3.5 or
        #   older.
        #   
        #   USE_CONNTRACK       This option should be enabled unless the kernel
        #                       does not support the "conntrack" module.
        #   
        #                       To use the deprecated iptables "state" module,
        #                       change this to 0
        # #

		if ( $config{USE_CONNTRACK} and version->parse( $version ) <= version->parse( "1.3.5" ) )
        {
            $config{USE_CONNTRACK} = 0
        }

        # #
        #   iptables › Version › >= 1.4.3
        #   
        #   Enable PORTFLOOD6 if detected iptables version is 1.4.3 or
        #   newer.
        #   
        #   PORTFLOOD           limits how many new connections can be made to
        #                       specific ports within a set time period.
        #   
        #                       Enable IPv6 PORTFLOOD support when PORTFLOOD is
        #                       enabled and the required iptables version is
        #                       available.
        # #

		if ( $config{PORTFLOOD} and version->parse( $version ) >= version->parse( "1.4.3" ) )
        {
            $config{PORTFLOOD6} = 1
        }

		if ( $config{CONNLIMIT} and version->parse($version) >= version->parse("1.4.3")) {$config{CONNLIMIT6} = 1}
		if ( $config{MESSENGER} and version->parse($version) >= version->parse("1.4.17")) {$config{MESSENGER6} = 1}
		if ( $config{SMTP_REDIRECT} and version->parse($version) >= version->parse("1.4.17")) {$config{SMTP_REDIRECT6} = 1}
		my @ipdata = iptablescmd( $config{IP6TABLES}, qw( -t nat -L POSTROUTING -nv ) );

		if ($ipdata[0] =~ /^Chain POSTROUTING/)
		{
			$config{NAT6} = 1;
		}
		elsif (version->parse($version) >= version->parse("1.4.17"))
		{
			if ($config{SMTP_REDIRECT})
			{
				$warning .= "*WARNING* ip6tables nat table not present - disabling SMTP_REDIRECT for IPv6\n";
				$config{SMTP_REDIRECT6} = 0;
			}
			if ($config{MESSENGER})
			{
				$warning .= "*WARNING* ip6tables nat table not present - disabling MESSENGER Service for IPv6\n";
				$config{MESSENGER6} = 0;
			}
			if ($config{DOCKER} and $config{DOCKER_NETWORK6} ne "")
			{
				$warning .= "*WARNING* ip6tables nat table not present - disabling DOCKER for IPv6\n";
			}
		}

		my @raw = iptablescmd( $config{IP6TABLES}, qw( -L PREROUTING -t raw ) );
		if ($raw[0] =~ /^Chain PREROUTING/) {$config{RAW6} = 1} else {$config{RAW6} = 0}
		my @mangle = iptablescmd( $config{IP6TABLES}, qw( -L PREROUTING -t mangle ) );
		if ($mangle[0] =~ /^Chain PREROUTING/) {$config{MANGLE6} = 1} else {$config{MANGLE6} = 0}
	}
	elsif ($config{IPV6})
	{
		$warning .= "*WARNING* incorrect ip6tables binary location [$config{IP6TABLES}] - IPV6 disabled\n";
		$config{IPV6} = 0;
	}
	
	if (!$config{GENERIC} and -e "/var/cpanel/dnsonly")
	{
		$config{DNSONLY} = 1
	}

	if (-e "/var/cpanel/smtpgidonlytweak" and !$config{GENERIC}) {
		if ($config{DNSONLY})
		{
			$warning .= "*WARNING* The cPanel option to 'Restrict outgoing SMTP to root, exim, and mailman' is incompatible with this firewall. The option must be disabled using \"/usr/local/cpanel/scripts/smtpmailgidonly off\" and the SMTP_BLOCK alternative in csf used instead\n";
		}
		else
		{
			$warning .= "*WARNING* The option \"WHM > Tweak Settings > Restrict outgoing SMTP to root, exim, and mailman (FKA SMTP Tweak)\" is incompatible with this firewall. The option must be disabled in WHM and the SMTP_BLOCK alternative in csf used instead\n";
		}
	}

	if (-e "/proc/vz/veinfo")
	{
		$config{VPS} = 1
	}
	else
	{
		foreach my $line (ConfigServer::Slurp::slurp("/proc/self/status"))
		{
			$line =~ s/$cleanreg//g;
			if ($line =~ /^envID:\s*(\d+)\s*$/)
			{
				if ($1 > 0)
				{
					$config{VPS} = 1;
					last;
				}
			}
		}
	}

	if ($config{DROP_IP_LOGGING} and $config{PS_INTERVAL})
	{
		$warning .= "*WARNING* Cannot use PS_INTERVAL with DROP_IP_LOGGING enabled. DROP_IP_LOGGING disabled\n";
		$config{DROP_IP_LOGGING} = 0;
	}

	if ( $config{FASTSTART} )
	{
		unless ( -x $config{IPTABLES_RESTORE} )
		{
			$warning .= "*WARNING* Unable to use FASTSTART as [$config{IPTABLES_RESTORE}] is not executable or does not exist\n";
			$config{FASTSTART} = 0;
		}

		if ($config{IPV6})
		{
			unless (-x $config{IP6TABLES_RESTORE})
			{
				$warning .= "*WARNING* Unable to use FASTSTART as (IPv6) [$config{IP6TABLES_RESTORE}] is not executable or does not exist\n";
				$config{FASTSTART} = 0;
			}
		}
	}

	if ( $config{MESSENGER} )
	{
		if ( $config{MESSENGERV2} )
		{
			if ( !-e "/etc/cpanel/ea4/is_ea4" )
			{
				$warning .= "*WARNING* EA4 is not in use - disabling MESSENGERV2 and MESSENGER HTTPS Service\n";
				$config{MESSENGERV2} = "0";
				$config{MESSENGER_HTTPS_IN} = "";
				$config{MESSENGER_HTTPS_DISABLED} = "*WARNING* EA4 is not in use - disabling MESSENGERV2 and MESSENGER HTTPS Service";
			}
		}

		if ($config{MESSENGER_HTTPS_IN} and (!$config{MESSENGERV2} or $config{MESSENGER_HTTPS_DISABLED}))
		{
			eval
			{
				local $SIG{__DIE__} = undef;
				require IO::Socket::SSL;
			};
	
			if ( $@ )
			{
				$warning .= "*WARNING* Perl module IO::Socket::SSL missing - disabling MESSENGER HTTPS Service\n";
				$config{MESSENGER_HTTPS_IN} = "";
				$config{MESSENGER_HTTPS_DISABLED} = "*WARNING* Perl module IO::Socket::SSL missing - disabling MESSENGER HTTPS Service";
			}
			elsif (version->parse($IO::Socket::SSL::VERSION) < version->parse("1.83")) {
				$warning .= "*WARNING* Perl module IO::Socket::SSL v$IO::Socket::SSL::VERSION does not support SNI - disabling MESSENGER HTTPS Service\n";
				$config{MESSENGER_HTTPS_IN} = "";
				$config{MESSENGER_HTTPS_DISABLED} = "*WARNING* Perl module IO::Socket::SSL v$IO::Socket::SSL::VERSION does not support SNI - disabling MESSENGER HTTPS Service";
			}
		}

		my $pcnt = 0;
		foreach my $port ( split(/\,/,$config{MESSENGER_HTML_IN} ) )
		{
			$pcnt++;
		}

		if ( $pcnt > 15 )
		{
			$warning .= "*WARNING* MESSENGER_HTML_IN contains more than 15 ports - disabling MESSENGER Service\n";
			$config{MESSENGER} = 0;
		}
		else
		{
			$pcnt = 0;
			foreach my $port ( split(/\,/,$config{MESSENGER_TEXT_IN} ) )
			{
				$pcnt++;
			}

			if ( $pcnt > 15 )
			{
				$warning .= "*WARNING* MESSENGER_TEXT_IN contains more than 15 ports - disabling MESSENGER Service\n";
				$config{MESSENGER} = 0;
			}
			else
			{
				$pcnt = 0;
				foreach my $port ( split( /\,/,$config{MESSENGER_HTTPS_IN} ) )
				{
					$pcnt++;
				}

				if ($pcnt > 15)
				{
					$warning .= "*WARNING* MESSENGER_HTTPS_IN contains more than 15 ports - disabling MESSENGER Service\n";
					$config{MESSENGER} = 0;
				}
			}
		}
	}

	if ( $config{IPV6} and $config{IPV6_SPI} )
	{
		open (my $FH, "<", "/proc/sys/kernel/osrelease");
        CORE::flock( $FH, Fcntl::LOCK_SH() );
		my @data = <$FH>;
		close ($FH);
		chomp( @data );

		if ( $data[0] =~ /^(\d+)\.(\d+)\.(\d+)/ )
		{
			my $maj = $1;
			my $mid = $2;
			my $min = $3;
			if ( ( $maj > 2 ) or ( ( $maj > 1 ) and ( $mid > 6 ) ) or ( ( $maj > 1 ) and ( $mid > 5 ) and ( $min > 19 ) ) )
			{
			}
			else
			{
				$warning .=  "*WARNING* Kernel $data[0] may not support an ip6tables SPI firewall. You should set IPV6_SPI to \"0\" in /etc/csf/csf.conf\n\n";
			}
		}
	}

	if ( ( $config{CLUSTER_SENDTO} or $config{CLUSTER_RECVFROM} ) )
	{
		if ( -f $config{CLUSTER_SENDTO} )
		{
			if ( $config{DEBUG} >= 1 ) 		{ $warning .= "*DEBUG* CLUSTER_SENDTO retrieved from $config{CLUSTER_SENDTO} and set to: " }
			$config{CLUSTER_SENDTO} 		= join(",", ConfigServer::Slurp::slurp($config{CLUSTER_SENDTO}));
			if ( $config{DEBUG} >= 1 )		{ $warning .= "[$config{CLUSTER_SENDTO}]\n" }
			}

		if ( -f $config{CLUSTER_RECVFROM} )
		{
			if ( $config{DEBUG} >= 1 ) 		{ $warning .= "*DEBUG* CLUSTER_RECVFROM retrieved from $config{CLUSTER_RECVFROM} and set to: " }
			$config{CLUSTER_RECVFROM} 		= join(",", ConfigServer::Slurp::slurp($config{CLUSTER_RECVFROM}));
			if ( $config{DEBUG} >= 1 ) 		{ $warning .= "[$config{CLUSTER_RECVFROM}]\n" }
		}

		_check_values( "CLUSTER_SENDTO", "CLUSTER_RECVFROM" );
	}

	my @ipdata = iptablescmd( $config{IPTABLES}, qw( -t nat -L POSTROUTING -nv ) );
	if ( $ipdata[0] =~ /^Chain POSTROUTING/ )
	{
		$config{NAT} = 1;
	}
	else
	{
		if ( $config{MESSENGER} )
		{
			$warning .= "*WARNING* iptables nat table not present - disabling MESSENGER Service\n";
			$config{MESSENGER} = 0;
		}
	}

	if ( $config{PT_USERKILL} )
	{
		$warning .= "*WARNING* PT_USERKILL should not normally be enabled as it can easily lead to legitimate processes being terminated, use csf.pignore instead\n";
	}

	$config{cc_src} 			= "MaxMind";
	$config{asn_src} 			= "MaxMind";
	$config{cc_country} 		= "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&suffix=zip&license_key=$config{MM_LICENSE_KEY}";
	$config{cc_city} 			= "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-City-CSV&suffix=zip&license_key=$config{MM_LICENSE_KEY}";
	$config{cc_asn} 			= "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-ASN-CSV&suffix=zip&license_key=$config{MM_LICENSE_KEY}";

	if ( $config{CC_SRC} eq "2" )
	{
		$config{cc_src} 		= "DB-IP";
		$config{asn_src} 		= "iptoasn.com";
		$config{ccl_src} 		= "ipdeny.com";
		my ($month,$year) 		= sub{ 1+shift, 1900+shift }->( ( localtime( time( ) ) )[ 4, 5 ] );
		$month 					= sprintf("%02d", $month);
		$config{cc_country} 	= "http://download.db-ip.com/free/dbip-country-lite-$year-$month.csv.gz";
		$config{cc_city} 		= "http://download.db-ip.com/free/dbip-city-lite-$year-$month.csv.gz";
		$config{cc_asn} 		= "http://iptoasn.com/data/ip2asn-combined.tsv.gz";
		$config{cc_cc} 			= "http://download.geonames.org/export/dump/countryInfo.txt";
	}

	$config{DOWNLOADSERVER} 	= getdownloadserver( );
	$self->{warning} 			= $warning;

	return $self;
}

# #
#   Config › Get Loaded Config
#   
#   Return all currently loaded CSF config settings.
#   
#   @test       Note:           Load config, verify returned settings, and confirm changes do not alter internal config
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::Config -e 'my $all_ok = 1; my $show = sub { my ( $name, $actual, $expected ) = @_; my $actual_out = defined( $actual ) ? "$actual" : "undef"; my $expected_out = defined( $expected ) ? "$expected" : "undef"; my $status = $actual_out eq $expected_out ? "OK" : "FAILED"; $all_ok = 0 if $status eq "FAILED"; printf "%-24s | %-70s | %-70s | %s\n", $name, $actual_out, $expected_out, $status; }; printf "%-24s | %-70s | %-70s | %s\n", "test", "actual", "expected", "status"; printf "%s\n", "-" x 179; my $config_obj = ConfigServer::Config->loadconfig( ); $show->( "load_type", ref( $config_obj ) || "undef", "ConfigServer::Config" ); my %loaded = ConfigServer::Config::config( ); my $loaded_count = scalar( keys( %loaded ) ); $show->( "config_not_empty", $loaded_count ? "yes" : "no", "yes" ); my ( $setting ) = sort( keys( %loaded ) ); $show->( "setting_selected", defined( $setting ) ? "yes" : "no", "yes" ); my $loaded_value = defined( $setting ) ? $loaded{$setting} : undef; my $get_value = defined( $setting ) ? ConfigServer::Config->get( $setting, undef ) : undef; $show->( "value_matches_get", $loaded_value, $get_value ); $loaded{$setting} = "changed by test" if defined( $setting ); my %after = ConfigServer::Config::config( ); my $after_value = defined( $setting ) ? $after{$setting} : undef; $show->( "internal_unchanged", $after_value, $get_value ); $show->( "setting_count", scalar( keys( %after ) ), $loaded_count ); $show->( "complete", $all_ok ? "OK" : "FAILED", "OK" ); exit( $all_ok ? 0 : 1 );'
# #

sub config
{
    return %config;
}

# #
#   Config › Reset Loaded Config
#   
#   Clear loaded config settings, settings map, and warnings.
#   The next loadconfig() call reads and loads config again.
#   
#   @test       Note:           Load, reset, and reload the internal config
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::Config -e 'my $all_ok = 1; my $show = sub { my ( $name, $actual, $expected ) = @_; my $actual_out = defined( $actual ) ? "$actual" : "undef"; my $expected_out = defined( $expected ) ? "$expected" : "undef"; my $status = $actual_out eq $expected_out ? "OK" : "FAILED"; $all_ok = 0 if $status eq "FAILED"; printf "%-24s | %-70s | %-70s | %s\n", $name, $actual_out, $expected_out, $status; }; printf "%-24s | %-70s | %-70s | %s\n", "test", "actual", "expected", "status"; printf "%s\n", "-" x 179; my $first_obj = ConfigServer::Config->loadconfig( ); $show->( "first_load_type", ref( $first_obj ) || "undef", "ConfigServer::Config" ); my %before = ConfigServer::Config::config( ); my %settings_before = ConfigServer::Config::configsetting( ); my $config_count = scalar( keys( %before ) ); my $setting_count = scalar( keys( %settings_before ) ); $show->( "config_loaded", $config_count ? "yes" : "no", "yes" ); $show->( "setting_map_loaded", $setting_count ? "yes" : "no", "yes" ); my ( $setting ) = sort( keys( %before ) ); my $value_before = defined( $setting ) ? $before{$setting} : undef; my $reset_status = ConfigServer::Config::resetconfig( ); $show->( "reset_return", $reset_status, undef ); my %after = ConfigServer::Config::config( ); my %settings_after = ConfigServer::Config::configsetting( ); $show->( "config_after_reset", scalar( keys( %after ) ), 0 ); $show->( "map_after_reset", scalar( keys( %settings_after ) ), 0 ); my $get_after = defined( $setting ) ? ConfigServer::Config->get( $setting, "reset default" ) : undef; $show->( "get_after_reset", $get_after, "reset default" ); my $second_obj = ConfigServer::Config->loadconfig( ); $show->( "second_load_type", ref( $second_obj ) || "undef", "ConfigServer::Config" ); my %reloaded = ConfigServer::Config::config( ); my %settings_reloaded = ConfigServer::Config::configsetting( ); my $value_reloaded = defined( $setting ) ? $reloaded{$setting} : undef; $show->( "config_reloaded", scalar( keys( %reloaded ) ), $config_count ); $show->( "map_reloaded", scalar( keys( %settings_reloaded ) ), $setting_count ); $show->( "value_reloaded", $value_reloaded, $value_before ); $show->( "complete", $all_ok ? "OK" : "FAILED", "OK" ); exit( $all_ok ? 0 : 1 );'
#   
#   @params     void
#   @return     void            No value returned
# #

sub resetconfig
{
	undef %config;
	undef %configsetting;
	undef $warning;

	return;
}

# #
#   Config › Get Config Settings
#   
#   Return map of config settings that are loaded.
# #

sub configsetting
{
	return %configsetting;
}

# #
#   Config › Get › Setting
#   
#   Returns a single setting either from Config.pm, or from a 
#   provided config hashref override ($copy).
#   
#   Return provided default if the setting is missing.
#   
#   @usage      ConfigServer::Config->get( "LF_APACHE_404", 0 );
#               ConfigServer::Config->get( "LF_APACHE_404", 0, \%config );
#   
#   @test       Note:           Test internal and provided config hashes, defaults, and invalid values
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::Config -e 'my $all_ok = 1; my $show = sub { my ( $name, $actual, $expected ) = @_; my $actual_out = defined( $actual ) ? "$actual" : "undef"; my $expected_out = defined( $expected ) ? "$expected" : "undef"; my $status = $actual_out eq $expected_out ? "OK" : "FAILED"; $all_ok = 0 if $status eq "FAILED"; printf "%-24s | %-70s | %-70s | %s\n", $name, $actual_out, $expected_out, $status; }; printf "%-24s | %-70s | %-70s | %s\n", "test", "actual", "expected", "status"; printf "%s\n", "-" x 179; my $config_obj = ConfigServer::Config->loadconfig( ); $show->( "load_type", ref( $config_obj ) || "undef", "ConfigServer::Config" ); my %loaded = ConfigServer::Config::config( ); $show->( "loaded_config", keys( %loaded ) ? "yes" : "no", "yes" ); my ( $internal_setting ) = sort( keys( %loaded ) ); my $internal_actual = defined( $internal_setting ) ? ConfigServer::Config->get( $internal_setting, "missing" ) : undef; my $internal_expected = defined( $internal_setting ) ? $loaded{$internal_setting} : undef; $show->( "internal_setting", $internal_setting, $internal_setting ); $show->( "internal_value", $internal_actual, $internal_expected ); my %copy = ( TEST_SETTING => "copy value", EMPTY_SETTING => "" ); $show->( "provided_value", ConfigServer::Config->get( "TEST_SETTING", "default", \%copy ), "copy value" ); $show->( "provided_empty", ConfigServer::Config->get( "EMPTY_SETTING", "default", \%copy ), "" ); $show->( "provided_default", ConfigServer::Config->get( "MISSING_SETTING", "default", \%copy ), "default" ); $show->( "internal_default", ConfigServer::Config->get( "CONFIG_GET_TEST_MISSING_$$", "default" ), "default" ); $show->( "invalid_copy", ConfigServer::Config->get( "TEST_SETTING", "default", [] ), "default" ); $show->( "missing_setting", ConfigServer::Config->get( undef, "default", \%copy ), undef ); $show->( "complete", $all_ok ? "OK" : "FAILED", "OK" ); exit( $all_ok ? 0 : 1 );'
#   
#   @params     setting         scalar          Setting name
#               def             scalar|undef    Value to return if setting missing
#               copy            hashref|undef   (Optional) config hash override
#   @return     value           scalar|undef    Loaded setting value / default value
# #

sub get
{
	my ( $class, $setting, $def, $copy ) = @_;

	$setting = _trim( $setting, 1 );

	return undef
		if !defined( $setting ) or $setting eq "";

	$copy = \%config
		if !defined( $copy );

	return $def
		if ref( $copy ) ne "HASH";

	return $copy->{$setting}
		if exists( $copy->{$setting} );

	return $def;
}

# #
#	Config › Get › Single Value
#	
#	Get a single setting in csf.conf without needing to load the
#	entire CSF config.
#	
#	Does not call loadconfig() or perform any of its config
#	validation or system checks.
#	
#	@usage			ConfigServer::Config->getsingle( "DEBUG" );
#	
#	@param			item			str			setting to get
#	@return							str			setting value
# #

sub getsingle
{
	my ( $class, $item ) = @_;

	$item = _trim( $item, 1 );
	return undef if !defined( $item ) || $item eq "";

	open ( my $IN, "<", $file_config ) or return undef;
	CORE::flock( $IN, Fcntl::LOCK_SH() );

	my $value;
	my $found = 0;

	while ( my $line = <$IN> )
	{
		$line =~ s/$cleanreg//g;

        # #
        #   /^(\s|\#|$)/        Skip lines starting with whitespace, # chars,
        #                       or empty.
        #   
        #   /=/                 Skip lines without equal = sign.
        #   
        #   s/\s//g             Remove all whitespace from setting name.
        # #

		next if $line =~ /^(\s|\#|$)/;
		next if $line !~ /=/;

		my ( $name, $setting ) = split( /=/, $line, 2 );
		$name =~ s/\s//g;

		next if $name ne $item;

        # #
        #   Checks if $setting contains a value inside double quotes.
        #   If so, capture setting between the quotes.
        # #

		if ( $setting =~ /\"(.*)\"/ )
		{
			$setting = $1;
		}
		else
		{
			close( $IN );
			Carp::croak( "*Error* Invalid configuration line [$line] in $file_config" );
		}

		if ( $found )
		{
			close( $IN );
			Carp::croak( "*Error* Setting $item is repeated in $file_config - you must remove the duplicates and then restart csf and lfd" );
		}

		$value  = $setting;
		$found  = 1;
	}

	close( $IN );

	return $value if $found;
	return undef;
}

# #
#	Config › Get › Default
# #

sub getdefault
{
	my $item = _trim( shift, 1 );

	if ( -e $file_defaults )
	{
		open ( my $IN, "<", $file_defaults ) or die "Cannot open $file_defaults: $!";
		CORE::flock( $IN, Fcntl::LOCK_SH() );
		my @data = <$IN>;
		close ( $IN );
		chomp( @data );

		foreach my $line ( @data )
		{
			next if $line =~ /^(\s|\#|$)/;
			my ( $name, $value ) = split( /\=/, $line, 2 );

			$name   = _trim( $name, 1 );
			$value 	= _trim( $value );
			$value 	= undef if !defined( $value ) || $value eq '';

			$defaults{$name} = $value;
		}
	}

	return $defaults{$item} if defined( $defaults{$item} );
	return undef;
}

# #
#   Config › IPv4 Address
#   
#   Return base IPv4 address regex.
#   Use with \A and \z to validate a var with only an IPv4 addr.
#   
#   @usage      my $ipv4regex   = ConfigServer::Config->ipv4address;
#               my $ipv4test    = "192.0.2.10" =~ /\A(?:$ipv4regex)\z/ ? 1 : 0;
#               print "IPv4: $ipv4test\n";  # Returns "IPv4: 1"
#   
#   @test       Note:           Return regex string
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::Config -e 'my $regex = ConfigServer::Config->ipv4address; print qq{Type: },ref($regex),qq{\nRegex: $regex\n};'
#   
#               Note:           Test all 4 subs
#                               ipv4address, ipv6address, ipv4reg, ipv6reg
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::Config -e 'my $failed = 0; for my $test ([q{IPv4 complete value},q{ipv4address},q{validate},q{192.0.2.10},q{192.0.2.10}],[q{IPv6 complete value},q{ipv6address},q{validate},q{2001:db8::10},q{2001:db8::10}],[q{IPv4 command output},q{ipv4reg},q{extract},q{2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0},q{192.0.2.10}],[q{IPv6 command output},q{ipv6reg},q{extract},q{2: eth0    inet6 2001:db8::10/64 scope global},q{2001:db8::10}]) { my ($description,$method,$operation,$input,$expected) = @{$test}; my $regex = ConfigServer::Config->$method(); my $res; if ($operation eq q{validate}) { ($res) = $input =~ /\A($regex)\z/; } else { ($res) = $input =~ /($regex)/; } my $got = defined($res) ? $res : q{undef}; my $status = $got eq $expected ? q{OK} : q{FAILED}; printf "%-22s %-13s %-76s => %-39s type=%-7s %s\n",$description,$method,$input,$got,ref($regex),$status; $failed++ if $status eq q{FAILED}; } die qq{$failed regex tests failed\n} if $failed;'
#   
#   @params     void
#   @return     ipv4address     Regexp      IPv4 addr regex
# #

sub ipv4address
{
	return $ipv4address;
}

# #
#   Config › IPv6 Address
#   
#   Return base IPv6 address regex.
#   Use with \A and \z to validate a var with only an IPv6 addr.
#   
#   @usage      my $ipv6regex   = ConfigServer::Config->ipv6address;
#               my $ipv6test    = "2001:db8::10" =~ /\A(?:$ipv6regex)\z/ ? 1 : 0;
#               print "IPv6: $ipv6test\n";  # Returns "IPv6: 1"
#   
#   @test       Note:           Return regex string
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::Config -e 'my $regex = ConfigServer::Config->ipv6address; print qq{Type: },ref($regex),qq{\nRegex: $regex\n};'
#   
#   @params     void
#   @return     ipv6address     Regexp      IPv6 addr regex
# #

sub ipv6address
{
	return $ipv6address;
}

# #
#   Config › IPv4 Regex
#   
#   Returns IPv4 extraction regex.
#   Extract IPv4 addr from longer lines (config or log).
#   
#   @usage      my $ipv4regex       = ConfigServer::Config->ipv4reg;
#               my $ipv4line        = "2: eth0 inet 192.0.2.10/24 brd 192.0.2.255";
#               my ( $ipv4test )    = $ipv4line =~ /($ipv4regex)/;
#               print "$ipv4test\n";  # Returns "192.0.2.10"
#   
#   @test       Note:           Return regex string
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::Config -e 'my $regex = ConfigServer::Config->ipv4reg; print qq{Type: },ref($regex),qq{\nRegex: $regex\n};'
#   
#   @params     void
#   @return     ipv4reg         Regexp      IPv4 addr extraction regex
# #

sub ipv4reg
{
	return $ipv4reg;
}

# #
#   Config › IPv6 Regex
#   
#   Returns IPv6 extraction regex.
#   Extract IPv6 addr from longer lines (config or log).
#   
#   @usage      my $ipv6regex       = ConfigServer::Config->ipv6reg;
#               my $ipv6line        = "2: eth0 inet6 2001:db8::10/64 scope global";
#               my ( $ipv6test )    = $ipv6line =~ /($ipv6regex)/;
#               print "$ipv6test\n";  # Returns "2001:db8::10"
#   
#   @test       Note:           Return regex string
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::Config -e 'my $regex = ConfigServer::Config->ipv6reg; print qq{Type: },ref($regex),qq{\nRegex: $regex\n};'
#   
#   @params     void
#   @return     ipv6reg         Regexp      IPv6 addr extraction regex
# #

sub ipv6reg
{
	return $ipv6reg;
}

# #
#   Config › System Command
#   
#   Run system command, get output, wait for command to finish.
#   Remove the iptables legacy warning from the returned output when present.
# #

sub systemcmd
{
	my @command = @_;
	my @result;

	eval
	{
		my ( $childin, $childout );
		my $pid     = IPC::Open3::open3( $childin, $childout, $childout, @command );
		@result     = <$childout>;
		waitpid     ( $pid, 0 );
		chomp( @result );

		if ( $result[0] =~ /# Warning: iptables-legacy tables present/ )
		{
			shift @result
		}
	};

	return @result;
}

# #
#   Config › iptables Command
#   
#   Run iptables / ip6tables without shell.
#   
#   @params     bin             str             Path to iptables / ip6tables
#               args            list            Args for cmd
#   @return                     list            Output from cmd
# #

sub iptablescmd
{
	my ( $bin, @args ) = @_;

	return systemcmd( $bin, split( ' ', $config{IPTABLESWAIT} ), @args );
}

# #
#   Config › Command Args
#   
#   Split cmd into args, run without a shell. Text in quotes stay
#   together, quotes are removed.
#   
#   @eg         iptables -A INPUT -j DROP
#                   >   iptables | -A | INPUT | -j | DROP
#               iptables -j LOG --log-prefix 'Firewall: *TCP_IN Blocked* '
#                   >   iptables | -j | LOG | --log-prefix | Firewall: *TCP_IN Blocked* 
#   
#   @params     command         str|undef       Cmd to split
#   @return     args            list            Args for cmd
#                                                   ( )         Empty, or quotes do not match
# #

sub command_args
{
	my ( $command ) = @_;
	my @args;

	return ( )
		if !defined( $command );

	while ( $command =~ /\G\s*((?:[^\s'"]+|'[^']*'|"[^"]*")+)/gc )
	{
		my $arg = $1;
		$arg    =~ s/'([^']*)'|"([^"]*)"/defined( $1 ) ? $1 : $2/ge;
		push( @args, $arg );
	}

	return ( )
		if $command !~ /\G\s*\z/gc;

	return @args;
}

# #
#   Config › Drop Target
#   
#   Check the value for DROP / DROP_OUT.
#   
#   @eg         DROP
#               REJECT
#               REJECT --reject-with icmp-port-unreachable
#               TARPIT
#               TARPIT --reset
#   
#   @params     value           str|undef       Value from csf.conf
#   @return                     str|undef       Clean value
#                                                   undef       Not a valid target
# #

sub _drop_target
{
	my ( $value ) = @_;

	return undef
		if !defined( $value );

	$value = join( ' ', split( ' ', $value ) );
	return $value
		if $value =~ /\A(?:DROP|REJECT(?: --reject-with [a-z0-9-]+)?|TARPIT(?: --(?:tarpit|honeypot|reset))?)\z/;

	return undef;
}

# #
#   Config › Check › Values
#   
#   Check settings listed in %value_checks. Bad vals replaced with default.
#   Bad items removed. Throw warning to user.
#   
#   Empty and missing settings skipped.
#   
#   @params     names           list            Names of settings to check
#   @return                     void
# #

sub _check_values
{
	my ( @names ) = @_;

	foreach my $name ( @names )
	{
		my $check = $value_checks{$name};
		my $value = $config{$name};

		next
			if !defined( $value ) or $value eq "";

		$value =~ s/\A\s+|\s+\z//g;
		$value =~ s/\s+//g
			if $check->{list};

		my @items   = $check->{list} ? grep { $_ ne "" } split( /,/, $value ) : ( $value );
		my @valid   = grep { /\A$check->{match}\z/ } @items;

		if ( @valid == @items )
		{
			$config{$name} = $value;
			next;
		}

		$config{$name}  = @valid ? join( ',', @valid ) : $check->{default};
		$warning       .= "*WARNING* $name in $file_config is not valid - "
		                . ( @valid ? "removed bad entries" : $config{$name} eq "" ? "ignored" : "set to $config{$name}" ) . "\n";
	}

	return;
}

# #
#   Config › Check › Numbers
#   
#   Check settings in sanity.txt that only accept a num. If setting
#   has text instead of a number, replace with default value.
#   Throw user a warning.
#   
#   Numbers outside recommended range are not changed. 
#   
#   Empty / missing settings skipped.
#   
#   @eg         LF_SSHD = "abc"
#                   >   5           Default from sanity.txt
#               LF_SSHD = "500"
#                   >   500         Not changed
#   
#   @return                     void
# #

sub _check_numbers
{
	return
		if !-e $file_sanity;

	foreach my $line ( ConfigServer::Slurp::slurp( $file_sanity ) )
	{
		$line =~ s/$cleanreg//g;

		my ( $name, $range, $def ) = split( /=/, $line, 3 );
		next
			if !defined( $def ) or $def !~ /\A[0-9]+\z/ or $range !~ /\A[0-9|-]+\z/;

		my $value = $config{$name};
		next
			if !defined( $value ) or $value !~ /\S/ or $value =~ /\A\s*-?[0-9]+(?:\.[0-9]+)?\s*\z/;

		$config{$name}  = $def;
		$warning        .= "*WARNING* $name in $file_config is not valid - set to $def\n";
	}

	return;
}

# #
#	Config › Get › Codename
#	
#	Returns the codename based on which control panel a user is running.
#	Uses internal %config hash; call after loadconfig().
#	
#	@return			str
# #

sub getCodename
{
	my $cname = "cpanel";
	if ( $config{GENERIC} )         { $cname = "generic"        }
	if ( $config{DIRECTADMIN} )     { $cname = "directadmin"    }
	if ( $config{INTERWORX} )       { $cname = "interworx"      }
	if ( $config{CYBERPANEL} )      { $cname = "cyberpanel"     }
	if ( $config{CWP} )             { $cname = "cwp"            }
	if ( $config{VESTA} )           { $cname = "vestacp"        }

    # #
    #   Check for Webmin binaries
    # #

	if ( -e "/usr/share/webmin/miniserv.pl" || -e "/usr/libexec/webmin/bin/webmin" || -e "/usr/bin/webmin" )
	{
		$cname = "webmin";
	}

	return $cname;
}

# #
#	Config › Get › Download Server
#   
#	fetches a list of csf download server endpoints
# #

sub getdownloadserver
{
	my @servers;
	my $downloadservers = "/etc/csf/downloadservers";
	my $chosen;

    # #
    #   /etc/csf/downloadservers exists; run the code inside the block.
    # #

	if ( -e $downloadservers )
	{
		open ( my $DOWNLOAD, "<", $downloadservers );
		CORE::flock( $DOWNLOAD, Fcntl::LOCK_SH() );
		my @data = <$DOWNLOAD>;
		close ( $DOWNLOAD );
		chomp( @data );
	
		foreach my $line ( @data ) 
		{
			# #
			#	whitelist of acceptable subdomains
			#		raw.github.com
			#		download.configserver.dev
			#		cdn.configserver.dev
			# #

			if ( $line =~ /^(?:raw|download|cdn)\./ ) 
			{
				push @servers, $line;
			}
		}

		foreach my $line ( ConfigServer::Slurp::slurp( $downloadservers ) ) 
		{
			$line =~ s/$cleanreg//g;
			if ( $line =~ /^(?:raw|download|cdn)\./ ) 
			{
				push @servers, $line;
			}
		}
	
		$chosen = $servers[ rand( @servers ) ];
	}

	# #
	#	fallback
	# #

	if ($chosen eq "")
	{
		$chosen = "download.configserver.dev"
	}

	return $chosen;
}

# #
#	Config › Test › Regex IPs
#   
#   Test sub used to extract ipv4 / ipv6 from longer strings.
#
#   @test       Note:           Test IP regex boundaries and addr validation
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::Config -MConfigServer::CheckIP -e 'my $failed = 0; for my $test ([q{IPv4 valid},q{192.0.2.10},q{192.0.2.10},q{4}],[q{IPv4 maximum},q{255.255.255.255},q{255.255.255.255},q{4}],[q{IPv4 leading zero},q{192.168.001.1},q{undef},q{DENIED}],[q{IPv4 octet too large},q{256.0.0.1},q{undef},q{DENIED}],[q{IPv4 zero CIDR},q{192.0.2.10/0},q{192.0.2.10/0},q{DENIED}],[q{IPv4 maximum CIDR},q{192.0.2.10/32},q{192.0.2.10/32},q{4}],[q{IPv4 CIDR too large},q{192.0.2.10/33},q{192.0.2.10/33},q{DENIED}],[q{IPv4 CIDR text},q{192.0.2.10/abc},q{192.0.2.10},q{DENIED}],[q{IPv6 valid},q{2001:db8::1},q{2001:db8::1},q{6}],[q{IPv6 full},q{2001:0db8:0000:0000:0000:ff00:0042:8329},q{2001:0db8:0000:0000:0000:ff00:0042:8329},q{6}],[q{IPv6 zero CIDR},q{2001:db8::1/0},q{2001:db8::1/0},q{DENIED}],[q{IPv6 maximum CIDR},q{2001:db8::1/128},q{2001:db8::1/128},q{6}],[q{IPv6 CIDR too large},q{2001:db8::1/129},q{2001:db8::1/129},q{DENIED}],[q{IPv6 CIDR text},q{2001:db8::1/abc},q{2001:db8::1},q{DENIED}],[q{IPv6 scope ID},q{fe80::1%eth0},q{undef},q{DENIED}],[q{IPv6 leading text},q{x2001:db8::1},q{undef},q{DENIED}],[q{IPv6 too few groups},q{1:2:3:4:5:6:7},q{undef},q{DENIED}]) { my ($description,$input,$regex_expected,$parse_expected) = @{$test}; my $res = ConfigServer::Config::_test_ipreg($input); my $regex_got = defined($res) ? $res : q{undef}; my $parsed = ConfigServer::CheckIP::addr_parse($input); my $parse_got = defined($parsed) ? $parsed->{family} : q{DENIED}; my $status = $regex_got eq $regex_expected && $parse_got eq $parse_expected ? q{OK} : q{FAILED}; printf "%-27s %-47s => regex=%-42s parse=%-6s %s\n",$description,$input,$regex_got,$parse_got,$status; $failed++ if $status eq q{FAILED}; } die qq{$failed IP tests failed\n} if $failed;'
#
#               Note:           Test IP regex, sim real config entries mixed with ips
#               Command:        sudo env DEBUG=4 perl -I. -MConfigServer::Config -MConfigServer::CheckIP -e 'my $failed = 0; for my $test ([q{ip inet},q{2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0},q{192.0.2.10},q{4}],[q{ip brd segment},q{brd 192.0.2.255 scope global eth0},q{192.0.2.255},q{4}],[q{ip inet6},q{2: eth0    inet6 2001:db8::10/64 scope global},q{2001:db8::10},q{6}],[q{ifconfig inet},q{inet addr:192.0.2.10  Bcast:192.0.2.255  Mask:255.255.255.0},q{192.0.2.10},q{4}],[q{ifconfig Bcast segment},q{Bcast:192.0.2.255  Mask:255.255.255.0},q{192.0.2.255},q{4}],[q{ifconfig inet6},q{inet6 addr: 2001:db8::10/64 Scope:Global},q{2001:db8::10},q{6}],[q{resolv IPv4},q{nameserver 1.1.1.1},q{1.1.1.1},q{4}],[q{resolv IPv6},q{nameserver 2606:4700:4700::1111},q{2606:4700:4700::1111},q{6}],[q{csf.deny IPv4},q{192.0.2.10 # temporary deny},q{192.0.2.10},q{4}],[q{csf.allow IPv6},q{2001:db8::1/128 # temporary allow},q{2001:db8::1},q{6}],[q{host IPv4},q{example.com has address 192.0.2.10},q{192.0.2.10},q{4}],[q{host IPv6},q{example.com has IPv6 address 2001:db8::10},q{2001:db8::10},q{6}]) { my ($description,$input,$expected,$family_expected) = @{$test}; my $res = ConfigServer::Config::_test_ipreg($input); my $got = defined($res) ? $res : q{undef}; my $parsed = defined($res) ? ConfigServer::CheckIP::addr_parse($res) : undef; my $family_got = defined($parsed) ? $parsed->{family} : q{DENIED}; my $status = $got eq $expected && $family_got eq $family_expected ? q{OK} : q{FAILED}; printf "%-24s %-92s => %-39s parse=%-6s %s\n",$description,$input,$got,$family_got,$status; $failed++ if $status eq q{FAILED}; } die qq{$failed caller-format tests failed\n} if $failed;'
#   
#   @usage      my $res = ConfigServer::Config::_test_ipreg( "csf.dev has address 192.0.2.10" );
#               print defined( $res ) ? "$res\n" : "undef\n";   # Return 192.0.2.10
#   
#   @todo       Migrate to new Regex module
#   
#   @params     input           str         Str to search
#   @return     res             str|undef   Matched IP value or no match
# #

sub _test_ipreg
{
	my ( $input ) = @_;

	return
		if !defined( $input ) or ref( $input );

	my ( $res ) = $input =~ /($ipv4reg|$ipv6reg)/;
	return
		if !defined( $res );

	if ( $input =~ /(\/\d+)$/ )
	{
		$res .= $1
	}

	return $res;
}

1;

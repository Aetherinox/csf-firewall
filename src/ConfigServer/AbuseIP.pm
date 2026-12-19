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
#   @updated            12.19.2026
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

package ConfigServer::AbuseIP;

# #
#   Declare › Use
# #

use strict;
use lib '/usr/local/csf/lib';
use IPC::Open3 ( );
use Net::IP ( );
use ConfigServer::Config ( );
use ConfigServer::CheckIP ( );

# #
#   Declare › Version
# #

our $VERSION 	= "16.04";

# #
#   Declare › Config
# #

my $config = ConfigServer::Config->loadconfig();
my %config = $config->config();

# #
#   Abuse Notify Template
# #

my $abusemsg 	= 'Abuse Contact for [ip]: [[contact]]

The Abuse Contact of this report was provided by the Abuse Contact DB by abusix.com. abusix.com does not maintain the content of the database. All information which we pass out, derives from the RIR databases and is processed for ease of use. If you want to change or report non working abuse contacts please contact the appropriate RIR. If you have any further question, contact abusix.com directly via email (info@abusix.com). Information about the Abuse Contact Database can be found here:

https://abusix.com/global-reporting/abuse-contact-db

abusix.com is neither responsible nor liable for the content or accuracy of this message.';

# #
#   abuseip
#	
#   Perform AbuseIPDB lookup with specified IP addr.
#   
#   Validate IP, convert into reverse DNS format, query AbuseIPDB
#   via DNS TEXT record to get abusix.org info.
#   
#   If abuse contact found, format a message and return using
#   abuse template.
#	
#   @param   ip      IP address to check (IPv4 or IPv6)
#   @return          abuse contact, formatted message (if any found)
# #

sub abuseip
{
    my ( $ip )  = @_;
    my $abuse   = "";
    my $netip;
    my $ip_reversed;

    if ( ConfigServer::CheckIP::checkip( \$ip ) )
    {

        # #
        #   Attempt to create Net::IP obj, generate reverse DNS formatted addr.
        # #

        eval
        {
            local $SIG{__DIE__} = undef;
            $netip              = Net::IP->new( $ip );
            $ip_reversed        = $netip->reverse_ip( );
        };
        
        # #
        #   Normalize reverse IP, strip common DNS suffixes.
        #   Handles both:
        #       IPv4 (in-addr.arpa)
        #       IPv6 (ip6.arpa)
        # #

        if ( $ip_reversed =~ /^(\S+)\.in-addr\.arpa/)
        {
            $ip_reversed = $1
        }

        if ( $ip_reversed =~ /^(\S+)\s+(\S+)\.in-addr\.arpa/)
        {
            $ip_reversed = $2
        }

        if ( $ip_reversed =~ /^(\S+)\.ip6\.arpa/)
        {
            $ip_reversed = $1
        }

        if ( $ip_reversed =~ /^(\S+)\s+(\S+)\.ip6\.arpa/)
        {
            $ip_reversed = $2
        }

        if ( $ip_reversed ne "" )
        {
            $ip_reversed .= ".abuse-contacts.abusix.org";

            my $cmdpid;
            eval
            {
                local $SIG{__DIE__} = undef;
                local $SIG{'ALRM'}  = sub { die };
    
                alarm( 10 );

                my ( $childin, $childout );
                $cmdpid = IPC::Open3::open3( $childin, $childout, $childout, $config{HOST}, "-W", "5", "-t", "TXT", $ip_reversed );
                close $childin;

                my @results = <$childout>;
                waitpid ( $cmdpid, 0 );
                chomp @results;

                if ( $results[ 0 ] =~ /^${ip_reversed}.+"(.*)"$/ )
                {
                    $abuse = $1
                }

                alarm( 0 );
            };
    
            alarm( 0 );
            if ( $cmdpid =~ /\d+/ and $cmdpid > 1 and kill( 0, $cmdpid ) )
            {
                kill( 9, $cmdpid )
            }

            if ( $abuse ne "" )
            {
                my $msg     = $abusemsg;
                $msg        =~ s/\[ip\]/$ip/g;
                $msg        =~ s/\[contact\]/$abuse/g;

                return $abuse, $msg;
            }
        }
    }
}

1;

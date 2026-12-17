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
#   @updated            02.12.2026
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

package ConfigServer::Ports;

# #
#   Declare › Use
# #

use strict;
use lib '/usr/local/csf/lib';
use Fcntl ( );
use ConfigServer::Config ( );

# #
#   Declare › Version
# #

our $VERSION 	= '16.00';

my %printable = ( ( map { chr($_), unpack('H2', chr($_)) } (0..255) ), "\\"=>'\\', "\r"=>'r', "\n"=>'n', "\t"=>'t', "\""=>'"' ); ##no critic
my %tcpstates = ("01" => "ESTABLISHED",
                 "02" => "SYN_SENT",
                 "03" => "SYN_RECV",
                 "04" => "FIN_WAIT1",
                 "05" => "FIN_WAIT2",
                 "06" => "TIME_WAIT",
                 "07" => "CLOSE",
                 "08" => "CLOSE_WAIT",
                 "09" => "LAST_ACK",
                 "0A" => "LISTEN",
                 "0B" => "CLOSING");

sub listening
{
    my %net;
    my %conn;
    my %listen;

    foreach my $proto ("tcp","udp","tcp6","udp6")
    {
        open (my $IN, "<","/proc/net/$proto");
        flock ( $IN, Fcntl::LOCK_SH( ) );
        while (<$IN>)
        {
            my @rec = split();
            if ($rec[9] =~ /uid/) {next}

            my ($dip,$dport) = split(/:/,$rec[1]);
            $dport = hex($dport);

            my ($sip,$sport) = split(/:/,$rec[2]);
            $sport = hex($sport);

            $dip = &hex2ip($dip);
            $sip = &hex2ip($sip);

            my $inode       = $rec[9];
            my $state       = $tcpstates{$rec[3]};
            my $protocol    = $proto;
            $protocol       =~ s/6//;

            if ($protocol eq "udp" and $state eq "CLOSE") {$state = "LISTEN"}

            if ($state eq "ESTABLISHED") {$conn{$dport}{$protocol}++}

            if ($dip =~ /^127\./) {next}
            if ($dip =~ /^0\.0\.0\.1/) {next}
            if ($state eq "LISTEN") {$net{$inode}{$protocol} = $dport}
        }
        close ($IN);
    }

    opendir (PROCDIR, "/proc");
    while (my $pid = readdir(PROCDIR))
    {
        if ($pid !~ /^\d+$/) {next}
        my $exe = readlink("/proc/$pid/exe") || "";
        my $cwd = readlink("/proc/$pid/cwd") || "";
        my $uid;
        my $user;

        if (defined $exe) {$exe =~ s/([\r\n\t\"\\\x00-\x1f\x7F-\xFF])/\\$printable{$1}/sg}
        open (my $CMDLINE,"<","/proc/$pid/cmdline");
        flock ( $CMDLINE, Fcntl::LOCK_SH( ) );
        my $cmdline = <$CMDLINE>;
        close ($CMDLINE);
        if (defined $cmdline)
        {
            chomp $cmdline;
            $cmdline =~ s/\0$//g;
            $cmdline =~ s/\0/ /g;
            $cmdline =~ s/([\r\n\t\"\\\x00-\x1f\x7F-\xFF])/\\$printable{$1}/sg;
            $cmdline =~ s/\s+$//;
            $cmdline =~ s/^\s+//;
        }
    
        if ($exe eq "") {next}
    
        my @fd;
        opendir (DIR, "/proc/$pid/fd") or next;
        while (my $file = readdir (DIR))
        {
            if ($file =~ /^\./) {next}
            push (@fd, readlink("/proc/$pid/fd/$file"));
        }
        closedir (DIR);
        open (my $STATUS,"<", "/proc/$pid/status") or next;
        flock ( $STATUS, Fcntl::LOCK_SH( ) );
        my @status = <$STATUS>;
        close ($STATUS);
        chomp @status;
        foreach my $line (@status)
        {
            if ($line =~ /^Uid:(.*)/)
            {
                my $uidline = $1;
                my @uids;
                foreach my $bit (split(/\s/,$uidline))
                {
                    if ($bit =~ /^(\d*)$/) {push @uids, $1}
                }
                $uid = $uids[-1];
                $user = getpwuid($uid);
                if ($user eq "") {$user = $uid}
            }
        }

        my $files;
        my $sockets;
        foreach my $file (@fd)
        {
            if ($file =~ /^socket:\[?([0-9]+)\]?$/)
            {
                my $ino = $1;
                if ($net{$ino})
                {
                    foreach my $protocol (keys %{$net{$ino}})
                    {
                        $listen{$protocol}{$net{$ino}{$protocol}}{$pid}{user}   = $user;
                        $listen{$protocol}{$net{$ino}{$protocol}}{$pid}{exe}    = $exe;
                        $listen{$protocol}{$net{$ino}{$protocol}}{$pid}{cmd}    = $cmdline;
                        $listen{$protocol}{$net{$ino}{$protocol}}{$pid}{cmd}    = $cmdline;
                        $listen{$protocol}{$net{$ino}{$protocol}}{$pid}{conn}   = $conn{$net{$ino}{$protocol}}{$protocol} | "-";
                    }
                }
            }
        }

    }
    closedir (PROCDIR);
    return %listen;
}

sub openports
{
    my $config = ConfigServer::Config->loadconfig();
    my %config = $config->config();
    my %ports;

    $config{TCP_IN} =~ s/\s//g;
    foreach my $entry (split(/,/,$config{TCP_IN}))
    {
        if ($entry =~ /^(\d+):(\d+)$/)
        {
            my $from    = $1;
            my $to      = $2;
            for (my $port = $from; $port < $to ; $port++)
            {
                $ports{tcp}{$port} = 1;
            }
        } else {
            $ports{tcp}{$entry} = 1;
        }
    }

    $config{TCP6_IN} =~ s/\s//g;
    foreach my $entry (split(/,/,$config{TCP6_IN}))
    {
        if ($entry =~ /^(\d+):(\d+)$/)
        {
            my $from    = $1;
            my $to      = $2;
            for (my $port = $from; $port < $to ; $port++)
            {
                $ports{tcp6}{$port} = 1;
            }
        }
        else
        {
            $ports{tcp6}{$entry} = 1;
        }
    }

    $config{UDP_IN} =~ s/\s//g;
    foreach my $entry (split(/,/,$config{UDP_IN}))
    {
        if ( $entry =~ /^(\d+):(\d+)$/ )
        {
            my $from    = $1;
            my $to      = $2;
            for (my $port = $from; $port < $to ; $port++)
            {
                $ports{udp}{$port} = 1;
            }
        }
        else
        {
            $ports{udp}{$entry} = 1;
        }
    }

    $config{UDP6_IN} =~ s/\s//g;
    foreach my $entry (split(/,/,$config{UDP6_IN})) {
        if ($entry =~ /^(\d+):(\d+)$/) {
            my $from = $1;
            my $to = $2;
            for (my $port = $from; $port < $to ; $port++) {
                $ports{udp6}{$port} = 1;
            }
        } else {
            $ports{udp6}{$entry} = 1;
        }
    }
    return %ports;
}

sub hex2ip
{
    my $bin = pack "C*" => map hex, $_[0] =~ /../g;
    my @l   = unpack "L*", $bin;
    if ( @l == 4 )
    {
        return join ':', map { sprintf "%x:%x", $_ >> 16, $_ & 0xffff } @l;
    }
    elsif ( @l == 1 )
    {
        return join '.', map { $_ >> 24, ($_ >> 16 ) & 0xff, ($_ >> 8) & 0xff, $_ & 0xff } @l;
    }
}

1;
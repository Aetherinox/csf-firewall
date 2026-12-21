#!/usr/bin/perl
###############################################################################
# Copyright 2006, Way to the Web Limited
# URL: http://www.waytotheweb.com
# Email: sales@waytotheweb.com
###############################################################################
# start main
use Fcntl qw(:DEFAULT :flock);
use strict;
use vars qw (%input %config $verbose $version %ips %ifaces);

$version = &version;

&process_input;
&load_config;

if ((-e "/etc/csf/csf.disable") and ($input{command} ne "--enable") and ($input{command} ne "-e")) {
	print "csf and lfd have been disabled, use 'csf -e' to enable\n";
	exit;
}

unless (-e $config{IPTABLES}) {&error(__LINE__,"$config{IPTABLES} (iptables binary location) does not exist!")}

sysopen (CSFLOCKFILE, "/etc/csf/csf.lock", O_RDWR | O_CREAT) or die "Error: Unable to open csf lock file";
flock (CSFLOCKFILE, LOCK_EX | LOCK_NB) or die "Error: Another instance of csf is being executed";

if (($input{command} eq "--status") or ($input{command} eq "-l")) {&dostatus}
elsif (($input{command} eq "--version") or ($input{command} eq "-v")) {&doversion}
elsif (($input{command} eq "--stop") or ($input{command} eq "-f")) {&dostop}
elsif (($input{command} eq "--start") or ($input{command} eq "-s")) {&dostop; &dostart}
elsif (($input{command} eq "--restart") or ($input{command} eq "-r")) {&dostop; &dostart}
elsif (($input{command} eq "--add") or ($input{command} eq "-a")) {&doadd}
elsif (($input{command} eq "--deny") or ($input{command} eq "-d")) {&dodeny}
elsif (($input{command} eq "--update") or ($input{command} eq "-u")) {&doupdate}
elsif (($input{command} eq "--disable") or ($input{command} eq "-x")) {&dodisable}
elsif (($input{command} eq "--enable") or ($input{command} eq "-e")) {&doenable}
elsif (($input{command} eq "--check") or ($input{command} eq "-c")) {&docheck}
else {&dohelp}

if ($config{TESTING}) {print "csf: TESTING is enabled - don't forget to disable it in the configuration\n"}
if ($config{AUTO_UPDATES}) {&autoupdates} elsif (-e "/etc/cron.d/csf_update") {unlink "/etc/cron.d/csf_update"}

close (CSFLOCKFILE);

exit;

# end main
###############################################################################
# start load_config
sub load_config {
	my %configsetting;
	open (IN, "</etc/csf/csf.conf") or &error(__LINE__,"Could not open /etc/csf/csf.conf: $!");
	flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.conf:$!");
	my @config = <IN>;
	close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.conf: $!");
	chomp @config;

	foreach my $line (@config) {
		if ($line =~ /^\#/) {next}
		if ($line !~ /=/) {next}
		my ($name,$value) = split (/=/,$line);
		$name =~ s/\s//g;
		if ($value =~ /\"(.*)\"/) {
			$value = $1;
		} else {
			&error(__LINE__,"Invalid configuration line");
		}
		if ($configsetting{$name}) {&error(__LINE__,"Setting $name is repeated in /etc/csf/csf.conf - you must remove the duplicates and then restart csf and lfd.")}
		$config{$name} = $value;
		$configsetting{$name} = 1;
	}

	$verbose = "";
	if ($config{VERBOSE}) {$verbose = "-v"}
	if (-e "/var/cpanel/smtpgidonlytweak" and !$config{GENERIC}) {
		&error(__LINE__,"The option \"WHM > Security Center > SMTP Tweak\" is incompatible with this firewall. The option must be disabled in WHM and the SMTP_BLOCK alternative in csf used instead");
	}
	if (-e "/proc/vz/veinfo" and $config{SMTP_BLOCK}) {
		print "Cannot use SMTP_BLOCK on a Virtuozzo VPS as the MONOLITHIC kernel does not support ipt_owner\n";
		$config{SMTP_BLOCK} = 0;
	}
}
# end load_config
###############################################################################
# start process_input
sub process_input {
	$input{command} = lc $ARGV[0];
	for (my $x = 1;$x < @ARGV ;$x++) {
		$input{argument} .= $ARGV[$x] . " ";
	}
	$input{argument} =~ s/\s$//;;
}
# end process_input
###############################################################################
# start dostatus
sub dostatus {
	&syscommand(__LINE__,"$config{IPTABLES} -v -L -n --line-numbers");
}
# end dostatus
###############################################################################
# start doversion
sub doversion {
	my $generic = "";
	if ($config{GENERIC}) {$generic = " (generic)"}
	print "csf: v$version$generic\n";
}
# end doversion
###############################################################################
# start dostop
sub dostop {
	&syscommand(__LINE__,"$config{IPTABLES} $verbose --policy INPUT ACCEPT");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose --policy OUTPUT ACCEPT");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose --policy FORWARD ACCEPT");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose --flush");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose --delete-chain");
	unless ($config{GENERIC}) {
		if ($verbose) {print "Restarting bandmin acctboth chains for cPanel\n"}
		&syscommand(__LINE__,"/usr/local/bandmin/bandminstart");
	}
	if ($config{TESTING}) {&crontab("remove")}
}
# end dostop
###############################################################################
# start dostart
sub dostart {
	if ($config{TESTING}) {&crontab("add")} else {&crontab("remove")}

	&getethdev;

	unless ($config{MONOLITHIC_KERNEL}) {
		unless (-e $config{MODPROBE}) {
			print "$config{MODPROBE} (modprobe binary location) does not exist, so this firewall cannot function unless you enable MONOLITHIC_KERNEL in csf.conf\n";
			&error(__LINE__,"aborted");
		}

		my @modules = ("ip_tables","ipt_state","ipt_multiport","iptable_filter","ipt_limit","ipt_LOG","ipt_REJECT","ipt_conntrack","ip_conntrack","ip_conntrack_ftp","iptable_mangle");

		unless (&loadmodule("xt_state")) {
			@modules = ("ip_tables","xt_state","xt_multiport","iptable_filter","xt_limit","ipt_LOG","ipt_REJECT","ip_conntrack_ftp","iptable_mangle","xt_conntrack");
		}

		if ($config{SMTP_BLOCK}) {
			push @modules,"ipt_owner";
		}

		foreach my $module (@modules) {
			if (&loadmodule($module)) {
				system ("$config{MODPROBE} $module");
				print "iptables LKM $module missing so this firewall cannot function unless you enable MONOLITHIC_KERNEL in csf.conf\n";
				&error(__LINE__,"aborted");
			}
		}
	}

	if (-e "/etc/csf/csfpre.sh") {
		print "Running /etc/csf/csfpre.sh";
		system("/bin/sh /etc/csf/csfpre.sh");
	}

	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT  -i lo -j ACCEPT");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o lo -j ACCEPT");

	$config{ETH_DEVICE_SKIP} =~ s/\s//g;
	if ($config{ETH_DEVICE_SKIP} ne "") {
		foreach my $device (split(/\,/,$config{ETH_DEVICE_SKIP})) {
			if ($ifaces{$device}) {
				&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT  -i $device -j ACCEPT");
				&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $device -j ACCEPT");
			} else {
				&error(__LINE__,"Ethernet device [$device] not listed in ifconfig");
			}
		}
	}

	if ($config{LF_DSHIELD}) {&syscommand(__LINE__,"$config{IPTABLES} $verbose -N DSHIELD")}
	if ($config{LF_SPAMHAUS}) {&syscommand(__LINE__,"$config{IPTABLES} $verbose -N SPAMHAUS")}
	if (($config{LF_SPAMHAUS} or $config{LF_DSHIELD}) and ($config{DROP_IP_LOGGING})) {&syscommand(__LINE__,"$config{IPTABLES} $verbose -N BLOCKDROP")}
	if ($config{GLOBAL_ALLOW}) {&syscommand(__LINE__,"$config{IPTABLES} $verbose -N GALLOW")}
	if ($config{GLOBAL_DENY}) {&syscommand(__LINE__,"$config{IPTABLES} $verbose -N GDENY")}
	if ($config{DYNDNS}) {&syscommand(__LINE__,"$config{IPTABLES} $verbose -N ALLOWDYN")}
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -N LOGDROPIN");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -N LOGDROPOUT");

	if ($config{DROP_LOGGING}) {
		my $dports;
		if ($config{DROP_ONLYRES}) {$dports = "--dport 0:1023"}
		$config{DROP_NOLOG} =~ s/\s//g;
		if ($config{DROP_NOLOG} ne "") {
			foreach my $port (split(/\,/,$config{DROP_NOLOG})) {
				if ($port eq "") {next}
				if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid DROP_NOLOG port [$port]")}
				&syscommand(__LINE__,"$config{IPTABLES} $verbose -A LOGDROPIN -p tcp --dport $port -j $config{DROP}");
				&syscommand(__LINE__,"$config{IPTABLES} $verbose -A LOGDROPIN -p udp --dport $port -j $config{DROP}");
			}
		}
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A LOGDROPIN -p tcp $dports -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *TCP_IN Blocked* '");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A LOGDROPOUT -p tcp $dports -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *TCP_OUT Blocked* '");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A LOGDROPIN -p udp $dports -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *UDP_IN Blocked* '");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A LOGDROPOUT -p udp $dports -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *UDP_OUT Blocked* '");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A LOGDROPIN -p icmp -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *ICMP_IN Blocked* '");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A LOGDROPOUT -p icmp -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *ICMP_OUT Blocked* '");
		if (($config{LF_SPAMHAUS} or $config{LF_DSHIELD}) and ($config{DROP_IP_LOGGING})) {&syscommand(__LINE__,"$config{IPTABLES} $verbose -A BLOCKDROP -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *BLOCK_LIST* '");}
	}
	if (($config{LF_SPAMHAUS} or $config{LF_DSHIELD}) and ($config{DROP_IP_LOGGING})) {&syscommand(__LINE__,"$config{IPTABLES} $verbose -A BLOCKDROP -j $config{DROP}");}
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A LOGDROPIN -j $config{DROP}");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A LOGDROPOUT -j $config{DROP}");

	&dopacketfilters;
	&doportfilters;

	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -j LOGDROPIN");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -j LOGDROPOUT");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose --policy INPUT   DROP",1);
	&syscommand(__LINE__,"$config{IPTABLES} $verbose --policy OUTPUT  DROP",1);
	&syscommand(__LINE__,"$config{IPTABLES} $verbose --policy FORWARD DROP",1);

	if (-e "/etc/csf/csfpost.sh") {
		print "Running /etc/csf/csfpost.sh";
		system("/bin/sh /etc/csf/csfpost.sh");
	}
}
# end dostart
###############################################################################
# start doadd
sub doadd {
	my ($ip,$comment) = split (/\s/,$input{argument},2);

	unless (&checkip($ip)) {
		print "[$ip] is not a valid IP/CIDR\n";
		return;
	}

	&getethdev;

	if ($ips{$ip}) {
		print "add failed: $ip is one of this servers IPs!\n";
		return;
	}

	open (IN, "</etc/csf/csf.deny") or &error(__LINE__,"Could not open /etc/csf/csf.deny: $!");
	flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.deny: $!");
	my @deny = <IN>;
	close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.deny: $!");
	chomp @deny;

	if (grep {$_ =~ /^$ip\b/} @deny) {
		sysopen (DENY, "/etc/csf/csf.deny", O_RDWR | O_CREAT) or &error(__LINE__,"Could not open /etc/csf/csf.deny: $!");
		flock (DENY, LOCK_EX) or &error(__LINE__,"Could not lock /etc/csf/csf.deny: $!");
		my @deny = <DENY>;
		chomp @deny;
		seek (DENY, 0, 0);
		truncate (DENY, 0);
		foreach my $line (@deny) {
			if ($line =~ /^$ip\b/) {next}
			print DENY $line."\n";
		}
		close (DENY) or &error(__LINE__,"Could not close /etc/csf/csf.deny: $!");
		my $dropin = $config{DROP};
		my $dropout = $config{DROP};
		if ($config{DROP_IP_LOGGING}) {$dropin = "LOGDROPIN"}
		if ($config{DROP_IP_LOGGING}) {$dropout = "LOGDROPOUT"}
		print "Removing $ip from csf.deny and iptables DROP...\n";
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -D INPUT -i $config{ETH_DEVICE} -s $ip -j $dropin");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -D OUTPUT -o $config{ETH_DEVICE} -d $ip -j $dropout");
	}

	sysopen (ALLOW, "/etc/csf/csf.allow", O_RDWR | O_CREAT) or &error(__LINE__,"Could not open /etc/csf/csf.allow: $!");
	flock (ALLOW, LOCK_EX) or &error(__LINE__,"Could not lock /etc/csf/csf.allow: $!");
	my @allow = <ALLOW>;
	chomp @allow;
	unless (grep {$_ =~ /^$ip\b/} @allow) {
		print "Adding $ip to csf.allow and iptables ACCEPT...\n";
		if ($comment eq "") {$comment = "Manually allowed"}
		print ALLOW "$ip \# $comment - ".localtime(time)."\n";
		&linefilter($ip, "allow");
	} else {
		print "add failed: $ip is in already in the allow file /etc/csf/csf.allow\n";
	}
	close (ALLOW) or &error(__LINE__,"Could not close /etc/csf/csf.allow: $!");
}
# end doadd
###############################################################################
# start dodeny
sub dodeny {
	my ($ip,$comment) = split (/\s/,$input{argument},2);

	if (!&checkip($ip) and !(($ip =~ /:/) and ($ip =~ /=/))) {
		print "[$ip] is not a valid IP/CIDR\n";
		return;
	}

	&getethdev;

	if ($ips{$ip}) {
		print "add failed: $ip is one of this servers IPs!\n";
		return;
	}

	open (IN, "</etc/csf/csf.allow") or &error(__LINE__,"Could not open /etc/csf/csf.allow: $!");
	flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.allow: $!");
	my @allow = <IN>;
	close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.allow: $!");
	chomp @allow;

	if (grep {$_ =~ /^$ip\b/} @allow) {
		print "deny failed: $ip is in the allow file /etc/csf/csf.allow\n";
		return;
	}

	sysopen (DENY, "/etc/csf/csf.deny", O_RDWR | O_CREAT) or &error(__LINE__,"Could not open /etc/csf/csf.deny: $!");
	flock (DENY, LOCK_EX) or &error(__LINE__,"Could not lock /etc/csf/csf.deny: $!");
	my @deny = <DENY>;
	chomp @deny;
	unless (grep {$_ =~ /^$ip\b/} @deny) {
		my $ipcount;
		my @denyips;
		foreach my $line (@deny) {
			if ($line =~ /^(\#|\n)/) {next}
			my ($ipd,$commentd) = split (/\s/,$line,2);
			$ipcount++;
			push @denyips,$line;
		}
		if (($config{DENY_IP_LIMIT} > 0) and ($ipcount >= $config{DENY_IP_LIMIT})) {
			seek (DENY, 0, 0);
			truncate (DENY, 0);
			foreach my $line (@deny) {
				my $hit = 0;
				for (my $x = 0; $x < ($ipcount - $config{DENY_IP_LIMIT})+1;$x++) {
					if ($line eq $denyips[$x]) {$hit = 1;}
				}
				if ($hit) {next}
				print DENY $line."\n";
			}
			print "csf: DENY_IP_LIMIT ($config{DENY_IP_LIMIT}), the following IP's were removed from /etc/csf/csf.deny:\n";
			for (my $x = 0; $x < ($ipcount - $config{DENY_IP_LIMIT})+1;$x++) {
				print "$denyips[$x]\n";
			}

		}

		if ($comment eq "") {$comment = "Manually denied"}
		print DENY "$ip \# $comment - ".localtime(time)."\n";

		print "Adding $ip to csf.deny and iptables DROP...\n";
		&linefilter($ip, "deny");
	} else {
		print "deny failed: $ip is in already in the deny file /etc/csf/csf.deny\n";
	}
	close (DENY) or &error(__LINE__,"Could not close /etc/csf/csf.deny: $!");
}
# end dodeny
###############################################################################
# start help
sub dohelp {
	my $generic = "";
	if ($config{GENERIC}) {$generic = " (generic)"}
	print <<END;
ConfigServer Security & Firewall (http://www.configserver.com/cp/csf/)
csf: v$version$generic
(c)2006, Way to the Web Limited (http://www.waytotheweb.com)

Usage: /usr/sbin/csf [option] [value]

Option              Meaning
-h, --help          Show this message
-l, --status        List/Show iptables configuration
-s, --start         Start firewall rules
-f, --stop          Flush/Stop firewall rules
-r, --restart       Restart firewall rules
-a, --add [ip]      Add an IP address to be whitelisted to /etc/csf.allow
-d, --deny [ip]     Add an IP address to be blocked to /etc/csf.deny
-c, --check         Checks for updates to csf+lfd but does not perform an upgrade
-u, --update        Checks for updates to csf+lfd and performs an upgrade if available
-x, --disable       Disable csf and lfd
-e, --enable        Enable csf and lfd if previously disabled
-v, --version       Show csf version
END

}
# end help
###############################################################################
# start dopacketfilters
sub dopacketfilters {
	if ($config{PACKET_FILTER}) {
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -N INVDROP");

		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -m state --state INVALID -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp --tcp-flags ALL NONE -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp --tcp-flags ALL ALL -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp --tcp-flags SYN,FIN SYN,FIN -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp --tcp-flags SYN,RST SYN,RST -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp --tcp-flags FIN,RST FIN,RST -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp --tcp-flags ACK,FIN FIN -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp --tcp-flags ACK,PSH PSH -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp --tcp-flags ACK,URG URG -j INVDROP");
		
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -m state --state INVALID -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp --tcp-flags ALL NONE -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp --tcp-flags ALL ALL -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp --tcp-flags SYN,FIN SYN,FIN -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp --tcp-flags SYN,RST SYN,RST -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp --tcp-flags FIN,RST FIN,RST -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp --tcp-flags ACK,FIN FIN -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp --tcp-flags ACK,PSH PSH -j INVDROP");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp --tcp-flags ACK,URG URG -j INVDROP");

		if ($config{DROP_PF_LOGGING}) {
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INVDROP -m state --state INVALID -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *INVALID* '");
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INVDROP -p tcp --tcp-flags ALL NONE -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *INV_AN* '");
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INVDROP -p tcp --tcp-flags ALL ALL -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *INV_AA* '");
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INVDROP -p tcp --tcp-flags SYN,FIN SYN,FIN -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *INV_SFSF* '");
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INVDROP -p tcp --tcp-flags SYN,RST SYN,RST -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *INV_SRSR* '");
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INVDROP -p tcp --tcp-flags FIN,RST FIN,RST -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *INV_FRFR* '");
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INVDROP -p tcp --tcp-flags ACK,FIN FIN -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *INV_AFF* '");
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INVDROP -p tcp --tcp-flags ACK,PSH PSH -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *INV_APP* '");
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INVDROP -p tcp --tcp-flags ACK,URG URG -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *INV_AUU* '");
		}

		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INVDROP -j $config{DROP}");
	}
}
# end dopacketfilters
###############################################################################
# start doportfilters
sub doportfilters {
	open (IN, "</etc/csf/csf.sips") or &error(__LINE__,"Could not open /etc/csf/csf.sips: $!");
	flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.sips: $!");
	my @sips = <IN>;
	close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.sips: $!");
	chomp @sips;
	my $dropin = $config{DROP};
	my $dropout = $config{DROP};
	if ($config{DROP_IP_LOGGING}) {$dropin = "LOGDROPIN"}
	if ($config{DROP_IP_LOGGING}) {$dropout = "LOGDROPOUT"}
	foreach my $line (@sips) {
		my ($ip,$comment) = split (/\s/,$line,2);
		if (&checkip($ip)) {
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -d $ip -j $dropin");
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -s $ip -j $dropout");
		}
	}

	if ($config{GLOBAL_DENY}) {
		if (-e "/etc/csf/csf.gdeny") {
			open (IN, "</etc/csf/csf.gdeny") or &error(__LINE__,"Could not open /etc/csf/csf.gdeny: $!");
			flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.gdeny: $!");
			my @gdeny = <IN>;
			close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.gdeny: $!");
			chomp @gdeny;
			foreach my $line (@gdeny) {
				my ($ip,$comment) = split (/\s/,$line,2);
				&linefilter($ip, "deny","GDENY");
			}
		}
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -I INPUT 2 -i $config{ETH_DEVICE} -j GDENY");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -I OUTPUT 2 -o $config{ETH_DEVICE} -j GDENY");
	}

	open (IN, "</etc/csf/csf.deny") or &error(__LINE__,"Could not open /etc/csf/csf.deny: $!");
	flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.deny: $!");
	my @deny = <IN>;
	close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.deny: $!");
	chomp @deny;
	foreach my $line (@deny) {
		my ($ip,$comment) = split (/\s/,$line,2);
		&linefilter($ip, "deny");
	}

	if ($config{GLOBAL_ALLOW}) {
		if (-e "/etc/csf/csf.gallow") {
			open (IN, "</etc/csf/csf.gallow") or &error(__LINE__,"Could not open /etc/csf/csf.gallow: $!");
			flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.gallow: $!");
			my @gallow = <IN>;
			close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.gallow: $!");
			chomp @gallow;
			foreach my $line (@gallow) {
				my ($ip,$comment) = split (/\s/,$line,2);
				&linefilter($ip, "allow","GALLOW");
			}
		}
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -I INPUT 2 -i $config{ETH_DEVICE} -j GALLOW");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -I OUTPUT 2 -o $config{ETH_DEVICE} -j GALLOW");
	}

	if ($config{DYNDNS}) {
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -I INPUT 2 -i $config{ETH_DEVICE} -j ALLOWDYN");
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -I OUTPUT 2 -o $config{ETH_DEVICE} -j ALLOWDYN");
	}

	open (IN, "</etc/csf/csf.allow") or &error(__LINE__,"Could not open /etc/csf/csf.allow: $!");
	flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.allow: $!");
	my @allow = <IN>;
	close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.allow: $!");
	chomp @allow;
	foreach my $line (@allow) {
		my ($ip,$comment) = split (/\s/,$line,2);
		&linefilter($ip, "allow");
	}

	if ($config{LF_DSHIELD}) {
		if (-e "/etc/csf/csf.dshield") {
			my $drop = $config{DROP};
			if ($config{DROP_IP_LOGGING}) {$drop = "BLOCKDROP"}
			open (IN, "</etc/csf/csf.dshield") or &error(__LINE__,"Could not open /etc/csf/csf.dshield: $!");
			flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.dshield: $!");
			my @dshield = <IN>;
			close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.dshield: $!");
			chomp @dshield;
			foreach my $line (@dshield) {
				my ($ip,$comment) = split (/\s/,$line,2);
				if (&checkip($ip)) {
					&syscommand(__LINE__,"$config{IPTABLES} $verbose -I DSHIELD -s $ip -j $drop");
				}
			}
		}
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -j DSHIELD");
	}

	if ($config{LF_SPAMHAUS}) {
		if (-e "/etc/csf/csf.spamhaus") {
			my $drop = $config{DROP};
			if ($config{DROP_IP_LOGGING}) {$drop = "BLOCKDROP"}
			open (IN, "</etc/csf/csf.spamhaus") or &error(__LINE__,"Could not open /etc/csf/csf.spamhaus: $!");
			flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.dshield: $!");
			my @spamhaus = <IN>;
			close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.spamhaus: $!");
			chomp @spamhaus;
			foreach my $line (@spamhaus) {
				my ($ip,$comment) = split (/\s/,$line,2);
				if (&checkip($ip)) {
					&syscommand(__LINE__,"$config{IPTABLES} $verbose -I SPAMHAUS -s $ip -j $drop");
				}
			}
		}
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -j SPAMHAUS");
	}

	if ($config{SMTP_BLOCK}) {
		my $mailgid = (getgrnam("mail"))[2];
		my $cpaneluid = ( getpwnam("cpanel") )[2];
		my $mailmangid;
		my $hasmailman = 0;
		if ($mailmangid = (getgrnam("mailman"))[2]) {$hasmailman = 1}
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -I OUTPUT -p tcp --dport 25 -j $config{DROP}",1);
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -I OUTPUT -p tcp --dport 25 -m owner --uid-owner 0 -j ACCEPT",1);
		if ($hasmailman) {&syscommand(__LINE__,"$config{IPTABLES} $verbose -I OUTPUT -p tcp --dport 25 -m owner --gid-owner $mailmangid -j ACCEPT",1)}
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -I OUTPUT -p tcp --dport 25 -m owner --gid-owner $mailgid -j ACCEPT",1);
		if ($config{SMTP_ALLOWLOCAL}) {&syscommand(__LINE__,"$config{IPTABLES} $verbose -I OUTPUT -p tcp -d 127.0.0.1 --dport 25 -j ACCEPT",1)}
	    &syscommand(__LINE__,"$config{IPTABLES} $verbose -I OUTPUT -p tcp -d 127.0.0.1 --dport 25 -m owner --uid-owner $cpaneluid -j ACCEPT",1);
	}

	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -m state --state ESTABLISHED,RELATED -j ACCEPT");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -m state --state ESTABLISHED,RELATED -j ACCEPT");

	$config{TCP_IN} =~ s/\s//g;
	if ($config{TCP_IN} ne "") {
		foreach my $port (split(/\,/,$config{TCP_IN})) {
			if ($port eq "") {next}
			if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid TCP_IN port [$port]")}
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp -m state --state NEW --dport $port -j ACCEPT");
		}
	}

	$config{TCP_OUT} =~ s/\s//g;
	if ($config{TCP_OUT} ne "") {
		foreach my $port (split(/\,/,$config{TCP_OUT})) {
			if ($port eq "") {next}
			if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid TCP_OUT port [$port]")}
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp -m state --state NEW --dport $port -j ACCEPT");
		}
	}

	$config{UDP_IN} =~ s/\s//g;
	if ($config{UDP_IN} ne "") {
		foreach my $port (split(/\,/,$config{UDP_IN})) {
			if ($port eq "") {next}
			if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid UDP_IN port [$port]")}
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p udp -m state --state NEW --dport $port -j ACCEPT");
		}
	}

	$config{UDP_OUT} =~ s/\s//g;
	if ($config{UDP_OUT} ne "") {
		foreach my $port (split(/\,/,$config{UDP_OUT})) {
			if ($port eq "") {next}
			if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid UDP_OUT port [$port]")}
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p udp -m state --state NEW --dport $port -j ACCEPT");
		}
	}

	if ($config{ICMP_IN}) {
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -m state --state NEW -p icmp --icmp-type ping -j ACCEPT");
	}

	if ($config{ICMP_OUT}) {
		&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -m state --state NEW -p icmp --icmp-type ping -j ACCEPT");
	}

	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp --sport 53 --dport 53 -j ACCEPT");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p udp --sport 53 --dport 53 -j ACCEPT");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp --sport 53 --dport 53 -j ACCEPT");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p udp --sport 53 --dport 53 -j ACCEPT");

	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp --sport 1024:65535 --dport 53 -j ACCEPT");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p udp --sport 1024:65535 --dport 53 -j ACCEPT");

	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp --sport 53 --dport 1024:65535 -j ACCEPT");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p udp --sport 53 --dport 1024:65535 -j ACCEPT");
	
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp --sport 1024:65535 --dport 53 -j ACCEPT");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p udp --sport 1024:65535 --dport 53 -j ACCEPT");
	
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp --sport 53 --dport 1024:65535 -j ACCEPT");
	&syscommand(__LINE__,"$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p udp --sport 53 --dport 1024:65535 -j ACCEPT");
}
# end doportfilters
###############################################################################
# start dodisable
sub dodisable {
	open (OUT, ">/etc/csf/csf.disable");
	close OUT;
	unless ($config{GENERIC}) {
		system("replace 'lfd:1' 'lfd:0' -- /etc/chkserv.d/chkservd.conf");
		system("service chkservd restart");
	}
	system("/etc/init.d/lfd stop");
	&dostop;

	print "csf and lfd have been disabled\n";
}
# end dodisable
###############################################################################
# start doenable
sub doenable {
	unless (-e "/etc/csf/csf.disable") {
		print "csf and lfd are not disabled!\n";
		exit;
	}
	unlink ("/etc/csf/csf.disable");
	&dostart;
	system("/etc/init.d/lfd start");
	unless ($config{GENERIC}) {
		system("replace 'lfd:0' 'lfd:1' -- /etc/chkserv.d/chkservd.conf");
		system ("service chkservd restart");
	}

	print "csf and lfd have been enabled\n";
}
# end doenable
###############################################################################
# start checkip
sub checkip {
	my $line = shift;
	my ($ip,$cidr) = split(/\//,$line);
	my (@octets) = $ip =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
	unless (@octets == 4) {return 0}
	foreach (@octets) {
		unless ($_ >= 0 && $_ <= 255) {return 0}
	}
	if ($cidr) {
		unless ($cidr >= 1 && $cidr <= 32) {return 0}
	}
	return 1;
}
# end checkip
###############################################################################
# start crontab
sub crontab {
	my $act = shift;
	sysopen (CRONTAB, "/etc/crontab", O_RDWR | O_CREAT) or &error(__LINE__,"Could not open /etc/crontab: $!");
	flock (CRONTAB, LOCK_EX) or &error(__LINE__,"Could not lock /etc/crontab: $!");
	my @crontab = <CRONTAB>;
	chomp @crontab;
	my $hit = 0;
	my @newcrontab;
	foreach my $line (@crontab) {
		if ($line =~ /csf.pl -f/) {
			$hit = 1;
			if ($act eq "add") {
				push @newcrontab, $line;
			}
		} else {
			push @newcrontab, $line;
		}
	}
	if (($act eq "add") and !($hit)) {
		push @newcrontab, "*/$config{TESTING_INTERVAL} * * * * root perl /etc/csf/csf.pl -f > /dev/null 2>&1";
	}

	if (($act eq "remove") and !($hit)) {
		# don't do anything
	} else {
		seek (CRONTAB, 0, 0);
		truncate (CRONTAB, 0);
		foreach my $line (@newcrontab) {
			print CRONTAB $line."\n";
		}
	}
	close (CRONTAB) or &error(__LINE__,"Could not close /etc/crontab: $!");
}
# end crontab
###############################################################################
# start error
sub error {
	my $line = shift;
	my $error = shift;
	system ("iptables -v --policy INPUT ACCEPT");
	system ("iptables -v --policy OUTPUT ACCEPT");
	system ("iptables -v --policy FORWARD ACCEPT");
	system ("iptables -v --flush");
	system ("iptables -v --delete-chain");
	print "Error: $error, at line $line\n";
	exit;
}
# end error
###############################################################################
# start version
sub version {
	open (IN, "</etc/csf/version.txt") or die "Unable to open version.txt: $!";
	my $myv = <IN>;
	close (IN);
	chomp $myv;
	return $myv;
}
# end version
###############################################################################
# start getethdev
sub getethdev {
	unless (-e $config{IFCONFIG}) {&error(__LINE__,"$config{IFCONFIG} (ifconfig binary location) -v does not exist!")}
	my @ifconfig = `$config{IFCONFIG}`;
	chomp @ifconfig;
	my $iface;

	($config{ETH_DEVICE},undef) = split (/:/,$config{ETH_DEVICE},2);

	foreach my $line (@ifconfig) {
		if ($line =~ /^(\w+)/ ) {
			$iface = $1;
			$ifaces{$iface} = 1;
		}
		if ($line =~ /inet \w*:(\d+\.\d+\.\d+\.\d+)/) {
			my $ip = $1;
			$ips{$ip} = 1;
		}
	}
	if ($config{ETH_DEVICE} eq "") {
		$config{ETH_DEVICE} = "! lo";
		return;
	}

	if ($config{ETH_DEVICE} =~ /\+$/) {return}

	unless ($ifaces{$config{ETH_DEVICE}}) {&error(__LINE__,"Main ethernet device [$config{ETH_DEVICE}] not listed in ifconfig")}
}
# end getethdev
###############################################################################
# start linefilter
sub linefilter {
	my $line = shift;
	my $ad = shift;
	my $chain = shift;
	my $pktin = "ACCEPT";
	my $pktout = "ACCEPT";
	if ($ad eq "deny") {
		$pktin = $config{DROP};
		$pktout = $config{DROP};
		if ($config{DROP_IP_LOGGING}) {$pktin = "LOGDROPIN"}
		if ($config{DROP_IP_LOGGING}) {$pktout = "LOGDROPOUT"}
	}

	$line =~ s/\n|\r//g;
	if ($line =~ /^\#/) {return}
	if ($line eq "") {return}

	if (&checkip($line)) {
		if ($chain) {
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A $chain -i $config{ETH_DEVICE} -s $line -j $pktin");
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -A $chain -o $config{ETH_DEVICE} -d $line -j $pktout");
		} else {
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -I INPUT 2 -i $config{ETH_DEVICE} -s $line -j $pktin");
			&syscommand(__LINE__,"$config{IPTABLES} $verbose -I OUTPUT 2 -o $config{ETH_DEVICE} -d $line -j $pktout");
		}
	}
	elsif ($line =~ /:/) {
		my $sip;
		my $dip;
		my $sport;
		my $dport;
		my $protocol = "-p tcp";
		my $inout;
		my $from = 0;
		my $uid;
		my $gid;

		my @ll = split(/:/,$line);
		if ($ll[0] eq "tcp") {
			$protocol = "-p tcp";
			$from = 1;
		}
		elsif ($ll[0] eq "udp") {
			$protocol = "-p udp";
			$from = 1;
		}
		for (my $x = $from;$x < 2;$x++) {
			if (($ll[$x] eq "out")) {
				$inout = "out";
				$from = $x + 1;
				last;
			}
			elsif (($ll[$x] eq "in")) {
				$inout = "in";
				$from = $x + 1;
				last;
			}
		}
		for (my $x = $from;$x < 3;$x++) {
			if (($ll[$x] =~ /d=(.*)/)) {
				$dport = "--dport $1";
				$dport =~ s/_/:/g;
				$from = $x + 1;
				last;
			}
			elsif (($ll[$x] =~ /s=(.*)/)) {
				$sport = "--sport $1";
				$sport =~ s/_/:/g;
				$from = $x + 1;
				last;
			}
		}
		for (my $x = $from;$x < 4;$x++) {
			if (($ll[$x] =~ /d=(.*)/)) {
				my $ip = $1;
				if (&checkip($ip)) {
					$dip = "-d $1";
				}
				last;
			}
			elsif (($ll[$x] =~ /s=(.*)/)) {
				my $ip = $1;
				if (&checkip($ip)) {
					$sip = "-s $1";
				}
				last;
			}
		}
		for (my $x = $from;$x < 5;$x++) {
			if (($ll[$x] =~ /u=(.*)/)) {
				$uid = "--uid-owner $1";
				last;
			}
			elsif (($ll[$x] =~ /g=(.*)/)) {
				$gid = "--gid-owner $1";
				last;
			}
		}

		if ($uid or $gid) {
			if (-e "/proc/vz/veinfo") {
				print "Cannot use UID or GID rules on a Virtuozzo VPS as the MONOLITHIC kernel does not support ipt_owner\n";
			} else {
				unless ($config{MONOLITHIC_KERNEL}) {
					if (&loadmodule("ipt_owner")) {
						print "iptables LKM ipt_owner missing so this firewall cannot function unless you enable MONOLITHIC_KERNEL in csf.conf\n";
						&error(__LINE__,"aborted");
					}
				}
				if ($chain) {
					&syscommand(__LINE__,"$config{IPTABLES} $verbose -A $chain -o $config{ETH_DEVICE} $protocol $dport -m owner $uid $gid -j $pktout");
				} else {
					&syscommand(__LINE__,"$config{IPTABLES} $verbose -I OUTPUT 2 -o $config{ETH_DEVICE} $protocol $dport -m owner $uid $gid -j $pktout");
				}
			}
		}
		elsif (($sip or $dip) and ($dport or $sport)) {
			if (($inout eq "") or ($inout eq "in")) {
				if ($chain) {
					&syscommand(__LINE__,"$config{IPTABLES} $verbose -A $chain -i $config{ETH_DEVICE} $protocol $dip $sip $dport $sport -j $pktin");
				} else {
					&syscommand(__LINE__,"$config{IPTABLES} $verbose -I INPUT 2 -i $config{ETH_DEVICE} $protocol $dip $sip $dport $sport -j $pktin");
				}
			}
			if ($inout eq "out") {
				if ($chain) {
					&syscommand(__LINE__,"$config{IPTABLES} $verbose -A $chain -o $config{ETH_DEVICE} $protocol $dip $sip $dport $sport -j $pktout");
				} else {
					&syscommand(__LINE__,"$config{IPTABLES} $verbose -I OUTPUT 2 -o $config{ETH_DEVICE} $protocol $dip $sip $dport $sport -j $pktout");
				}
			}
		}

	}
}
# end linefilter
###############################################################################
# start autoupdates
sub autoupdates {
	if (-e "/etc/cron.d/csf_update") {return}

	my $hour = int (rand(24));
	my $minutes = int (rand(60));

	open (OUT,">/etc/cron.d/csf_update") or &error(__LINE__,"Could not create /etc/cron.d/csf_update: $!");
	flock (OUT, LOCK_EX) or &error(__LINE__,"Could not lock /etc/csf/csf.allow: $!");
	print OUT <<END;
MAILTO=
SHELL=/bin/sh
$minutes $hour * * * root perl /etc/csf/csf.pl -u
END
	close (OUT);
}
# end autoupdates
###############################################################################
# start doupdate
sub doupdate {
	use LWP::UserAgent;
	my $ua = LWP::UserAgent->new;
	my $req = HTTP::Request->new(GET => "http://www.configserver.com/free/csf/version.txt");
	my $res;
	eval {
		local $SIG{__DIE__} = undef;
		local $SIG{'ALRM'} = sub {die};
		alarm(10);
		$res = $ua->request($req);
		alarm(0);
	};
	alarm(0);
	unless ( $res->is_success) {
		print "Unable to connect to configserver.com at this time: ".$res->message."\n";
		exit;
	}
	my $actv = $res->content;
	my $up = 0;

	if (($actv ne "") and ($actv =~ /^[\d\.]*$/)) {
		if ($actv > $version) {
			$| = 1;

			if (-e "/usr/src/csf.tgz") {unlink ("/usr/src/csf.tgz") or die $!}
			print "Retrieving new csf package...\n";
			use LWP::UserAgent;
			my $ua = LWP::UserAgent->new;
			my $req = HTTP::Request->new(GET => "http://www.configserver.com/free/csf.tgz");
			my $res;
			eval {
				local $SIG{__DIE__} = undef;
				local $SIG{'ALRM'} = sub {die};
				alarm(300);
				$res = $ua->request($req);
				alarm(0);
			};
			alarm(0);
			unless ( $res->is_success) {
				print "Unable to connect to configserver.com at this time: ".$res->message."\n";
				exit;
			}
			open (OUT, ">/usr/src/csf.tgz") or die $!;
			binmode (OUT);
			print OUT $res->content;
			close (OUT);
			if (! -z "/usr/src/csf/csf.tgz") {
				print "\nUnpacking new csf package...\n";
				if ($config{GENERIC}) {
					system ("cd /usr/src ; tar -xzf csf.tgz ; cd csf ; sh install.generic.sh");
				} else {
					system ("cd /usr/src ; tar -xzf csf.tgz ; cd csf ; sh install.sh");
				}
				print "\nTidying up...\n";
				system ("rm -Rfv /usr/src/csf*");
				print "\nRestarting csf and lfd...\n";
				close (CSFLOCKFILE);
				system ("perl /etc/csf/csf.pl -r ; /etc/init.d/lfd restart");
				print "\n...All done.\n";
			}
		} else {
			print "csf is already at the latest version: v$version\n";
		}
	} else {
		print "Unable to verify the latest version of csf at this time\n";
	}
}
# end doupdate
###############################################################################
# start docheck
sub docheck {
	use LWP::UserAgent;
	my $ua = LWP::UserAgent->new;
	my $req = HTTP::Request->new(GET => "http://www.configserver.com/free/csf/version.txt");
	my $res;
	eval {
		local $SIG{__DIE__} = undef;
		local $SIG{'ALRM'} = sub {die};
		alarm(10);
		$res = $ua->request($req);
		alarm(0);
	};
	alarm(0);
	unless ( $res->is_success) {
		print "Unable to connect to configserver.com at this time: ".$res->message."\n";
		exit;
	}
	my $actv = $res->content;
	my $up = 0;

	if (($actv ne "") and ($actv =~ /^[\d\.]*$/)) {
		if ($actv > $version) {
			print "A newer version of csf is available - Current:v$version New:v$actv\n";
		} else {
			print "csf is already at the latest version: v$version\n";
		}
	} else {
		print "Unable to verify the latest version of csf at this time\n";
	}
}
# end docheck
###############################################################################
# start loadmodule
sub loadmodule {
	my $module = shift;

	open (MOD, "| $config{MODPROBE} $module > /dev/null 2>\&1") or return 1;
	close (MOD) or return 1;

	return 0;
}
# end loadmodule
###############################################################################
# start syscommand
sub syscommand {
	my $line = shift;
	my $command = shift;
	my $force = shift;
	my @output = `$command  2>&1`;
	print @output;
	if ($output[0] =~ /^iptables/ and ($config{TESTING} or $force)) {&error($line,"iptables command [$command] failed")}
}
# end syscommand
###############################################################################

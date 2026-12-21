#!/usr/bin/perl
###############################################################################
# Copyright 2006, Way to the Web Limited
# URL: http://www.waytotheweb.com
# Email: sales@waytotheweb.com
###############################################################################
# start main
use Fcntl qw(:DEFAULT :flock);
use strict;
use vars qw (%input %config %cpconfig $verbose $version %ips %ifaces $mainiface);

$version = &version;

&process_input;
&load_config;

unless (-e $config{IPTABLES}) {&error(__LINE__,"$config{IPTABLES} (iptables binary location) does not exist!")}

if (($input{command} eq "--status") or ($input{command} eq "-l")) {&dostatus}
elsif (($input{command} eq "--version") or ($input{command} eq "-v")) {&doversion}
elsif (($input{command} eq "--stop") or ($input{command} eq "-f")) {&dostop}
elsif (($input{command} eq "--start") or ($input{command} eq "-s")) {&dostart}
elsif (($input{command} eq "--restart") or ($input{command} eq "-r")) {&dostop; &dostart}
elsif (($input{command} eq "--add") or ($input{command} eq "-a")) {&doadd}
elsif (($input{command} eq "--deny") or ($input{command} eq "-d")) {&dodeny}
else {&dohelp}

exit;

# end main
###############################################################################
# start load_config
sub load_config {
	open (IN, "</etc/wwwacct.conf") or &error(__LINE__,"Could not open /etc/wwwacct.conf: $!");
	flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/wwwacct.conf:$!");
	my @cpconfig = <IN>;
	close (IN) or &error(__LINE__,"Could not close /etc/wwwacct.conf: $!");
	chomp @cpconfig;

	foreach my $line (@cpconfig) {
		if ($line =~ /^\#/) {next}
		my ($name,$value) = split (/\s/,$line,2);
		$cpconfig{$name} = $value;
	}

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
		$config{$name} = $value;
	}

	$verbose = "";
	if ($config{VERBOSE}) {$verbose = "-v"}
}
# end load_config
###############################################################################
# start process_input
sub process_input {
	$input{command} = lc $ARGV[0];
	$input{argument} = $ARGV[1];
}
# end process_input
###############################################################################
# start dostatus
sub dostatus {
	system ("$config{IPTABLES} -v -L -n --line-numbers");
}
# end dostatus
###############################################################################
# start doversion
sub doversion {
	print "csf: v$version\n";
}
# end doversion
###############################################################################
# start dostop
sub dostop {
	system ("$config{IPTABLES} $verbose --policy INPUT ACCEPT");
	system ("$config{IPTABLES} $verbose --policy OUTPUT ACCEPT");
	system ("$config{IPTABLES} $verbose --policy FORWARD ACCEPT");
	system ("$config{IPTABLES} $verbose --flush");
	system ("$config{IPTABLES} $verbose --delete-chain");
	if ($config{TESTING}) {&crontab("remove")}
}
# end dostop
###############################################################################
# start dostart
sub dostart {
	if ($config{TESTING}) {&crontab("add")} else {&crontab("remove")}

	&getethdev;

	unless ($config{MONOLITHIC_KERNEL}) {
		unless (-e $config{MODPROBE}) {&error(__LINE__,"$config{MODPROBE} (modprobe binary location) does not exist!")}
		unless (-e $config{UNAME}) {&error(__LINE__,"$config{UNAME} (uname binary location) does not exist!")}

		my $kernel = `$config{UNAME} -r`;
		chomp $kernel;

		foreach my $module ("ip_tables","ipt_state","ipt_multiport","ip_conntrack","ip_conntrack_ftp","ipt_LOG") {
			if ((! -e "/lib/modules/$kernel/kernel/net/ipv4/netfilter/$module.o") and
				(! -e "/lib/modules/$kernel/kernel/net/ipv4/netfilter/$module.ko")) {
				&error(__LINE__,"/lib/modules/$kernel/kernel/net/ipv4/netfilter/$module.o missing so this firewall cannot function unless have a MONOLITHIC kernel");
			}
		}
		foreach my $module ("ip_tables","ipt_state","ipt_multiport","iptable_filter","ipt_unclean","ipt_limit","ipt_LOG","ipt_REJECT","ip_conntrack","ip_conntrack_ftp","iptable_mangle","ipt_owner") {
			if ((-e "/lib/modules/$kernel/kernel/net/ipv4/netfilter/$module.o") or
				(-e "/lib/modules/$kernel/kernel/net/ipv4/netfilter/$module.ko")) {
				system ("$config{MODPROBE} $module");
			}
		}
	}

	system ("$config{IPTABLES} $verbose -A INPUT  -i lo -j ACCEPT");
	system ("$config{IPTABLES} $verbose -A OUTPUT -o lo -j ACCEPT");

	$config{ETH_DEVICE_SKIP} =~ s/\s//g;
	if ($config{ETH_DEVICE_SKIP} ne "") {
		foreach my $device (split(/\,/,$config{ETH_DEVICE_SKIP})) {
			if ($ifaces{$device}) {
				system ("$config{IPTABLES} $verbose -A INPUT  -i $device -j ACCEPT");
				system ("$config{IPTABLES} $verbose -A OUTPUT -o $device -j ACCEPT");
			} else {
				&error(__LINE__,"Ethernet device [$device] not listed in ifconfig");
			}
		}
	}

	&dopacketfilters;
	&doportfilters;

	system ("$config{IPTABLES} $verbose --policy INPUT   DROP");
	system ("$config{IPTABLES} $verbose --policy OUTPUT  DROP");
	system ("$config{IPTABLES} $verbose --policy FORWARD DROP");
}
#
###############################################################################
# start doadd
sub doadd {
	unless (&checkip($input{argument})) {
		print "[$input{argument}] is not a valid IP/CIDR";
		return;
	}

	&getethdev;

	if ($ips{$input{argument}}) {
		print "add failed: $input{argument} is one of this servers IPs!\n";
		return;
	}

	open (IN, "</etc/csf/csf.deny") or &error(__LINE__,"Could not open /etc/csf/csf.deny: $!");
	flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.deny: $!");
	my @deny = <IN>;
	close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.deny: $!");
	chomp @deny;

	if (grep {$_ =~ /^$input{argument}$/} @deny) {
		print "add failed: $input{argument} is already in the block file /etc/csf/csf.deny\n";
		return;
	}

	open (IN, "</etc/csf/csf.allow") or &error(__LINE__,"Could not open /etc/csf/csf.allow: $!");
	flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.allow: $!");
	my @allow = <IN>;
	close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.allow: $!");
	chomp @allow;

	unless (grep {$_ =~ /^$input{argument}$/} @allow) {
		sysopen (OUT, "/etc/csf/csf.allow", O_WRONLY | O_APPEND | O_CREAT) or &error(__LINE__,"Could not open /etc/csf/csf.allow: $!");
		flock (OUT, LOCK_EX) or &error(__LINE__,"Could not lock /etc/csf/csf.allow: $!");
		print OUT "$input{argument}\n";
		close (OUT) or &error(__LINE__,"Could not close /etc/csf/csf.allow: $!");

		system ("$config{IPTABLES} $verbose -I INPUT 2 -i $config{ETH_DEVICE} -s $input{argument} -j ACCEPT");
		system ("$config{IPTABLES} $verbose -I OUTPUT 2 -o $config{ETH_DEVICE} -d $input{argument} -j ACCEPT");
	} else {
		print "add failed: $input{argument} is in already in the allow file /etc/csf/csf.allow\n";
		return;
	}
}
# end doadd
###############################################################################
# start dodeny
sub dodeny {
	unless (&checkip($input{argument})) {
		print "[$input{argument}] is not a valid IP/CIDR";
		return;
	}

	&getethdev;

	if ($ips{$input{argument}}) {
		print "add failed: $input{argument} is one of this servers IPs!\n";
		return;
	}

	open (IN, "</etc/csf/csf.allow") or &error(__LINE__,"Could not open /etc/csf/csf.allow: $!");
	flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.allow: $!");
	my @allow = <IN>;
	close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.allow: $!");
	chomp @allow;

	if (grep {$_ =~ /^$input{argument}$/} @allow) {
		print "deny failed: $input{argument} is in the allow file /etc/csf/csf.allow\n";
		return;
	}

	open (IN, "</etc/csf/csf.deny") or &error(__LINE__,"Could not open /etc/csf/csf.deny: $!");
	flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.deny: $!");
	my @deny = <IN>;
	close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.deny: $!");
	chomp @deny;

	unless (grep {$_ =~ /^$input{argument}$/} @deny) {
		my $ipcount;
		my @denyips;
		foreach my $line (@deny) {
			if (&checkip($line)) {
				$ipcount++;
				push @denyips,$line;
			}
		}
		if (($config{DENY_IP_LIMIT} > 0) and ($ipcount >= $config{DENY_IP_LIMIT})) {
			sysopen (OUT, "/etc/csf/csf.deny", O_WRONLY) or &error(__LINE__,"Could not open /etc/csf/csf.deny: $!");
			flock (OUT, LOCK_EX) or &error(__LINE__,"Could not lock /etc/csf/csf.deny: $!");
			seek (OUT, 0, 0);
			truncate (OUT, 0);
			foreach my $line (@deny) {
				my $hit = 0;
				for (my $x = 0; $x < ($ipcount - $config{DENY_IP_LIMIT})+1;$x++) {
					if ($line eq $denyips[$x]) {$hit = 1;}
				}
				if ($hit) {next}
				print OUT $line."\n";
			}
			close (OUT) or &error(__LINE__,"Could not close /etc/csf/csf.deny: $!");
			print "csf: DENY_IP_LIMIT ($config{DENY_IP_LIMIT}), the following IP's were removed from /etc/csf/csf.deny:\n";
			for (my $x = 0; $x < ($ipcount - $config{DENY_IP_LIMIT})+1;$x++) {
				print "$denyips[$x]\n";
			}

		}

		sysopen (OUT, "/etc/csf/csf.deny", O_WRONLY | O_APPEND | O_CREAT) or &error(__LINE__,"Could not open /etc/csf/csf.deny: $!");
		flock (OUT, LOCK_EX) or &error(__LINE__,"Could not lock /etc/csf/csf.deny: $!");
		print OUT "$input{argument}\n";
		close (OUT) or &error(__LINE__,"Could not close /etc/csf/csf.deny: $!");

		system ("$config{IPTABLES} $verbose -I INPUT 2 -i $config{ETH_DEVICE} -s $input{argument} -j DROP");
		system ("$config{IPTABLES} $verbose -I OUTPUT 2 -o $config{ETH_DEVICE} -d $input{argument} -j DROP");
	} else {
		print "deny failed: $input{argument} is in already in the deny file /etc/csf/csf.deny\n";
		return;
	}
}
# end dodeny
###############################################################################
# start help
sub dohelp {
	print <<END;
ConfigServer Firewall (http://www.configserver.com/cp/csf/)
csf: v$version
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
-v, --version       Show csf version
END

}
# end help
###############################################################################
# start dopacketfilters
sub dopacketfilters {
	if ($config{PACKET_FILTER}) {
		system ("$config{IPTABLES} $verbose -A INPUT  -m state --state INVALID -j DROP");
		system ("$config{IPTABLES} $verbose -A OUTPUT -m state --state INVALID -j DROP");

		system ("$config{IPTABLES} $verbose -A INPUT -p tcp --tcp-flags ALL NONE -j DROP");
		system ("$config{IPTABLES} $verbose -A INPUT -p tcp --tcp-flags SYN,FIN SYN,FIN -j DROP");
		system ("$config{IPTABLES} $verbose -A INPUT -p tcp --tcp-flags SYN,RST SYN,RST -j DROP");
		system ("$config{IPTABLES} $verbose -A INPUT -p tcp --tcp-flags FIN,RST FIN,RST -j DROP");
		system ("$config{IPTABLES} $verbose -A INPUT -p tcp --tcp-flags ACK,FIN FIN -j DROP");
		system ("$config{IPTABLES} $verbose -A INPUT -p tcp --tcp-flags ACK,PSH PSH -j DROP");
		system ("$config{IPTABLES} $verbose -A INPUT -p tcp --tcp-flags ACK,URG URG -j DROP");
	}
}
# end dopacketfilters
###############################################################################
# start doportfilters
sub doportfilters {
	open (IN, "</etc/csf/csf.deny") or &error(__LINE__,"Could not open /etc/csf/csf.deny: $!");
	flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.deny: $!");
	my @deny = <IN>;
	close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.deny: $!");
	chomp @deny;
	foreach my $line (@deny) {&linefilter($line, "deny")}

	open (IN, "</etc/csf/csf.allow") or &error(__LINE__,"Could not open /etc/csf/csf.allow: $!");
	flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.allow: $!");
	my @allow = <IN>;
	close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.allow: $!");
	chomp @allow;
	foreach my $line (@allow) {&linefilter($line, "allow")}

	if ($config{SMTP_BLOCK}) {
		my $mailgid = (getgrnam("mail"))[2];
		my $mailmangid;
		my $hasmailman = 0;
		if ($mailmangid = (getgrnam("mailman"))[2]) {$hasmailman = 1}
		system ("$config{IPTABLES} $verbose -I OUTPUT -p tcp --dport 25 -j REJECT");
		system ("$config{IPTABLES} $verbose -I OUTPUT -p tcp --dport 25 -m owner --uid-owner 0 -j ACCEPT");
		if ($hasmailman) {
		  system ("$config{IPTABLES} $verbose -I OUTPUT -p tcp --dport 25 -m owner --gid-owner $mailmangid -j ACCEPT");
		}
		system ("$config{IPTABLES} $verbose -I OUTPUT -p tcp --dport 25 -m owner --gid-owner $mailgid -j ACCEPT");
	}

	$config{DROP_NOLOG} =~ s/\s//g;
	if ($config{DROP_NOLOG} ne "") {
		foreach my $port (split(/\,/,$config{DROP_NOLOG})) {
			if ($port eq "") {next}
			if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid DROP_NOLOG port [$port]")}
			system ("$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp --dport $port -j DROP");
			system ("$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p udp --dport $port -j DROP");
		}
	}

	system ("$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -m state --state ESTABLISHED,RELATED -j ACCEPT");
	system ("$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -m state --state ESTABLISHED,RELATED -j ACCEPT");

	my $resonly = " --sport 1024:65535";
	if ($config{ALLOW_RES_PORTS}) {$resonly = ""}

	$config{TCP_IN} =~ s/\s//g;
	if ($config{TCP_IN} ne "") {
		foreach my $port (split(/\,/,$config{TCP_IN})) {
			if ($port eq "") {next}
			if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid TCP_IN port [$port]")}
			system ("$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp -m state --state NEW $resonly --dport $port -j ACCEPT");
		}
	}

	$config{TCP_OUT} =~ s/\s//g;
	if ($config{TCP_OUT} ne "") {
		foreach my $port (split(/\,/,$config{TCP_OUT})) {
			if ($port eq "") {next}
			if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid TCP_OUT port [$port]")}
			system ("$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp -m state --state NEW $resonly --dport $port -j ACCEPT");
		}
	}

	$config{UDP_IN} =~ s/\s//g;
	if ($config{UDP_IN} ne "") {
		foreach my $port (split(/\,/,$config{UDP_IN})) {
			if ($port eq "") {next}
			if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid UDP_IN port [$port]")}
			system ("$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p udp -m state --state NEW $resonly --dport $port -j ACCEPT");
		}
	}

	$config{UDP_OUT} =~ s/\s//g;
	if ($config{UDP_OUT} ne "") {
		foreach my $port (split(/\,/,$config{UDP_OUT})) {
			if ($port eq "") {next}
			if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid UDP_OUT port [$port]")}
			system ("$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p udp -m state --state NEW $resonly --dport $port -j ACCEPT");
		}
	}

	if ($config{DNS_ZONE}) {
		system ("$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p tcp --sport 53 --dport 53 -m state --state NEW -j ACCEPT");
		system ("$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p tcp --sport 53 --dport 53 -m state --state NEW -j ACCEPT");
		system ("$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -p udp --sport 53 --dport 53 -m state --state NEW -j ACCEPT");
		system ("$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -p udp --sport 53 --dport 53 -m state --state NEW -j ACCEPT");
	}

	if ($config{ICMP_IN}) {
		system ("$config{IPTABLES} $verbose -A INPUT -i $config{ETH_DEVICE} -m state --state NEW -p icmp --icmp-type ping -j ACCEPT");
	}

	if ($config{ICMP_OUT}) {
		system ("$config{IPTABLES} $verbose -A OUTPUT -o $config{ETH_DEVICE} -m state --state NEW -p icmp --icmp-type ping -j ACCEPT");
	}

	if ($config{DROP_LOGGING}) {
		my $dports;
		if ($config{DROP_ONLYRES}) {$dports = "--dport 0:1023"}
		system ("$config{IPTABLES} $verbose -A INPUT -p tcp -i $config{ETH_DEVICE} $dports -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *TCP_IN Blocked* '");
		system ("$config{IPTABLES} $verbose -A OUTPUT -p tcp -o $config{ETH_DEVICE} $dports -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *TCP_OUT Blocked* '");
		system ("$config{IPTABLES} $verbose -A INPUT -p udp -i $config{ETH_DEVICE} $dports -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *UDP_IN Blocked* '");
		system ("$config{IPTABLES} $verbose -A OUTPUT -p udp -o $config{ETH_DEVICE} $dports -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *UDP_OUT Blocked* '");
	}
}
# end doportfilters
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
		return;
	}

	seek (CRONTAB, 0, 0);
	truncate (CRONTAB, 0);
	foreach my $line (@newcrontab) {
		print CRONTAB $line."\n";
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
	my @data = <IN>;
	close (IN);
	chomp @data;
	return $data[0];
}
# end version
###############################################################################
# start getethdev
sub getethdev {
	unless (-e $config{IFCONFIG}) {&error(__LINE__,"$config{IFCONFIG} (ifconfig binary location) -v does not exist!")}
	my @ifconfig = `$config{IFCONFIG}`;
	chomp @ifconfig;
	my $iface = "";
	foreach my $line (@ifconfig) {
		if ($line =~ /^(\w+)/ ) {
			$iface = $1;
			$ifaces{$iface} = 1;
		}
		if ($line =~ /inet \w*:(\d+\.\d+\.\d+\.\d+)/) {
			my $ip = $1;
			if ($ips{$ip} and ($ip ne '127.0.0.1')) {&error(__LINE__,"IP $ip is listed twice in ifconfig!")}
			$ips{$ip} = $iface;
		}
	}
	if ($config{ETH_DEVICE} eq "") {
		if ($cpconfig{ADDR} eq "") {&error(__LINE__,"Shared IP not setup in WHM")}
		$mainiface = $ips{$cpconfig{ADDR}};
		if ($mainiface eq "") {&error(__LINE__,"interface for $cpconfig{ADDR} not listed in ifconfig")}
		$config{ETH_DEVICE} = $mainiface;
	}

	unless ($ifaces{$config{ETH_DEVICE}}) {&error(__LINE__,"Main ethernet device [$config{ETH_DEVICE}] not listed in ifconfig")}
}
# end getethdev
###############################################################################
# start linefilter
sub linefilter {
	my $line = shift;
	my $ad = shift;
	my $pkt = "ACCEPT";
	if ($ad eq "deny") {$pkt = "DROP"}

	$line =~ s/\n|\r//g;
	if ($line =~ /^\#/) {return}
	if ($line eq "") {return}

	if (&checkip($line)) {
		system ("$config{IPTABLES} $verbose -I INPUT 2 -i $config{ETH_DEVICE} -s $line -j $pkt");
		system ("$config{IPTABLES} $verbose -I OUTPUT 2 -o $config{ETH_DEVICE} -d $line -j $pkt");
	}
	elsif ($line =~ /:/) {
		my $sip;
		my $dip;
		my $sport;
		my $dport;
		my $protocol = "-p tcp";
		my $inout;
		my $from = 0;

		my @ll = split(/:/,$line);
		if ($ll[0] eq "tcp") {
			$protocol = "-p tcp";
			$from = 1;
		}
		elsif ($ll[0] eq "ucp") {
			$protocol = "-p ucp";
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

		if (($sip or $dip) and ($dport or $sport)) {
			if (($inout eq "") or ($inout eq "in")) {
				system ("$config{IPTABLES} $verbose -I INPUT 2 -i $config{ETH_DEVICE} $protocol $dip $sip $dport $sport -j $pkt");
			}
			if ($inout eq "out") {
				system ("$config{IPTABLES} $verbose -I OUTPUT 2 -o $config{ETH_DEVICE} $protocol $dip $sip $dport $sport -j $pkt");
			}
		}

	}
}
# end linefilter
###############################################################################

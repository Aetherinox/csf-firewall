#!/usr/bin/perl
use Fcntl qw(:DEFAULT :flock);

my $act = $ARGV[0];

open (OUT,">/etc/chkserv.d/lfd");
print OUT "service[lfd]=x,x,x,service lfd restart,lfd,root\n";
close (OUT);

open (IN,"</etc/chkserv.d/chkservd.conf");
my @chkservd = <IN>;
close (IN);
chomp @chkservd;

if (not grep {$_ =~ /^lfd/} @chkservd) {
	open (OUT, ">>/etc/chkserv.d/chkservd.conf");
	print OUT "lfd:1\n";
	close OUT;
}

system ("service chkservd restart");

open (IN, "</etc/csf/csf.conf") or die $!;
flock (IN, LOCK_SH) or die $!;
my @config = <IN>;
close (IN);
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

open (IN, "</etc/ssh/sshd_config") or die $!;
flock (IN, LOCK_SH) or die $!;
my @sshconfig = <IN>;
close (IN);
chomp @sshconfig;

my $sshport;
foreach my $line (@sshconfig) {
	if ($line =~ /^Port (\d+)/) {$sshport = $1}
}

$config{TCP_IN} =~ s/\s//g;
if ($config{TCP_IN} ne "") {
	foreach my $port (split(/\,/,$config{TCP_IN})) {
		if ($port eq $sshport) {$sshport = 22}
	}
}

if ($sshport != 22) {
	$config{TCP_IN} .= ",$sshport";
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^TCP_IN/) {
			print OUT "TCP_IN = \"$config{TCP_IN}\"\n";
			print "\n*** SSH port $sshport added to the TCP_IN port list\n\n";
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
}

if ($config{LF_EMAIL_ALERT} eq undef) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_PARSE/) {
			print OUT $line."\n";
			print OUT <<END;

# Send an email alert if an IP address is blocked
LF_EMAIL_ALERT = "1"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	print "\n\nNew option LF_EMAIL_ALERT = \"1\" added to /etc/csf/csf.conf\n\n";
}
if ($config{SENDMAIL} eq undef) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^IFCONFIG/) {
			print OUT $line."\n";
			print OUT <<END;
SENDMAIL = "/usr/sbin/sendmail"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	print "\nNew option SENDMAIL = \"/usr/sbin/sendmail\" added to /etc/csf/csf.conf\n\n";
}

if ($config{LT_POP3D} eq undef) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_EMAIL_ALERT/) {
			print OUT $line."\n";
			print OUT <<END;

# Block POP3 logins if greater than LT_POP3D times per hour per account per IP
# address (0=disabled)
LT_POP3D = "60"

# Block IMAP logins if greater than LT_IMAPD times per hour per account per IP
# address (0=disabled) - not recommended for IMAP logins due to the ethos
# within which IMAP works. If you want to use this, setting it quite high is
# probably a good idea
LT_IMAPD = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	print "\nNew option LT_POP3D = \"60\" added to /etc/csf/csf.conf\n";
	print "New option LT_IMAPD = \"0\" added to /etc/csf/csf.conf\n\n";
}

if ($config{LT_EMAIL_ALERT} eq undef) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_EMAIL_ALERT/) {
			print OUT $line."\n";
			print OUT <<END;

# Send an email alert if an account exceeds LT_POP3D/LT_IMAPD logins per hour
# per IP
LT_EMAIL_ALERT = "1"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	print "\n\nNew option LT_EMAIL_ALERT = \"1\" added to /etc/csf/csf.conf\n\n";
}

if ($config{LF_MODSEC} eq undef) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_HTACCESS/) {
			print OUT $line."\n";
			print OUT <<END;

# Enable failure detection of Apache mod_security connections
# Due to the often high logging rate in the Apache error log, you might want to
# enable this option only if you know you are suffering from attacks against
# web scripts
LF_MODSEC = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	print "\n\nNew option LF_MODSEC = \"0\" added to /etc/csf/csf.conf\n\n";
}

my @netstat = `netstat -lpn`;
chomp @netstat;
my @tcpports;
my @udpports;
foreach my $line (@netstat) {
	if ($line =~ /^(\w+).* (\d+\.\d+\.\d+\.\d+):(\d+)/) {
		if ($2 eq '127.0.0.1') {next}
		if ($1 eq "tcp") {
			push @tcpports, $3;
		}
		elsif ($1 eq "udp") {
			push @udpports, $3;
		}
	}
	if ($line =~ /^(\w+).* (::):(\d+)/) {
		if ($1 eq "tcp") {
			push @tcpports, $3;
		}
		elsif ($1 eq "udp") {
			push @udpports, $3;
		}
	}
}

@tcpports = sort { $a <=> $b } @tcpports;
@udpports = sort { $a <=> $b } @udpports;

print "\nTCP ports currently listening for incoming connections:\n";
my $last = "";
foreach my $port (@tcpports) {
	if ($port ne $last) {
		if ($port ne $tcpports[0]) {print ","}
		print $port;
		$last = $port;
	}
}
print "\n";
print "\nUDP ports currently listening for incoming connections:\n";
$last = "";
foreach my $port (@udpports) {
	if ($port ne $last) {
		if ($port ne $udpports[0]) {print ","}
		print $port;
		$last = $port;
	}
}
print "\n\nNote: The port details above are for information only, csf hasn't been auto-configured.\n";

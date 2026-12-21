#!/usr/bin/perl
###############################################################################
# Copyright 2006, Way to the Web Limited
# URL: http://www.waytotheweb.com
# Email: sales@waytotheweb.com
###############################################################################
use Fcntl qw(:DEFAULT :flock);

my $act = $ARGV[0];

system ("/bin/cp -f /etc/csf/csf.conf /etc/csf/csf.conf.preupdate");
&loadcsfconfig;

if ($config{TESTING}) {

	open (IN, "</etc/ssh/sshd_config") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @sshconfig = <IN>;
	close (IN);
	chomp @sshconfig;

	my $sshport = "22";
	foreach my $line (@sshconfig) {
		if ($line =~ /^Port (\d+)/) {$sshport = $1}
	}

	$config{TCP_IN} =~ s/\s//g;
	if ($config{TCP_IN} ne "") {
		foreach my $port (split(/\,/,$config{TCP_IN})) {
			if ($port eq $sshport) {$sshport = "22"}
		}
	}

	if ($sshport ne "22") {
		$config{TCP_IN} .= ",$sshport";
		open (IN, "</etc/csf/csf.conf") or die $!;
		flock (IN, LOCK_SH) or die $!;
		my @config = <IN>;
		close (IN);
		chomp @config;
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
		&loadcsfconfig;
	}
}

unless ($configsetting{LF_CSF}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_DAEMON/) {
			print OUT $line."\n";
			print OUT <<END;

# Check that csf appears to have been stopped. This checks the status of the
# iptables INPUT chain. If it's not set to DROP, LF will run csf. This will not
# happen if TESTING is enabled above. The check is done every 300 seconds
LF_CSF = "1"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option LF_CSF added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{HTACCESS_LOG}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^VMSTAT/) {
			print OUT $line."\n";
			print OUT <<END;

# Log files
HTACCESS_LOG = "/var/log/httpd/error_log"
MODSEC_LOG = "/var/log/httpd/error_log"
SSHD_LOG = "/var/log/secure"
SU_LOG = "/var/log/secure"
FTPD_LOG = "/var/log/messages"
POP3D_LOG = "/var/log/maillog"
IMAPD_LOG = "/var/log/maillog"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nLog file options added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{LF_INTEGRITY}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_DIRWATCH_FILE/) {
			print OUT $line."\n";
			print OUT <<END;

# System Integrity Checking. This enables lfd to compare md5sums of the
# servers OS binary application files from the time when lfd starts. If the
# md5sum of a monitored file changes an alert is sent. This option is intended
# as an IDS (Intrusion Detection System) and is the last line of detection for
# a possible root compromise.
#
# There will be constant false-positives as the servers OS is updated or
# monitored application binaries are updated. However, unexpected changes
# should be carefully inspected.
#
# Modified files will only be reported via email once.
#
# To enable this feature set the following to the checking interval in seconds
# (a value of 3600 would seem sensible). This option may pur an increased I/O
# load onto the server as it checks system binaries.
#
# To disable set to "0"
LF_INTEGRITY = "3600"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options LF_INTEGRITY added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{LS}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^VMSTAT/) {
			print OUT $line."\n";
			print OUT <<END;
LS = "/bin/ls"
MD5SUM = "/usr/bin/md5sum"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options LS and MD5SUM added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{TAR}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^MD5SUM/) {
			print OUT $line."\n";
			print OUT <<END;
TAR = "/bin/tar"
CHATTR = "/usr/bin/chattr"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options TAR and CHATTR added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{SMTPAUTH_LOG}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^FTPD_LOG/) {
			print OUT $line."\n";
			print OUT <<END;
SMTPAUTH_LOG = "/var/log/secure"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options SMTPAUTH_LOG added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{LF_SMTPAUTH}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_FTPD/) {
			print OUT $line."\n";
			print OUT <<END;

# [*]Enable login failure detection of SMTP AUTH connections
LF_SMTPAUTH = "$config{LF_FTPD}"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options LF_SMTPAUTH added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{DROP}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^MONOLITHIC_KERNEL/) {
			print OUT $line."\n";
			print OUT <<END;

# Drop target for iptables rules. This can be set to either DROP ot REJECT.
# REJECT will send back an error packet, DROP will not respond at all. REJECT
# is more polite, however it does provide extra information to a hacker and
# lets them know that a firewall is blocking their attempts. DROP hangs their
# connection, thereby frustrating attempts to port scan the server.
DROP = "DROP"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options DROP added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{LF_TRIGGER_PERM}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_SSHD/) {print OUT $line."\nLF_SSHD_PERM = \"1\"\n"}
		if ($line =~ /^LF_FTPD/) {print OUT $line."\nLF_FTPD_PERM = \"1\"\n"}
		if ($line =~ /^LF_SMTPAUTH/) {print OUT $line."\nLF_SMTPAUTH_PERM = \"1\"\n"}
		if ($line =~ /^LF_POP3D/) {print OUT $line."\nLF_POP3D_PERM = \"1\"\n"}
		if ($line =~ /^LF_IMAPD/) {print OUT $line."\nLF_IMAPD_PERM = \"1\"\n"}
		if ($line =~ /^LF_HTACCESS/) {print OUT $line."\nLF_HTACCESS_PERM = \"1\"\n"}
		if ($line =~ /^LF_MODSEC/) {print OUT $line."\nLF_MODSEC_PERM = \"1\"\n"}

		if ($line =~ /^LF_TRIGGER/) {
			print OUT $line."\n";
			print OUT <<END;

# If LF_TRIGGER is > 1 then the following can be set to "1" to permanently
# block the IP address, or if set to a value greater than "1" then the IP
# address will be blocked temporarily for the value in seconds. For example:
# LF_TRIGGER = "1" => the IP is blocked permanently
# LF_TRIGGER = "3600" => the IP is blocked temporarily for 1 hour
#
# If LF_TRIGGER is 0, then the application LF_[application]_PERM value works in
# the same way as above
LF_TRIGGER_PERM = "1"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options LF_TRIGGER_PERM and LF_[application]_PERM added to /etc/csf/csf.conf\n\n";
}


# End of config updates
###############################################################################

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

exit;

sub loadcsfconfig {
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
		$configsetting{$name} = 1;
	}
}
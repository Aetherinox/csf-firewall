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

if ($config{GENERIC}) {
	exec "perl auto.generic.pl";
	exit;
}

open (IN,"</etc/chkserv.d/chkservd.conf");
my @chkservd = <IN>;
close (IN);
chomp @chkservd;

if (not grep {$_ =~ /^lfd/} @chkservd) {
	open (OUT,">/etc/chkserv.d/lfd");
	print OUT "service[lfd]=x,x,x,service lfd restart,lfd,root\n";
	close (OUT);

	open (OUT, ">>/etc/chkserv.d/chkservd.conf");
	print OUT "lfd:1\n";
	close OUT;

	system ("service chkservd restart");
}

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

	my $exim = 0;
	opendir (DIR, "/etc/chkserv.d");
	while (my $file = readdir (DIR)) {
		if ($file =~ /exim-(\d+)/) {$exim = $1}
	}
	closedir (DIR);

	if ($exim ne "0") {
		$config{TCP_IN} .= ",$exim";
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
				print "\n*** Additional Exim port $exim added to the TCP_IN port list\n\n";
			} else {
				print OUT $line."\n";
			}
		}
		close OUT;
		&loadcsfconfig;
	}
}

unless ($configsetting{LF_EMAIL_ALERT}) {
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
	&loadcsfconfig;
	print "\n\nNew option LF_EMAIL_ALERT = \"1\" added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{SENDMAIL}) {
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
	&loadcsfconfig;
	print "\nNew option SENDMAIL = \"/usr/sbin/sendmail\" added to /etc/csf/csf.conf\n\n";
}

unless ($configsetting{LT_POP3D}) {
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
	&loadcsfconfig;
	print "\nNew option LT_POP3D = \"60\" added to /etc/csf/csf.conf\n";
	print "New option LT_IMAPD = \"0\" added to /etc/csf/csf.conf\n\n";
}

unless ($configsetting{LT_EMAIL_ALERT}) {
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
	&loadcsfconfig;
	print "\n\nNew option LT_EMAIL_ALERT = \"1\" added to /etc/csf/csf.conf\n\n";
}

unless ($configsetting{LF_MODSEC}) {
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
	&loadcsfconfig;
	print "\n\nNew option LF_MODSEC = \"0\" added to /etc/csf/csf.conf\n\n";
}

unless ($configsetting{CT_LIMIT}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LT_IMAPD/) {
			print OUT $line."\n";
			print OUT <<END;

# Connection Tracking. This option enables tracking of all connections from IP
# addresses to the server. If the total number of connections is greater than
# this value then the offending IP address is blocked. This can be used to help
# prevent some types of DOS attack.
#
# Care should be taken with this option. It's entirely possible that you will
# see false-positives. Some protocols can be connection hungry, e.g. FTP, IMAPD
# and HTTP so it could be quite easy to trigger, especially with a lot of
# closed connections in TIME_WAIT. However, for a server that is prone to DOS
# attacks this may be very useful. A reasonable setting for this option might
# be arround 200.
#
# To disable this feature, set this to 0
CT_LIMIT = "200"

# Connection Tracking interval. Set this to the the number of seconds between
# connection tracking scans. Don't set this too low or you will affect server
# performance as lfd runs netstat each time to determine the connections
CT_INTERVAL = "60"

# Send an email alert if an IP address is blocked due to connection tracking
CT_EMAIL_ALERT = "1"
END
		}
		elsif ($line =~ /^SENDMAIL/) {
			print OUT $line."\n";
			print OUT <<END;
NETSTAT = "/bin/netstat"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options CT_LIMIT CT_INTERVAL CT_EMAIL_ALERT added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{CT_PERMANENT}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^CT_EMAIL_ALERT/) {
			print OUT $line."\n";
			print OUT <<END;

# If you want to make IP blocks permanent then set this to 1, otherwise blocks
# will be temporary and will be cleared periodically or whenever the firewall
# is restarted
CT_PERMANENT = "0"

# If you opt for temporary IP blocks for CT, then the following is the interval
# in seconds that the IP will remained blocked for (e.g. 1800 = 30 mins)
CT_BLOCK_TIME = "1800"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option CT_PERMANENT CT_BLOCK_TIME added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{LF_SSH_EMAIL_ALERT}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_SSHD/) {
			print OUT $line."\n";
			print OUT <<END;

# Send an email alert if anyone logs in successfully using SSH
LF_SSH_EMAIL_ALERT = "1"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option LF_SSH_EMAIL_ALERT added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{DROP_IP_LOGGING}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^DROP_LOGGING/) {
			print OUT $line."\n";
			print OUT <<END;

# Enable logging of dropped connections to blocked IP addresses in csf.denyor
# by lfd with temporary connection tracking blocks
DROP_IP_LOGGING = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option DROP_IP_LOGGING added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{LF_CPANEL}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_MODSEC/) {
			print OUT $line."\n";
			print OUT <<END;

# Enable login failure detection of cpanel, webmail and whm connections. This
# will only work for access to non-secure ports as cPanel doesn't know the IP
# address of the user when connection over SSL due to the way stunnel works
LF_CPANEL = "1"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option LF_CPANEL added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{LF_SCRIPT_ALERT}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_CPANEL/) {
			print OUT $line."\n";
			print OUT <<END;

# Enable scanning of the exim mainlog for repeated emails sent from scripts.
# To use this feature you must add an extended email logging line to WHM >
# Exim Configuration Editor > Switch to Advanced Mode > in the first textbox
# add the following line (without the preceding #):
#
# log_selector = +arguments +subject
#
# If you already use extended exim logging, then you need to either include
# +arguments or use +all
#
# This setting will then send an alert email if more than LF_SCRIPT_LIMIT lines
# appear with the same cwd= path in them within an hour. This can be useful in
# identifying spamming scripts on a server, especially PHP scripts running
# under the nobody account. The email that is sent includes the exim log lines
# and also attempts to find scripts that send email in the path that may be the
# culprit
LF_SCRIPT_ALERT = "0"

# The limit afterwhich the email alert for email scripts is sent. Care should
# be taken with this value if you allow clients to use web scripts to maintain
# psuedo-mailing lists which have large recipients
LF_SCRIPT_LIMIT = "100"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options LF_SCRIPT_ALERT and LF_SCRIPT_LIMIT added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{AUTO_UPDATES}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^TESTING_INTERVAL/) {
			print OUT $line."\n";
			print OUT <<END;

# Enabling auto updates creates a cron job called /etc/cron.d/csf_update which
# runs once per day to see if there is an update to csf+lfd and upgrades if
# available and restarts csf and lfd. Updates do not overwrite configuration
# files or email templates. An email will be sent to the root account if an
# update is performed
AUTO_UPDATES = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option AUTO_UPDATES added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{PT_LIMIT}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^CT_BLOCK_TIME/) {
			print OUT $line."\n";
			print OUT <<END;

# Process Tracking. This option enables tracking of user and nobody processes
# and examines them for suspicious executables or open network ports. Its
# purpose is to identify potential exploit processes that are running on the
# server, even if they are obfuscated to appear as system services. If a
# suspicious process is found an alert email is sent with relevant information.
# It is then the responsibility of the recipient to investigate the process
# further as the script takes no further action. Processes (PIDs) are only
# reported once unless lfd is restarted.
#
# The following is the number of seconds a process has to be active before it
# is inspected. If you set this time too low, then you will likely trigger
# false-positives with CGI or PHP scripts.
# Set the value to 0 to disable this feature
PT_LIMIT = "30"

# How frequently processes are checked in seconds
PT_INTERVAL = "60"
END
		}
		elsif ($line =~ /^NETSTAT/) {
			print OUT $line."\n";
			print OUT <<END;
PS = "/bin/ps"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options PT_INTERVAL PT_LIMIT PS added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{PT_SKIP_HTTP}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^PT_INTERVAL/) {
			print OUT $line."\n";
			print OUT <<END;

# If you want process tracking to highlight php or perl scripts that are run
# through apache for greater than PT_LIMIT seconds then disable the following,
# i.e. set it to 0
#
# While enabling this setting will reduce false-positives, having it set to 0
# does provide better checking for exploits running on the server
PT_SKIP_HTTP = "1"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option PT_SKIP_HTTP added to /etc/csf/csf.conf\n\n";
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
unless ($configsetting{LF_SCRIPT_PERM}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_SCRIPT_LIMIT/) {
			print OUT $line."\n";
			print OUT <<END;

# This setting will have lfd  chattr +i and chmod 000 the directory which is
# identified by LF_SCRIPT_ALERT and so disable any scripts within the directory,
# the alert email will then contain the commands needed to restore the
# directory to its former glory. Obviously, care should be taken with this as
# false-positives are possible
LF_SCRIPT_PERM = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option LF_SCRIPT_PERM added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{LF_SU_EMAIL_ALERT}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_SSH_EMAIL_ALERT/) {
			print OUT $line."\n";
			print OUT <<END;

# Send an email alert if anyone uses su to access another account. This will
# send an email alert whether the attempt to use su was successful or not
LF_SU_EMAIL_ALERT = "1"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option LF_SU_EMAIL_ALERT added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{LF_DSHIELD}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LT_IMAPD/) {
			print OUT $line."\n";
			print OUT <<END;

# Enable IP range blocking using the DShield Block List at
# http://www.dshield.org/block_list_info.php
# To enable this feature, set the following to the interval in seconds that you
# want the block list updated. The list is reasonably static during the length
# of a day, so it would be appropriate to only update once every 24 hours, so
# a value of "86400" is recommended
LF_DSHIELD = "0"

# The DShield block list URL. If you change this to something else be sure it
# is in the same format as the block list
LF_DSHIELD_URL = "http://feeds.dshield.org/block.txt"

# Enable IP range blocking using the Spamhaus DROP List at
# http://www.spamhaus.org/drop/index.lasso
# To enable this feature, set the following to the interval in seconds that you
# want the block list updated. The list is reasonably static during the length
# of a day, so it would be appropriate to only update once every 24 hours, so
# a value of "86400" is recommended
LF_SPAMHAUS = "0"

# The Spamhaus DROP List URL. If you change this to something else be sure it
# is in the same format as the drop list
LF_SPAMHAUS_URL = "http://www.spamhaus.org/drop/drop.lasso"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options LF_DSHIELD, LF_DSHIELD_URL, LF_SPAMHAUS, and LF_SPAMHAUS_URL added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{LF_DIRWATCH}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_SCRIPT_PERM/) {
			print OUT $line."\n";
			print OUT <<END;

# Enable Directory Watching. This enables lfd to check /tmp and /dev/shm
# directories for suspicious files, i.e. script exploits. If a suspicious
# file is found an email alert is sent. Only one alert per file is sent until
# lfd is restarted, so if you remove a suspicious file, remember to restart lfd
#
# To enable this feature set the following to the checking interval in seconds.
# Set to disable set to "0"
LF_DIRWATCH = "60"

# To remove any suspicious files found during directory watching, enable the
# following. These files will be appended to a tarball in
# /etc/csf/suspicious.tar
LF_DIRWATCH_DISABLE = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options LF_DIRWATCH and LF_DIRWATCH_DISABLE added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{LF_DIRWATCH_FILE}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_DIRWATCH_DISABLE/) {
			print OUT $line."\n";
			print OUT <<END;

# This option allows you to have lfd watch a particular file or directory for
# changes and should they change and email alert using watchalert.txt is sent
#
# To enable this feature set the following to the checking interval in seconds
# (a value of 60 would seem sensible) and add your entries to csf.dirwatch
#
# Set to disable set to "0"
LF_DIRWATCH_FILE = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option LF_DIRWATCH_FILE added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{GLOBAL_ALLOW}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^DENY_IP_LIMIT/) {
			print OUT $line."\n";
			print OUT <<END;

# The follow Global options allow you to specify a URL where csf can grab a
# centralised copy of an IP allow or deny block list of your own. You need to
# specify the full URL in the following options, i.e.:
# http://www.somelocation.com/allow.txt
#
# The actual retrieval of these IP's is controlled by lfd, so you need to set
# LF_GLOBAL to the interval (in seconds) when you want lfd to retrieve. lfd
# will perform the retrieval when it runs and then again at the specified
# interval. A sensible interval would probably be every 3600 seconds (1 hour)
#
# You do not have to specify both an allow and a deny file
GLOBAL_ALLOW = ""
GLOBAL_DENY = ""
LF_GLOBAL = ""
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options GLOBAL_ALLOW, GLOBAL_DENY and LF_GLOBAL added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{LF_SELECT}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LF_TRIGGER/) {
			print OUT $line."\n";
			print OUT <<END;

# To only block access to the failed application instead of a complete block
# for an ip address, you can set the following to "1", but LF_TRIGGER must be
# set to "0" with specific application[*] trigger levels also set
LF_SELECT = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option LF_TRIGGER added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{PT_USERPROC}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^PT_SKIP_HTTP/) {
			print OUT $line."\n";
			print OUT <<END;

# User Process Tracking. This option enables the tracking of the number of
# process any given cPanel account is running at one time. If the number of
# processes exceeds the value of the following setting an email alert is sent
# with details of those processes. A user is only reported once, so lfd must be
# restarted to reinstate checking of all users. If you specify a user in
# csf.pignore it will be ignored
#
# Set to 0 to disable this feature
PT_USERPROC = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option PT_USERPROC added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{SMTP_ALLOWLOCAL}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^SMTP_BLOCK/) {
			print OUT $line."\n";
			print OUT <<END;

# If SMTP_BLOCK is enabled but you want to allow local connections to port 25
# on the server (e.g. for web scripts) then enable this option too
SMTP_ALLOWLOCAL = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option SMTP_ALLOWLOCAL added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{PT_SMTP}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^PT_USERPROC/) {
			print OUT $line."\n";
			print OUT <<END;

# BETA Option 001
# This option will check for outgoing connections to port 25, excluding root,
# exim and mailman. The purpose of the feature is to log SMTP connections if
# you believe you have a spammer on the server who is bypassing exim to send
# out spam emails - this is traditionally a very difficult form of spam to
# track down. The option currently logs relevant process information to lfd.log
# to avoid an email alert flood.
#
# Because of the need to run this option frequently, it will consume server
# resources while enabled. For this reason, you should only use it if you know
# you have such a spamming problem. Since such connections are transitory in
# nature, the setting (in seconds) needs to be frequent, e.g. 5 or 10 seconds.
# If you find this too much of a load burden, then you can of course adjust the
# scanning interval, but the longer it is, the less likely it will pick up the
# outgoing connections.
#
# To disable this option, set it to 0. To enable it, set it to the scanning
# interval (in seconds)
PT_SMTP = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option PT_SMTP added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{FUSER}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^PS/) {
			print OUT $line."\n";
			print OUT <<END;
FUSER = "/sbin/fuser"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option FUSER added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{DYNDNS}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^VERBOSE/) {
			print OUT $line."\n";
			print OUT <<END;

# If you wish to allow access from dynamic DNS records (for example if your IP
# address changes whenever you connect to the internet but you have a dedicated
# dynamic DNS record from the likes of dyndns.org) then you can list the FQDN
# records in csf.dyndns and then set the following to the number of seconds to
# poll for a change in the IP address. If the IP address has changed iptables
# will be updated.
# 
# A setting of 600 would check for IP updates every 10 minutes. Set the value
# to 0 to disable the feature
DYNDNS = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option DYNDNS added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{RELAYHOSTS}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^DYNDNS/) {
			print OUT $line."\n";
			print OUT <<END;

# Enable this option if you wish to allow access from all IP's that have
# authenticated using POP before SMTP (i.e. are valid clients). This option
# checks for IP addresses in /etc/relayhosts, which last for 30 minutes in that
# file after a successful POP authentication.
# 
# Set the value to 0 to disable the feature
RELAYHOSTS = "1"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option RELAYHOSTS added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{DROP_PF_LOGGING}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^PACKET_FILTER/) {
			print OUT $line."\n";
			print OUT <<END;

# Log packets dropped by the packet filtering option PACKET_FILTER. This will
# show packet drops that iptables has deemed INVALID (i.e. there is no
# established TCP connection in the state table), or if the TCP flags in the
# packet are out of sequence in the protocol exchange.
#
# If you see packets being dropped that you would rather allow then disable the
# PACKET_FILTER option above by setting it to "0"
DROP_PF_LOGGING = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option DROP_PF_LOGGING added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{PT_LOAD}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^PT_USERPROC/) {
			print OUT $line."\n";
			print OUT <<END;

# Check the PT_LOAD_AVG minute Load Average (can be set to 1 5 or 15 and
# defaults to 5 if set otherwise) on the server every PT_LOAD seconds. If the
# load average is greater than or equal to PT_LOAD_LEVEL then an email alert is
# sent. lfd then does not report subsequent high load until PT_LOAD_SKIP
# seconds has passed to prevent email floods.
#
# Set PT_LOAD to "0" to disable this feature
PT_LOAD = "30"
PT_LOAD_AVG = "5"
PT_LOAD_LEVEL = "6"
PT_LOAD_SKIP = "3600"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options PT_LOAD PT_LOAD_AVG PT_LOAD_LEVEL PT_LOAD_SKIP added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{VMSTAT}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^FUSER/) {
			print OUT $line."\n";
			print OUT <<END;
VMSTAT = "/usr/bin/vmstat"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew option VMSTAT added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{PT_USERKILL}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^PT_USERPROC/) {
			print OUT $line."\n";
			print OUT <<END;

# This User Process Tracking option sends an alert if any cPanel user process
# exceeds the memory usage set (MB). To ignore specific processes or users use
# csf.pignore
#
# Set PT_USERKILL to have lfd kill off the process
#
# Set to 0 to disable this feature
PT_USERMEM = "100"

# This User Process Tracking option sends an alert if any cPanel user process
# exceeds the time usage set (seconds). To ignore specific processes or users
# use csf.pignore
#
# Set PT_USERKILL to have lfd kill off the process
#
# Set to 0 to disable this feature
PT_USERTIME = "1800"

# If this option is set then processes detected by PT_USERMEM or PT_USERTIME
# are killed
PT_USERKILL = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options PT_USERMEM PT_USERTIME PT_USERKILL added to /etc/csf/csf.conf\n\n";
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
HTACCESS_LOG = "/usr/local/apache/logs/error_log"
MODSEC_LOG = "/usr/local/apache/logs/error_log"
SSHD_LOG = "/var/log/secure"
SU_LOG = "/var/log/secure"
FTPD_LOG = "/var/log/messages"
POP3D_LOG = "/var/log/maillog"
IMAPD_LOG = "/var/log/maillog"
CPANEL_LOG = "/usr/local/cpanel/logs/login_log"
SCRIPT_LOG = "/var/log/exim_mainlog"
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
SMTPAUTH_LOG = "/var/log/exim_mainlog"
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
		if ($line =~ /^LF_CPANEL/) {print OUT $line."\nLF_CPANEL_PERM = \"1\"\n"}

		if ($line =~ /^LF_TRIGGER/) {
			print OUT $line."\n";
			print OUT <<END;

# If LF_TRIGGER is > 1 then the following can be set to "1" to permanently
# block the IP address, or if set to a value greater than "1" then the IP
# address will be blocked temporarily for the value in seconds. For example:
# LF_TRIGGER_PERM = "1" => the IP is blocked permanently
# LF_TRIGGER_PERM = "3600" => the IP is blocked temporarily for 1 hour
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
unless ($configsetting{RT_RELAY_ALERT}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^LT_IMAPD/) {
			print OUT $line."\n";
			print OUT <<END;

# Relay Tracking. This allows you to track email that is relayed through the
# server. It tracks general email sent into the server (RELAY), email sent out
# after POP before SMTP (POPRELAY) and SMTP_AUTH (AUTHRELAY) authentication,
# local email sent from the server (LOCALRELAY). There are also options to send
# alerts and block IP addresses if the number of emails relayed per hour
# exceeds configured limits. The blocks can be either permanent or temporary.
#
# The following information applies to each of the following types of relay
# check:
# RT_[relay type]_ALERT: 0 = disable, 1 = enable
# RT_[relay type]_LIMIT: the limit/hour afterwhich an email alert will be sent
# RT_[relay type]_BLOCK: 0 = no block;1 = perm block;nn=temp block for nn secs
RT_RELAY_ALERT = "1"
RT_RELAY_LIMIT = "100"
RT_RELAY_BLOCK = "0"

RT_AUTHRELAY_ALERT = "1"
RT_AUTHRELAY_LIMIT = "100"
RT_AUTHRELAY_BLOCK = "0"

RT_POPRELAY_ALERT = "1"
RT_POPRELAY_LIMIT = "100"
RT_POPRELAY_BLOCK = "0"

RT_LOCALRELAY_ALERT = "1"
RT_LOCALRELAY_LIMIT = "100"
RT_LOCALRELAY_BLOCK = "0"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options RT_RELAY*_* added to /etc/csf/csf.conf\n\n";
}
unless ($configsetting{SMTPRELAY_LOG}) {
	open (IN, "</etc/csf/csf.conf") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @config = <IN>;
	close (IN);
	chomp @config;
	open (OUT, ">/etc/csf/csf.conf") or die $!;
	flock (OUT, LOCK_EX) or die $!;
	foreach my $line (@config) {
		if ($line =~ /^SMTPAUTH_LOG/) {
			print OUT $line."\n";
			print OUT <<END;
SMTPRELAY_LOG = "/var/log/exim_mainlog"
END
		} else {
			print OUT $line."\n";
		}
	}
	close OUT;
	&loadcsfconfig;
	print "\n\nNew options SMTPRELAY_LOG added to /etc/csf/csf.conf\n\n";
}


# End of config updates
###############################################################################
###############################################################################
###############################################################################

open (IN, "</etc/csf/csf.pignore") or die $!;
flock (IN, LOCK_SH) or die $!;
my @pignore = <IN>;
close (IN);
chomp @pignore;
foreach my $file ('exe:/usr/local/cpanel/bin/cppop-ssl','exe:/usr/local/cpanel/cpsrvd-ssl','exe:/usr/local/cpanel/3rdparty/bin/imapd','exe:/usr/local/apache/bin/httpd','exe:/usr/local/cpanel/bin/cppop','exe:/usr/sbin/sshd','exe:/usr/local/cpanel/3rdparty/bin/analog','exe:/usr/local/cpanel/3rdparty/bin/php','exe:/usr/sbin/proftpd','exe:/usr/local/urchin/bin/urchinwebd','exe:/usr/bin/spamc','exe:/usr/local/apache1/bin/httpd','exe:/usr/local/apache2/bin/httpd','exe:/usr/local/cpanel/bin/logrunner','exe:/usr/local/cpanel/cpdavd') {
	if (!grep {$_ =~ /^$file$/} @pignore) {
		open (OUT, ">>/etc/csf/csf.pignore") or die $!;
		flock (OUT, LOCK_EX) or die $!;
		print OUT "$file\n";
		close OUT;
	&loadcsfconfig;
		print "\n$file - added to csf.pignore\n";
	}
}

undef %config;
undef %configsetting;

open (IN, "</etc/csf/csf.conf") or die $!;
flock (IN, LOCK_SH) or die $!;
my @config = <IN>;
close (IN);
chomp @config;

my $outfile;
my $text;
foreach my $line (@config) {
	if (($line =~ /^\#/) or ($line eq "")) {
		$text .= $line."\n";
	}
	if ($line =~ /^\w/) {
		my ($name,$value) = split (/=/,$line);
		$name =~ s/\s//g;
		if ($configsetting{$name} or ($name eq "DISABLE_SIG_CHLD_IGNORE")) {
			$text = "";
		} else {
			$outfile .= $text.$line."\n";
			$text = "";
			$configsetting{$name} = 1;
		}
	}
}
open (OUT, ">/etc/csf/csf.conf") or die $!;
flock (OUT, LOCK_EX) or die $!;
print OUT $outfile;
close (OUT);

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
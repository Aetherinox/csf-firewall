#!/usr/bin/perl
###############################################################################
# Copyright 2006, Way to the Web Limited
# URL: http://www.waytotheweb.com
# Email: sales@waytotheweb.com
###############################################################################
# start main

&startoutput;

&firewallcheck;
&servercheck;
&sshtelnetcheck;
&mailcheck;
&apachecheck;
&phpcheck;
&whmcheck;
&servicescheck;

&endoutput;

###############################################################################
# start startoutput
sub startoutput {
	print "<br><br><table align='center' width='95%' cellpadding='4'>\n";
	$linestyle = "tdshade1";
	$failures = 0;
	$total = 0;

	my $inlock = SafeFile::safeopen(\*IN,"<","/var/cpanel/cpanel.config");
	my @config = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @config;

	foreach my $line (@config) {
		if ($line =~ /^\#/) {next}
		if ($line !~ /=/) {next}
		my ($name,$value) = split (/=/,$line);
		$CPCONF{$name} = $value;
	}
}
# end startoutput
###############################################################################
# start addline
sub addline {
	my $status = shift;
	my $check = shift;
	my $comment = shift;
	$total++;

	my $commentline = '&nbsp;';
	my $statuscell = "<td style='background: green; color: white; -moz-border-radius: 10px; -moz-background-clip: padding;' align='center'><b>OK</b></td>";
	if ($status) {
		$statuscell = "<td style='background: red; color: white; -moz-border-radius: 10px; -moz-background-clip: padding;' align='center'><b>WARNING</b></td>";
		$commentline = $comment;
		$failures ++;
	}
	elsif ($verbose) {
		$commentline = $comment;
	}
	print "<tr class='$linestyle'><td nowrap>$check</td>$statuscell<td>$commentline</td></tr>\n";

	if ($linestyle eq "tdshade1") {$linestyle = "tdshade2"} else {$linestyle = "tdshade1"}
}
# end addline
###############################################################################
# start endoutput
sub endoutput {
	print "</table>\n";

	my @scores = ("Wet Paper Bag","Dry Paper Bag","Wooden Box","Brick Wall","Reinforced Concrete");
	my $gap = int(($total-3)/4);
	my $score = ($total - $failures);
	$cnt = 0;
	print "<br><table align='center'cellpadding='4'><tr><td class='tdshade1'>\n";
	print "<p> Your Score: <big><b>$score/$total</b>*</big>\n";
	print "<p>\n";
	for ($x = 0;$x < $total - $gap ;$x+=$gap) {
		print "$x to ".($x+$gap-1)." > $scores[$cnt]<br>\n";
		$cnt++;
	}
	print "$x to ".($total)." > $scores[$cnt]\n";
	print "<p>*This scoring is just a bit of fun and does<br>not reflect the security of your server<br>or the relative merits of each check";
	print "</td></tr></table>";
}
# end endoutput
###############################################################################
# start firewallcheck
sub firewallcheck {
	print "<tr class='scellheader'><td>Firewall Check</td><td align='center'>Status</td><td>Comment</td></tr>\n";
	my $status = 0;
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.conf");
	my @config = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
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
	my @iptstatus = `iptables -L INPUT -n`;
	chomp @iptstatus;
	if ($iptstatus[0] =~ /policy ACCEPT/) {$status = 1}
	&addline($status,"Check iptables is configured","iptables is not configured. You should install csf and make sure that it is working correctly");

	$status = 0;
	if ($config{TESTING}) {$status = 1}
	&addline($status,"Check whether csf is in TESTING mode","If the iptables firewall is working set TESTING to \"0\" in the Firewall Configuration");

	$status = 0;
	unless ($config{LF_DAEMON}) {$status = 1}
	&addline($status,"Check whether lfd is enabled","lfd is disabled in the csf configuration which limits the affectiveness of this application");

	$status = 0;
	if ($config{TCP_IN} =~ /\b3306\b/) {$status = 1}
	&addline($status,"Check incoming MySQL port","The TCP incoming MySQL port (3306) is open. This can pose both a security and server abuse threat since not only can hackers attempt to break into MySQL, any user can host their SQL database on your server and access it from another host and so (ab)use your server resources");

	$status = 0;
	my @conf = `netstat -lpn | grep webmin`;
	my $port;
	if (@conf) {
		if ($conf[0] =~ /^(\w+).* (\d+\.\d+\.\d+\.\d+):(\d+)/) {$port = $3}
		if ($port) {
			if ($config{TCP_IN} =~ /\b$port\b/) {$status = 1}
		}
	}
	&addline($status,"Check firewall if webmin is running","Leaving incoming webmin access open in the firewall is a security risk. You should remove the webmin port ($port) from TCP_IN and only allow access to it by IP address in csf.allow");

	print "<tr><td>&nbsp;</td><td>&nbsp;</td></tr>\n";
}
# end firewallcheck
###############################################################################
# start servercheck
sub servercheck {
	print "<tr class='scellheader'><td>Server Check</td><td align='center'>Status</td><td>Comment</td></tr>\n";
	my $status = 0;

	my ($dev,$ino,$mode,$nlink,$uid,$gid,$rdev,$size,$atime,$mtime,$ctime,$blksize,$blocks) = stat("/tmp");
	my $pmode = sprintf "%03o", $mode & 07777;

	$status = 0;
	if ($pmode != 1777) {$status = 1}
	&addline($status,"Check /tmp permissions","/tmp should be chmod 1777");

	$status = 0;
	if (($uid != 0) or ($gid != 0)) {$status = 1}
	&addline($status,"Check /tmp ownership","/tmp should be owned by root:root");

	my @mounts = `/bin/mount`;
	chomp @mounts;
	my %filesystems;
	foreach my $line (@mounts) {
		my @mp = split(/\s/,$line);
		$filesystem{$mp[2]}{options} = $mp[5];
	}
	
	my $mods = -1;
	my $options = "";
	if ($filesystem{"/tmp"}) {
		$mods = 0;
		if ($filesystem{"/tmp"}{options} =~ /noexec/) {$mods++ ; $options .= " noexec"}
		if ($filesystem{"/tmp"}{options} =~ /nosuid/) {$mods++ ; $options .= " nosuid"}
	}
	if ($options eq "") {$options = " none"}

	if ($mods == -1) {
		&addline(1,"Check /tmp is mounted as a filesystem","/tmp should be mounted as a separate filesystem. Consider using /scripts/securetmp");
	}
	elsif ($mods < 2) {
		&addline(0,"Check /tmp is mounted as a filesystem","/tmp should be mounted as a separate filesystem. Consider using /scripts/securetmp");
		&addline(1,"Check /tmp is mounted noexec,nosuid","/tmp isn't mounted with the noexec,nosuid options (currently:$options). You should consider adding a mountpoint into /etc/fstab for /tmp with those options");
	}
	else {
		&addline(0,"Check /tmp is mounted as a filesystem","/tmp should be mounted as a separate filesystem. Consider using /scripts/securetmp");
		&addline(0,"Check /tmp is mounted noexec,nosuid","/tmp isn't mounted with the noexec,nosuid options (currently:$options). You should consider adding a mountpoint into /etc/fstab for /tmp with those options");
	}

	$status = 0;
	my @conf;
	@conf = `cat /etc/cron.daily/logrotate`;
	chomp @conf;
	if (my @ls = grep {$_ =~ /TMPDIR/i} @conf) {$status = 0} else {$status = 1}
	&addline($status,"Check /etc/cron.daily/logrotate for /tmp noexec workaround","Due to a bug in logrotate if /tmp is mounted with the noexec option, you need to have logrotate use a different temporary directory. If you don't do this syslog may not restart correctly and will write to the wrong (older) log files. See <b><a href='http://www.configserver.com/techfaq/index.php?faqid=38' target='_blank'>here</a></b> for a way to do this");

	my $tmpino = $ino;
	($dev,$ino,$mode,$nlink,$uid,$gid,$rdev,$size,$atime,$mtime,$ctime,$blksize,$blocks) = stat("/var/tmp");
	$pmode = sprintf "%04o", $mode & 07777;

	$status = 0;
	if ($pmode != 1777) {$status = 1}
	&addline($status,"Check /var/tmp permissions","/var/tmp should be chmod 1777");

	$status = 0;
	if (($uid != 0) or ($gid != 0)) {$status = 1}
	&addline($status,"Check /var/tmp ownership","/var/tmp should be owned by root:root");

	$mods = -1;
	$options = "";
	if ($filesystem{"/var/tmp"}) {
		$mods = 0;
		if ($filesystem{"/tmp"}{options} =~ /noexec/) {$mods++ ; $options .= " noexec"}
		if ($filesystem{"/tmp"}{options} =~ /nosuid/) {$mods++ ; $options .= " nosuid"}
	}
	if ($options eq "") {$options = " none"}

	if ($mods == -1) {
		my ($dev,$ino,$mode,$nlink,$uid,$gid,$rdev,$size,$atime,$mtime,$ctime,$blksize,$blocks) = lstat("/var/tmp");
		if ((-l "/var/tmp") and ($ino ne $tmpino)) {
			&addline(0,"Check /var/tmp is mounted as a filesystem or is a symlink to /tmp","/var/tmp should either be symlinked to /tmp or mounted as a filesystem");
		} else {
			&addline(1,"Check /var/tmp is mounted as a filesystem","/var/tmp should either be symlinked to /tmp or mounted as a filesystem");
		}
	}
	elsif ($mods < 2) {
		&addline(0,"Check /var/tmp is mounted as a filesystem","/var/tmp should either be symlinked to /tmp or mounted as a filesystem");
		&addline(1,"Check /var/tmp is mounted noexec,nosuid","/var/tmp isn't mounted with the noexec,nosuid options (currently:$options). You should consider adding a mountpoint into /etc/fstab for /var/tmp with those options");
	}
	else {
		&addline(0,"Check /var/tmp is mounted as a filesystem","/var/tmp should either be symlinked to /tmp or mounted as a filesystem");
		&addline(0,"Check /var/tmp is mounted noexec,nosuid","/var/tmp isn't mounted with the noexec,nosuid options (currently:$options). You should consider adding a mountpoint into /etc/fstab for /var/tmp with those options");
	}

	($dev,$ino,$mode,$nlink,$uid,$gid,$rdev,$size,$atime,$mtime,$ctime,$blksize,$blocks) = stat("/usr/tmp");
	$pmode = sprintf "%04o", $mode & 07777;

	$status = 0;
	if ($pmode != 1777) {$status = 1}
	&addline($status,"Check /usr/tmp permissions","/usr/tmp should be chmod 1777");

	$status = 0;
	if (($uid != 0) or ($gid != 0)) {$status = 1}
	&addline($status,"Check /usr/tmp ownership","/usr/tmp should be owned by root:root");

	$mods = -1;
	$options = "";
	if ($filesystem{"/usr/tmp"}) {
		$mods = 0;
		if ($filesystem{"/tmp"}{options} =~ /noexec/) {$mods++ ; $options .= " noexec"}
		if ($filesystem{"/tmp"}{options} =~ /nosuid/) {$mods++ ; $options .= " nosuid"}
	}
	if ($options eq "") {$options = " none"}

	if ($mods == -1) {
		my ($dev,$ino,$mode,$nlink,$uid,$gid,$rdev,$size,$atime,$mtime,$ctime,$blksize,$blocks) = lstat("/usr/tmp");
		if ((-l "/usr/tmp") and ($ino ne $tmpino)) {
			&addline(0,"Check /usr/tmp is mounted as a filesystem or is a symlink to /tmp","/usr/tmp should either be symlinked to /tmp or mounted as a filesystem");
		} else {
			&addline(1,"Check /usr/tmp is mounted as a filesystem","/usr/tmp should either be symlinked to /tmp or mounted as a filesystem");
		}
	}
	elsif ($mods < 2) {
		&addline(0,"Check /usr/tmp is mounted as a filesystem","/usr/tmp should either be symlinked to /tmp or mounted as a filesystem");
		&addline(1,"Check /usr/tmp is mounted noexec,nosuid","/usr/tmp isn't mounted with the noexec,nosuid options (currently:$options). You should consider adding a mountpoint into /etc/fstab for /usr/tmp with those options");
	}
	else {
		&addline(0,"Check /usr/tmp is mounted as a filesystem","/usr/tmp should either be symlinked to /tmp or mounted as a filesystem");
		&addline(0,"Check /usr/tmp is mounted noexec,nosuid","/usr/tmp isn't mounted with the noexec,nosuid options (currently:$options). You should consider adding a mountpoint into /etc/fstab for /usr/tmp with those options");
	}

	$mods = -1;
	$options = "";
	if ($filesystem{"/dev/shm"}) {
		$mods = 0;
		if ($filesystem{"/dev/shm"}{options} =~ /noexec/) {$mods++ ; $options .= " noexec"}
		if ($filesystem{"/dev/shm"}{options} =~ /nosuid/) {$mods++ ; $options .= " nosuid"}
	}
	if ($options eq "") {$options = " none"}
	if ($mods == -1) {
	}
	elsif ($mods < 2) {
		&addline(1,"Check /dev/shm is mounted noexec,nosuid","/dev/shm isn't mounted with the noexec,nosuid options (currently:$options). You should consider adding a mountpoint into /etc/fstab for /dev/shm with those options");
	}
	else {
		&addline(0,"Check /dev/shm is mounted noexec,nosuid","/dev/shm isn't mounted with the noexec,nosuid options (currently:$options). You should consider adding a mountpoint into /etc/fstab for /dev/shm with those options");
	}

	$status = 0;
	@conf = `cat /etc/resolv.conf`;
	chomp @conf;
	if (my @ls = grep {$_ =~ /^nameserver\s+127\.0\.0\.1/} @conf) {$status = 1}
	if (my @ls = grep {$_ =~ /^nameserver\s+localhost/} @conf) {$status = 1}
	&addline($status,"Check /etc/resolv.conf for localhost entry","You should not specify 127.0.0.1 or localhost as a nameserver in /etc/resolv.conf - use the servers main IP address instead");

	$status = 0;
	@conf = `fuser 53/udp`;
	chomp @conf;
	my $check = $conf[0];
	if ($check eq "here: 53") {$check = $conf[1]}
	if ($check) {
		@conf = `cat /etc/named.conf`;
		chomp @conf;
		if (my @ls = grep {$_ =~ /^\s*(recursion\s+no|allow-recursion)/} @conf) {$status = 0} else {$status = 1}
		&addline($status,"Check /etc/named.conf for recursion restrictions","You have a local DNS server running but do not have any recursion restrictions set in /etc/named.conf. This is a security and performance risk and you should look at restricting recursive lookups to the local IP addresses only");
	}

	$status = 0;
	@conf = `runlevel`;
	chomp @conf;
	my (undef,$runlevel) = split(/\s/,$conf[0]);
	if ($runlevel != 3) {$status = 1}
	&addline($status,"Check server runlevel","The servers runlevel is currently set to $runlevel. For a secure server environment you should only run the server at runlevel 3. You can fix this by editing /etc/inittab and changing the initdefault line to:<br><b>id:3:initdefault:</b></br>and then rebooting the server");

	$status = 0;
	if (-e "/var/spool/cron/nobody") {$status = 1}
	&addline($status,"Check nobody cron","You have a nobody cron log file - you should check that this has not been created by an exploit");

	$status = 0;
	my ($isfedora, $isrh, $version, $conf) = 0;
	if (-e "/etc/fedora-release") {
		($version) = Cpanel::cPanelFunctions::getversionfromfile('/etc/fedora-release');
		$isfedora = 1;
		$conf = `cat /etc/fedora-release`;
	} elsif (-e "/etc/redhat-release") {
		($version) = Cpanel::cPanelFunctions::getversionfromfile('/etc/redhat-release');
		$conf = `cat /etc/redhat-release`;
		$isrh = 1;
	}
	chomp $conf;

	if ($isrh or $isfedora) {
		if (($isfedora and $version < 5) or ($isrh and $version =~ /^7/) or ($isrh and $version =~ /^8/) or ($isrh and $version =~ /^9/)) {$status = 1}
		&addline($status,"Check Operating System support","It appears that you are running an OS - <i>$conf</i> - that is no longer supported either by the vendor or FedoraLegacy which means that you will be receiving no OS updates and should consider moving to an OS that is supported");
	}

	print "<tr><td>&nbsp;</td><td>&nbsp;</td></tr>\n";
}
# end servercheck
###############################################################################
# start whmcheck
sub whmcheck {
	my $status = 0;
	print "<tr class='scellheader'><td>WHM Settings Check</td><td align='center'>Status</td><td>Comment</td></tr>\n";

	my $version;
	my $oversion = `cat /usr/local/cpanel/version`;
	chomp $oversion;
	my $nversion;
	if ($oversion =~ /\-(.*)\_/) {
		$version = $1;
		use LWP::UserAgent;
		my $ua = LWP::UserAgent->new;
		my $req=HTTP::Request->new(GET => "http://httpupdate.cpanel.net/cpanelsync/$version/cpanel/version");
		my $res=$ua->request($req);
		if ($res->is_success) {
			$nversion=$res->content;
			chomp $nversion;
			if ($nversion ne $oversion) {$status = 1}
		} else {$status = -1}
	} else {$status = -1}
	if ($status == -1) {
		&addline($status,"Check cPanel version","Could not determine the latest version of the version of cPanel");
	} else {
		&addline($status,"Check cPanel version","Your current version of cPanel is $oversion, the latest available is $nversion, you should consider upgrading to ensure bugs and security patches are up to date");
	}

	$status = 0;
	unless ($CPCONF{alwaysredirecttossl}) {$status = 1}
	&addline($status,"Check cPanel login is SSL only","You should check <i>WHM > <b><a href='/scripts2/tweaksettings' target='_blank'>Tweak Settings</a></b> > Always redirect users to the ssl/tls ports when visiting /cpanel, /webmail, etc.</i>");

	unless ($CPCONF{maildir}) {
		$status = 0;
		unless ($CPCONF{popfloodcheck}) {$status = 1}
		&addline($status,"Check POP flood protection","You should check <i>WHM > <b><a href='/scripts2/tweaksettings' target='_blank'>Tweak Settings</a></b> > Attempt to prevent pop3 connection floods</i>");
	}

	$status = 0;
	unless ($CPCONF{skipboxtrapper}) {$status = 1}
	&addline($status,"Check boxtrapper is disabled","Having boxtrapper enabled can very easily lead to your server being listed in common RBLs and usually has the effect of increasing the overall spam load, not reducing it. You should disable it in <i>WHM > <b><a href='/scripts2/tweaksettings' target='_blank'>Tweak Settings</a></b> > BoxTrapper Spam Trap</i>");

	$status = 0;
	unless ($CPCONF{maxemailsperhour}) {$status = 1}
	&addline($status,"Check max emails per hour is set","To limit the damage that can be caused by potential spammers on the server you should set a value for <i>WHM > <b><a href='/scripts2/tweaksettings' target='_blank'>Tweak Settings</a></b> > The maximum each domain can send out per hour</i>");

	$status = 0;
	if ($CPCONF{resetpass}) {$status = 1}
	&addline($status,"Check whether users can reset passwords via email","This option has been vulnerable in the past, so you should uncheck <i>WHM > <b><a href='/scripts2/tweaksettings' target='_blank'>Tweak Settings</a></b> > Allow cPanel users to reset their password via email</i>");

	unless ($CPCONF{nativessl} eq undef) {
		$status = 0;
		unless ($CPCONF{nativessl}) {$status = 1}
		&addline($status,"Check whether native cPanel SSL is enabled","You should enable this option so that lfd tracks SSL cpanel login attempts <i>WHM > <b><a href='/scripts2/tweaksettings' target='_blank'>Tweak Settings</a></b> > Use native SSL support if possible, negating need for Stunnel</i>");
	}

	$status = 0;
    my $cc = '/usr/bin/cc';
    while ( readlink($cc) ) {
        $cc = readlink($cc);
    }
    if ( $cc !~ /^\// ) { $cc = '/usr/bin/' . $cc; }
    my $mode = substr( sprintf( "%o", ( ( stat($cc) )[2] ) ), 2, 4 );
    if ( $mode > 750 ) {$status = 1}
	&addline($status,"Check compilers","You should disable compilers <i>WHM > Tweak Security > <b><a href='/scripts2/tweakcompilers' target='_blank'>Compilers Tweak</a></b></i>");

	$status = 0;
	my @conf = `cat /etc/pure-ftpd.conf`;
	chomp @conf;
	if (my @ls = grep {$_ =~ /^NoAnonymous\s*(no|off)/i} @conf) {$status = 1}
	&addline($status,"Check Anonymous FTP access","Used as an attack vector by hackers and should be disabled unless actively used <i>WHM > <b><a href='/scripts2/tweakftp' target='_blank'>FTP Configuration</a></b> > Disable Anonymous Ftp</i>");

	$status = 0;
	if ($CPCONF{allowremotedomains}) {$status = 1}
	&addline($status,"Check allow remote domains","User can park domains that resolve to other servers on this server. You should disable WHM > <b><a href='/scripts2/tweaksettings' target='_blank'>Tweak Settings</a></b> > Allow Creation of Parked/Addon Domains that resolve to other servers");

	$status = 0;
	unless ($CPCONF{blockcommondomains}) {$status = 1}
	&addline($status,"Check block common domains","User can park common domain names on this server. You should disable WHM > <b><a href='/scripts2/tweaksettings' target='_blank'>Tweak Settings</a></b> > Prevent users from parking/adding on common internet domains");

	$status = 0;
	if ($CPCONF{allowparkonothers}) {$status = 1}
	&addline($status,"Check allow park domains","User can park/addon domains that belong to other users on this server. You should disable WHM > <b><a href='/scripts2/tweaksettings' target='_blank'>Tweak Settings</a></b> > Allow users to Park/Addon Domains on top of domains owned by other users");

	$status = 0;
	@conf = `cat /etc/cpupdate.conf`;
	chomp @conf;
	if (my @ls = grep {$_ =~ /^SYSUP=manual/} @conf) {$status = 1}
	&addline($status,"Check package updates","You have package updating disabled, this can pose a security risk as OS vendor and cPanel security updates may not be applied in a timely manner <i>WHM > <b><a href='/scripts2/updateconf' target='_blank'>Update Config</a></b> >cPanel Package Updates > Automatic</i>");

	$status = 0;
	if (my @ls = grep {$_ =~ /^RPMUP=manual/} @conf) {$status = 1}
	&addline($status,"Check security updates","You have security updating disabled, this can pose a security risk as OS vendor and cPanel and perl module security updates may not be applied in a timely manner <i>WHM > <b><a href='/scripts2/updateconf' target='_blank'>Update Config</a></b> >Security Package Updates > Automatic</i>");

	$status = 0;
	unless (-e "/etc/melangedisable") {$status = 1}
	&addline($status,"Check melange chat server","The Melange Chat Server has been deprecated by cPanel and as such should be considered a security concern. You should enable WHM > <b><a href='/scripts2/tweaksettings' target='_blank'>Tweak Settings</a></b> > Do not start deprecated Melange 1.10 chat server");

	print "<tr><td>&nbsp;</td><td>&nbsp;</td></tr>\n";
}
# end whmcheck
###############################################################################
# start mailcheck
sub mailcheck {
	my $status = 0;
	print "<tr class='scellheader'><td>Exim Check</td><td align='center'>Status</td><td>Comment</td></tr>\n";
	if (-e "/root/.forward") {
		if (-z "/root/.forward") {$status = 1}
	} else {$status = 1}
	&addline($status,"Check root forwarder","The root account should have a forwarder set so that you receive essential email from your server");

	$status = 0;
	my @eximconf = `cat /etc/exim.conf`;
	chomp @eximconf;
	if (my @ls = grep {$_ =~ /^\s*log_selector/} @eximconf) {
		if (($ls[0] !~ /\+all/) and ($ls[0] !~ /\+arguments/)) {$status = 1}
	} else {$status = 1}
	&addline($status,"Check exim for extended logging","You should enable extended exim logging to enable easier tracking potential outgoing spam issues. Add:<br><b>log_selector = +arguments +subject</b><br>to the first textarea in the Advanced Mode Exim Configuration <b><a href='/scripts2/displayeximconfforedit?advanced=1' target='_blank'>Editor</a></b>");

	$status = 0;
	unless ($CPCONF{maildir}) {$status = 1}
	&addline($status,"Check for maildir conversion","cPanel have deprecated the old mbox format for POP3 and IMAP (cppop and uwimap) in favour of courier-imap. Since the focus is now on courier-imap you should consider converting from mbox to maildir using the script:<br><b>/scripts/convert2maildir</b><br>The main affects of doing this for end-users is that Neomail is removed and Squirrelmail users will have to re-subscribe to their IMAP folders");

	print "<tr><td>&nbsp;</td><td>&nbsp;</td></tr>\n";
}
# end mailcheck
###############################################################################
# start phpcheck
sub phpcheck {
	my $status = 0;
	print "<tr class='scellheader'><td>PHP Check</td><td align='center'>Status</td><td>Comment</td></tr>\n";

	my @conf = `cat /usr/local/lib/php.ini`;
	if (-e "/opt/suphp_php_bin/php.ini") {
		@conf = `cat /opt/suphp_php_bin/php.ini`;
	}
	chomp @conf;
	if (my @ls = grep {$_ =~ /^enable_dl\s*=\s*(on|yes)/i} @conf) {
		$status = 1;
	}
	&addline($status,"Check php for enable_dl","You should modify /usr/local/lib/php.ini and set:<br><b>enable_dl = off</b></br>This prevents users from loading php modules that affect everyone on the server. Note that if use dynamic libraries, such as ioncube, you will have to load them directly in php.ini");
	
	$status = 1;
	if (my @ls = grep {$_ =~ /^disable_functions\s*=\s*([a-zA-Z]+)/i} @conf) {
		$status = 0;
	}
	&addline($status,"Check php for disable_functions","You should modify /usr/local/lib/php.ini and disable commonly abused php functions, e.g.:<br><b>disable_functions = show_source, system, shell_exec, passthru, exec, phpinfo, popen, proc_open</b></br>Some client web scripts may break with some of these functions disabled, so you may have to remove them from this list");

	$status = 0;
	unless ($CPCONF{phpopenbasedirhome}) {$status = 1}
	&addline($status,"Check php open_basedir protection","To prevent PHP scripts from straying outside their cPanel account, you should check <i>WHM > Tweak Security > <b><a href='/scripts2/tweakphpdir' target='_blank'>php open_basedir Tweak</a></b></i>");

	$status = 0;
	if (-e "/etc/buildapache/config.pl") {
		require "/etc/buildapache/config.pl";
		unless ($SETMODULE{'phpsuexec'}) {$status = 1}
	} else {$status = 1}
	&addline($status,"Check phpsuexec","To reduce the risk of hackers accessing all sites on the server from a compromised PHP web script, you should enable phpsuexec when you build apache/php. Note that there are sideeffects when enabling phpsuexec on a server and you should be aware of these before enabling it");

	print "<tr><td>&nbsp;</td><td>&nbsp;</td></tr>\n";
}
# end phpcheck
###############################################################################
# start apachecheck
sub apachecheck {
	my $status = 0;
	print "<tr class='scellheader'><td>Apache Check</td><td align='center'>Status</td><td>Comment</td></tr>\n";

	my @conf = `cat /usr/local/apache/conf/httpd.conf`;
	chomp @conf;
	if (my @ls = grep {$_ =~ /^LoadModule\s+security_module\s+libexec\/mod_security.so/} @conf) {
		$status = 0;
	} else {$status = 1}
	&addline($status,"Check apache for mod_security","You should install the mod_security apache module either through WHM > <b><a href='/scripts2/getthemes?modules=1' target='_blank'>Addon Modules</a></b> or from source to help prevent exploitation of vulnerable web scripts");

	$status = 0;
	if (my @ls = grep {$_ =~ /^LoadModule\s+evasive_module\s+libexec\/mod_evasive.so/} @conf) {
		$status = 0;
	} else {$status = 1}
	&addline($status,"Check apache for mod_evasive","You should install the mod_evasive apache module from source to help prevent DOS attacks against apache. Note that this module breaks FrontPage functionality");

	$status = 0;
	if (my @ls = grep {$_ =~ /^RLimitCPU/} @conf) {
		$status = 0;
	} else {$status = 1}
	&addline($status,"Check apache for RLimitCPU","You should set a value RLimitCPU to prevent runaway scripts from consuming server resources - DOS exploits can typically do this. A quick way to set this is to use WHM > <b><a href='/scripts/apachelimits' target='_blank'>Modify Apache Memory Usage</a></b>");

	$status = 0;
	if (my @ls = grep {$_ =~ /^RLimitMEM/} @conf) {
		$status = 0;
	} else {$status = 1}
	&addline($status,"Check apache for RLimitMEM","You should set a value RLimitMEM to prevent runaway scripts from consuming server resources - DOS exploits can typically do this. A quick way to set this is to use WHM > <b><a href='/scripts/apachelimits' target='_blank'>Modify Apache Memory Usage</a></b>");

	$status = 0;
	unless ($CPCONF{userdirprotect}) {$status = 1}
	&addline($status,"Check mod_userdir protection","To prevents users from stealing bandwidth or hackers hiding access to your servers, you should check <i>WHM > Tweak Security > <b><a href='/scripts2/tweakmoduserdir' target='_blank'>mod_userdir Tweak</a></b></i>");

	$status = 0;
	unless (-e "/usr/local/apache/bin/suexec") {$status = 1}
	&addline($status,"Check SUEXEC","To reduce the risk of hackers accessing all sites on the server from a compromised CGI web script, you should enable <i>WHM > <b><a href='/scripts/suexec' target='_blank'>Enable/Disable SuExec</a></b></i>");
	
	print "<tr><td>&nbsp;</td><td>&nbsp;</td></tr>\n";
}
# end apachecheck
###############################################################################
# start sshtelnetcheck
sub sshtelnetcheck {
	my $status = 0;
	print "<tr class='scellheader'><td>SSH/Telnet Check</td><td align='center'>Status</td><td>Comment</td></tr>\n";

	my @sshconf = `cat /etc/ssh/sshd_config`;
	chomp @sshconf;
	if (my @ls = grep {$_ =~ /^\s*Protocol/} @sshconf) {
		if ($ls[0] =~ /1/) {$status = 1}
	} else {$status = 1}
	&addline($status,"Check SSHv1 is disabled","You should disable SSHv1 by editing /etc/ssh/sshd_config and setting:<br><b>Protocol 2</b>");

	$status = 0;
	if (my @ls = grep {$_ =~ /^\s*Port/} @sshconf) {
		if ($ls[0] =~ /\b22\b/) {$status = 1}
	} else {$status = 1}
	&addline($status,"Check SSH on non-standard port","You might want to consider moving SSH to a non-standard port to avoid basic SSH port scans by editing /etc/ssh/sshd_config and setting:<br><b>Port nnnn</b><br>Where nnnn is a port of your choosing. Don't forget to open the port in the firewall first!");

	$status = 0;
	if (my @ls = grep {$_ =~ /^\s*PasswordAuthentication/} @sshconf) {
		if ($ls[0] =~ /\byes\b/i) {$status = 1}
	} else {$status = 1}
	&addline($status,"Check SSH PasswordAuthentication","For ultimate SSH security, you might want to consider disabling PasswordAuthentication and only allow access using PubkeyAuthentication. For more information read <b><a href='http://www.securityfocus.com/infocus/1810' target='_blank'>this article</a></b> and <b><a href='http://www.unixwiz.net/techtips/putty-openssh.html\#keypair' target='_blank'>this article</a></b>");

	$status = 0;
	my @telnet = `fuser 23/tcp`;
	chomp @telnet;
	my $check = $conf[0];
	if ($check eq "here: 23") {$check = $conf[1]}
	if ($check) {$status = 1}
	&addline($status,"Check telnet port 23 is not in use","It appears that something is listening on port 23 which is normally used for telnet. Telnet is an insecure protocol and you should disable the telnet daemon if it is running");

	$status = 0;
	my @profile = `cat /etc/profile`;
	chomp @profile;
	if (grep {$_ =~ /^LIMITUSER=\$USER/} @profile) {
		$status = 0;
	} else {$status = 1}
	&addline($status,"Check shell limits","You should enable shell resource limits to prevent shell users from consuming server resources - DOS exploits typically do this. A quick way to set this is to use WHM > <b><a href='/scripts2/modlimits' target='_blank'>Shell Fork Bomb Protection</a></b>");

	$status = 0;
	my @proc = `cat /var/cpanel/killproc.conf`;
	chomp @proc;
	if (@proc < 9) {$status = 1}
	&addline($status,"Check Background Process Killer","You should enable each item in the WHM > <b><a href='/scripts2/dkillproc' target='_blank'>Background Process Killer</a></b>");

	print "<tr><td>&nbsp;</td><td>&nbsp;</td></tr>\n";
}
# end sshtelnetcheck
###############################################################################
# start servicescheck
sub servicescheck {
	print "<tr class='scellheader'><td>Unnecessary Server Services Check</td><td align='center'>Status</td><td>Comment</td></tr>\n";
	my $status = 0;
	my @services = ("cups","xfs","atd","nfslock","canna","FreeWnn","cups-config-daemon","iiim","mDNSResponder","nifd","rpcidmapd","bluetooth","anacron","gpm");
	my @chkconfig = `chkconfig --list`;
	chomp @chkconfig;

	foreach my $service (@services) {
		$status = 0;
		if (my @ls = grep {$_ =~ /^$service\b/} @chkconfig) {
			if ($ls[0] =~ /\:on/) {$status = 1}
		}
		&addline($status,"Check server startup for $service","On most servers $service isn't needed and should be stopped:<br><b>service $service stop<br>chkconfig $service off<br>chkconfig --del $service</b>");
	}

	print "<tr><td>&nbsp;</td><td>&nbsp;</td></tr>\n";
}
# end servicescheck
###############################################################################

1;

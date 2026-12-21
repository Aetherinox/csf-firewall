###############################################################################
# Copyright 2006, Way to the Web Limited
# URL: http://www.waytotheweb.com
# Email: sales@waytotheweb.com
###############################################################################

This is an exclusive! add-on product for cPanel servers running on Linux.

This suite of scripts provides:

   1. A straight-forward SPI iptables firewall script
   2. A daemon process that checks for Login Authentication
   3. A WHM configuration interface

The reason we have developed this suite is that we have found over the years of 
providing cPanel server services that many of the tools available for the task 
are either over-complex, not cPanel friendly, or simply aren't as effective as 
they could be.


This document contains:

1. Introduction

2. csf Principles

3. lfd Principles

4. csf Command Line Options

5. lfd Command Line Options

6. Login Tracking

7. Advanced Allow/Deny Filters


1. Introduction
###############


Firewall (csf)
==============

We have developed an SPI iptables firewall that may not be as complicated and 
comprehensive as others, but is straight-forward, easy and flexible to configure 
and secure with more checks to ensure smooth operation.

It is preconfigured to work on a cPanel server with all the standard cPanel
ports open. It also auto-configures your SSH port if it's non-standard on
installation.

Login Failure Daemon (lfd)
==========================

To complement the ConfigServer Firewall, we have developed a daemon process that 
runs all the time and periodically (every X seconds) scans the latest log file 
entries for login attempts against your server that continually fail within a 
short period of time. Such attempts are often called "Brute-force attacks" and 
the daemon process responds very quickly to such patterns and blocks offending 
IP's quickly. Other similar products run every x minutes via cron and as such 
often miss break-in attempts until after they've finished, our daemon eliminates 
such long waits and makes it much more effective at performing its task.

lfd is also integrated into chkservd on installation so that the WHM > Service
Manager > will restart lfd if it fails for any reason.

WHM Configuration Interface
===========================

To help with the ease and flexibility of the suite we have developed a front-end 
to both csf and lfd which is accessible by the root account through WHM. From 
there you can modify the configuration files and stop, start and restart the 
applications and check their status. This makes configuring and managing the 
firewall very simple indeed.


2. csf Principles
#################

The idea with csf, as with most iptables firewall configurations, is to block 
everything and then allow through only those connections that you want. This is 
done in iptables by DROPPING all connections in and out of the server on all 
protocols. Then allow traffic in and out from existing connections. Then open 
ports up in and outgoing for both TCP and UDP individually.

This way we can control exactly what traffic is alloed in and out of the server 
and helps protect the server from malicious attack.

In particular it prevents unathourised access to network daemons that we want to 
restrict access by IP address, and also should a service suffer a compromise, it 
can help prevent access to compromise networks daemons, a typical example being 
a hackers sshd daemon running on a random open port. Perhaps the greatest of 
reasons is to help mitigate the effects of suffering a root compromise where 
often they only way to take advantage of such a failure is to open a daemon for 
the hacker to access the server on. While this won't prevent root compromises, 
it can help slow them down enough for you to notice and react.

Another way that a port filtering firewall can help is when a user level 
compromise occurs and a hacker installs DOS tools to effect other servers. A 
firewall configured to block outgoing connections except on specific ports can 
help prevent DOS attacks from working and make it immediately apparent to you 
from the system logs.

csf has been designed to keep this configuration simple, but still flexible 
enough to give you options to suite your server environment. Often firewall 
scripts can become cumbersome of complex making it impossible to identify where 
problems lie and to easily fix them.

You may see access to familiar ports being blocked. This can happen if the
source port is <1024. Connections to reserved ports (0 -> 1023) should only
ever come in on ephemeral ports (>1023) and those that don't are blocked. The
exception to this rules is for connections from DNS server to DNS server which
sometimes occur from port 53 to port 53 and that is catered for within the
firewall and the DNS_ZONE setting.


3. lfd Principles
#################

One of the bext ways to protect the server from inbound attack against network 
daemons is to monitor their authentication logs. Invalid login attempts which 
happen in a short space of time from the same source can often mean someone is 
attempting to brute-force their way into the server, usually by guessing 
usernames and passwords and therefore generating authentication and login 
failures.

lfd can monitor the most commonly abused protocols, SSHD, POP3, IMAP, FTP and 
HTTP password protection. Unlike other applications, lfd is a daemon process 
that monitors logs continuously and so can react within seconds of detecting 
such attempts. It also monitors across protocols, so if attempts are made on 
different protocols in a short space of time, all those attempts will be counted 
against the threshold.

Once the number of failed login attempts is reached, lfd immediately forks a
sub-process and uses csf to block the offending IP address from both in and
outgoing connections. Stopping the attack in its tracks in a quick and timely
manner. Other applications that use cron job timings to run usually completely
miss brute force attacks as they run usually every 5 minutes or by which time
the attack could be over, or simply biding its time. In the meantime lfd will
have block the offenders IP address.

By running the block and alert email actions in a sub-process, the main daemon
can continue monitoring the logs without delay.

If you want to know when lfd blocks an IP address you can enable the email
alert (which is on by default) and you should watch the log file in
/var/log/lfd.log. If you use logcheck, you can add it to your log monitoring
by editing logcheck.sh and adding the line:

$LOGTAIL /var/log/lfd.log >> $TMPDIR/check.$$      

Add it in amongst the other logs that you have selected.


4. csf Command Line Options
###########################

You can view the csf command line options by using:

# csf -h

ConfigServer Firewall (http://www.configserver.com/cp/csf/)
csf: v0.1b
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

These options allow you to easily and quickly control and view csf. All the 
configuration files for csf are in /etc/csf and include:

csf.conf - the main configuration file, it has helpful comments explaining what 
each option does
csf.allow - a lst of IP's and CIDR addresses that should always be allowed 
through the firewall
csf.deny - a lst of IP's and CIDR addresses that should never be allowed through 
the firewall

If you modify any of the files listed above, you will need to restart csf to 
have them take effect. If you use the command line options to add or deny IP 
addresses, then csf automatically does this for you.


5. lfd Command Line Options
###########################

lfd doesn't have any command line options of its own but is controlled through 
the init script /etc/init.d/lfd which stops and starts the daemon. It is 
configured using the /etc/csf/csf.conf file.

The best way to see what lfd is up to is to take a look in /var/log/lfd.log 
where its activities are logged.

If you have problems getting lfd to start you can edit /etc/csf/lfd.pl and set 
the $debug variable to 1. This will prevent the daemon process from forking and 
allow you to see any perl errors that might be occuring.

The email alert uses the file /etc/csf/alert.txt. Care should be taken if you
modify that file to maintain the correct format.

The email tracking uses the file /etc/csf/tracking.txt. Care should be taken if
you modify that file to maintain the correct format.


6. Login Tracking
#################

Login tracking is an extension of lfd, it keeps track of POP3 and IMAP logins
and limits them to X connections per hour per account per IP address. It uses
iptables to block offenders to the appropriate protocol port only and flushes
them every hour and starts counting logins afresh. All of these blocks are
temporary and can be cleared manually by restarting csf.

There are two settings, one of POP3 and one for IMAP logins. It's generally
not a good idea to track IMAP logins as many clients login each time to perform
a protocol transaction (there's no need for them to repeatedly login, but you
can't avoid bad client programming!). So, if you do have a need to have some
limit to IMAP logins, it is probably best to set the login limit quite high.

If you want to know when lfd temporarily blocks an IP address you can enable
the email tracking alerts option (which is on by default)


7. Advanced Allow/Deny Filters
##############################

In /etc/csf.allow and /etc/csf.deny you can add more complex port and ip
filters using the following format (you must specify a port AND an IP address):

tcp/udp:in/out:s/d=port:s/d=ip

Broken down:

tcp/udp  : EITHER tcp OR udp protocol
in/out   : EITHER incoming OR outgoing connections
s/d=port : EITHER source OR destination port number (use a _ for a port range)
s/d=port : EITHER source OR destination IP address

Examples:

# TCP connections inbound to port 3306 from IP 11.22.33.44
tcp:in:d=3306:s=11.22.33.44

# UDP connections outbound to port 22 on IP 11.22.33.44
udp:out:d=22:d=11.22.33.44

Note: If omitted, the default protocol is set to "tcp", the default connection
direction is set to "in", so:

# TCP connections inbound to port 22 from IP 44.33.22.11
d=22:s=44.33.22.11

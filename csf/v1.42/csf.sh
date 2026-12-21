#!/bin/sh
#
###############################################################################
# lfd
#
# Written by Jonathan Michaelson <jonathan@waytotheweb.com>
# A daemon that provides a method to track generic POP3 or IMAP logins and then
# email (in future:also block) the user if they exceed the number of accesses
# per given minutes allowed.
#
# Copyright 2006 Way to the Web Limited (http://www.waytotheweb.com)
###############################################################################
#
# chkconfig: 2345 80 30
# description: ConfigServer Firewall

[ -f /usr/sbin/csf ] || exit 0

# Source function library.
. /etc/init.d/functions

# Source networking configuration.
. /etc/sysconfig/network

# Check that networking is up.
[ ${NETWORKING} = "no" ] && exit 0

DAEMON=/usr/sbin/csf

# See how we were called.
case "$1" in
  start)
	echo -n "Starting csf:"
	$DAEMON -s
	success
	echo
	;;
  stop)
	echo -n "Stopping csf:"
	$DAEMON -f
	success
	echo
	;;
  status)
        echo -n "Status of csf:"
	$DAEMON -l
	echo
        ;;
  restart)
	$0 stop
	$0 start
	;;
  *)
	echo "Usage: service lfd start|stop|restart|status"
	exit 1
esac

exit 0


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
# description: Login Failure Daemon

[ -f /usr/sbin/lfd ] || exit 0

# Source function library.
. /etc/init.d/functions

# Source networking configuration.
. /etc/sysconfig/network

# Check that networking is up.
[ ${NETWORKING} = "no" ] && exit 0

PID=/var/run/lfd.pid
DAEMON=/usr/sbin/lfd

# See how we were called.
case "$1" in
  start)
	if [ -e $PID ]; then
	  echo -n "Stopping lfd:"
	  kill `cat $PID` 2>&1 > /dev/null
	  success
	  echo
	fi

	echo -n "Starting lfd:"
	$DAEMON
	success
	replace 'lfd:0' 'lfd:1' -- /etc/chkserv.d/chkservd.conf 2>&1 > /dev/null
	service chkservd restart 2>&1 > /dev/null
	echo
	;;
  stop)
	echo -n "Stopping lfd:"
	if [ -e $PID ]; then
	  kill `cat $PID` 2>&1 > /dev/null
	  success
	  echo
	else
	  failure
	  echo
	fi
	replace 'lfd:1' 'lfd:0' -- /etc/chkserv.d/chkservd.conf 2>&1 > /dev/null
	service chkservd restart 2>&1 > /dev/null
	;;
  status)
        echo -n "Status of lfd:"
	if [ -e $PID ]; then
	  pid=`head -1 $PID`
	  alive=`ps ax | awk '{ print $1 }' | grep '^'$pid'$'`
          if [ -z "$alive" ] ; then failure; else success; fi
	  echo
	else
	  failure
	  echo
	fi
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


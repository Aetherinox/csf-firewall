#!/bin/sh
echo "Disabling apf and bfd..."
echo

apf -f
rm -fv /etc/cron.daily/fw
rm -fv /etc/cron.d/bfd
/sbin/chkconfig apf off

echo
echo "...Done"

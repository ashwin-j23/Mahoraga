#!/bin/sh
touch /var/log/auth.log
/usr/sbin/sshd -E /var/log/auth.log
nginx
exec python /opt/mahoraga/mahoraga.py --config /etc/mahoraga/config.yaml run

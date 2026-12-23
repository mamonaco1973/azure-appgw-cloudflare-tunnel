#!/bin/bash
# ==============================================================================
# sftp.sh.tpl — an SFTP-only OpenSSH server with one locked-down user
#
# Rendered by Terraform (templatefile) and run once by cloud-init.
#
# The user, ${sftp_user}:
#
#   key only          the one public key below; no password is ever set
#                     and password logins are off for everyone
#   SFTP only         ForceCommand internal-sftp: no shell, no commands,
#                     no port, agent or X11 forwarding, no tunnels
#   own directory     ChrootDirectory: the user's "/" is
#                     /sftp/${sftp_user}, and nothing above it exists for
#                     them. They land in, and can write to, /upload.
#   only this user    AllowUsers: no other account can log in over SSH
#                     at all (administration is through Run Command)
#
# A chroot directory must be owned by root and not writable by anyone
# else (sshd refuses the login otherwise), which is why the user writes
# to the upload/ directory inside it rather than to its top.
#
# The authorized key lives in /etc/ssh/authorized_keys/, owned by root,
# outside the chroot: the user can neither see nor change it.
# ==============================================================================

set -euo pipefail

exec > >(tee -a /var/log/${prefix}-sftp-bootstrap.log) 2>&1

export DEBIAN_FRONTEND=noninteractive

# ------------------------------------------------------------------------------
# The user: no password, no shell
# ------------------------------------------------------------------------------

useradd --no-create-home --home-dir /upload --shell /usr/sbin/nologin \
  ${sftp_user}

install -d -o root -g root -m 755 /sftp
install -d -o root -g root -m 755 /sftp/${sftp_user}
install -d -o ${sftp_user} -g ${sftp_user} -m 750 /sftp/${sftp_user}/upload

cat > /sftp/${sftp_user}/upload/README.txt <<'TXT'
This is your SFTP home. You can read and write here, and you cannot see
anything else on this server.
TXT
chown ${sftp_user}:${sftp_user} /sftp/${sftp_user}/upload/README.txt

# ------------------------------------------------------------------------------
# The key
# ------------------------------------------------------------------------------

install -d -o root -g root -m 755 /etc/ssh/authorized_keys
cat > /etc/ssh/authorized_keys/${sftp_user} <<'KEY'
${public_key}
KEY
chmod 644 /etc/ssh/authorized_keys/${sftp_user}

# ------------------------------------------------------------------------------
# sshd
# ------------------------------------------------------------------------------
# A drop-in, read before the rest of sshd_config (first value wins), so
# nothing in the stock file can loosen it.
# ------------------------------------------------------------------------------

cat > /etc/ssh/sshd_config.d/10-${prefix}-sftp.conf <<'SSHD'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers ${sftp_user}

Match User ${sftp_user}
    AuthorizedKeysFile /etc/ssh/authorized_keys/%u
    ChrootDirectory /sftp/%u
    ForceCommand internal-sftp -d /upload
    AllowTcpForwarding no
    AllowAgentForwarding no
    AllowStreamLocalForwarding no
    PermitTunnel no
    X11Forwarding no
    PermitTTY no
SSHD

sshd -t
systemctl restart ssh
echo "NOTE: Bootstrap complete."

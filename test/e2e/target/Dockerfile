# Minimal OpenSSH target for the e2e lab. Trusts Ferret's target CA (mounted or passed via env) and
# nothing else: no passwords, no authorized_keys.
FROM alpine:3.22
RUN apk add --no-cache openssh-server openssh-sftp-server rsync bash python3 \
 && adduser -D -s /bin/bash deploy && adduser -D -s /bin/bash postgres \
 && sed -i -E 's/^(root|deploy|postgres):!*:/\1:*:/' /etc/shadow
COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 22 5432
ENTRYPOINT ["/entrypoint.sh"]

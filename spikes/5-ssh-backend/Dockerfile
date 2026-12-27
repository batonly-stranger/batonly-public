# Stand-in for "A's sandbox" in Mode 3: a minimal sshd with key-only auth.
# The authorized key is injected at build time from .state/ (throwaway key).
FROM alpine:3.20
RUN apk add --no-cache openssh-server bash coreutils python3 git rsync tar \
 && ssh-keygen -A \
 && adduser -D -s /bin/bash sandbox \
 && (passwd -u sandbox 2>/dev/null || sed -i 's/^sandbox:!/sandbox:*/' /etc/shadow) \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config \
 && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config \
 && sed -i 's/^#\?AllowTcpForwarding.*/AllowTcpForwarding yes/' /etc/ssh/sshd_config \
 && echo 'AcceptEnv *' >> /etc/ssh/sshd_config \
 && echo 'LogLevel VERBOSE' >> /etc/ssh/sshd_config \
 && mkdir -p /home/sandbox/.ssh /home/sandbox/work && chown -R sandbox:sandbox /home/sandbox
COPY authorized_keys /home/sandbox/.ssh/authorized_keys
RUN chown sandbox:sandbox /home/sandbox/.ssh/authorized_keys \
 && chmod 600 /home/sandbox/.ssh/authorized_keys && chmod 700 /home/sandbox/.ssh
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]

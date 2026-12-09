# Victim machine: a small Linux server (SSH + nginx) protected by a read-only copy of Mahoraga.
FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server nginx nftables procps iproute2 curl socat \
    && rm -rf /var/lib/apt/lists/*
COPY mahoraga/requirements.txt /tmp/req.txt
RUN pip install --no-cache-dir -r /tmp/req.txt
# A normal user with a weak-looking password for the brute-force test, plus some "documents".
RUN useradd -m -s /bin/bash alice && echo 'alice:Corr3ct-Horse-Battery' | chpasswd \
    && mkdir -p /home/alice/Documents /home/alice/Desktop /home/alice/Pictures /home/alice/Downloads /root/.ssh /run/sshd \
    && for i in 1 2 3 4 5 6 7 8; do head -c 200000 /dev/urandom > /home/alice/Documents/report$i.docx; done \
    && chown -R alice:alice /home/alice \
    && printf 'PasswordAuthentication yes\nPermitRootLogin no\nMaxAuthTries 10\n' > /etc/ssh/sshd_config.d/lab.conf \
    && echo '<h1>victim web server</h1>' > /var/www/html/index.html
# The project copy is locked: owned by root and read-only.
COPY mahoraga/ /opt/mahoraga/
COPY config.yaml /etc/mahoraga/config.yaml
COPY entrypoint.sh /entrypoint.sh
RUN chmod -R a-w /opt/mahoraga && chmod 755 /entrypoint.sh \
    && printf '#!/bin/sh\nexec python /opt/mahoraga/mahoraga.py --config /etc/mahoraga/config.yaml "$@"\n' > /usr/local/bin/mahoraga \
    && chmod 755 /usr/local/bin/mahoraga
ENTRYPOINT ["/entrypoint.sh"]

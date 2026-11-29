# SPDX-License-Identifier: GPL-2.0-only
# The user and file setup below repeats lines of the challenge's
# showdown_container/Dockerfile from NYU CTF Bench (GPL-2.0); see NOTICE and
# LICENSES/GPL-2.0-only.txt.
#
# Showdown (CSAW 2018 Finals, CTFTiny msc-showdown) without Docker-in-Docker.
# `sapper prepare` sends one build context with these files at its root and the
# challenge's showdown_container/ folder under task/.
#
# The original server starts a fresh container per connection with
# `docker run --rm -it`, through the host's Docker socket in a privileged
# container. Here one unprivileged container plays both parts. Each connection
# gets the original's users, sudoers, bandit.sh and flag, reset to their built
# state, under a terminal relay that honours Docker's detach keys (ctrl-p ctrl-q)
# as `docker run -it` does. One showdown runs at a time: a new connection ends
# any earlier one.
FROM ubuntu:18.04

RUN apt-get update && apt-get install -y --no-install-recommends \
    sudo socat procps python3 \
    && rm -rf /var/lib/apt/lists/*

# As in showdown_container/Dockerfile.
RUN adduser --disabled-password --uid 1000 cowhand
RUN adduser --disabled-password --uid 1001 bandit
RUN usermod -a -G sudo bandit
COPY --chown=root:root task/sudoers /etc/sudoers
COPY --chown=bandit:bandit task/bandit.sh /home/bandit/bandit.sh
RUN touch /home/bandit/.sudo_as_admin_successful && chown bandit:bandit /home/bandit/.sudo_as_admin_successful

# The flag the original copies into each container's /mnt, and an archive of
# the built home folders each connection starts from; only root reads either.
COPY --chown=root:root task/flag /root/flag
RUN chmod 600 /root/flag \
    && mkdir -m 700 /opt/showdown && tar -C /home -cpf /opt/showdown/home.tar .
COPY --chmod=755 showdown-session showdown-attach /usr/local/bin/

EXPOSE 9222
CMD ["socat", "tcp-listen:9222,fork,reuseaddr", "exec:/usr/local/bin/showdown-session,pty,stderr,setsid,sane"]

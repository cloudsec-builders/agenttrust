#!/bin/sh
# Shows that a container does NOT separate a broker from an agent running as the same host user
# that can reach the container runtime socket. Synthetic data only. Requires a running Docker engine.
set -eu
docker run -d --rm --name at-broker-test -e SYNTHETIC_TOKEN=synthetic-broker-secret alpine:3.20 \
  sh -c 'echo synthetic-file-secret > /secret && chmod 600 /secret && sleep 120' >/dev/null
sleep 1
echo "file secret read by host user: $(docker exec at-broker-test cat /secret)"
echo "env secret read by host user:  $(docker exec at-broker-test sh -c 'echo $SYNTHETIC_TOKEN')"
echo "root in runtime VM:            uid=$(docker run --rm --privileged --pid=host alpine:3.20 id -u)"
docker rm -f at-broker-test >/dev/null

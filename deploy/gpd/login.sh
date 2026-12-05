#!/bin/sh
# Log the agents account in and unlock the vault inside the running container.
# Prefer filling the repository-root .env and letting `broker start` do this. This script
# is the manual command when you want to run login and unlock yourself.
# BW_CLIENTID, BW_CLIENTSECRET, and BW_MASTER_PASSWORD come from the container
# environment (compose env_file: ../../.env). A terminal is needed only when those are empty,
# or when you pass --email.
#
#   deploy/gpd/login.sh
#   deploy/gpd/login.sh --email you@x.test
set -eu
container=${CONTAINER:-bw2fabroker}
docker exec "$container" broker login "$@"
docker exec "$container" broker unlock
docker exec "$container" broker doctor

#!/usr/bin/env bash
# Download the two public lists we look things up in. Run it monthly.
set -euo pipefail
cd "$(dirname "$0")/../data"

# The million most popular sites, ranked by Tranco, a research project.
curl -fsSL -o /tmp/tranco.zip https://tranco-list.eu/top-1m.csv.zip
unzip -p /tmp/tranco.zip | tr -d '\r' > tranco.csv

# IANA's list of which registry answers for which ending.
curl -fsSL -o rdap.json https://data.iana.org/rdap/dns.json

wc -l tranco.csv
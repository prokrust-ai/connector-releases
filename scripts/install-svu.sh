#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$RUNNER_TEMP"
curl -fsSL --retry 3 -o svu.tar.gz https://github.com/caarlos0/svu/releases/download/v3.4.4/svu_3.4.4_linux_amd64.tar.gz
echo 'f113776c1c4c2a2a3c6e27991efaa8071aafc1ec5644fa77ff809ec69aacd5da  svu.tar.gz' | sha256sum --check
mkdir tools
tar -C tools -xzf svu.tar.gz svu
echo "$RUNNER_TEMP/tools" >> "$GITHUB_PATH"

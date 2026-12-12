#!/usr/bin/env bash

# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (C) 2026 Uri Herrera <uri_herrera@nxos.org>

set -eu

# Install the packaging tools and dependencies declared in debian/control.
apt-get -qq update
apt-get -qq -y install equivs git devscripts lintian --no-install-recommends
mk-build-deps -i -t "apt-get --yes --no-install-recommends" -r

# Build without signing; publish only the nx-casper binary package.
debuild -b -uc -us
mv ../nx-casper_*_all.deb .

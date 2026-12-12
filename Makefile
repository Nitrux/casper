# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (C) 2026 Uri Herrera <uri_herrera@nxos.org>

all:
	set -e; \
	for x in bin/* scripts/casper scripts/casper-bottom/*; do \
		sh -n $$x; \
	done

clean:
	:

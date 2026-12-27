#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# ------------------------------------------------------------------------------
# check_pbs.py - A check plugin for Proxmox Backup Server (PBS).
# Copyright (C) 2026  Nicolai Buchwitz <nb@tipi-net.de>
#
# ------------------------------------------------------------------------------
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA  02111-1307, USA.
# ------------------------------------------------------------------------------

"""Shortcut for check_pve.py --product pbs, needs check_pve.py in the same directory."""

import sys

try:
    from check_pve import CheckPVE, main
except ImportError as e:
    print(f"UNKNOWN - Missing python module: {str(e)}")
    sys.exit(3)

if __name__ == "__main__":
    CheckPVE.default_product = "pbs"
    main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-FSL-1.1-Apache-2.0
# Licensed under the Functional Source License, Version 1.1, Apache 2.0 Future License
# (FSL-1.1-Apache-2.0). See LICENSE-FSL in this directory. Everything outside
# src/incierge/pro/ is Apache-2.0.
"""incierge.pro - the license-gated Pro commands (FSL-1.1-Apache-2.0).

    incierge quarantine check --oracles    deterministic before / after oracle stage
    incierge rollback watch --interval S   continuous rollback reflex

Both call the offline license verifier (``incierge license verify``) first and exit 2 without a valid Pro license.
"""

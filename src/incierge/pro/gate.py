#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-FSL-1.1-Apache-2.0
# Licensed under the Functional Source License, Version 1.1, Apache 2.0 Future License
# (FSL-1.1-Apache-2.0). See LICENSE-FSL in this directory.
"""The Pro gate: a Pro command runs only with a valid offline license; otherwise it refuses with exit code 2."""
from __future__ import annotations

import sys
from typing import Mapping, Optional, Tuple

from incierge import licensing

PRO_TIERS = ("pro", "team", "enterprise")
PURCHASE_URL = "https://checkout.stripe.com/c/pay/prctbl_1UintcCWjv1lGxMYaWooK9xh/prctblitm_VkIUMQSKZljBqm"
RC_REFUSED = 2


def check_pro(*, token: Optional[str] = None, keyring: Optional[Mapping[str, str]] = None,
              now: Optional[float] = None) -> Tuple[bool, str]:
    """(allowed, message). ``token`` None reads INCIERGE_LICENSE_KEY. Fail closed: only a license that verifies and
    whose tier is a Pro tier is allowed. ``keyring`` is a test hook; there is no environment path that supplies one."""
    res = licensing.verify_license(token, keyring=keyring, now=now)
    if not res.valid:
        return False, "license check failed: %s%s" % (res.reason, (" (%s)" % res.detail) if res.detail else "")
    tier = str((res.claims or {}).get("tier") or "")
    if tier not in PRO_TIERS:
        return False, "license tier %r does not include Pro commands (needs one of %s)" % (tier, ", ".join(PRO_TIERS))
    return True, "ok"


def require_pro(feature: str, *, token: Optional[str] = None, keyring: Optional[Mapping[str, str]] = None,
                now: Optional[float] = None, stream=None) -> bool:
    """True when ``feature`` may run. Otherwise prints the refusal (naming ``incierge license verify`` and the purchase
    link) to ``stream`` (stderr) and returns False; the caller exits with RC_REFUSED."""
    ok, message = check_pro(token=token, keyring=keyring, now=now)
    if ok:
        return True
    print("incierge: `%s` is an Incierge Pro command (FSL-1.1-Apache-2.0) and needs a valid license.\n"
          "  %s\n"
          "  Check your key:  incierge license verify   (reads INCIERGE_LICENSE_KEY, or --token-file FILE)\n"
          "  Get a license:   %s" % (feature, message, PURCHASE_URL), file=stream or sys.stderr)
    return False

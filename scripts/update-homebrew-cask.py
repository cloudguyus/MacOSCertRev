#!/usr/bin/env python3
"""Replace version, sha256, and CertScribe artifact names in the Homebrew cask."""

import os
import pathlib
import re
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_text()
version = os.environ["VERSION"]
sha = os.environ["SHA256"]
updated = text
updated = re.sub(r'version "[^"]+"', f'version "{version}"', updated, count=1)
updated = re.sub(r'sha256 "[^"]+"', f'sha256 "{sha}"', updated, count=1)
updated = updated.replace("CertRev-#{version}.zip", "CertScribe-#{version}.zip")
updated = updated.replace('name "CertRev"', 'name "CertScribe"')
updated = updated.replace('app "CertRev.app"', 'app "CertScribe.app"')
updated = updated.replace("CertRev.app", "CertScribe.app")
updated = updated.replace("com.cloudguyus.MacOSCertRev.plist", "com.cloudguyus.CertScribe.plist")
updated = updated.replace("CertRev is ad-hoc signed", "CertScribe is ad-hoc signed")
updated = updated.replace("right-click CertRev", "right-click CertScribe")
if updated == text:
    raise SystemExit("cask version and sha256 were already current, or the file shape changed")
path.write_text(updated)

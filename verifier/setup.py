"""Build the AppSec Verifier runtime, bundling its resources into the wheel.

Like AppSec Analyzer, the runtime resources (schemas/, data/) live at the repo
root for a source checkout, and are copied into the ``appsec_verifier`` package
at build time so a ``pipx install`` (which builds a wheel) carries them. The
package's ``resource_root()`` then finds them in either place. The build also
stamps the commit and its date into ``build-info.json`` for ``--version``.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from setuptools import find_packages, setup
from setuptools.command.build_py import build_py

ROOT = Path(__file__).resolve().parent
RUNTIME_DIRS = ("schemas", "data")

# Single source of the version — read without importing the package.
_VERSION_INFO = ROOT / "appsec_verifier" / "version_info.py"
_version: dict = {"__file__": str(_VERSION_INFO)}
exec(_VERSION_INFO.read_text(encoding="utf-8"), _version)  # noqa: S102
VERSION = _version["ENGINE_VERSION"]


class BuildVerifier(build_py):
    """Copy the runtime resource dirs into the built package and stamp the build."""

    def run(self) -> None:
        super().run()
        target = Path(self.build_lib) / "appsec_verifier"
        for name in RUNTIME_DIRS:
            src = ROOT / name
            if not src.is_dir():
                continue
            dst = target / name
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        stamp = target / _version["BUILD_INFO"]
        info = _version["read_git"](ROOT)
        if info:
            stamp.write_text(json.dumps(info) + "\n", encoding="utf-8")
        else:
            stamp.unlink(missing_ok=True)  # a reused build directory must not keep an old stamp


setup(
    name="appsec-verifier",
    version=VERSION,
    description="Dynamic verification of static security-assessment findings against a running application.",
    long_description=(ROOT / "README.md").read_text(encoding="utf-8"),
    long_description_content_type="text/markdown",
    url="https://github.com/appsec-foundry/appsec-analyzer/tree/main/verifier",
    license="Apache-2.0",
    python_requires=">=3.12",
    packages=find_packages(include=["appsec_verifier", "appsec_verifier.*"]),
    include_package_data=True,
    install_requires=[
        "PyYAML>=6.0",
        "jsonschema>=4.0",
        "httpx>=0.25",
    ],
    extras_require={
        # anthropic-api profile. 0.77 brought output_config; 0.86.x has CVE-2026-34450/-34452 (fixed in 0.87).
        # Below 1: 1.x moved the SDK to httpx2; host_anthropic.py is written against 0.x.
        "agent": ["anthropic>=0.87,<1"],
        # XSS proof browser (VER-009); drives the installed Google Chrome. Pinned to the reviewed release.
        "browser": ["playwright==1.64.1"],
        "dev": ["pytest>=7.0", "anthropic>=0.87,<1"],
    },
    entry_points={"console_scripts": ["appsec-verifier=appsec_verifier.cli:main"]},
    cmdclass={"build_py": BuildVerifier},
)

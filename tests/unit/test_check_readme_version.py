# ABOUTME: Tests for scripts/check_readme_version.py, the release check that
# ABOUTME: the README footer version matches the git tag being released.

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "check_readme_version.py"


def run_check(tag, readme_path):
    return subprocess.run(
        [sys.executable, str(SCRIPT), tag, "--readme", str(readme_path)],
        capture_output=True,
        text=True,
    )


def write_readme(tmp_path, version_line):
    readme = tmp_path / "README.md"
    readme.write_text(f"# TrakBridge\n\nIntro.\n\n{version_line}\n")
    return readme


def footer(version):
    return f"**TrakBridge v{version}** - GPS tracking data bridge."


class TestReadmeVersionCheck:
    def test_matching_version_passes(self, tmp_path):
        readme = write_readme(tmp_path, footer("2.3.1"))
        result = run_check("v2.3.1", readme)
        assert result.returncode == 0, result.stderr
        assert "README version matches v2.3.1" in result.stdout

    def test_stale_version_fails_and_names_both(self, tmp_path):
        readme = write_readme(tmp_path, footer("2.2.1"))
        result = run_check("v2.3.1", readme)
        assert result.returncode == 1
        assert "README says v2.2.1" in result.stderr
        assert "tag is v2.3.1" in result.stderr

    def test_tag_without_v_prefix(self, tmp_path):
        readme = write_readme(tmp_path, footer("2.3.1"))
        result = run_check("2.3.1", readme)
        assert result.returncode == 0, result.stderr

    @pytest.mark.parametrize("tag", ["v2.3.1-rc1", "v2.3.1+build.5"])
    def test_prerelease_tag_matches_base_version(self, tmp_path, tag):
        readme = write_readme(tmp_path, footer("2.3.1"))
        result = run_check(tag, readme)
        assert result.returncode == 0, result.stderr

    def test_missing_footer_fails(self, tmp_path):
        readme = write_readme(tmp_path, "No version line here.")
        result = run_check("v2.3.1", readme)
        assert result.returncode == 1
        assert "No '**TrakBridge vX.Y.Z**' line found" in result.stderr

    def test_unparseable_tag_fails(self, tmp_path):
        readme = write_readme(tmp_path, footer("2.3.1"))
        result = run_check("release-latest", readme)
        assert result.returncode == 1
        assert "not a version tag" in result.stderr

    def test_repo_readme_has_a_version_footer(self):
        """The real README must keep a line the check can find."""
        text = (REPO_ROOT / "README.md").read_text()
        assert "**TrakBridge v" in text

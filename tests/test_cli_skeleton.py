from __future__ import annotations

from click.testing import CliRunner

from trproof.cli import main, verify
from trproof.models import ScanBundle
from tests.fixtures.mock_environment import get_mock_scan_bundle


def test_trproof_help_exits_zero() -> None:
    result = CliRunner().invoke(main, ["--help"])
    assert result.exit_code == 0


def test_trproof_verify_help_exits_zero() -> None:
    result = CliRunner().invoke(verify, ["--help"])
    assert result.exit_code == 0


def test_scan_with_no_flags_exits_nonzero() -> None:
    result = CliRunner().invoke(main, ["scan"])
    assert result.exit_code != 0


def test_scan_mock_yes_creates_output_files(tmp_path) -> None:
    result = CliRunner().invoke(
        main,
        ["scan", "--mock", "--yes", "-o", str(tmp_path)],
    )
    assert result.exit_code == 0, result.output
    assert "AUTHORIZATION REQUIRED" in result.output

    files = list(tmp_path.iterdir())
    assert any(path.suffix == ".html" for path in files)
    assert any(path.suffix == ".json" for path in files)


def test_mock_scan_bundle_validates() -> None:
    bundle = get_mock_scan_bundle()
    assert isinstance(bundle, ScanBundle)
    assert ScanBundle.model_validate(bundle.model_dump()) == bundle

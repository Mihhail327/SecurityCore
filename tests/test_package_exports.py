import securitycore
from securitycore import core


def test_package_version() -> None:
    assert securitycore.__version__ == "2.0.0"


def test_public_exports_match_all() -> None:
    for name in securitycore.__all__:
        assert hasattr(securitycore, name)

    for name in core.__all__:
        assert hasattr(core, name)

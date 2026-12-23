import subprocess
from pathlib import Path


def test_adapter_image_leaves_out_attack_packages():
    # The Dockerfile syncs with --no-dev. pyrit needs base2048, which has no Linux ARM wheel,
    # so the image can't be built on an ARM machine if pyrit is a main dependency.
    exported = subprocess.run(
        ["uv", "export", "--frozen", "--no-dev", "--no-hashes", "--no-annotate", "--no-header"],
        cwd=Path(__file__).parent.parent,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    names = {line.split("==")[0] for line in exported.splitlines()}
    assert {"fastapi", "presidio-analyzer"} <= names
    assert not {"pyrit", "base2048"} & names

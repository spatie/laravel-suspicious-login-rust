#!/usr/bin/env python3
"""Check a consuming application without the package's dev-dependencies."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

root = Path(__file__).resolve().parent.parent
package = tomllib.loads((root / "Cargo.toml").read_text())
with tempfile.TemporaryDirectory() as temporary:
    consumer = Path(temporary)
    (consumer / "src").mkdir()
    (consumer / "src/lib.rs").write_text(f'pub use {package["lib"]["name"]}::*;\n')
    for backend in (None, "postgres", "mysql"):
        driver = f', features = ["database-{backend}"]' if backend else ""
        (consumer / "Cargo.toml").write_text(
            '[package]\nname = "feature-check"\nversion = "0.0.0"\nedition = "2024"\n'
            '[dependencies]\n'
            f'{package["package"]["name"]} = {{ path = {json.dumps(str(root))} }}\n'
            'laravel = { package = "laravel-rust", version = ">=0.1.0, <1.0", '
            f'default-features = false{driver} }}\n'
        )
        subprocess.run(["cargo", "update"], cwd=consumer, check=True)
        metadata = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=consumer
        ))
        framework = next(p for p in metadata["packages"] if p["name"] == "laravel-rust")
        features = set(next(n for n in metadata["resolve"]["nodes"]
                            if n["id"] == framework["id"])["features"])
        forbidden = {"default", "inertia", "minijinja", "database-sqlite"}
        forbidden.update(f"database-{other}" for other in ("mysql", "postgres") if other != backend)
        assert not features & forbidden, f"Unexpected Laravel features: {features & forbidden}"
        assert "database" in features, features
        if backend:
            assert f"database-{backend}" in features, features
            subprocess.run(
                ["cargo", "check", "--locked"], cwd=consumer, check=True,
                env={**os.environ, "CARGO_TARGET_DIR": os.environ.get(
                    "CARGO_TARGET_DIR", str(root / "target"))},
            )
        check = f"{backend} consumer" if backend else "driver-neutral dependency graph"
        print(f'{package["package"]["name"]}: {check} passed', flush=True)

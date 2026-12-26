"""Open the Kubernetes segmentation simulator."""

import webbrowser
from pathlib import Path


if __name__ == "__main__":
    viewer = Path(__file__).with_name("index.html").resolve()
    print(f"Kubernetes Segmentation: {viewer}")
    raise SystemExit(0 if webbrowser.open(viewer.as_uri()) else 1)

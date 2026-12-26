"""Open the offline KittyMission Replay viewer."""

import webbrowser
from pathlib import Path


if __name__ == "__main__":
    replay = Path(__file__).with_name("index.html").resolve()
    print(f"KittyMission Replay: {replay}")
    raise SystemExit(0 if webbrowser.open(replay.as_uri()) else 1)

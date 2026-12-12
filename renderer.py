"""AttackPath Analyzer - turning frames into an mp4.

The demo renders PNG frames (headless, no window) and this module hands them to
ffmpeg: H.264, yuv420p so it plays everywhere, no audio.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Optional


def _ffmpeg() -> str:
    for cand in ("ffmpeg", "/opt/instinct/media/bin/ffmpeg"):
        path = shutil.which(cand) or (cand if os.path.exists(cand) else None)
        if path:
            return path
    raise RuntimeError("ffmpeg not found")


def encode(frames_dir: str, out_path: str, fps: int = 24, crf: int = 23,
           max_bytes: int = 11_500_000) -> str:
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    attempt = crf
    while True:
        cmd = [
            _ffmpeg(), "-y", "-loglevel", "error",
            "-framerate", str(fps), "-i", os.path.join(frames_dir, "f%05d.png"),
            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-preset", "slow",
            "-crf", str(attempt), "-movflags", "+faststart", "-an", out_path,
        ]
        subprocess.run(cmd, check=True)
        size = os.path.getsize(out_path)
        print(f"encoded crf={attempt} -> {size / 1e6:.2f} MB")
        if size <= max_bytes or attempt >= 34:
            return out_path
        attempt += 3


def probe(path: str) -> dict:
    out = subprocess.run(
        [shutil.which("ffprobe") or "/opt/instinct/media/bin/ffprobe",
         "-v", "error", "-print_format", "json", "-show_format", "-show_streams", path],
        check=True, capture_output=True, text=True).stdout
    data = json.loads(out)
    stream = next(s for s in data["streams"] if s["codec_type"] == "video")
    return {
        "duration": round(float(data["format"]["duration"]), 2),
        "size_mb": round(os.path.getsize(path) / 1e6, 2),
        "codec": stream["codec_name"],
        "width": stream["width"],
        "height": stream["height"],
        "fps": stream["r_frame_rate"],
        "frames": stream.get("nb_frames"),
        "has_audio": any(s["codec_type"] == "audio" for s in data["streams"]),
    }


def extract(path: str, out_dir: str, times: list) -> list:
    """Pull stills out of the finished mp4 so they can be looked at."""
    os.makedirs(out_dir, exist_ok=True)
    made = []
    for t in times:
        target = os.path.join(out_dir, f"at_{t:05.1f}s.png")
        subprocess.run([_ffmpeg(), "-y", "-loglevel", "error", "-ss", f"{t}",
                        "-i", path, "-frames:v", "1", target], check=True)
        made.append(target)
    return made


if __name__ == "__main__":
    import sys
    print(json.dumps(probe(sys.argv[1]), indent=2))

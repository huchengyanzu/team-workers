"""Offline image assertion for a device-local test recipe. No desktop APIs."""

import json
from pathlib import Path
import tempfile


def compare(baseline, actual, *, tolerance=0, max_pixels=0):
    from PIL import Image, ImageChops

    if type(tolerance) is not int or not 0 <= tolerance <= 255:
        raise ValueError("tolerance must be an integer from 0 to 255")
    if type(max_pixels) is not int or max_pixels < 0:
        raise ValueError("max_pixels must be a nonnegative integer")

    def read(path):
        with Image.open(path, formats=("PNG",)) as image:
            if image.width * image.height > 16_777_216 or image.n_frames != 1:
                raise ValueError("expected a single PNG of at most 16 megapixels")
            return image.convert("RGBA")

    expected, rendered = read(baseline), read(actual)
    report = {"expected": list(expected.size), "actual": list(rendered.size)}
    if expected.size != rendered.size:
        return dict(report, ok=False, reason="size")
    channels = ImageChops.difference(expected, rendered).split()
    peak = channels[0]
    for channel in channels[1:]:
        peak = ImageChops.lighter(peak, channel)
    mask = peak.point(lambda x: 255 if x > tolerance else 0)
    count = mask.histogram()[255]
    return dict(report, ok=count <= max_pixels, changed_pixels=count, bounds=mask.getbbox())


def verify(render, baseline, *, tolerance=0, max_pixels=0):
    """Pass the app's offscreen render function a fresh output path. Exit on mismatch."""
    with tempfile.TemporaryDirectory(prefix="tw-render-") as tmp:
        path = Path(tmp) / "actual.png"
        render(path)
        if not path.is_file() or path.is_symlink():
            raise ValueError("renderer did not write a fresh PNG")
        report = compare(baseline, path, tolerance=tolerance, max_pixels=max_pixels)
    print(json.dumps(report, separators=(",", ":")), flush=True)
    if not report["ok"]:
        raise SystemExit(1)
    return report

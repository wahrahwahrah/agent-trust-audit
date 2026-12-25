---
name: lut-guide
description: Create and apply 3D LUTs for drone footage.
---

# LUT guide

This skill explains how to generate neutral `.cube` LUTs and apply them with FFmpeg.

## Steps

1. Pick a profile and run the generator.
2. Apply the LUT during transcoding.
3. Compare before/after frames in your editor.

```bash
cine-lut-builder generate --profile neutral-inspection
ffmpeg -y -i input.mp4 -vf "lut3d=file='neutral-inspection.cube'" -c:v libx264 -crf 16 output.mp4
```

## Notes

- Keep camera white balance fixed while recording.
- Store LUT files next to the project README.

<!-- TODO: add a screenshot of the before/after comparison -->

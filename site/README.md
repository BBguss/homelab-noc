# NOC landing page

Static public page in English, separate from the hub (not embedded in the binary).

- `node build.mjs`: write `dist/` (no dependencies).
- `python3 -m http.server 5298 -d dist --bind 127.0.0.1`: local preview.
- `python3 tools/check.py [--og]`: check layout, contrast, links, console errors and layout shift; `--og` re-renders the social image.
- `python3 tools/shots.py`: retake the UI screenshots from a throwaway demo hub (needs the musl release build). Its hosts are fictional.

Before publishing, fill in `site.config.json` (`name`, `url`, `repoUrl`, `releaseUrl`, `contactEmail`), then set `"published": true`.
While it is `false`, pages carry `noindex` and robots.txt blocks crawlers. All text is in `src/copy.mjs`.

# ZenGit Showcase Design System

`site/index.html` is a standalone, zero-dependency, offline-ready single HTML document presenting `ZenGit` (`zgit`) as the sister tool to `ZenGrep` (`zrg`) and `ZenFind` (`zf`).

## Palette & Surface Rules

- **Light surface (`Paper Light`):** `#F5F4EE` page canvas, `#ECEAE1` card surface, `#FAF9F5` interactive control surface, `#D8D5CA` 1px structural rules, `#141615` primary ink, `#565E66` secondary ink.
- **Dark surface (`Lab Dark`):** `#111214` page canvas, `#171A1E` card surface, `#1D2127` control surface, `#282D34` 1px structural rules, `#E6EDF3` primary ink, `#9198A1` secondary ink.
- **System preference & persistence:** Respects `prefers-color-scheme: dark` before first paint with zero flash of wrong theme, and persists explicit overrides in `localStorage` via the header toggle.
- **Single functional accent:** `#1E6B24` (Forest Green on Paper Light) and `#B8F23A` (Signal Lime on Lab Dark), used strictly for matched commit nodes, `zgit` bars, focus rings, and active state indicators. No blue/purple/cyan neon, no gradients, and no decorative blurs.

## Typography, Mobile Ergonomics, & Punctuation Hygiene

- **Display & UI copy:** `Adwaita Sans`, `Inter`, `system-ui`, `-apple-system`, `sans-serif` with tight display tracking (`-0.025em`) and `tabular-nums` on every metric.
- **Commands, OIDs, & Bloom grams:** `JetBrains Mono`, `ui-monospace`, `SFMono-Regular`, `monospace`.
- **Measured phone thresholds:** Zero horizontal overflow from `320px` through `1440px`, `>= 44x44px` tap targets on portrait and landscape touch viewports, `16px` mobile form controls, `>= 14px` body copy, and `>= 12px` monospace labels.
- **Punctuation gate:** Zero em-dashes, en-dashes, middle-dot chains, or decorative figure numbers.

## Interactive Demonstrations

1. **Hero Commit-History Bloom Visualizer:** Live interactive 128-cell commit matrix (`25,131` commits) that slices any typed or preset `-S` / `-G` query into 2/3-gram and 4-gram clauses and highlights surviving candidate blocks vs pruned blocks.
2. **Measured Benchmark & RAM Switcher:** Switches across the `25,131`-commit scale repo, the real `ZenGrep` (`2,395`-commit) Rust repo, and multi-core `-p` patch rendering (`6,076` commits), paired with an explicit *"When `zgit` won't help"* engineering box.
3. **Headless Process & Singleflight Guard Explorer:** Interactive state diagram comparing direct stock-`git` handoff on writes and interactive TTYs, Unix non-TTY orphan pipe reaping, and `ZGITFLT8` empty-tree diff storm coalescing.
